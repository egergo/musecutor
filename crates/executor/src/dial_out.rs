//! Executor dial-out loop: reverse-connect to the coordinator.
//!
//! Connects wss, runs Noise XK as initiator pinning the
//! coordinator static key, sends Hello, expects Welcome, then
//! pumps frames. Reconnects with backoff forever.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use musecutor_protocol::channel::{AuditReport, ChannelFrame, PROTOCOL_VERSION};
use musecutor_protocol::noise_channel as noise;
use musecutor_protocol::priority::{PriorityQueue, frame_priority};
use tokio_tungstenite::tungstenite::Message;

use crate::backoff::Backoff;

/// Dial-out configuration.
#[derive(Clone)]
pub struct DialOutConfig {
    /// Coordinator channel URL, `wss://.../v1/channel`.
    pub url: String,
    /// This machine's name.
    pub machine: String,
    /// Executor Noise static private key.
    pub private_key: [u8; 32],
    /// Pinned coordinator static public keys (primary, backup).
    pub coordinator_keys: Vec<[u8; 32]>,
    /// Local policy for dispatched commands.
    pub policy: std::sync::Arc<crate::Policy>,
    /// Issuer verifying key.
    pub issuer: std::sync::Arc<musecutor_protocol::jws::IssuerVerifyingKey>,
    /// Audit log path.
    pub audit_log: std::sync::Arc<std::path::PathBuf>,
    /// Root-helper Unix socket; required for elevated commands.
    pub helper_socket: Option<std::path::PathBuf>,
    /// Explicit local file-transfer limits; without them every
    /// transfer start is refused as policy, never defaulted.
    pub transfer_policy: Option<crate::transfer_policy::TransferPolicy>,
}

/// Whether a dispatched request must go to the root helper:
/// exactly when its proof of possession flags elevation. The
/// helper re-verifies everything; the executor does not consume
/// the nonce or audit elevated commands itself.
#[must_use]
pub fn needs_helper(request: &musecutor_protocol::channel::CommandRequest) -> bool {
    request.proof.payload.elevate
}

/// Stderr marker when an elevate-flagged command reaches an
/// instance with no helper socket configured.
const NO_HELPER_STDERR: &str =
    "[musecutor: no root helper configured; elevated command not executed]";

/// Stderr marker when every concurrency slot is taken and the
/// dispatch is refused without spawning.
const CONCURRENCY_STDERR: &str =
    "[musecutor: executor concurrency limit reached; command not executed]";

/// Stderr marker when the unacknowledged-final buffer is at
/// its cap and the dispatch is refused without spawning, so
/// finals cannot accumulate without bound behind a
/// coordinator that never acks (#551).
const FINALS_FULL_STDERR: &str =
    "[musecutor: executor unacknowledged-final buffer full; command not executed]";

/// Stderr marker when token, proof, or binding verification
/// fails on the executor. Names the class only, never which
/// check failed.
const UNAUTHORIZED_STDERR: &str = "[musecutor: executor verification failed; command not executed]";

/// Stderr marker when verified claims violate local policy.
const POLICY_STDERR: &str = "[musecutor: executor policy refused the command; not executed]";

/// Output already forwarded to the coordinator for one
/// command, counted and hashed per stream. A rejection after
/// partial streaming (helper failure mid-stream, cancel)
/// appends its marker to stderr at the forwarded offset, so
/// the final frame's totals and hashes cover exactly the
/// bytes the coordinator was sent.
#[derive(Default)]
struct ForwardedOutput {
    stdout_bytes: u64,
    stderr_bytes: u64,
    stdout_hasher: sha2::Sha384,
    stderr_hasher: sha2::Sha384,
}

impl ForwardedOutput {
    fn record(&mut self, chunk: &musecutor_protocol::stream::StreamChunk) {
        use musecutor_protocol::stream::OutputStream;
        use sha2::Digest as _;

        let Ok(data) = chunk.data_bytes() else {
            return;
        };
        let (bytes, hasher) = match chunk.stream {
            OutputStream::Stdout => (&mut self.stdout_bytes, &mut self.stdout_hasher),
            OutputStream::Stderr => (&mut self.stderr_bytes, &mut self.stderr_hasher),
        };
        *bytes += u64::try_from(data.len()).unwrap_or(u64::MAX);
        hasher.update(&data);
    }
}

/// SHA-384 hex of a hasher's current input.
fn hasher_hex(hasher: &sha2::Sha384) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    let mut hex = String::new();
    for byte in hasher.clone().finalize() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Build the rejection for a dispatched command that never
/// completed: a stderr chunk carrying an explicit marker
/// naming the failure class, appended after any output
/// already forwarded, and a final frame with no exit code
/// whose totals cover the forwarded bytes plus the marker.
/// Streaming the marker like ordinary output completes the
/// coordinator waiter promptly instead of hanging it until
/// its timeout, with no whole-output result frame. The audit
/// report records the attempt from the instance identity and
/// the proof fields; no local audit is written for a command
/// that never ran, and for elevated commands the helper
/// remains authoritative for executed ones. The caller sends
/// the chunk ahead of the outcome, through the same queue
/// ordinary chunks use.
#[allow(clippy::too_many_arguments)]
fn rejection_outcome(
    policy: &crate::Policy,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    sudo: bool,
    stderr: &str,
    rejection_reason: &str,
    mut forwarded: ForwardedOutput,
    cancelled: bool,
) -> (musecutor_protocol::stream::StreamChunk, Outcome) {
    use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};
    use sha2::Digest as _;

    let command = serde_json::from_value::<crate::CommandSpec>(request.command.clone())
        .map_or_else(|_| request.command.to_string(), |spec| spec.argv.join(" "));
    let chunk = StreamChunk::new(
        OutputStream::Stderr,
        forwarded.stderr_bytes,
        stderr.as_bytes(),
    );
    forwarded.stderr_bytes += u64::try_from(stderr.len()).unwrap_or(u64::MAX);
    forwarded.stderr_hasher.update(stderr.as_bytes());
    (
        chunk,
        Outcome {
            stream_final: StreamFinal {
                exit_code: None,
                timed_out: false,
                cancelled,
                signal: None,
                stdout_bytes: forwarded.stdout_bytes,
                stderr_bytes: forwarded.stderr_bytes,
                stdout_sha384_hex: hasher_hex(&forwarded.stdout_hasher),
                stderr_sha384_hex: hasher_hex(&forwarded.stderr_hasher),
            },
            audit: AuditReport {
                jti: request.proof.payload.jti.clone(),
                machine: policy.machine.clone(),
                user: policy.user.clone().unwrap_or_default(),
                sudo,
                purpose: request.proof.payload.purpose.clone(),
                command,
                at: now,
                rejection_reason: Some(rejection_reason.to_owned()),
            },
        },
    )
}

/// Forward one elevate-flagged command to the root helper
/// through the streaming consumer (#68): chunks go out as
/// `Stream` frames tagged with `command_id`, in arrival
/// order, through the same bounded queue unflagged streaming
/// uses, so a full queue backpressures the helper connection
/// instead of dropping output. Every forwarding failure (no
/// socket configured, helper unreachable, helper rejection,
/// or a non-streaming reply sequence) converts into a prompt
/// streamed rejection: the marker chunk appends to stderr
/// after any chunks already forwarded, and the final frame
/// reports no exit code. The command never runs
/// unprivileged. A cancel signal shuts the helper socket
/// down immediately (#546), even while the elevated command
/// is silent: the helper sees the connection close, kills
/// the process group, and the rejection final reports
/// cancelled. A chunk arriving after cancel is also refused.
#[allow(clippy::too_many_arguments)]
fn forward_elevated_streaming_or_reject(
    policy: &crate::Policy,
    helper_socket: Option<&std::path::Path>,
    expected_helper_uid: u32,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    command_id: &str,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    cancel: &tokio::sync::watch::Receiver<bool>,
) -> Outcome {
    let Some(socket) = helper_socket else {
        let (chunk, outcome) = rejection_outcome(
            policy,
            request,
            now,
            true,
            NO_HELPER_STDERR,
            "no root helper configured",
            ForwardedOutput::default(),
            false,
        );
        let _ = stream_tx.blocking_send(ChannelFrame::Stream {
            command_id: command_id.to_owned(),
            chunk,
        });
        return outcome;
    };
    let mut forwarded = ForwardedOutput::default();
    let result = crate::helper_client::forward_elevated_streaming(
        socket,
        request,
        expected_helper_uid,
        cancel.clone(),
        &mut |chunk| {
            if *cancel.borrow() {
                return false;
            }
            // Blocking send is the backpressure: this runs on a
            // blocking task, and a full stream queue parks it
            // (and with it the helper read) until the channel
            // loop drains, never dropping a chunk. Only chunks
            // the queue accepted count as forwarded.
            let accepted = stream_tx
                .blocking_send(ChannelFrame::Stream {
                    command_id: command_id.to_owned(),
                    chunk: chunk.clone(),
                })
                .is_ok();
            if accepted {
                forwarded.record(&chunk);
            }
            accepted
        },
    );
    // Sanity-check the helper's audit report against the
    // request (#555): a helper answering for a different
    // session, user, or command than the one forwarded is
    // broken or fake, and its final is not trusted.
    let result = result.and_then(|(stream_final, audit)| {
        let command = request
            .command
            .get("argv")
            .and_then(serde_json::Value::as_array)
            .map(|argv| {
                argv.iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        if audit.jti == request.proof.payload.jti
            && audit.machine == policy.machine
            && audit.user == policy.user.clone().unwrap_or_default()
            && audit.sudo
            && audit.purpose == request.proof.payload.purpose
            && command.as_deref() == Some(audit.command.as_str())
            && audit.rejection_reason.is_none()
        {
            Ok((stream_final, audit))
        } else {
            Err(crate::helper_client::HelperForwardError::Unavailable)
        }
    });
    match result {
        Ok((stream_final, audit)) => Outcome {
            stream_final,
            audit,
        },
        Err(err) => {
            let cancelled = err == crate::helper_client::HelperForwardError::Cancelled;
            let (chunk, outcome) = rejection_outcome(
                policy,
                request,
                now,
                true,
                err.rejection_stderr(),
                err.rejection_stderr(),
                forwarded,
                cancelled,
            );
            let _ = stream_tx.blocking_send(ChannelFrame::Stream {
                command_id: command_id.to_owned(),
                chunk,
            });
            outcome
        }
    }
}

/// How one dispatched command finished: the stream final
/// frame and audit report. Its chunks (command output, or a
/// rejection marker) already went out as `Stream` frames
/// ahead of it; streaming is the only output mode (#68).
struct Outcome {
    stream_final: musecutor_protocol::stream::StreamFinal,
    audit: AuditReport,
}

/// Bounded chunk queue between one streaming command and its
/// frame forwarder; a full queue backpressures the command's
/// pipes, never drops output (#68).
const CHUNK_QUEUE_CAPACITY: usize = 16;

/// Bounded stream-frame queue between command tasks and the
/// channel loop. It lives across connections, so output
/// produced while the channel is down backpressures instead
/// of being dropped, and drains on reconnect (#68/#181).
const STREAM_QUEUE_CAPACITY: usize = 16;

/// Retained unacknowledged stream chunks the channel loop
/// holds for resend after a channel drop (#68/#181). At the
/// 18 KiB raw chunk size this bounds retained output near
/// 1.1 MiB. Every retention path enforces the cap (#551):
/// at the cap the loop stops draining the stream queue, so
/// command pipes backpressure until stream acks prune the
/// buffer, and frames that must go out anyway (a finished
/// command's queued chunks ahead of its final, rejection
/// markers, the reconnect resend drain) are sent unretained
/// rather than retained past the cap.
const MAX_UNACKED_STREAM_CHUNKS: usize = 64;

/// Retain a stream frame's chunk for unacked resend before it
/// is queued for the writer, unless retention is already at
/// [`MAX_UNACKED_STREAM_CHUNKS`]; other frames retain nothing.
fn retain_stream_frame(buffer: &mut crate::result_buffer::ResultBuffer, frame: &ChannelFrame) {
    if buffer.chunk_len() >= MAX_UNACKED_STREAM_CHUNKS {
        return;
    }
    if let ChannelFrame::Stream { command_id, chunk } = frame {
        buffer.store_chunk(command_id, chunk.clone());
    }
}

/// Run one unflagged command through the verified streaming
/// handler (#68/#223): chunks are forwarded as `Stream`
/// frames tagged with `command_id`, in order, and the final
/// frame is queued only after every chunk. Verification and
/// policy rejection become a prompt streamed rejection (a
/// stderr marker chunk, then a final with no exit code),
/// never an `Err` the channel loop would drop, hanging the
/// coordinator waiter until its timeout.
#[allow(clippy::too_many_arguments)]
async fn handle_streaming_or_reject(
    policy: &crate::Policy,
    issuer: &musecutor_protocol::jws::IssuerVerifyingKey,
    audit_log: &std::path::Path,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: &std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>>,
    command_id: &str,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> Outcome {
    let (chunk_tx, mut chunk_rx) =
        tokio::sync::mpsc::channel::<musecutor_protocol::stream::StreamChunk>(CHUNK_QUEUE_CAPACITY);
    let forward_id = command_id.to_owned();
    let forward_tx = stream_tx.clone();
    let forwarder = tokio::spawn(async move {
        while let Some(chunk) = chunk_rx.recv().await {
            let frame = ChannelFrame::Stream {
                command_id: forward_id.clone(),
                chunk,
            };
            if forward_tx.send(frame).await.is_err() {
                return;
            }
        }
    });
    let handled = crate::handle_command_streaming(
        policy, issuer, audit_log, request, now, nonces, chunk_tx, cancel,
    )
    .await;
    // The chunk sender is gone once the handler returns, so
    // the forwarder drains what remains and ends; awaiting it
    // keeps every chunk ahead of the final frame.
    let _ = forwarder.await;
    match handled {
        Ok((stream_final, audit)) => Outcome {
            stream_final,
            audit,
        },
        Err(crate::ExecutorError::Unauthorized) => {
            let (chunk, outcome) = rejection_outcome(
                policy,
                request,
                now,
                false,
                UNAUTHORIZED_STDERR,
                "executor verification failed",
                ForwardedOutput::default(),
                false,
            );
            let _ = stream_tx
                .send(ChannelFrame::Stream {
                    command_id: command_id.to_owned(),
                    chunk,
                })
                .await;
            outcome
        }
        // TransferRefused is only produced by transfer
        // preparation, never on the command path; it shares
        // the policy rejection shape if it ever appears.
        Err(crate::ExecutorError::Policy | crate::ExecutorError::TransferRefused(_)) => {
            let (chunk, outcome) = rejection_outcome(
                policy,
                request,
                now,
                false,
                POLICY_STDERR,
                "executor policy refused the command",
                ForwardedOutput::default(),
                false,
            );
            let _ = stream_tx
                .send(ChannelFrame::Stream {
                    command_id: command_id.to_owned(),
                    chunk,
                })
                .await;
            outcome
        }
        Err(crate::ExecutorError::Audit(reason)) => {
            let stderr =
                format!("[musecutor: audit log write failed; command not executed: {reason}]");
            let (chunk, outcome) = rejection_outcome(
                policy,
                request,
                now,
                false,
                &stderr,
                &format!("audit log write failed: {reason}"),
                ForwardedOutput::default(),
                false,
            );
            let _ = stream_tx
                .send(ChannelFrame::Stream {
                    command_id: command_id.to_owned(),
                    chunk,
                })
                .await;
            outcome
        }
    }
}

/// Maximum commands executing at once on this executor instance.
/// Dispatches beyond the limit are refused with a prompt
/// streamed rejection instead of queueing unboundedly.
const MAX_CONCURRENT_COMMANDS: usize = 4;

/// Bounded outcome queue between command tasks and the channel
/// loop. It lives across connections, so a command finishing
/// while the channel is down still buffers its final for resend
/// on reconnect instead of losing it.
const OUTCOME_QUEUE_CAPACITY: usize = 16;

/// Bounded inbound queue between the socket reader task and the
/// channel loop; a full queue backpressures the socket read.
const INBOUND_QUEUE_CAPACITY: usize = 16;

/// Bounded outbound queue between the channel loop and the
/// priority writer task; a full queue backpressures the loop,
/// never drops a frame.
const OUTBOUND_QUEUE_CAPACITY: usize = 16;

/// WebSocket keepalive ping interval while connected. Well
/// under common reverse-proxy idle timeouts (minutes), so an
/// idle channel is never cut for inactivity; the coordinator
/// answers each ping with a pong.
const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Deadline for the coordinator to answer a keepalive ping
/// (a WebSocket pong, or any other inbound frame proving the
/// peer is responsive). Shorter than the ping interval, so a
/// peer that stops responding without closing is detected
/// before the next ping is due and the channel loop returns
/// into reconnect backoff instead of sitting on a dead
/// connection until a proxy idle timeout notices (#501).
const PONG_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Longest the channel loop may wait for outbound queue
/// space before treating the channel as dead (#547). The
/// loop queues inline, so an unbounded wait on a full
/// queue (writer blocked writing to a peer that stopped
/// reading) would starve the pong-deadline and cancel
/// arms indefinitely: dead-peer detection defeating
/// itself. The writer drains the whole queue into its
/// priority backlog after every send, so a queue still
/// full after this long means the socket write itself is
/// stuck; the loop exits into reconnect backoff, retained
/// chunks and finals resend on the next connection, and
/// the bound sits well under [`PONG_DEADLINE`].
const OUTBOUND_QUEUE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// Keepalive liveness state for one connected channel: the
/// instant by which a ping must be answered, if one is
/// outstanding.
#[derive(Debug, Default)]
struct PongTracker {
    deadline: Option<tokio::time::Instant>,
}

impl PongTracker {
    /// Record a keepalive ping queued at `now`; the answer is
    /// due within [`PONG_DEADLINE`]. A ping queued while an
    /// earlier one is still unanswered keeps the earlier
    /// deadline, so repeated pings never extend it.
    fn on_ping(&mut self, now: tokio::time::Instant) {
        if self.deadline.is_none() {
            self.deadline = Some(now + PONG_DEADLINE);
        }
    }

    /// Any inbound frame (pong, ping, or channel frame) proves
    /// the peer is responsive and clears the deadline.
    fn on_activity(&mut self) {
        self.deadline = None;
    }

    /// The outstanding answer deadline, if a ping is unanswered.
    fn deadline(&self) -> Option<tokio::time::Instant> {
        self.deadline
    }
}

/// One finished command: identifier plus handler outcome.
type CommandOutcome = (String, Outcome);

/// Live streaming commands by `command_id`, for `Cancel`
/// frames. Lives across connections: a cancel arriving on a
/// reconnected channel still reaches a command started
/// before the drop.
type CancelRegistry =
    Arc<std::sync::Mutex<std::collections::HashMap<String, tokio::sync::watch::Sender<bool>>>>;

/// What the channel loop hands the priority writer task: the
/// writer is the only task that writes to the socket sink once
/// the connection is established.
enum Outbound {
    /// One channel frame to encrypt and write.
    Frame(Box<ChannelFrame>),
    /// WebSocket pong payload answering a peer ping; control
    /// class, like a channel pong frame.
    WsPong(Vec<u8>),
    /// WebSocket keepalive ping; control class.
    WsPing,
}

impl Outbound {
    /// Scheduling priority, lower is sooner.
    fn priority(&self) -> u8 {
        match self {
            Self::Frame(frame) => frame_priority(frame),
            Self::WsPong(_) | Self::WsPing => 0,
        }
    }
}

/// What the socket reader task forwards to the channel loop.
enum Inbound {
    /// One decrypted channel frame.
    Frame(Box<ChannelFrame>),
    /// WebSocket ping payload; the loop queues a pong for the
    /// priority writer, the only task writing to the sink.
    WsPing(Vec<u8>),
    /// WebSocket pong answering a keepalive ping; clears the
    /// pong deadline in the channel loop.
    WsPong,
}

/// Grace for cancelled commands to write their completion
/// audit during shutdown before the executor exits anyway.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Cancel every live command and wait, bounded, for their
/// outcomes so completion audit records land before exit
/// (#546). Unprivileged commands die through their cancel
/// watch; elevated ones through the helper socket shutdown.
async fn shutdown_commands(
    cancels: &CancelRegistry,
    outcome_rx: &mut tokio::sync::mpsc::Receiver<CommandOutcome>,
) {
    let live = {
        let registry = cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for sender in registry.values() {
            let _ = sender.send(true);
        }
        registry.len()
    };
    if live == 0 {
        return;
    }
    eprintln!("shutdown: cancelling {live} live command(s)");
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    loop {
        let remaining = cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        if remaining == 0 || tokio::time::Instant::now() >= deadline {
            break;
        }
        // Drain outcomes so finished tasks never park on the
        // bounded queue instead of cleaning up.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(50), outcome_rx.recv()).await;
    }
}

/// Run the dial-out loop until SIGTERM/SIGINT (#546): on
/// shutdown every live command is cancelled and given a
/// bounded grace to write its completion audit, instead of
/// a supervisor restart orphaning running work.
pub async fn run(config: DialOutConfig) {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(stream) => stream,
                Err(err) => {
                    eprintln!("cannot listen for SIGTERM: {err}");
                    return;
                }
            };
        let mut interrupt =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()) {
                Ok(stream) => stream,
                Err(err) => {
                    eprintln!("cannot listen for SIGINT: {err}");
                    return;
                }
            };
        tokio::select! {
            _ = term.recv() => {}
            _ = interrupt.recv() => {}
        }
        let _ = shutdown_tx.send(true);
    });
    let mut backoff = Backoff::default();
    let (changed_tx, mut changed_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(crate::network_watch::watch(move || {
        let _ = changed_tx.try_send(());
    }));
    // Buffer, nonce store, concurrency limit, and outcome queue
    // live across connections: unacked finals resend on
    // reconnect, a proof replayed on a new connection is still a
    // replay, and a command finishing while disconnected still
    // buffers its final for the next connection.
    let mut buffer = crate::result_buffer::ResultBuffer::default();
    let nonces: Arc<std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>>> =
        Arc::new(std::sync::Mutex::new(
            Box::new(musecutor_protocol::pop::MemoryNonceStore::default())
                as Box<dyn musecutor_protocol::pop::NonceStore + Send>,
        ));
    let cancels: CancelRegistry = Arc::new(std::sync::Mutex::default());
    // Active transfers live across connections: a repeated
    // upload start after a drop resumes from the received
    // offset, a download keeps streaming into the frame queue
    // below (#58/#181).
    let mut transfers = crate::transfer_dispatch::Transfers::default();
    let (stream_tx, mut stream_rx) =
        tokio::sync::mpsc::channel::<ChannelFrame>(STREAM_QUEUE_CAPACITY);
    let command_slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_COMMANDS));
    let (outcome_tx, mut outcome_rx) =
        tokio::sync::mpsc::channel::<CommandOutcome>(OUTCOME_QUEUE_CAPACITY);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let connected = tokio::select! {
            result = connect_once(
                &config,
                &mut buffer,
                &nonces,
                &cancels,
                &command_slots,
                &stream_tx,
                &mut stream_rx,
                &outcome_tx,
                &mut outcome_rx,
                &mut transfers,
            ) => Some(result),
            _ = shutdown_rx.changed() => None,
        };
        match connected {
            None => break,
            Some(Ok(())) => {
                eprintln!("channel disconnected");
                backoff.reset();
            }
            Some(Err(err)) => eprintln!("channel connection failed: {err}"),
        }
        // Wait out backoff, unless the network changes first.
        tokio::select! {
            () = tokio::time::sleep(backoff.next_delay()) => {}
            _ = changed_rx.recv() => {
                backoff.reset();
            }
            _ = shutdown_rx.changed() => break,
        }
    }
    eprintln!("shutdown requested; executor exiting");
    shutdown_commands(&cancels, &mut outcome_rx).await;
}

/// TLS connector for the channel dial-out: webpki (Mozilla)
/// roots, plus every PEM certificate in the file named by
/// `SSL_CERT_FILE` when that variable is set and non-empty,
/// mirroring the client transport. A TLS-intercepting egress
/// proxy presents certificates signed by its own CA,
/// distributed exactly through `SSL_CERT_FILE`; trusting it in
/// addition to (never instead of) the webpki roots keeps both
/// the proxied and the direct route working. An unreadable or
/// certificate-free `SSL_CERT_FILE` is a loud error, not a
/// silent fallback. Plain `ws://` URLs ignore the connector.
fn tls_connector() -> Result<tokio_tungstenite::Connector, String> {
    let extra = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty());
    let roots = root_cert_store(extra.as_deref().map(std::path::Path::new))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_tungstenite::Connector::Rustls(Arc::new(config)))
}

/// Root certificate store: webpki roots plus the PEM
/// certificates in `ssl_cert_file`, when given.
fn root_cert_store(
    ssl_cert_file: Option<&std::path::Path>,
) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        roots
            .add(cert.clone())
            .map_err(|e| format!("webpki root: {e}"))?;
    }
    if let Some(path) = ssl_cert_file {
        let pem =
            std::fs::read(path).map_err(|e| format!("SSL_CERT_FILE {}: {e}", path.display()))?;
        let mut added = 0_usize;
        for cert in rustls_pemfile::certs(&mut &pem[..]) {
            let cert = cert.map_err(|e| format!("SSL_CERT_FILE {}: {e}", path.display()))?;
            roots
                .add(cert)
                .map_err(|e| format!("SSL_CERT_FILE {}: {e}", path.display()))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!(
                "SSL_CERT_FILE {}: no certificates found",
                path.display()
            ));
        }
    }
    Ok(roots)
}

/// Spawn one dispatched command as its own blocking task
/// (#223: one task per command), so a long command never stalls
/// ping, ack, or further dispatch handling in the channel loop.
/// Returns `false` without spawning when every concurrency slot
/// is taken. The outcome is delivered on the bounded outcome
/// queue, which outlives any single connection.
fn spawn_command<F>(
    command_slots: &Arc<tokio::sync::Semaphore>,
    outcome_tx: &tokio::sync::mpsc::Sender<CommandOutcome>,
    command_id: String,
    work: F,
) -> bool
where
    F: FnOnce() -> Outcome + Send + 'static,
{
    let Ok(permit) = Arc::clone(command_slots).try_acquire_owned() else {
        return false;
    };
    let outcome_tx = outcome_tx.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let handled = work();
        // Blocking send is the backpressure: a full outcome
        // queue parks this finished task, never the channel loop.
        let _ = outcome_tx.blocking_send((command_id, handled));
    });
    true
}

/// Spawn one unflagged command as its own tokio task running
/// the streaming handler (#223/#68). Returns `false` without
/// spawning when every concurrency slot is taken. The cancel
/// sender is registered before spawning and removed when the
/// command finishes, whatever the outcome.
#[allow(clippy::too_many_arguments)]
fn spawn_streaming(
    command_slots: &Arc<tokio::sync::Semaphore>,
    cancels: &CancelRegistry,
    outcome_tx: &tokio::sync::mpsc::Sender<CommandOutcome>,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    command_id: String,
    policy: Arc<crate::Policy>,
    issuer: Arc<musecutor_protocol::jws::IssuerVerifyingKey>,
    audit_log: Arc<std::path::PathBuf>,
    request: musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: Arc<std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>>>,
) -> bool {
    let Ok(permit) = Arc::clone(command_slots).try_acquire_owned() else {
        return false;
    };
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    cancels
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(command_id.clone(), cancel_tx);
    let cancels = Arc::clone(cancels);
    let outcome_tx = outcome_tx.clone();
    let stream_tx = stream_tx.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let outcome = handle_streaming_or_reject(
            &policy,
            &issuer,
            &audit_log,
            &request,
            now,
            &nonces,
            &command_id,
            &stream_tx,
            cancel_rx,
        )
        .await;
        cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&command_id);
        // Bounded send is the backpressure: a full outcome
        // queue parks this finished task, never the loop.
        let _ = outcome_tx.send((command_id, outcome)).await;
    });
    true
}

/// Spawn one elevate-flagged command as its own blocking
/// task running the streaming helper consumer (#68); helper
/// forwarding is blocking socket IO, so it never runs on the
/// channel loop. Returns `false` without spawning when every
/// concurrency slot is taken. The cancel sender is
/// registered before spawning and removed when the command
/// finishes, whatever the outcome; a cancel is honoured
/// when the next helper chunk arrives.
#[allow(clippy::too_many_arguments)]
fn spawn_elevated_streaming(
    command_slots: &Arc<tokio::sync::Semaphore>,
    cancels: &CancelRegistry,
    outcome_tx: &tokio::sync::mpsc::Sender<CommandOutcome>,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    command_id: String,
    policy: Arc<crate::Policy>,
    helper_socket: Option<std::path::PathBuf>,
    request: musecutor_protocol::channel::CommandRequest,
    now: i64,
) -> bool {
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    cancels
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(command_id.clone(), cancel_tx);
    let task_cancels = Arc::clone(cancels);
    let task_id = command_id.clone();
    let removal_id = command_id.clone();
    let stream_tx = stream_tx.clone();
    let accepted = spawn_command(command_slots, outcome_tx, command_id, move || {
        let outcome = forward_elevated_streaming_or_reject(
            &policy,
            helper_socket.as_deref(),
            // The production helper runs as root (#555).
            0,
            &request,
            now,
            &task_id,
            &stream_tx,
            &cancel_rx,
        );
        task_cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&task_id);
        outcome
    });
    if !accepted {
        cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&removal_id);
    }
    accepted
}

/// Record one finished command's final in the result buffer
/// and return the frame to send now. Finals are buffered
/// until the coordinator ack, so a final lost with the
/// channel resends on reconnect, completing the waiter and
/// recording audit (#68). Retained unacknowledged chunks
/// resend ahead of it, resuming each stream from its last
/// acknowledged offset (#181); only chunks never retained,
/// such as after an executor restart, are declared lost
/// through the final totals. Chunks already queued ahead of
/// this frame on the stream queue.
fn apply_outcome(
    buffer: &mut crate::result_buffer::ResultBuffer,
    command_id: String,
    outcome: Outcome,
) -> ChannelFrame {
    // At the finals cap the frame still goes out, unretained:
    // buffering it would grow memory without bound behind a
    // coordinator that never acks (#551).
    if !buffer.store_final(
        &command_id,
        crate::result_buffer::BufferedStreamFinal {
            stream_final: outcome.stream_final.clone(),
            audit: outcome.audit.clone(),
        },
    ) {
        eprintln!("stream final sent unretained: unacknowledged-final buffer at cap");
    }
    ChannelFrame::StreamFinal {
        command_id,
        stream_final: outcome.stream_final,
        audit: outcome.audit,
    }
}

/// Forward stream frames already queued ahead of a finished
/// command's outcome, so the relay never sees the final
/// before its chunks. The drain is bounded at one stream
/// queue (#551): the finished command's forwarder drained
/// before reporting the outcome, so all of its chunks are
/// already in the queue, and the queue holds at most
/// [`STREAM_QUEUE_CAPACITY`] frames, so draining that many
/// in FIFO order forwards every one of them. Frames a
/// flooding producer refills behind them belong to other
/// commands and wait for the stream arm, so the outcome arm
/// cannot be kept busy (starving cancel/pong handling) or
/// retain chunks past the cap. Returns how many forwarded.
async fn drain_queued_stream_frames(
    stream_rx: &mut tokio::sync::mpsc::Receiver<ChannelFrame>,
    buffer: &mut crate::result_buffer::ResultBuffer,
    outbound_tx: &tokio::sync::mpsc::Sender<Outbound>,
) -> Result<usize, String> {
    let mut forwarded = 0;
    for _ in 0..STREAM_QUEUE_CAPACITY {
        let Ok(frame) = stream_rx.try_recv() else {
            break;
        };
        retain_stream_frame(buffer, &frame);
        queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame))).await?;
        forwarded += 1;
    }
    Ok(forwarded)
}

/// Connect and complete the pre-registration phase (WebSocket
/// connect, Noise XK, Hello, Welcome) within `deadline` per
/// pin attempt (#365). Pins are tried in order, primary
/// first, each with a fresh WebSocket and handshake, so a
/// coordinator presenting the backup key after rotation is
/// reached without executor reconfiguration (#543). A failed
/// attempt leaks nothing: the initiator static key only
/// appears in XK message 3, after responder authentication.
/// A coordinator or route that stalls inside the phase fails
/// the attempt so the caller backs off and retries, instead
/// of wedging the reconnect loop forever.
#[allow(clippy::too_many_arguments)]
async fn connect_and_handshake(
    url: &str,
    private_key: &[u8; 32],
    coordinator_keys: &[[u8; 32]],
    machine: &str,
    user: &str,
    elevation_available: bool,
    deadline: std::time::Duration,
) -> Result<(Socket, noise::TransportState), String> {
    if coordinator_keys.is_empty() {
        return Err("no coordinator key pinned".to_owned());
    }
    let mut last_error = String::new();
    for (index, coordinator) in coordinator_keys.iter().enumerate() {
        let attempt = tokio::time::timeout(
            deadline,
            connect_and_handshake_inner(
                url,
                private_key,
                coordinator,
                machine,
                user,
                elevation_available,
            ),
        )
        .await
        .map_err(|_| "channel handshake deadline exceeded".to_owned())
        .and_then(|result| result);
        match attempt {
            Ok(connected) => return Ok(connected),
            Err(error) => {
                if index + 1 < coordinator_keys.len() {
                    eprintln!(
                        "channel handshake with coordinator pin {} failed ({error}); trying next pin",
                        index + 1
                    );
                }
                last_error = error;
            }
        }
    }
    Err(last_error)
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_handshake_inner(
    url: &str,
    private_key: &[u8; 32],
    coordinator: &[u8; 32],
    machine: &str,
    user: &str,
    elevation_available: bool,
) -> Result<(Socket, noise::TransportState), String> {
    let connector = tls_connector()?;
    // Cap the WebSocket layer at the largest legitimate Noise
    // wire frame, not the 64 MiB/16 MiB library defaults, so a
    // compromised coordinator cannot make the executor buffer a
    // multi-megabyte message (#344).
    let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(noise::MAX_WIRE_FRAME_BYTES))
        .max_frame_size(Some(noise::MAX_WIRE_FRAME_BYTES));
    let (mut socket, _) = tokio_tungstenite::connect_async_tls_with_config(
        url,
        Some(ws_config),
        false,
        Some(connector),
    )
    .await
    .map_err(|err| err.to_string())?;
    let mut handshake =
        noise::executor_handshake(private_key, coordinator).map_err(|_| "handshake init failed")?;
    let mut buf = vec![0_u8; 4096];
    for step in 0..3 {
        if step % 2 == 0 {
            let written = handshake
                .write_message(&[], &mut buf)
                .map_err(|_| "handshake write failed")?;
            socket
                .send(Message::Binary(buf[..written].to_vec().into()))
                .await
                .map_err(|err| err.to_string())?;
        } else {
            let Some(Ok(Message::Binary(data))) = socket.next().await else {
                return Err("handshake read failed".to_owned());
            };
            handshake
                .read_message(&data, &mut [])
                .map_err(|_| "handshake read failed")?;
        }
    }
    if !handshake.is_handshake_finished() {
        return Err("handshake incomplete".to_owned());
    }
    let mut transport =
        noise::into_transport(handshake).map_err(|_| "transport conversion failed")?;
    let hello = ChannelFrame::Hello {
        machine: machine.to_owned(),
        user: user.to_owned(),
        elevation_available,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    };
    send_frame(&mut socket, &mut transport, &hello).await?;
    // Lockstep upgrades (#539): a protocol mismatch is a named
    // refusal in the log on every reconnect attempt, never a
    // silent retry loop. A pre-#539 coordinator sends a Welcome
    // without a protocol version, which parses as 0.
    match recv_frame(&mut socket, &mut transport).await? {
        ChannelFrame::Welcome {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        ChannelFrame::Welcome {
            protocol_version,
            version,
            ..
        } => {
            return Err(format!(
                "protocol_version_mismatch: coordinator protocol {protocol_version} (package {version}), executor requires protocol {PROTOCOL_VERSION}; upgrade both in lockstep"
            ));
        }
        ChannelFrame::Refused {
            reason,
            expected_protocol_version,
            actual_protocol_version,
        } => {
            return Err(format!(
                "channel refused by coordinator: {reason} (coordinator requires protocol {expected_protocol_version}, executor announced {actual_protocol_version}); upgrade both in lockstep"
            ));
        }
        _ => return Err("expected welcome".to_owned()),
    }
    Ok((socket, transport))
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn connect_once(
    config: &DialOutConfig,
    buffer: &mut crate::result_buffer::ResultBuffer,
    nonces: &Arc<std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>>>,
    cancels: &CancelRegistry,
    command_slots: &Arc<tokio::sync::Semaphore>,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    stream_rx: &mut tokio::sync::mpsc::Receiver<ChannelFrame>,
    outcome_tx: &tokio::sync::mpsc::Sender<CommandOutcome>,
    outcome_rx: &mut tokio::sync::mpsc::Receiver<CommandOutcome>,
    transfers: &mut crate::transfer_dispatch::Transfers,
) -> Result<(), String> {
    let (mut socket, mut transport) = connect_and_handshake(
        &config.url,
        &config.private_key,
        &config.coordinator_keys,
        &config.machine,
        config.policy.user.as_deref().unwrap_or_default(),
        config.helper_socket.is_some(),
        noise::HANDSHAKE_DEADLINE,
    )
    .await?;
    eprintln!(
        "channel connected for ({}, {})",
        config.machine,
        config.policy.user.as_deref().unwrap_or_default()
    );
    // Commands that finished while disconnected queued their
    // outcomes; buffer them so the resend below carries them.
    while let Ok((command_id, handled)) = outcome_rx.try_recv() {
        let _ = apply_outcome(buffer, command_id, handled);
    }
    // Retained unacknowledged chunks resend first, in
    // emission order: they were emitted before anything still
    // queued, and per-stream order is the relay's dedup and
    // resume key (#68/#181). A chunk the coordinator received
    // but whose ack was lost answers duplicate and re-acks.
    for (command_id, chunk) in buffer.pending_chunks() {
        send_frame(
            &mut socket,
            &mut transport,
            &ChannelFrame::Stream { command_id, chunk },
        )
        .await?;
    }
    // Queued stream chunks go out before resent finals: a
    // command that finished while disconnected queued its
    // chunks ahead of its outcome, and the relay must see the
    // chunks before the final or it declares them lost. Each
    // is retained before sending, like a live chunk.
    while let Ok(frame) = stream_rx.try_recv() {
        retain_stream_frame(buffer, &frame);
        send_frame(&mut socket, &mut transport, &frame).await?;
    }
    // Resend stream finals the coordinator never acked (#68).
    let resend_finals: Vec<(String, crate::result_buffer::BufferedStreamFinal)> = buffer
        .pending_finals()
        .into_iter()
        .map(|(id, buffered)| (id.to_owned(), buffered.clone()))
        .collect();
    for (command_id, buffered) in resend_finals {
        send_frame(
            &mut socket,
            &mut transport,
            &ChannelFrame::StreamFinal {
                command_id,
                stream_final: buffered.stream_final,
                audit: buffered.audit,
            },
        )
        .await?;
    }
    // Split the socket: a reader task decrypts inbound frames
    // into a bounded queue, a priority writer task is the only
    // writer to the sink, and command tasks report on the
    // outcome queue. The Noise transport is shared under a
    // mutex, locked per frame. Hello, welcome, and the unacked
    // resend above stay direct writes: they happen before the
    // split, with this task the only writer by construction.
    let transport = Arc::new(tokio::sync::Mutex::new(transport));
    let (sink, stream) = socket.split();
    let (inbound_tx, mut inbound_rx) =
        tokio::sync::mpsc::channel::<Inbound>(INBOUND_QUEUE_CAPACITY);
    let reader = tokio::spawn(reader_task(stream, Arc::clone(&transport), inbound_tx));
    let (outbound_tx, outbound_rx) =
        tokio::sync::mpsc::channel::<Outbound>(OUTBOUND_QUEUE_CAPACITY);
    let writer = tokio::spawn(writer_task(sink, Arc::clone(&transport), outbound_rx));
    let result = channel_loop(
        config,
        buffer,
        nonces,
        cancels,
        command_slots,
        stream_tx,
        stream_rx,
        outcome_tx,
        outcome_rx,
        transfers,
        &outbound_tx,
        &mut inbound_rx,
    )
    .await;
    reader.abort();
    writer.abort();
    result
}

/// Socket reader task: decrypt frames and forward them, plus
/// WebSocket pings, to the channel loop. Ends on close, error,
/// or a dropped receiver, which the loop reads as disconnect.
async fn reader_task(
    mut stream: futures_util::stream::SplitStream<Socket>,
    transport: Arc<tokio::sync::Mutex<noise::TransportState>>,
    inbound_tx: tokio::sync::mpsc::Sender<Inbound>,
) {
    while let Some(message) = stream.next().await {
        let inbound = match message {
            Ok(Message::Binary(data)) => {
                let plain = {
                    let mut transport = transport.lock().await;
                    noise::decrypt_frame(&mut transport, &data)
                };
                let Ok(plain) = plain else { return };
                let Ok(frame) = serde_json::from_slice(&plain) else {
                    return;
                };
                Inbound::Frame(Box::new(frame))
            }
            Ok(Message::Ping(payload)) => Inbound::WsPing(payload.to_vec()),
            Ok(Message::Pong(_)) => Inbound::WsPong,
            Ok(_) => continue,
            Err(_) => return,
        };
        if inbound_tx.send(inbound).await.is_err() {
            return;
        }
    }
}

/// Move everything producers already queued into the priority
/// backlog. Called after every send, so a control frame that
/// arrived while a bulk frame was being written is chosen
/// before bulk frames queued earlier.
fn drain_outbound(
    queue: &mut PriorityQueue<Outbound>,
    outbound_rx: &mut tokio::sync::mpsc::Receiver<Outbound>,
) {
    while let Ok(item) = outbound_rx.try_recv() {
        queue.push(item.priority(), item);
    }
}

/// Priority writer task (#223): the only writer to the socket
/// sink once connected. Waits for work when the backlog is
/// empty, otherwise drains the outbound queue into the
/// priority backlog and writes the soonest frame: control
/// (pong) first, then stream chunks, stream finals,
/// dispatch, file chunks, FIFO within a class. A
/// frame already being written is never preempted, and
/// nothing is dropped: producers backpressure on the bounded
/// outbound queue. Ends on write error or when every producer
/// is gone; the channel loop reads a failed outbound send as
/// disconnect, and the reader task ends the connection on
/// socket failure either way.
async fn writer_task(
    mut sink: futures_util::stream::SplitSink<Socket, Message>,
    transport: Arc<tokio::sync::Mutex<noise::TransportState>>,
    mut outbound_rx: tokio::sync::mpsc::Receiver<Outbound>,
) {
    let mut queue = PriorityQueue::default();
    loop {
        if queue.is_empty() {
            match outbound_rx.recv().await {
                Some(item) => queue.push(item.priority(), item),
                None => return,
            }
        }
        drain_outbound(&mut queue, &mut outbound_rx);
        let Some(item) = queue.pop() else { continue };
        let sent = match item {
            Outbound::Frame(frame) => send_frame_sink(&mut sink, &transport, &frame).await,
            Outbound::WsPong(payload) => sink
                .send(Message::Pong(payload.into()))
                .await
                .map_err(|err| err.to_string()),
            Outbound::WsPing => sink
                .send(Message::Ping(Vec::new().into()))
                .await
                .map_err(|err| err.to_string()),
        };
        if sent.is_err() {
            return;
        }
    }
}

/// Queue one outbound item for the priority writer. A closed
/// outbound queue means the writer ended (write failure), read
/// as disconnect; a queue still full at
/// [`OUTBOUND_QUEUE_DEADLINE`] is a stuck socket write, also
/// read as disconnect so the loop cannot starve its
/// pong-deadline and cancel arms behind it (#547).
async fn queue_outbound(
    outbound_tx: &tokio::sync::mpsc::Sender<Outbound>,
    item: Outbound,
) -> Result<(), String> {
    queue_outbound_with_deadline(outbound_tx, item, OUTBOUND_QUEUE_DEADLINE).await
}

async fn queue_outbound_with_deadline(
    outbound_tx: &tokio::sync::mpsc::Sender<Outbound>,
    item: Outbound,
    deadline: std::time::Duration,
) -> Result<(), String> {
    match tokio::time::timeout(deadline, outbound_tx.send(item)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("connection closed".to_owned()),
        Err(_elapsed) => Err("outbound queue stalled; reconnecting".to_owned()),
    }
}

/// Current Unix time in seconds for transfer verification
/// and audit records.
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The connected channel loop: dispatch spawns command tasks,
/// outcomes buffer and queue for the priority writer, ping and
/// ack are handled inline and never wait behind a running
/// command.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn channel_loop(
    config: &DialOutConfig,
    buffer: &mut crate::result_buffer::ResultBuffer,
    nonces: &Arc<std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>>>,
    cancels: &CancelRegistry,
    command_slots: &Arc<tokio::sync::Semaphore>,
    stream_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
    stream_rx: &mut tokio::sync::mpsc::Receiver<ChannelFrame>,
    outcome_tx: &tokio::sync::mpsc::Sender<CommandOutcome>,
    outcome_rx: &mut tokio::sync::mpsc::Receiver<CommandOutcome>,
    transfers: &mut crate::transfer_dispatch::Transfers,
    outbound_tx: &tokio::sync::mpsc::Sender<Outbound>,
    inbound_rx: &mut tokio::sync::mpsc::Receiver<Inbound>,
) -> Result<(), String> {
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + KEEPALIVE_INTERVAL,
        KEEPALIVE_INTERVAL,
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pong = PongTracker::default();
    loop {
        // The deadline arm is disabled while no ping is
        // outstanding; the far-future instant is never awaited
        // then, it only gives `sleep_until` a value.
        let pong_deadline = pong
            .deadline()
            .unwrap_or_else(|| tokio::time::Instant::now() + KEEPALIVE_INTERVAL);
        tokio::select! {
            _ = keepalive.tick() => {
                pong.on_ping(tokio::time::Instant::now());
                queue_outbound(outbound_tx, Outbound::WsPing).await?;
                // Transfer deadline sweep (#548): abandoned or
                // expired transfers abort and release their
                // permit without waiting for another frame.
                for frame in transfers.expire(&config.audit_log, now_unix()).await {
                    queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame))).await?;
                }
            }
            () = tokio::time::sleep_until(pong_deadline), if pong.deadline().is_some() => {
                return Err(
                    "keepalive pong deadline exceeded; reconnecting".to_owned(),
                );
            }
            inbound = inbound_rx.recv() => {
                match inbound {
                    Some(Inbound::WsPong) => {
                        pong.on_activity();
                    }
                    Some(Inbound::WsPing(payload)) => {
                        pong.on_activity();
                        queue_outbound(outbound_tx, Outbound::WsPong(payload)).await?;
                    }
                    Some(Inbound::Frame(frame)) => {
                        pong.on_activity();
                        match *frame {
                    ChannelFrame::Ping { sequence } => {
                        queue_outbound(
                            outbound_tx,
                            Outbound::Frame(Box::new(ChannelFrame::Pong { sequence })),
                        )
                        .await?;
                    }
                    ChannelFrame::Dispatch {
                        command_id,
                        request,
                    } => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| {
                                i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
                            });
                        let policy = Arc::clone(&config.policy);
                        let issuer = Arc::clone(&config.issuer);
                        let audit_log = Arc::clone(&config.audit_log);
                        let helper_socket = config.helper_socket.clone();
                        // Kept for the concurrency refusal below:
                        // spawning consumes the request even when
                        // it refuses.
                        let refused = request.clone();
                        let refused_id = command_id.clone();
                        // At the unacknowledged-final cap a new
                        // dispatch is refused without spawning:
                        // running it would produce a final that
                        // cannot be retained for resend, and
                        // buffering refusal finals would grow
                        // memory without bound (#551). The
                        // refusal final itself goes out
                        // unretained via apply_outcome.
                        let finals_full = buffer.finals_full();
                        let accepted = if finals_full {
                            false
                        } else if needs_helper(&request) {
                            spawn_elevated_streaming(
                                command_slots,
                                cancels,
                                outcome_tx,
                                stream_tx,
                                command_id,
                                policy,
                                helper_socket,
                                *request,
                                now,
                            )
                        } else {
                            spawn_streaming(
                                command_slots,
                                cancels,
                                outcome_tx,
                                stream_tx,
                                command_id,
                                policy,
                                issuer,
                                audit_log,
                                *request,
                                now,
                                Arc::clone(nonces),
                            )
                        };
                        if !accepted {
                            let (marker, reason) = if finals_full {
                                (
                                    FINALS_FULL_STDERR,
                                    "executor unacknowledged-final buffer full",
                                )
                            } else {
                                (
                                    CONCURRENCY_STDERR,
                                    "executor concurrency limit reached",
                                )
                            };
                            eprintln!("dispatched command refused: {reason}");
                            let (chunk, outcome) = rejection_outcome(
                                &config.policy,
                                &refused,
                                now,
                                refused.proof.payload.elevate,
                                marker,
                                reason,
                                ForwardedOutput::default(),
                                false,
                            );
                            // Marker chunk first, retained for
                            // resend like any stream chunk, then
                            // the final behind it.
                            let marker = ChannelFrame::Stream {
                                command_id: refused_id.clone(),
                                chunk,
                            };
                            retain_stream_frame(buffer, &marker);
                            queue_outbound(outbound_tx, Outbound::Frame(Box::new(marker)))
                                .await?;
                            let frame = apply_outcome(buffer, refused_id, outcome);
                            queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame)))
                                .await?;
                        }
                    }
                    ChannelFrame::Cancel { command_id } => {
                        // Highest-priority control: signal the
                        // streaming command to stop; an
                        // unflagged command's process group
                        // dies and it answers with a cancelled
                        // final, an elevated command drops its
                        // helper connection when the next chunk
                        // arrives. Unknown or already-finished
                        // commands have no entry and are
                        // ignored.
                        let sender = cancels
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&command_id)
                            .cloned();
                        if let Some(sender) = sender {
                            let _ = sender.send(true);
                        }
                    }
                    ChannelFrame::TransferStart {
                            request,
                            resume_offset,
                        } => {
                        // Downloads answer no frame here; their
                        // task streams chunks and trailer
                        // through the stream queue.
                        if let Some(frame) = transfers
                            .handle_start(
                                &config.policy,
                                &config.issuer,
                                &config.audit_log,
                                config.transfer_policy.as_ref(),
                                &request,
                                resume_offset,
                                stream_tx,
                                now_unix(),
                            )
                            .await
                        {
                            queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame)))
                                .await?;
                        }
                    }
                    ChannelFrame::DownloadStart { request } => {
                        // Downloads answer no frame here; their
                        // task streams chunks and trailer
                        // through the stream queue.
                        if let Some(frame) = transfers
                            .handle_download_start(
                                &config.policy,
                                &config.issuer,
                                &config.audit_log,
                                config.transfer_policy.as_ref(),
                                &request,
                                nonces,
                                stream_tx,
                                now_unix(),
                            )
                            .await
                        {
                            queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame)))
                                .await?;
                        }
                    }
                    ChannelFrame::TransferAck { ack } => {
                        transfers.handle_ack(&ack, now_unix());
                    }
                    ChannelFrame::TransferChunk { chunk } => {
                        let frame = transfers
                            .handle_chunk(&config.audit_log, &chunk, now_unix())
                            .await;
                        queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame)))
                            .await?;
                    }
                    ChannelFrame::TransferComplete { trailer } => {
                        let frame = transfers
                            .handle_complete(&config.audit_log, &trailer, now_unix())
                            .await;
                        queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame)))
                            .await?;
                    }
                    ChannelFrame::TransferAbort {
                        transfer_id,
                        reason,
                    } => {
                        transfers
                            .handle_abort(
                                &config.audit_log,
                                &transfer_id,
                                reason,
                                now_unix(),
                            )
                            .await;
                    }
                    ChannelFrame::Ack { command_id } => {
                        buffer.ack(&command_id);
                    }
                    ChannelFrame::StreamAck { command_id, ack } => {
                        // Prune retained chunks the coordinator
                        // durably received; the rest resend
                        // after a channel drop (#68/#181).
                        buffer.ack_stream(&command_id, ack);
                    }
                    _ => {}
                        }
                    }
                    None => return Err("connection closed".to_owned()),
                }
            }
            // At the retained-chunk cap this branch disables
            // itself: the stream queue fills and command pipes
            // backpressure until stream acks prune the buffer.
            stream_frame = stream_rx.recv(), if buffer.chunk_len() < MAX_UNACKED_STREAM_CHUNKS => {
                let Some(frame) = stream_frame else {
                    return Err("stream queue closed".to_owned());
                };
                retain_stream_frame(buffer, &frame);
                queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame))).await?;
            }
            outcome = outcome_rx.recv() => {
                let Some((command_id, handled)) = outcome else {
                    return Err("outcome queue closed".to_owned());
                };
                // Chunks queued ahead of this outcome reach the
                // writer before its final frame, bounded so a
                // refilling producer cannot keep this arm busy
                // or retain past the chunk cap (#551).
                drain_queued_stream_frames(stream_rx, buffer, outbound_tx).await?;
                let frame = apply_outcome(buffer, command_id, handled);
                queue_outbound(outbound_tx, Outbound::Frame(Box::new(frame))).await?;
            }
        }
    }
}

/// Encrypt and write one frame through the split sink, locking
/// the shared Noise transport for this frame only.
async fn send_frame_sink(
    sink: &mut futures_util::stream::SplitSink<Socket, Message>,
    transport: &Arc<tokio::sync::Mutex<noise::TransportState>>,
    frame: &ChannelFrame,
) -> Result<(), String> {
    let json = serde_json::to_vec(frame).map_err(|err| err.to_string())?;
    let ciphertext = {
        let mut transport = transport.lock().await;
        noise::encrypt_frame(&mut transport, &json).map_err(|_| "encrypt failed")?
    };
    sink.send(Message::Binary(ciphertext.into()))
        .await
        .map_err(|err| err.to_string())
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn send_frame(
    socket: &mut Socket,
    transport: &mut noise::TransportState,
    frame: &ChannelFrame,
) -> Result<(), String> {
    let json = serde_json::to_vec(frame).map_err(|err| err.to_string())?;
    let ciphertext = noise::encrypt_frame(transport, &json).map_err(|_| "encrypt failed")?;
    socket
        .send(Message::Binary(ciphertext.into()))
        .await
        .map_err(|err| err.to_string())
}

async fn recv_frame(
    socket: &mut Socket,
    transport: &mut noise::TransportState,
) -> Result<ChannelFrame, String> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(data))) => {
                let plain = noise::decrypt_frame(transport, &data).map_err(|_| "decrypt failed")?;
                return serde_json::from_slice(&plain).map_err(|err| err.to_string());
            }
            Some(Ok(Message::Ping(payload))) => {
                socket
                    .send(Message::Pong(payload))
                    .await
                    .map_err(|err| err.to_string())?;
            }
            Some(Ok(_)) => {}
            _ => return Err("connection closed".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::AuditReport;

    use super::{
        CONCURRENCY_STDERR, CommandOutcome, FINALS_FULL_STDERR, ForwardedOutput,
        MAX_UNACKED_STREAM_CHUNKS, NO_HELPER_STDERR, Outbound, Outcome, POLICY_STDERR,
        PONG_DEADLINE, PongTracker, STREAM_QUEUE_CAPACITY, UNAUTHORIZED_STDERR, apply_outcome,
        connect_and_handshake, drain_outbound, drain_queued_stream_frames,
        forward_elevated_streaming_or_reject, handle_streaming_or_reject, needs_helper,
        queue_outbound_with_deadline, rejection_outcome, root_cert_store, shutdown_commands,
        spawn_command,
    };

    #[tokio::test]
    async fn stalled_outbound_queue_fails_at_the_deadline() {
        // #547: a full outbound queue whose writer never
        // drains (peer stopped reading) must fail the queue
        // wait at the deadline instead of starving the
        // channel loop's pong-deadline and cancel arms.
        let (outbound_tx, _outbound_rx) = tokio::sync::mpsc::channel(1);
        queue_outbound_with_deadline(
            &outbound_tx,
            Outbound::WsPing,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap();
        let err = queue_outbound_with_deadline(
            &outbound_tx,
            Outbound::WsPing,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
    }

    #[tokio::test]
    async fn stalled_handshake_fails_at_the_deadline() {
        // A peer that accepts TCP then never speaks must fail
        // the attempt at the deadline (#365), not wedge the
        // reconnect loop. The listener holds the accepted
        // socket open for the whole test.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _held = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            drop(socket);
        });
        let (private_key, _) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let (_, coordinator_key) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let started = std::time::Instant::now();
        let result = connect_and_handshake(
            &format!("ws://{addr}/v1/channel"),
            &private_key,
            &[coordinator_key],
            "host-a",
            "alice",
            false,
            std::time::Duration::from_millis(200),
        )
        .await;
        assert_eq!(
            result.err().as_deref(),
            Some("channel handshake deadline exceeded")
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// Fake coordinator presenting `coordinator_private`:
    /// completes XK + Hello/Welcome per accepted connection,
    /// counting attempts. A connection whose handshake fails
    /// (wrong pin) is dropped and the next is accepted.
    async fn fake_coordinator(
        listener: tokio::net::TcpListener,
        coordinator_private: [u8; 32],
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use musecutor_protocol::noise_channel as noise;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                continue;
            };
            let Ok(mut handshake) = noise::coordinator_handshake(&coordinator_private) else {
                continue;
            };
            let mut buf = vec![0_u8; 4096];
            let mut ok = true;
            for step in 0..3 {
                if step % 2 == 0 {
                    let Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(data))) =
                        socket.next().await
                    else {
                        ok = false;
                        break;
                    };
                    if handshake.read_message(&data, &mut []).is_err() {
                        ok = false;
                        break;
                    }
                } else {
                    let Ok(written) = handshake.write_message(&[], &mut buf) else {
                        ok = false;
                        break;
                    };
                    if socket
                        .send(tokio_tungstenite::tungstenite::Message::Binary(
                            buf[..written].to_vec().into(),
                        ))
                        .await
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok || !handshake.is_handshake_finished() {
                continue;
            }
            let Ok(mut transport) = noise::into_transport(handshake) else {
                continue;
            };
            let Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(data))) =
                socket.next().await
            else {
                continue;
            };
            let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
                continue;
            };
            let Ok(musecutor_protocol::channel::ChannelFrame::Hello { .. }) =
                serde_json::from_slice(&plain)
            else {
                continue;
            };
            let welcome = musecutor_protocol::channel::ChannelFrame::Welcome {
                now: 0,
                protocol_version: musecutor_protocol::channel::PROTOCOL_VERSION,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            };
            let Ok(json) = serde_json::to_vec(&welcome) else {
                continue;
            };
            let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json) else {
                continue;
            };
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::Binary(
                    ciphertext.into(),
                ))
                .await;
            // Hold the connection open until the test ends.
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    }

    #[tokio::test]
    async fn backup_pin_connects_when_coordinator_rotated() {
        // Coordinator presents the backup key: the primary-pin
        // attempt fails, then a fresh attempt with the backup
        // pin connects (#543). Primary stays preferred: with
        // the coordinator on the primary key, one attempt
        // suffices.
        let (private_key, _) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let (_, primary_key) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let (backup_private, backup_key) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _server = tokio::spawn(fake_coordinator(listener, backup_private, attempts.clone()));
        let connected = connect_and_handshake(
            &format!("ws://{addr}/v1/channel"),
            &private_key,
            &[primary_key, backup_key],
            "host-a",
            "alice",
            false,
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            connected.is_ok(),
            "backup pin connects: {:?}",
            connected.err()
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);

        let (primary_private, primary_key) =
            musecutor_protocol::noise_channel::generate_static_keypair().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _server = tokio::spawn(fake_coordinator(
            listener,
            primary_private,
            attempts.clone(),
        ));
        let connected = connect_and_handshake(
            &format!("ws://{addr}/v1/channel"),
            &private_key,
            &[primary_key, backup_key],
            "host-a",
            "alice",
            false,
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            connected.is_ok(),
            "primary pin connects: {:?}",
            connected.err()
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn outcome_drain_bounded_under_flooding_producer() {
        // A producer refilling the stream queue as fast as the
        // outcome drain empties it must not keep the drain (and
        // with it the channel loop) busy past one queue, nor
        // retain chunks past the cap (#551).
        use musecutor_protocol::stream::{OutputStream, StreamChunk};
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel::<
            musecutor_protocol::channel::ChannelFrame,
        >(STREAM_QUEUE_CAPACITY);
        let frame = |offset: u64| musecutor_protocol::channel::ChannelFrame::Stream {
            command_id: "flood".to_owned(),
            chunk: StreamChunk::new(OutputStream::Stdout, offset, b"x"),
        };
        for i in 0..STREAM_QUEUE_CAPACITY {
            stream_tx
                .try_send(frame(u64::try_from(i).unwrap()))
                .unwrap();
        }
        // Flooding producer: refills every slot the drain frees.
        let producer = tokio::spawn(async move {
            let mut offset = 1000_u64;
            loop {
                if stream_tx.send(frame(offset)).await.is_err() {
                    return;
                }
                offset += 1;
            }
        });
        // Retention already near the cap: only the headroom may
        // be retained, the rest forwards unretained.
        let mut buffer = crate::result_buffer::ResultBuffer::default();
        for i in 0..MAX_UNACKED_STREAM_CHUNKS - 2 {
            buffer.store_chunk(
                "old",
                StreamChunk::new(OutputStream::Stdout, u64::try_from(i).unwrap(), b"y"),
            );
        }
        let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<Outbound>(64);
        let forwarded = drain_queued_stream_frames(&mut stream_rx, &mut buffer, &outbound_tx)
            .await
            .unwrap();
        assert_eq!(forwarded, STREAM_QUEUE_CAPACITY);
        assert_eq!(buffer.chunk_len(), MAX_UNACKED_STREAM_CHUNKS);
        let mut sent = 0;
        while outbound_rx.try_recv().is_ok() {
            sent += 1;
        }
        assert_eq!(sent, STREAM_QUEUE_CAPACITY);
        producer.abort();
    }

    #[test]
    fn finals_full_outcome_sent_unretained() {
        // At the finals cap, apply_outcome still produces the
        // frame to send but retains nothing, so refusal and
        // completion finals cannot grow the buffer (#551).
        let mut buffer = crate::result_buffer::ResultBuffer::default();
        for i in 0..crate::result_buffer::MAX_UNACKED_FINALS {
            let frame = apply_outcome(&mut buffer, format!("c{i}"), outcome(0));
            assert!(matches!(
                frame,
                musecutor_protocol::channel::ChannelFrame::StreamFinal { .. }
            ));
        }
        assert!(buffer.finals_full());
        assert!(FINALS_FULL_STDERR.contains("not executed"));
        let frame = apply_outcome(&mut buffer, "overflow".to_owned(), outcome(0));
        assert!(matches!(
            frame,
            musecutor_protocol::channel::ChannelFrame::StreamFinal { .. }
        ));
        assert_eq!(
            buffer.len(),
            crate::result_buffer::MAX_UNACKED_FINALS,
            "overflow final sent but not retained"
        );
    }

    #[test]
    fn pong_deadline_tracks_unanswered_ping() {
        let start = tokio::time::Instant::now();
        let mut pong = PongTracker::default();
        // Healthy idle channel: no ping outstanding, no deadline.
        assert_eq!(pong.deadline(), None);
        pong.on_ping(start);
        assert_eq!(pong.deadline(), Some(start + PONG_DEADLINE));
        // A further ping never extends the earlier deadline.
        pong.on_ping(start + std::time::Duration::from_secs(5));
        assert_eq!(pong.deadline(), Some(start + PONG_DEADLINE));
        // A pong (or any inbound activity) clears it, so the
        // next ping starts a fresh deadline.
        pong.on_activity();
        assert_eq!(pong.deadline(), None);
        let later = start + std::time::Duration::from_secs(60);
        pong.on_ping(later);
        assert_eq!(pong.deadline(), Some(later + PONG_DEADLINE));
        assert!(PONG_DEADLINE < super::KEEPALIVE_INTERVAL);
    }

    fn audit() -> AuditReport {
        AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
            rejection_reason: None,
        }
    }

    fn outcome(stdout_bytes: u64) -> Outcome {
        Outcome {
            stream_final: musecutor_protocol::stream::StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: audit(),
        }
    }

    /// The one frame a rejection queued: its stderr marker
    /// chunk at `offset`, tagged with the command id.
    fn marker_chunk(
        stream_rx: &mut tokio::sync::mpsc::Receiver<musecutor_protocol::channel::ChannelFrame>,
        command_id: &str,
        offset: u64,
    ) -> Vec<u8> {
        let frame = stream_rx.try_recv().expect("marker chunk queued");
        let musecutor_protocol::channel::ChannelFrame::Stream {
            command_id: frame_id,
            chunk,
        } = frame
        else {
            panic!("rejection marker goes out as a Stream frame");
        };
        assert_eq!(frame_id, command_id);
        assert_eq!(
            chunk.stream,
            musecutor_protocol::stream::OutputStream::Stderr
        );
        assert_eq!(chunk.offset, offset);
        assert!(stream_rx.try_recv().is_err(), "no extra frames");
        chunk.data_bytes().unwrap()
    }

    #[test]
    fn elevation_flag_routes_to_helper() {
        let mut request: musecutor_protocol::channel::CommandRequest =
            serde_json::from_value(serde_json::json!({
                "token": "t",
                "session_ed25519_public_key": "AA",
                "session_ml_dsa_65_public_key": "AA",
                "proof": {"payload": {"jti": "j", "method": "POST", "path": "/v1/commands",
                    "body_sha384": "AA", "iat": 0, "nonce": "AA", "purpose": "p"},
                    "ed25519_signature": "AA", "ml_dsa_65_signature": "AA"},
                "command": {"argv": ["true"]}
            }))
            .unwrap();
        assert!(!needs_helper(&request));
        request.proof.payload.elevate = true;
        assert!(needs_helper(&request));
    }
    fn elevated_request() -> musecutor_protocol::channel::CommandRequest {
        let mut request: musecutor_protocol::channel::CommandRequest =
            serde_json::from_value(serde_json::json!({
                "token": "t",
                "session_ed25519_public_key": "AA",
                "session_ml_dsa_65_public_key": "AA",
                "proof": {"payload": {"jti": "j1", "method": "POST", "path": "/v1/commands",
                    "body_sha384": "AA", "iat": 0, "nonce": "AA",
                    "purpose": "Restart the service.", "elevate": true},
                    "ed25519_signature": "AA", "ml_dsa_65_signature": "AA"},
                "command": {"argv": ["systemctl", "restart", "svc"], "cwd": null, "env": [], "timeout_secs": 120}
            }))
            .unwrap();
        assert!(needs_helper(&request));
        request.proof.payload.elevate = true;
        request
    }

    fn test_policy() -> crate::Policy {
        crate::Policy {
            machine: "host-a".to_owned(),
            user: Some("carol".to_owned()),
            sudo_allowed_users: std::collections::HashSet::new(),
            allow_sudo: true,
            require_elevate: false,
        }
    }

    #[test]
    fn helper_forwarding_failure_streams_rejection() {
        // No socket configured and unreachable socket both
        // complete promptly with a streamed rejection: one
        // stderr marker chunk, then a final with no exit code
        // whose stderr total is exactly the marker, never an
        // Err the channel loop would drop and hang the waiter
        // on.
        let policy = test_policy();
        let request = elevated_request();
        let missing = std::path::Path::new("/nonexistent/musecutor-helper.sock");
        for (socket, marker) in [
            (None, NO_HELPER_STDERR),
            (
                Some(missing),
                "[musecutor: root helper unavailable; elevated command not executed]",
            ),
        ] {
            let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
            let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let outcome = forward_elevated_streaming_or_reject(
                &policy,
                socket,
                nix::unistd::getuid().as_raw(),
                &request,
                42,
                "c1",
                &stream_tx,
                &cancel_rx,
            );
            assert_eq!(marker_chunk(&mut stream_rx, "c1", 0), marker.as_bytes());
            assert_eq!(outcome.stream_final.exit_code, None);
            assert_eq!(outcome.stream_final.stdout_bytes, 0);
            assert_eq!(
                outcome.stream_final.stderr_bytes,
                u64::try_from(marker.len()).unwrap()
            );
            assert_eq!(
                outcome.stream_final.stderr_sha384_hex,
                crate::sha384_hex(marker.as_bytes())
            );
            assert!(!outcome.stream_final.timed_out);
            assert!(!outcome.stream_final.cancelled);
            assert_eq!(outcome.audit.jti, "j1");
            assert_eq!(outcome.audit.machine, "host-a");
            assert_eq!(outcome.audit.user, "carol");
            assert!(outcome.audit.sudo);
            assert_eq!(outcome.audit.purpose, "Restart the service.");
            assert_eq!(outcome.audit.command, "systemctl restart svc");
            assert_eq!(outcome.audit.at, 42);
            let mut buffer = crate::result_buffer::ResultBuffer::default();
            let frame = apply_outcome(&mut buffer, "c1".to_owned(), outcome);
            assert!(matches!(
                frame,
                musecutor_protocol::channel::ChannelFrame::StreamFinal { .. }
            ));
            assert_eq!(buffer.pending_finals().len(), 1);
        }
    }

    #[test]
    fn helper_rejection_streams_rejection() {
        // A helper that answers Rejected also completes
        // promptly, with its own marker and no reason oracle.
        use std::io::{BufRead, BufReader, Write};
        let path = std::env::temp_dir().join(format!(
            "musecutor-helper-reject-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut stream = reader.into_inner();
            writeln!(
                stream,
                "{}",
                serde_json::json!({"type": "rejected", "reason": "rejected"})
            )
            .unwrap();
        });
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = forward_elevated_streaming_or_reject(
            &test_policy(),
            Some(&path),
            nix::unistd::getuid().as_raw(),
            &elevated_request(),
            42,
            "c1",
            &stream_tx,
            &cancel_rx,
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(outcome.stream_final.exit_code, None);
        assert_eq!(
            marker_chunk(&mut stream_rx, "c1", 0),
            b"[musecutor: root helper rejected the elevated command; not executed]"
        );
        assert!(outcome.audit.sudo);
    }

    /// Serve one fake helper connection: read the request
    /// line, write `replies` as JSON lines, return the socket
    /// path and server thread.
    fn fake_helper(
        tag: &str,
        replies: Vec<serde_json::Value>,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<()>) {
        use std::io::{BufRead, BufReader, Write};
        let path = std::env::temp_dir().join(format!(
            "musecutor-helper-{tag}-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut stream = reader.into_inner();
            for reply in &replies {
                // The consumer may drop the connection first
                // (cancel); a broken pipe there is expected.
                if writeln!(stream, "{reply}").is_err() {
                    break;
                }
            }
        });
        (path, server)
    }

    fn stream_chunk_reply(offset: u64, text: &str) -> serde_json::Value {
        serde_json::json!({"type": "stream_chunk", "chunk": {
            "stream": "stdout", "offset": offset,
            "data": musecutor_protocol::stream::StreamChunk::new(
                musecutor_protocol::stream::OutputStream::Stdout, offset, text.as_bytes(),
            ).data,
        }})
    }

    fn stream_final_reply(stdout_bytes: u64) -> serde_json::Value {
        serde_json::json!({"type": "stream_final",
            "stream_final": {"exit_code": 0, "timed_out": false, "cancelled": false, "signal": null,
                "stdout_bytes": stdout_bytes, "stderr_bytes": 0,
                "stdout_sha384_hex": "ab", "stderr_sha384_hex": "cd"},
            "audit": {"jti": "j1", "machine": "host-a", "user": "carol", "sudo": true,
                "purpose": "Restart the service.", "command": "systemctl restart svc", "at": 42}})
    }

    #[test]
    fn elevated_streaming_forwards_chunks_then_final() {
        // Dial-out wiring (#68): helper stream chunks go out
        // as Stream frames in order, tagged with the command
        // id, and the outcome is the streamed final.
        let (path, server) = fake_helper(
            "stream",
            vec![
                stream_chunk_reply(0, "hel"),
                stream_chunk_reply(3, "lo"),
                stream_final_reply(5),
            ],
        );
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = forward_elevated_streaming_or_reject(
            &test_policy(),
            Some(&path),
            nix::unistd::getuid().as_raw(),
            &elevated_request(),
            42,
            "c9",
            &stream_tx,
            &cancel_rx,
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(outcome.stream_final.stdout_bytes, 5);
        assert!(outcome.audit.sudo);
        for (offset, text) in [(0, "hel"), (3, "lo")] {
            let frame = stream_rx.try_recv().expect("chunk frame queued");
            let musecutor_protocol::channel::ChannelFrame::Stream { command_id, chunk } = frame
            else {
                panic!("chunk goes out as a Stream frame");
            };
            assert_eq!(command_id, "c9");
            assert_eq!(chunk.offset, offset);
            assert_eq!(chunk.data_bytes().unwrap(), text.as_bytes());
        }
        assert!(stream_rx.try_recv().is_err(), "no extra frames");
    }

    #[test]
    fn elevated_non_streaming_reply_fails_closed() {
        // A reply that is not part of a streaming sequence
        // (here a whole-output `done` from a helper that
        // predates streaming) fails closed with the
        // unavailable rejection instead of presenting captured
        // output as streamed.
        let (path, server) = fake_helper(
            "done",
            vec![serde_json::json!({"type": "done",
                "response": {"jti": "j1", "exit_code": 0, "stdout": "hi",
                    "stderr": "", "timed_out": false},
                "audit": {"jti": "j1", "machine": "host-a", "user": "carol",
                    "sudo": true, "purpose": "Restart the service.",
                    "command": "systemctl restart svc", "at": 42}})],
        );
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = forward_elevated_streaming_or_reject(
            &test_policy(),
            Some(&path),
            nix::unistd::getuid().as_raw(),
            &elevated_request(),
            42,
            "c9",
            &stream_tx,
            &cancel_rx,
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(outcome.stream_final.exit_code, None);
        assert_eq!(outcome.stream_final.stdout_bytes, 0);
        assert!(outcome.audit.sudo);
        assert_eq!(
            marker_chunk(&mut stream_rx, "c9", 0),
            b"[musecutor: root helper unavailable; elevated command not executed]"
        );
    }

    #[test]
    fn elevated_failure_after_partial_stream_appends_marker() {
        // Chunks forwarded before the helper dies stay
        // forwarded; the rejection marker appends to stderr
        // at the forwarded offset and the final totals cover
        // forwarded bytes plus the marker, so the relay sees
        // a complete stream, not a gap.
        let stderr_reply = serde_json::json!({"type": "stream_chunk", "chunk": {
            "stream": "stderr", "offset": 0,
            "data": musecutor_protocol::stream::StreamChunk::new(
                musecutor_protocol::stream::OutputStream::Stderr, 0, b"err",
            ).data,
        }});
        let (path, server) =
            fake_helper("partial", vec![stream_chunk_reply(0, "hel"), stderr_reply]);
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = forward_elevated_streaming_or_reject(
            &test_policy(),
            Some(&path),
            nix::unistd::getuid().as_raw(),
            &elevated_request(),
            42,
            "c9",
            &stream_tx,
            &cancel_rx,
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        // Forwarded stdout and stderr chunks, in order, then
        // the marker at stderr offset 3.
        for (stream, offset, text) in [
            (musecutor_protocol::stream::OutputStream::Stdout, 0, "hel"),
            (musecutor_protocol::stream::OutputStream::Stderr, 0, "err"),
        ] {
            let frame = stream_rx.try_recv().expect("forwarded chunk queued");
            let musecutor_protocol::channel::ChannelFrame::Stream { chunk, .. } = frame else {
                panic!("forwarded chunk goes out as a Stream frame");
            };
            assert_eq!(chunk.stream, stream);
            assert_eq!(chunk.offset, offset);
            assert_eq!(chunk.data_bytes().unwrap(), text.as_bytes());
        }
        let marker = b"[musecutor: root helper unavailable; elevated command not executed]";
        assert_eq!(marker_chunk(&mut stream_rx, "c9", 3), marker);
        assert_eq!(outcome.stream_final.exit_code, None);
        assert_eq!(outcome.stream_final.stdout_bytes, 3);
        assert_eq!(
            outcome.stream_final.stderr_bytes,
            3 + u64::try_from(marker.len()).unwrap()
        );
        assert_eq!(
            outcome.stream_final.stdout_sha384_hex,
            crate::sha384_hex(b"hel")
        );
        let mut stderr_all = b"err".to_vec();
        stderr_all.extend_from_slice(marker);
        assert_eq!(
            outcome.stream_final.stderr_sha384_hex,
            crate::sha384_hex(&stderr_all)
        );
    }

    #[test]
    fn elevated_cancel_refuses_next_chunk() {
        // A cancel signalled before the first chunk arrives
        // refuses it, drops the helper connection, and
        // completes with the cancelled rejection; the refused
        // chunk is not forwarded.
        let (path, server) = fake_helper(
            "cancel",
            vec![stream_chunk_reply(0, "hi"), stream_final_reply(2)],
        );
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        cancel_tx.send(true).unwrap();
        let outcome = forward_elevated_streaming_or_reject(
            &test_policy(),
            Some(&path),
            nix::unistd::getuid().as_raw(),
            &elevated_request(),
            42,
            "c9",
            &stream_tx,
            &cancel_rx,
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(outcome.stream_final.exit_code, None);
        assert!(outcome.stream_final.cancelled);
        assert_eq!(outcome.stream_final.stdout_bytes, 0);
        // The refused chunk was not forwarded; only the
        // cancellation marker is queued.
        assert_eq!(
            marker_chunk(&mut stream_rx, "c9", 0),
            b"[musecutor: elevated command cancelled; output consumer went away]"
        );
    }

    #[tokio::test]
    async fn shutdown_cancels_live_commands_and_waits_for_cleanup() {
        // #546: shutdown signals every registered cancel and
        // returns once the command task has cleaned up (its
        // registry entry removed), not after the full grace.
        let cancels: super::CancelRegistry = std::sync::Arc::new(std::sync::Mutex::default());
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        cancels.lock().unwrap().insert("c1".to_owned(), cancel_tx);
        let task_cancels = std::sync::Arc::clone(&cancels);
        let command = tokio::spawn(async move {
            // Silent command: only the cancel watch ends it.
            let _ = cancel_rx.changed().await;
            assert!(*cancel_rx.borrow());
            task_cancels.lock().unwrap().remove("c1");
        });
        let (_outcome_tx, mut outcome_rx) = tokio::sync::mpsc::channel(4);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            shutdown_commands(&cancels, &mut outcome_rx),
        )
        .await
        .expect("shutdown returns after cleanup, not the grace");
        command.await.unwrap();
        assert!(cancels.lock().unwrap().is_empty());
    }

    #[test]
    fn elevated_cancel_stops_silent_command() {
        // #546: the helper never sends a chunk (silent sudo
        // sleep). Cancel must shut the helper socket down so
        // the consumer completes promptly with the cancelled
        // rejection and the helper sees the connection close,
        // instead of waiting for a chunk that never comes.
        use std::io::{BufRead, BufReader, Read};
        let path = std::env::temp_dir().join(format!(
            "musecutor-helper-silent-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            // Stay silent until the executor closes: EOF is
            // the cancellation signal the real helper acts on.
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).unwrap();
        });
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let policy = test_policy();
        let request = elevated_request();
        let consumer_path = path.clone();
        let consumer = std::thread::spawn(move || {
            forward_elevated_streaming_or_reject(
                &policy,
                Some(&consumer_path),
                nix::unistd::getuid().as_raw(),
                &request,
                42,
                "c10",
                &stream_tx,
                &cancel_rx,
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        cancel_tx.send(true).unwrap();
        // Bounded wait: a regression hangs here, so poll with
        // a deadline and fail instead of blocking the suite.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !consumer.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "silent elevated command not cancelled promptly"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let outcome = consumer.join().unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(outcome.stream_final.exit_code, None);
        assert!(outcome.stream_final.cancelled);
        assert_eq!(
            marker_chunk(&mut stream_rx, "c10", 0),
            b"[musecutor: elevated command cancelled; output consumer went away]"
        );
    }

    #[tokio::test]
    async fn verification_and_policy_rejection_stream_rejection() {
        // An unverifiable token and a policy refusal both
        // complete promptly with a streamed rejection naming
        // the class, never an Err the channel loop drops.
        // The audit path is never touched: nothing executed.
        let policy = test_policy();
        let issuer = musecutor_protocol::jws::IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(
                [9; 32],
            )),
        }
        .verifying_key();
        let audit_log = std::path::Path::new("/nonexistent/musecutor-audit.jsonl");
        let mut request = elevated_request();
        request.proof.payload.elevate = false;
        let nonces: std::sync::Mutex<Box<dyn musecutor_protocol::pop::NonceStore + Send>> =
            std::sync::Mutex::new(
                Box::new(musecutor_protocol::pop::MemoryNonceStore::default())
                    as Box<dyn musecutor_protocol::pop::NonceStore + Send>,
            );
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = handle_streaming_or_reject(
            &policy, &issuer, audit_log, &request, 42, &nonces, "c1", &stream_tx, cancel_rx,
        )
        .await;
        assert_eq!(
            marker_chunk(&mut stream_rx, "c1", 0),
            UNAUTHORIZED_STDERR.as_bytes()
        );
        assert_eq!(outcome.stream_final.exit_code, None);
        assert_eq!(outcome.stream_final.stdout_bytes, 0);
        assert!(!outcome.audit.sudo);
        assert_eq!(outcome.audit.at, 42);
        let (chunk, outcome) = rejection_outcome(
            &policy,
            &request,
            42,
            false,
            POLICY_STDERR,
            "executor policy refused the command",
            ForwardedOutput::default(),
            false,
        );
        assert_eq!(chunk.data_bytes().unwrap(), POLICY_STDERR.as_bytes());
        assert_eq!(
            outcome.audit.rejection_reason.as_deref(),
            Some("executor policy refused the command")
        );
        assert!(!outcome.audit.sudo);
        let mut buffer = crate::result_buffer::ResultBuffer::default();
        let frame = apply_outcome(&mut buffer, "c1".to_owned(), outcome);
        assert!(matches!(
            frame,
            musecutor_protocol::channel::ChannelFrame::StreamFinal { .. }
        ));
    }

    #[test]
    fn concurrency_refusal_rejection_names_limit_and_scope() {
        let mut request = elevated_request();
        let (chunk, outcome) = rejection_outcome(
            &test_policy(),
            &request,
            42,
            request.proof.payload.elevate,
            CONCURRENCY_STDERR,
            "executor concurrency limit reached",
            ForwardedOutput::default(),
            false,
        );
        assert_eq!(outcome.stream_final.exit_code, None);
        assert_eq!(chunk.data_bytes().unwrap(), CONCURRENCY_STDERR.as_bytes());
        assert!(outcome.audit.sudo);
        request.proof.payload.elevate = false;
        let (_, outcome) = rejection_outcome(
            &test_policy(),
            &request,
            42,
            request.proof.payload.elevate,
            CONCURRENCY_STDERR,
            "executor concurrency limit reached",
            ForwardedOutput::default(),
            false,
        );
        assert!(!outcome.audit.sudo);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn command_tasks_run_concurrently_and_refuse_over_limit() {
        // One slot: a slow command occupies it without blocking
        // the spawner, a second dispatch is refused, and after
        // the outcome arrives the slot frees for the next.
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::channel::<CommandOutcome>(4);
        let slow = outcome(2);
        assert!(spawn_command(
            &slots,
            &outcome_tx,
            "c1".to_owned(),
            move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                slow
            }
        ));
        assert!(!spawn_command(&slots, &outcome_tx, "c2".to_owned(), || {
            panic!("refused command must not run")
        }));
        let (command_id, handled) =
            tokio::time::timeout(std::time::Duration::from_secs(5), outcome_rx.recv())
                .await
                .expect("outcome within timeout")
                .expect("outcome queue open");
        assert_eq!(command_id, "c1");
        assert_eq!(handled.stream_final.stdout_bytes, 2);
        let third = outcome(5);
        assert!(spawn_command(
            &slots,
            &outcome_tx,
            "c3".to_owned(),
            move || third
        ));
        let (command_id, handled) = outcome_rx.recv().await.expect("outcome queue open");
        assert_eq!(command_id, "c3");
        assert_eq!(handled.stream_final.stdout_bytes, 5);
    }

    #[test]
    fn outcome_becomes_buffered_stream_final_frame() {
        let mut buffer = crate::result_buffer::ResultBuffer::default();
        let frame = apply_outcome(&mut buffer, "c9".to_owned(), outcome(3));
        match frame {
            musecutor_protocol::channel::ChannelFrame::StreamFinal {
                command_id,
                stream_final,
                ..
            } => {
                assert_eq!(command_id, "c9");
                assert_eq!(stream_final.stdout_bytes, 3);
            }
            other => panic!("stream final expected, got {other:?}"),
        }
        // The final is buffered for unacked resend until the
        // coordinator ack drops it (#68).
        let pending = buffer.pending_finals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "c9");
        assert_eq!(pending[0].1.stream_final.stdout_bytes, 3);
        assert!(buffer.ack("c9"));
        assert!(buffer.is_empty());
    }

    #[tokio::test]
    async fn writer_backlog_writes_control_before_bulk() {
        // Backlog accumulated while the writer was blocked on a
        // send: a stream final and a stream chunk queued before
        // the ping/pongs. Draining into the priority backlog must
        // write ping and both pongs first (FIFO among control),
        // then the stream chunk, then the final.
        let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<Outbound>(8);
        let finished = outcome(2);
        for item in [
            Outbound::Frame(Box::new(
                musecutor_protocol::channel::ChannelFrame::StreamFinal {
                    command_id: "c1".to_owned(),
                    stream_final: finished.stream_final,
                    audit: finished.audit,
                },
            )),
            Outbound::Frame(Box::new(
                musecutor_protocol::channel::ChannelFrame::Stream {
                    command_id: "c1".to_owned(),
                    chunk: musecutor_protocol::stream::StreamChunk::new(
                        musecutor_protocol::stream::OutputStream::Stdout,
                        0,
                        b"x",
                    ),
                },
            )),
            Outbound::WsPing,
            Outbound::WsPong(b"peer".to_vec()),
            Outbound::Frame(Box::new(musecutor_protocol::channel::ChannelFrame::Pong {
                sequence: 7,
            })),
        ] {
            outbound_tx.send(item).await.unwrap();
        }
        let mut queue = musecutor_protocol::priority::PriorityQueue::default();
        drain_outbound(&mut queue, &mut outbound_rx);
        let mut kinds = Vec::new();
        while let Some(item) = queue.pop() {
            kinds.push(match item {
                Outbound::WsPing => "ws-ping",
                Outbound::WsPong(_) => "ws-pong",
                Outbound::Frame(frame) => match *frame {
                    musecutor_protocol::channel::ChannelFrame::Pong { .. } => "pong",
                    musecutor_protocol::channel::ChannelFrame::Stream { .. } => "stream",
                    musecutor_protocol::channel::ChannelFrame::StreamFinal { .. } => "final",
                    _ => "other",
                },
            });
        }
        assert_eq!(kinds, ["ws-ping", "ws-pong", "pong", "stream", "final"]);
    }
    #[test]
    fn root_store_is_webpki_plus_ssl_cert_file() {
        use base64ct::{Base64, Encoding};

        let webpki = root_cert_store(None).unwrap();
        assert_eq!(webpki.len(), webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());

        // Re-encode one webpki root as PEM, standing in for an
        // egress-proxy CA bundle named by SSL_CERT_FILE.
        let der = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let encoded = Base64::encode_string(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let path = std::env::temp_dir().join(format!(
            "musecutor-executor-ssl-cert-file-{}",
            std::process::id()
        ));
        std::fs::write(&path, &pem).unwrap();
        let combined = root_cert_store(Some(&path)).unwrap();
        assert!(combined.len() >= webpki.len());
        std::fs::remove_file(&path).unwrap();

        // A certificate-free file is a loud error, not a fallback.
        std::fs::write(&path, "not a pem file\n").unwrap();
        assert!(root_cert_store(Some(&path)).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
