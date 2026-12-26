use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_csrf::CsrfToken;
use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::channel::{ChannelFrame, PROTOCOL_VERSION};
use musecutor_protocol::pop::ProofOfPossession;
use musecutor_protocol::priority::{PriorityQueue, frame_priority};
use serde::{Deserialize, Serialize};

use crate::channel_registry::FrameSource;
use crate::{Config, PollOutcome, ServerError, SessionRequest, Store, lock_unpoisoned};

/// Shared HTTP state.
#[derive(Clone)]
pub struct AppState {
    /// Server configuration.
    pub config: Arc<Config>,
    /// Session-request store.
    pub store: Arc<Mutex<Store>>,
    /// Optional Discord notifier.
    pub notifier: Option<Arc<dyn crate::notify::Notifier>>,
    /// Base URL for approval links.
    pub approval_base: String,
    /// Issuer verifying key for command verification, once
    /// configured.
    pub issuer: Option<Arc<musecutor_protocol::jws::IssuerVerifyingKey>>,
    /// Approval UI session store (tower-sessions, in-memory).
    pub session_store: tower_sessions::MemoryStore,
    /// Issuer signing key for minting on approval, once configured.
    pub issuer_signing: Option<Arc<musecutor_protocol::jws::IssuerSigningKey>>,
    /// Issuer name stamped into minted tokens.
    pub iss: String,
    /// OIDC configuration for the approval UI login, once set.
    pub oidc: Option<crate::oidc::OidcConfig>,
    /// OIDC client secret, once configured. Never logged.
    pub oidc_client_secret: Option<String>,
    /// In-flight OIDC authorization requests.
    pub pending_auths: Arc<Mutex<crate::oidc::PendingAuths>>,
    /// Cached OIDC provider metadata + JWKS (#553).
    pub oidc_metadata: Arc<crate::oidc::ProviderMetadataCache>,
    /// Cap on concurrent login starts (#553).
    pub login_gate: Arc<LoginGate>,
    /// Coordinator Noise static private key, once configured.
    pub channel_private_key: Option<Arc<[u8; 32]>>,
    /// Pinned executor static keys by machine.
    pub executor_allowlist: Arc<musecutor_protocol::allowlist::ExecutorAllowlist>,
    /// Live executor connections.
    pub channel_registry: Arc<Mutex<crate::channel_registry::ChannelRegistry>>,
    /// Cap on concurrent pre-registration channel handshakes.
    pub channel_handshakes: Arc<ChannelHandshakeGate>,
    /// Pending streamed-command relay queues (#68).
    pub pending_streams: Arc<crate::pending_streams::PendingStreams>,
    /// Pending file-transfer relay queues (#58).
    pub pending_transfers: Arc<crate::pending_transfers::PendingTransfers>,
    /// Admitted uploads held between start and chunk
    /// batches (#58).
    pub upload_sessions: UploadSessions,
    /// Trusted proxies whose forwarded-IP headers are honoured
    /// for requestor-IP recording; empty trusts none.
    pub trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
}

/// Maximum concurrent pre-registration channel handshakes.
///
/// The channel endpoint is unauthenticated until the Noise XK
/// exchange and allowlist check complete, so without a cap a
/// peer can hold arbitrarily many upgraded sockets and
/// handshake tasks open inside the 15-second handshake
/// deadline (#365). Registered connections do not consume the
/// cap: they are already bounded by the allowlist identities
/// and supersede per identity. 32 concurrent handshakes is
/// already generous for a handful of executors reconnecting
/// at once.
pub const MAX_CONCURRENT_CHANNEL_HANDSHAKES: usize = 32;

/// Longest an upload route waits for one executor
/// acknowledgement: the start acknowledgement, each chunk
/// acknowledgement in a batch, and the completion
/// acknowledgement (#547). The wait holds the upload
/// session lock, so an unbounded wait would block
/// revocation, expiry sweep, and later batches for that
/// transfer forever when the executor goes silent without
/// closing the channel. Expiry answers an `ack_timeout`
/// error record, aborts the transfer on the executor, and
/// releases the held upload; the client resumes by
/// re-running the upload start, which re-admits at the
/// executor's retained offset.
pub const TRANSFER_ACK_DEADLINE: Duration = Duration::from_secs(30);

/// How long an executor instance may stay disconnected
/// before its in-flight command and transfer relays fail
/// with `executor_disconnected` (#599). A channel drop is
/// not executor death: a live executor reconnects after a
/// 1-second initial backoff and resumes unacknowledged
/// chunks (#68/#181), so failing relays on the drop itself
/// would break resume for every transient network blip.
/// Fifteen seconds covers that first reconnect plus its
/// handshake and a short coordinator-side outage (a
/// reverse-proxy restart, a network flap) during which
/// resume should still win; an instance still absent
/// after it is treated as dead and its clients fail
/// promptly instead of waiting out the 130-second relay
/// deadline.
pub const EXECUTOR_DISCONNECT_GRACE: Duration = Duration::from_secs(15);

/// Fail every in-flight relay of an executor instance that
/// disconnected and did not reconnect within
/// [`EXECUTOR_DISCONNECT_GRACE`] (#599): command bodies end
/// with an `executor_disconnected` error record and
/// transfer bodies end through their closed relays. A
/// superseding reconnect registers before the old pump
/// exits, so it never reaches here; an instance that
/// reconnected inside the grace is connected again and
/// untouched. Held uploads stay resumable (#550).
fn fail_disconnected_instance(state: &AppState, machine: &str, user: &str) {
    if lock_unpoisoned(&state.channel_registry).is_connected(machine, user) {
        return;
    }
    let commands = state.pending_streams.cancel_instance(machine, user);
    let transfers = state.pending_transfers.cancel_instance(machine, user);
    if !commands.is_empty() || !transfers.is_empty() {
        eprintln!(
            "executor {machine}/{user} disconnected past grace:              failed {} command and {} transfer relays",
            commands.len(),
            transfers.len()
        );
    }
}

/// Receive one transfer relay event within `deadline`.
/// `None` is the deadline expiring with no event; the
/// inner `None` is the relay queue closing.
async fn recv_transfer_event(
    events: &mut tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    deadline: Duration,
) -> Option<Option<crate::pending_transfers::TransferEvent>> {
    tokio::time::timeout(deadline, events.recv()).await.ok()
}

/// Maximum channel attempts queued waiting for a handshake slot
/// (#553). Bounded so the queue itself cannot grow without
/// limit; attempts past it are refused with 503 and the
/// executor's reconnect backoff retries.
pub const MAX_CHANNEL_HANDSHAKE_WAITERS: usize = 64;

/// How long a queued channel attempt waits for a handshake slot
/// before being refused (#553). Longer than the 15-second
/// handshake deadline, so a full gate of held handshakes drains
/// at least once inside the wait.
pub const CHANNEL_HANDSHAKE_QUEUE_WAIT: Duration = Duration::from_secs(20);

/// Admission gate for pre-registration channel handshakes
/// (#399, #553): a fixed semaphore acquired before the
/// WebSocket upgrade. When every slot is held, attempts queue
/// FIFO for up to [`CHANNEL_HANDSHAKE_QUEUE_WAIT`] instead of
/// being refused outright: refusal let 32 held unauthenticated
/// handshakes block a legitimate executor reconnect for as
/// long as the flood was sustained, while the fair queue puts
/// the reconnect ahead of every later flood attempt and the
/// 15-second handshake deadline guarantees slots keep freeing.
/// The permit is held through registration and released on
/// success, failure, and deadline expiry alike.
#[derive(Debug)]
pub struct ChannelHandshakeGate {
    semaphore: Arc<tokio::sync::Semaphore>,
    waiters: std::sync::atomic::AtomicUsize,
    max_waiters: usize,
    queue_wait: Duration,
}

impl Default for ChannelHandshakeGate {
    fn default() -> Self {
        Self::with_limits(
            MAX_CONCURRENT_CHANNEL_HANDSHAKES,
            MAX_CHANNEL_HANDSHAKE_WAITERS,
            CHANNEL_HANDSHAKE_QUEUE_WAIT,
        )
    }
}

impl ChannelHandshakeGate {
    fn with_limits(capacity: usize, max_waiters: usize, queue_wait: Duration) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(capacity)),
            waiters: std::sync::atomic::AtomicUsize::new(0),
            max_waiters,
            queue_wait,
        }
    }

    /// Take one handshake slot without waiting, or `None` when
    /// the cap is already full of in-flight handshakes.
    #[must_use]
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }

    /// Take one handshake slot, queueing FIFO behind earlier
    /// attempts when the cap is full. `None` when the waiter
    /// queue is full or no slot frees within the queue wait;
    /// the caller refuses with 503 and executor backoff
    /// retries into a later queue position.
    pub async fn acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        use std::sync::atomic::Ordering;

        if let Some(permit) = self.try_acquire() {
            return Some(permit);
        }
        if self.waiters.fetch_add(1, Ordering::SeqCst) >= self.max_waiters {
            self.waiters.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let permit =
            tokio::time::timeout(self.queue_wait, Arc::clone(&self.semaphore).acquire_owned())
                .await;
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        permit.ok().and_then(Result::ok)
    }
}

/// Maximum concurrent login starts. Each start runs on a
/// blocking thread; without a cap a login flood queues
/// unbounded blocking work even though provider metadata is
/// cached (#553). 16 is generous for a single-approver UI, and
/// a refused start is a retryable 503, not a lockout: slots
/// free as each start completes in milliseconds on a warm
/// metadata cache.
pub const MAX_CONCURRENT_LOGINS: usize = 16;

/// Admission gate for login starts (#553).
#[derive(Debug)]
pub struct LoginGate {
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for LoginGate {
    fn default() -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOGINS)),
        }
    }
}

impl LoginGate {
    /// Take one login-start slot, or `None` when the cap is
    /// already full of in-flight starts.
    #[must_use]
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }
}

/// Poll request body: dual-signed proof against the stored keys.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollRequest {
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Mint a unique command identifier for one dispatch.
///
/// `command_id` is the application dedup key for the pending
/// stream relay, executor final buffering, and audit recording, so
/// two commands in one session must never share one. The `jti`
/// prefix keeps correlation with the session; 128 random bits
/// (same pattern as `jti` minting) make concurrent dispatches
/// in the same second distinct. Fails closed when randomness
/// is unavailable.
fn new_command_id(jti: &str) -> Result<String, ServerError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ServerError::Store)?;
    Ok(format!(
        "{jti}-{}",
        Base64UrlUnpadded::encode_string(&bytes)
    ))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn error_response(err: ServerError) -> Response {
    let (status, error) = match err {
        ServerError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        ServerError::Malformed => (StatusCode::BAD_REQUEST, "malformed"),
        ServerError::Policy => (StatusCode::FORBIDDEN, "policy"),
        ServerError::Ttl => (StatusCode::BAD_REQUEST, "ttl"),
        ServerError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        ServerError::Duplicate => (StatusCode::CONFLICT, "duplicate"),
        ServerError::Store | ServerError::DatabaseTooNew { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "store")
        }
        ServerError::Coded(code) => (
            match code {
                "root_refused" => StatusCode::FORBIDDEN,
                "transfer_id_conflict" => StatusCode::CONFLICT,
                _ => StatusCode::BAD_REQUEST,
            },
            code,
        ),
    };
    (status, Json(ErrorBody { error })).into_response()
}

async fn create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<SessionRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return error_response(ServerError::Unauthorized);
    };
    // Resolve the client IP through the trusted-proxy list:
    // forwarded headers from an untrusted peer are ignored, so a
    // direct client cannot spoof its recorded requestor IP.
    let forwarded_for: Vec<Option<&str>> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    let resolved = state.trusted_proxies.resolve(addr.ip(), &forwarded_for);
    // Nothing is logged before the master-token check inside
    // create_request passes (#553): this route is reachable
    // unauthenticated, and per-attempt log lines would give a
    // flood unbounded log volume. The requestor-IP line and
    // the malformed-forwarded-for warning are emitted on
    // success below.
    let client_ip = resolved.client_ip.to_string();
    let peer_ip = resolved.peer_ip.to_string();
    // Proof verification runs outside the store lock (#552):
    // prepare under the lock, verify dual signatures
    // lock-free, then record the nonce and insert under the
    // lock again.
    let prepared =
        lock_unpoisoned(&state.store).prepare_create(&state.config, token, &request, now());
    let result = prepared.and_then(|prepared| {
        crate::verify_prepared_create(&prepared, &request, now())?;
        lock_unpoisoned(&state.store).finish_create(
            &prepared,
            &request,
            Some(&client_ip),
            Some(&peer_ip),
            now(),
        )
    });
    match result {
        Ok(stored) => {
            if resolved.malformed_forwarded_for {
                eprintln!(
                    "malformed X-Forwarded-For from trusted peer {}; recording peer as requestor IP",
                    resolved.peer_ip
                );
            }
            eprintln!(
                "session request from client_ip={} peer_ip={}",
                resolved.client_ip, resolved.peer_ip
            );
            if let Some(notifier) = &state.notifier {
                let notifier = Arc::clone(notifier);
                let store = Arc::clone(&state.store);
                let message = crate::notify::session_request_message(&stored, &state.approval_base);
                let request_id = stored.request_id.clone();
                tokio::task::spawn_blocking(move || {
                    if let Ok(Some(message_id)) = notifier.send_with_id(&message) {
                        let _ = lock_unpoisoned(&store)
                            .set_discord_message_id(&request_id, &message_id);
                    }
                });
            }
            (StatusCode::CREATED, Json(stored)).into_response()
        }
        Err(err) => error_response(err),
    }
}

async fn poll(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    headers: HeaderMap,
    Json(poll): Json<PollRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return error_response(ServerError::Unauthorized);
    };
    // Proof verification runs outside the store lock (#552),
    // like session-request creation.
    let prepared = lock_unpoisoned(&state.store).prepare_poll(
        &state.config,
        token,
        &request_id,
        &poll.proof,
        now(),
    );
    let result: Result<PollOutcome, ServerError> = prepared.and_then(|prepared| {
        crate::verify_prepared_poll(&prepared, &request_id, &poll.proof, now())?;
        lock_unpoisoned(&state.store).finish_poll(&request_id, &poll.proof, now())
    });
    match result {
        Ok(stored) => Json(stored).into_response(),
        Err(err) => error_response(err),
    }
}

/// Command request body: capability token, proof, and command.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBody {
    /// Dual-signed capability token.
    pub token: String,
    /// Dual-signed proof of possession.
    pub proof: musecutor_protocol::pop::ProofOfPossession,
    /// Command payload, forwarded to the executor verbatim.
    pub command: serde_json::Value,
}

/// One timing log line for a command request: stage durations
/// and outcome only, never token, proof, purpose, or command
/// material. `proof_verify_ms` includes `nonce_ms`.
fn command_timing_line(
    outcome: &str,
    timing: crate::proxy::CommandTiming,
    dispatch_wait: Duration,
    total: Duration,
) -> String {
    format!(
        "command timing outcome={outcome} token_verify_ms={:.3} registry_ms={:.3} \
         proof_verify_ms={:.3} nonce_ms={:.3} dispatch_wait_ms={:.3} total_ms={:.3}",
        timing.token_verify.as_secs_f64() * 1000.0,
        timing.registry.as_secs_f64() * 1000.0,
        timing.proof_verify.as_secs_f64() * 1000.0,
        timing.nonce.as_secs_f64() * 1000.0,
        dispatch_wait.as_secs_f64() * 1000.0,
        total.as_secs_f64() * 1000.0,
    )
}

fn log_command_timing(
    outcome: &str,
    timing: crate::proxy::CommandTiming,
    dispatch_wait: Duration,
    started: Instant,
) {
    eprintln!(
        "{}",
        command_timing_line(outcome, timing, dispatch_wait, started.elapsed())
    );
}

/// One NDJSON relay line for a stream event (#68): chunk
/// records carry the protocol chunk unchanged (stream, byte
/// offset, base64url data, binary-safe), and the final record
/// carries the stream final, audit report, and whether every
/// counted byte was received.
fn stream_event_line(event: &crate::pending_streams::StreamEvent) -> axum::body::Bytes {
    use crate::pending_streams::StreamEvent;
    let value = match event {
        StreamEvent::Chunk(chunk) => serde_json::json!({"type": "chunk", "chunk": chunk}),
        StreamEvent::Final {
            stream_final,
            audit,
            complete,
        } => serde_json::json!({
            "type": "final",
            "stream_final": stream_final,
            "audit": audit,
            "complete": complete,
        }),
    };
    let mut line = serde_json::to_vec(&value).unwrap_or_default();
    line.push(b'\n');
    axum::body::Bytes::from(line)
}

/// Relay one dispatched command to the client incrementally
/// over chunked HTTP (#68): stream chunks are written as
/// NDJSON lines as they arrive, never assembled first, so a
/// slow command's output reaches the client while it runs
/// and the bounded relay queue backpressures the executor
/// when the client is slow. Streaming is the only output
/// mode: rejections arrive as a stderr marker chunk and a
/// final with no exit code, like any other command end. One
/// deadline of the 120-second command cap (#545) plus a
/// 10-second grace covers the wait; expiry ends the body
/// with an explicit error line. A client disconnect is
/// noticed through the line channel closing, even while the
/// command is silent. Disconnect and deadline both dispatch
/// an explicit `Cancel` frame to the executor (#546) and
/// cancel the relay registration, instead of waiting for a
/// next chunk that may never come; revocation dispatches its
/// own cancel and ends the body through the closed relay.
fn command_relay_response(
    state: &AppState,
    command_id: String,
    session: crate::pending_streams::RelaySession,
    stream_events: tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>,
    timing: crate::proxy::CommandTiming,
    dispatch_started: Instant,
    started: Instant,
) -> Response {
    let (line_tx, line_rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(8);
    let pending_streams = Arc::clone(&state.pending_streams);
    let channel_registry = Arc::clone(&state.channel_registry);
    tokio::spawn(async move {
        let mut stream_events = Some(stream_events);
        let deadline = tokio::time::sleep(Duration::from_secs(
            musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS + 10,
        ));
        tokio::pin!(deadline);
        let outcome = loop {
            tokio::select! {
                event = async {
                    match &mut stream_events {
                        Some(events) => events.recv().await,
                        None => std::future::pending().await,
                    }
                } => match event {
                    Some(event @ crate::pending_streams::StreamEvent::Chunk(_)) => {
                        if line_tx.send(stream_event_line(&event)).await.is_err() {
                            break "client_disconnected";
                        }
                    }
                    Some(event @ crate::pending_streams::StreamEvent::Final { .. }) => {
                        let _ = line_tx.send(stream_event_line(&event)).await;
                        break "completed";
                    }
                    None => {
                        // The relay registration was dropped
                        // under the command: session revocation
                        // cancelled it (#428), or the relay
                        // queue stayed full past the offer
                        // deadline and the relay was cancelled
                        // as stalled (#547). End the body
                        // promptly with an explicit error
                        // instead of waiting out the deadline;
                        // the executor already got the cancel
                        // frame from the cancelling path.
                        let error = if pending_streams.take_disconnected(&command_id) {
                            "executor_disconnected"
                        } else if pending_streams.take_stalled(&command_id) {
                            "relay_stalled"
                        } else {
                            "session_revoked"
                        };
                        let mut line = serde_json::to_vec(&serde_json::json!({
                            "type": "error",
                            "error": error,
                            "command_id": command_id,
                        }))
                        .unwrap_or_default();
                        line.push(b'\n');
                        let _ = line_tx.send(axum::body::Bytes::from(line)).await;
                        break error;
                    }
                },
                () = line_tx.closed() => {
                    break "client_disconnected";
                }
                () = &mut deadline => {
                    let mut line = serde_json::to_vec(&serde_json::json!({
                        "type": "error",
                        "error": "accepted_no_result",
                        "command_id": command_id,
                    }))
                    .unwrap_or_default();
                    line.push(b'\n');
                    let _ = line_tx.send(axum::body::Bytes::from(line)).await;
                    break "accepted_no_result";
                }
            }
        };
        if outcome != "completed" {
            pending_streams.cancel(&command_id);
            // Revocation already dispatched its cancel; every
            // other early end (disconnect, deadline) must tell
            // the executor explicitly, or a silent command
            // runs on to its timeout (#546).
            if outcome != "session_revoked"
                && let Ok(registry) = channel_registry.lock()
            {
                let _ = registry.dispatch(
                    &session.machine,
                    &session.user,
                    ChannelFrame::Cancel {
                        command_id: command_id.clone(),
                    },
                );
            }
        }
        // Clear any stalled mark the body-ending path did
        // not consume, so marks never accumulate (#547).
        pending_streams.take_stalled(&command_id);
        pending_streams.take_disconnected(&command_id);
        log_command_timing(outcome, timing, dispatch_started.elapsed(), started);
    });
    ndjson_response(line_rx)
}

/// Chunked NDJSON response draining a bounded line channel:
/// lines reach the client as the relay produces them, and a
/// slow client backpressures the relay through the channel.
/// Shared by the command relay (#68) and the transfer routes
/// (#58).
fn ndjson_response(line_rx: tokio::sync::mpsc::Receiver<axum::body::Bytes>) -> Response {
    let stream = futures_util::stream::unfold(line_rx, |mut line_rx| async move {
        line_rx
            .recv()
            .await
            .map(|line| (Ok::<_, std::convert::Infallible>(line), line_rx))
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            // Reverse proxies that buffer upstream responses
            // (nginx `proxy_buffering`) would otherwise hold
            // chunk lines until the command ends, defeating
            // incremental output; this header is the canonical
            // per-response opt-out.
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Whether the registry still holds session `jti` active
/// and unexpired at `now`. Callers hold the store lock
/// across this check, relay registration, and dispatch, and
/// revocation flips the record and cancels relays under
/// the same lock, so a dispatch either registers before
/// revocation (and is cancelled by it) or observes the
/// revoked record here and never dispatches (#428).
fn session_still_active(store: &Store, jti: &str, now: i64) -> bool {
    store.registry_record(jti).is_ok_and(|record| {
        record.is_some_and(|record| record.status == "active" && now < record.expires_at)
    })
}

/// Cancel every in-flight relay admitted under session
/// `jti` and dispatch the matching cancel/abort frame to
/// its executor (#428): `Cancel` for commands (the executor
/// kills the process group, elevated commands drop the
/// helper connection), a cancelled `TransferAbort` for
/// downloads and uploads (the executor cancels the download
/// task or deletes the upload temp file). Held uploads are
/// also unregistered so no later batch can dispatch; a
/// batch already dispatching when revocation lands keeps
/// its session lock, so it stays held, its next batch
/// re-checks the registry and is refused, and the expiry
/// sweep unregisters it. Unknown or already-finished work ignores the
/// frames on the executor. Returns how many command and
/// transfer relays were cancelled.
fn cancel_in_flight(state: &AppState, jti: &str) -> (usize, usize) {
    let commands = state.pending_streams.cancel_session(jti);
    for (command_id, session) in &commands {
        {
            let registry = lock_unpoisoned(&state.channel_registry);
            let _ = registry.dispatch(
                &session.machine,
                &session.user,
                ChannelFrame::Cancel {
                    command_id: command_id.clone(),
                },
            );
        }
    }
    let transfers = state.pending_transfers.cancel_session(jti);
    for (transfer_id, session) in &transfers {
        {
            let registry = lock_unpoisoned(&state.channel_registry);
            let _ = registry.dispatch(
                &session.machine,
                &session.user,
                ChannelFrame::TransferAbort {
                    transfer_id: transfer_id.clone(),
                    reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                },
            );
        }
    }
    // Held uploads: unregister and abort every one admitted
    // under the session that is not mid-batch (their relay
    // was already cancelled above, so this abort is a
    // duplicate the executor ignores when the first one
    // landed). A mid-batch upload holds its session lock and
    // stays held; its next batch re-checks the registry and
    // is refused, and the expiry sweep unregisters it.
    let held: Vec<Arc<tokio::sync::Mutex<UploadSession>>> = {
        let mut sessions = lock_unpoisoned(&state.upload_sessions);
        let ids: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| session.try_lock().is_ok_and(|session| session.jti == jti))
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| sessions.remove(id)).collect()
    };
    for session in held {
        if let Ok(session) = session.try_lock() {
            session
                .relay
                .dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Cancelled);
            session
                .relay
                .pending_transfers
                .cancel(&session.relay.transfer_id);
        }
    }
    (commands.len(), transfers.len())
}

#[allow(clippy::too_many_lines)]
async fn command(State(state): State<AppState>, body: axum::body::Bytes) -> impl IntoResponse {
    let started = Instant::now();
    let Some(issuer) = &state.issuer else {
        return error_response(ServerError::Store);
    };
    let Ok(parsed) = serde_json::from_slice::<CommandBody>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let Ok(command_json) = serde_json::to_vec(&parsed.command) else {
        return error_response(ServerError::Malformed);
    };
    // Intake limits before proof verification records the
    // nonce (#545): an oversized command or an out-of-cap
    // timeout is refused fast, naming the limit, and the
    // single-use proof is not burned.
    if let Some(refusal) =
        musecutor_protocol::types::command_intake_refusal(&command_json, &parsed.command)
    {
        log_command_timing(
            refusal,
            crate::proxy::CommandTiming::default(),
            Duration::ZERO,
            started,
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": refusal,
                "max_command_json_bytes":
                    musecutor_protocol::types::MAX_COMMAND_JSON_BYTES,
                "max_command_timeout_secs":
                    musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS,
                "hint": "longer work runs as a background process on the executor and is polled",
            })),
        )
            .into_response();
    }
    // Signature verification runs outside the store lock;
    // the proxy locks only for registry lookup, the
    // still-active re-check, and nonce recording (#552).
    let (result, timing) = crate::proxy::verify_command_timed(
        &state.store,
        issuer,
        &crate::proxy::CommandRequest {
            token: &parsed.token,
            proof: &parsed.proof,
            method: "POST",
            path: "/v1/commands",
            body: &command_json,
        },
        now,
    );
    let claims = match result {
        Ok(claims) => claims,
        Err(err) => {
            log_command_timing("verify_failed", timing, Duration::ZERO, started);
            return error_response(err);
        }
    };
    let record = lock_unpoisoned(&state.store).registry_record(&claims.jti);
    let Ok(Some(record)) = record else {
        log_command_timing("registry_missing", timing, Duration::ZERO, started);
        return error_response(ServerError::Store);
    };
    let forward = musecutor_protocol::channel::CommandRequest {
        token: parsed.token.clone(),
        proof: parsed.proof.clone(),
        command: parsed.command.clone(),
        session_ed25519_public_key: Base64UrlUnpadded::encode_string(&record.ed25519_public_key),
        session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
            &record.ml_dsa_65_public_key,
        ),
    };
    let command_id = match new_command_id(&claims.jti) {
        Ok(command_id) => command_id,
        Err(err) => return error_response(err),
    };
    // Hold the store lock across the still-active recheck,
    // relay registration, and dispatch (#428): revocation
    // flips the record and cancels relays under the same
    // lock, so this command either registers before
    // revocation and is cancelled by it, or observes the
    // revoked record and never dispatches. Dispatch is a
    // non-blocking queue send, so the lock is brief.
    let store_guard = lock_unpoisoned(&state.store);
    if !session_still_active(&store_guard, &claims.jti, now) {
        return error_response(ServerError::Unauthorized);
    }
    // Register the stream relay before dispatch (#68): the
    // executor's chunks and final frame complete this route,
    // and chunk acknowledgements flow from the channel
    // handler.
    let relay_session = crate::pending_streams::RelaySession {
        jti: claims.jti.clone(),
        machine: claims.scope.machine.clone(),
        user: claims.scope.user.clone(),
    };
    let stream_events = match state
        .pending_streams
        .register_for_session(&command_id, relay_session.clone())
    {
        Ok(events) => events,
        // No relay, no dispatch (#396): a full registry is a
        // rate refusal, a duplicate ID a conflict. Dispatching
        // without a relay would strand the client on a wait
        // that can never complete.
        Err(crate::pending_streams::RegisterError::Full) => {
            // Enumerated, distinct from executor_offline and
            // from the session-create rate limit (#560).
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "verified": true,
                    "executed": false,
                    "error": "dispatch_queue_full",
                    "message": "dispatch_queue_full: coordinator command relay queue is full; retry shortly",
                    "machine": claims.scope.machine,
                    "jti": claims.jti,
                })),
            )
                .into_response();
        }
        Err(crate::pending_streams::RegisterError::Duplicate) => {
            return error_response(ServerError::Duplicate);
        }
    };
    let frame = musecutor_protocol::channel::ChannelFrame::Dispatch {
        command_id: command_id.clone(),
        request: Box::new(forward),
    };
    // Route by (machine, user); an elevate-flagged command
    // fails fast when the matching instance advertises no root
    // helper. Unflagged commands in a sudo session still run
    // as the executor user.
    // Enumerated dispatch refusal (#560): an elevate-flagged
    // command to a connected instance with no root helper is
    // elevation_unavailable, not executor_offline; only a
    // missing/closed channel is executor_offline.
    let dispatch_error: Option<(&'static str, &'static str)> = {
        let registry = lock_unpoisoned(&state.channel_registry);
        if parsed.proof.payload.elevate
            && registry.is_connected(&claims.scope.machine, &claims.scope.user)
            && !registry.elevation_available(&claims.scope.machine, &claims.scope.user)
        {
            Some((
                "elevation_unavailable",
                "elevation_unavailable: executor instance has no root helper configured; run without --elevate or configure the helper",
            ))
        } else if registry
            .dispatch(&claims.scope.machine, &claims.scope.user, frame)
            .is_ok()
        {
            None
        } else {
            Some((
                "executor_offline",
                "executor_offline: no executor instance is connected for this machine and user; retry when it reconnects",
            ))
        }
    };
    drop(store_guard);
    if dispatch_error.is_none() {
        return command_relay_response(
            &state,
            command_id,
            relay_session,
            stream_events,
            timing,
            Instant::now(),
            started,
        );
    }
    state.pending_streams.cancel(&command_id);
    let (code, message) = dispatch_error.expect("checked above");
    log_command_timing(code, timing, Duration::ZERO, started);
    // Dispatch refused: fail fast, no stale queue.
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "verified": true,
            "executed": false,
            "error": code,
            "message": message,
            "machine": claims.scope.machine,
            "jti": claims.jti,
        })),
    )
        .into_response()
}

/// Upload chunks per chunk-batch request, mirroring the
/// client transport (#337): at the protocol chunk size of
/// 18 KiB raw this bounds one batch near 576 KiB raw, so
/// neither side buffers a whole file and no full-duplex
/// HTTP is required through a buffering proxy.
const TRANSFER_BATCH_CHUNKS: usize = 32;

/// Body of `POST /v1/transfers` (#337, #549, #550),
/// discriminated by `kind`. Both directions carry the
/// command-shaped proof request; the upload body names
/// size and hash, the download body carries the resume
/// offset inside the proof hash. The capability token
/// inside the request plus the proof are the authority,
/// exactly as on the command route.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum TransferStartBody {
    Upload {
        request: musecutor_protocol::transfer::UploadRequest,
    },
    Download {
        request: musecutor_protocol::transfer::DownloadRequest,
    },
}

/// One upload chunk batch, before the proof envelope. The
/// trailer rides the final batch and repeats the start
/// body size and SHA-384.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadBatch {
    chunks: Vec<musecutor_protocol::transfer::TransferChunk>,
    trailer: Option<musecutor_protocol::transfer::TransferTrailer>,
}

fn ndjson_line(value: &serde_json::Value) -> axum::body::Bytes {
    let mut line = serde_json::to_vec(value).unwrap_or_default();
    line.push(b'\n');
    axum::body::Bytes::from(line)
}

/// One NDJSON relay line for a transfer event (#58): ack,
/// chunk, and complete records carry the protocol payload
/// unchanged, and an abort record names the transfer and
/// reason. Terminal records (complete, abort) end the body.
fn transfer_event_line(event: &crate::pending_transfers::TransferEvent) -> axum::body::Bytes {
    use crate::pending_transfers::TransferEvent;

    match event {
        TransferEvent::Ack(ack) => ndjson_line(&serde_json::json!({"type": "ack", "ack": ack})),
        TransferEvent::Chunk(chunk) => {
            ndjson_line(&serde_json::json!({"type": "chunk", "chunk": chunk}))
        }
        TransferEvent::Complete(trailer) => {
            ndjson_line(&serde_json::json!({"type": "complete", "trailer": trailer}))
        }
        TransferEvent::Abort {
            transfer_id,
            reason,
        } => transfer_abort_line(transfer_id, *reason),
    }
}

fn transfer_abort_line(
    transfer_id: &str,
    reason: musecutor_protocol::transfer::TransferAbortReason,
) -> axum::body::Bytes {
    ndjson_line(&serde_json::json!({
        "type": "abort",
        "transfer_id": transfer_id,
        "reason": reason,
    }))
}

fn transfer_error_line(error: &str, transfer_id: &str) -> axum::body::Bytes {
    ndjson_line(&serde_json::json!({
        "type": "error",
        "error": error,
        "transfer_id": transfer_id,
    }))
}

/// NDJSON response body from collected record lines, for
/// the upload start and batch answers: exactly the records
/// the client transport consumes, in order, with the
/// command relay's proxy-buffering opt-out.
fn ndjson_lines_response(lines: Vec<axum::body::Bytes>) -> Response {
    let stream =
        futures_util::stream::iter(lines.into_iter().map(Ok::<_, std::convert::Infallible>));
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Everything a transfer needs to dispatch frames to the
/// executor instance and to end the relay registration,
/// cloned out of the app state.
#[derive(Clone)]
struct TransferRelay {
    channel_registry: Arc<Mutex<crate::channel_registry::ChannelRegistry>>,
    pending_transfers: Arc<crate::pending_transfers::PendingTransfers>,
    machine: String,
    user: String,
    transfer_id: String,
}

impl TransferRelay {
    fn dispatch(&self, frame: ChannelFrame) -> bool {
        lock_unpoisoned(&self.channel_registry)
            .dispatch(&self.machine, &self.user, frame)
            .is_ok()
    }

    fn dispatch_abort(&self, reason: musecutor_protocol::transfer::TransferAbortReason) {
        let _ = self.dispatch(ChannelFrame::TransferAbort {
            transfer_id: self.transfer_id.clone(),
            reason,
        });
    }
}

/// One admitted upload between its start acknowledgement
/// and completion: the relay event queue, the session and
/// start-body facts batch proofs are verified against, and
/// the last acknowledged offset. Batches for one transfer
/// serialize on this session's mutex; the client transport
/// sends them sequentially.
pub struct UploadSession {
    relay: TransferRelay,
    events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    jti: String,
    purpose: String,
    size: u64,
    sha384: String,
    body: musecutor_protocol::transfer::UploadStart,
    acked: u64,
    expires_at: i64,
}

/// Admitted uploads by transfer ID, held between the start
/// request and the chunk-batch requests (#337 windowed
/// batches instead of one full-duplex body).
pub type UploadSessions =
    Arc<Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<UploadSession>>>>>;

/// Drop admitted uploads whose session has expired,
/// cancelling only their relay registration: the executor
/// retains the upload for fresh-session resume (#550), so
/// no abort frame is dispatched. Runs on transfer route
/// entry so an abandoned upload cannot hold a registration
/// past its session; there is no background sweeper.
fn sweep_expired_uploads(state: &AppState) {
    let expired: Vec<Arc<tokio::sync::Mutex<UploadSession>>> = {
        let mut sessions = lock_unpoisoned(&state.upload_sessions);
        let ids: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| {
                session
                    .try_lock()
                    .is_ok_and(|session| now() >= session.expires_at)
            })
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| sessions.remove(id)).collect()
    };
    for session in expired {
        if let Ok(session) = session.try_lock() {
            session
                .relay
                .pending_transfers
                .cancel(&session.relay.transfer_id);
        }
    }
}

/// Coordinator file-transfer start (#58, shape from #337):
/// `POST /v1/transfers`.
///
/// The JSON body is discriminated by `kind`: both
/// directions carry the command-shaped proof request
/// (#549, #550). Verification and dispatch happen before
/// the response starts, so a refused start is an HTTP
/// status (400 malformed, 401 unauthorized, 403 policy,
/// 409 a relay for the transfer ID is already registered
/// or held under a different body, 503 executor offline),
/// never a streamed record. Replaying a captured start
/// refuses 401 on the proof nonce and dispatches nothing.
///
/// Upload: the response is exactly one NDJSON record, the
/// executor's initial acknowledgement (its retained
/// temp-file length on resume, `0` fresh), or a terminal
/// abort/error record. The admitted upload is then held
/// server-side for windowed chunk batches to
/// `POST /v1/transfers/{transfer_id}/chunks`. A start
/// re-presenting the identical body under a fresh proof —
/// a fresh session included — replaces the held upload and
/// resumes from the executor's retained offset, which is
/// the resume path after a drop between batches or past
/// session expiry; a changed body under a held transfer ID
/// refuses 409 `transfer_id_conflict`.
///
/// Download: the response streams NDJSON chunk records
/// from the body offset (already-received chunks the
/// executor resends dedup in the relay registry), ending
/// with a complete trailer, abort, or error record. A
/// client disconnect aborts the transfer on the executor.
#[allow(clippy::too_many_lines)]
async fn transfer_start(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    sweep_expired_uploads(&state);
    let Some(issuer) = &state.issuer else {
        return error_response(ServerError::Store);
    };
    let Ok(start) = serde_json::from_slice::<TransferStartBody>(&body) else {
        return error_response(ServerError::Malformed);
    };
    // Normalize the two start shapes: both command-shaped
    // proofs, the download body holding the resume offset
    // (#549, #550).
    let (transfer_id, resume_offset, presented_ed, presented_ml, verified) = match &start {
        TransferStartBody::Upload { request } => {
            // Signature verification runs outside the store
            // lock (#552); the still-active re-check below
            // locks again across registration and dispatch.
            let verified = crate::proxy::verify_upload(&state.store, issuer, request, now());
            (
                request.body.transfer_id.clone(),
                0,
                request.session_ed25519_public_key.clone(),
                request.session_ml_dsa_65_public_key.clone(),
                verified,
            )
        }
        TransferStartBody::Download { request } => {
            let verified = crate::proxy::verify_download(&state.store, issuer, request, now());
            (
                request.body.transfer_id.clone(),
                request.body.offset,
                request.session_ed25519_public_key.clone(),
                request.session_ml_dsa_65_public_key.clone(),
                verified,
            )
        }
    };
    let is_download = matches!(start, TransferStartBody::Download { .. });
    let (claims, record) = match verified {
        Ok(verified) => verified,
        Err(err) => return error_response(err),
    };
    // The session public keys in the request must be the
    // registry keys; the coordinator forwards the registry
    // keys, never caller-supplied substitutes.
    if presented_ed != Base64UrlUnpadded::encode_string(&record.ed25519_public_key)
        || presented_ml != Base64UrlUnpadded::encode_string(&record.ml_dsa_65_public_key)
    {
        return error_response(ServerError::Unauthorized);
    }
    // Scoped so the store guard is out of the future
    // before the upload acknowledgement await below.
    let (events, relay) = {
        // Hold the store lock across the still-active recheck,
        // relay registration, and dispatch (#428), like the
        // command route: revocation flips the record and
        // cancels relays under the same lock, so this transfer
        // either registers before revocation and is aborted by
        // it, or observes the revoked record and never
        // dispatches.
        let store_guard = lock_unpoisoned(&state.store);
        if !session_still_active(&store_guard, &claims.jti, now()) {
            return error_response(ServerError::Unauthorized);
        }
        // Resume: an admitted upload held under the identical
        // body for the same machine and user is replaced —
        // fresh session included — so the executor's retained
        // temp file answers the new start with its received
        // offset. A held upload under a different body is a
        // transfer-ID conflict; anything else holding the ID
        // is a duplicate.
        if let TransferStartBody::Upload { request } = &start {
            let held = lock_unpoisoned(&state.upload_sessions)
                .get(&transfer_id)
                .cloned();
            if let Some(held) = held {
                let (same_body, same_scope) = held.try_lock().map_or((false, false), |session| {
                    (
                        session.body == request.body,
                        session.relay.machine == claims.scope.machine
                            && session.relay.user == claims.scope.user,
                    )
                });
                if !same_body && same_scope {
                    return error_response(ServerError::Coded("transfer_id_conflict"));
                }
                if !same_body || !same_scope {
                    return error_response(ServerError::Duplicate);
                }
                lock_unpoisoned(&state.upload_sessions).remove(&transfer_id);
                state.pending_transfers.cancel(&transfer_id);
            }
        }
        // Register the relay before dispatch, like the command
        // route: executor frames can only arrive for a
        // registered transfer. A download registers at the
        // body's resume offset so resent chunks dedup.
        let events = match state.pending_transfers.register_at_for_session(
            &transfer_id,
            resume_offset,
            crate::pending_transfers::RelaySession {
                jti: claims.jti.clone(),
                machine: claims.scope.machine.clone(),
                user: claims.scope.user.clone(),
            },
        ) {
            Ok(events) => events,
            Err(crate::pending_transfers::RegisterError::Full) => {
                return error_response(ServerError::RateLimited);
            }
            Err(crate::pending_transfers::RegisterError::Duplicate) => {
                return error_response(ServerError::Duplicate);
            }
        };
        let relay = TransferRelay {
            channel_registry: Arc::clone(&state.channel_registry),
            pending_transfers: Arc::clone(&state.pending_transfers),
            machine: claims.scope.machine.clone(),
            user: claims.scope.user.clone(),
            transfer_id: transfer_id.clone(),
        };
        let registry_ed = Base64UrlUnpadded::encode_string(&record.ed25519_public_key);
        let registry_ml = Base64UrlUnpadded::encode_string(&record.ml_dsa_65_public_key);
        let frame = match &start {
            TransferStartBody::Upload { request } => ChannelFrame::UploadStart {
                request: Box::new(musecutor_protocol::transfer::UploadRequest {
                    token: request.token.clone(),
                    proof: request.proof.clone(),
                    body: request.body.clone(),
                    session_ed25519_public_key: registry_ed,
                    session_ml_dsa_65_public_key: registry_ml,
                }),
            },
            TransferStartBody::Download { request } => ChannelFrame::DownloadStart {
                request: Box::new(musecutor_protocol::transfer::DownloadRequest {
                    token: request.token.clone(),
                    proof: request.proof.clone(),
                    body: request.body.clone(),
                    session_ed25519_public_key: registry_ed,
                    session_ml_dsa_65_public_key: registry_ml,
                }),
            },
        };
        if !relay.dispatch(frame) {
            state.pending_transfers.cancel(&transfer_id);
            // Executor offline: fail fast, no stale queue, shaped
            // like the command route's offline answer.
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "verified": true,
                    "dispatched": false,
                    "error": "executor_offline",
                    "machine": claims.scope.machine,
                    "jti": claims.jti,
                    "transfer_id": transfer_id,
                })),
            )
                .into_response();
        }
        (events, relay)
    };
    if is_download {
        let (line_tx, line_rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(8);
        // Expiry bounds the download (#428): the relay task
        // aborts on the executor and ends the body when the
        // session's remaining lifetime runs out, instead of
        // streaming past the approved window.
        let remaining =
            Duration::from_secs(u64::try_from(claims.exp.saturating_sub(now())).unwrap_or(0));
        tokio::spawn(transfer_download_task(relay, events, line_tx, remaining));
        return ndjson_response(line_rx);
    }
    // Upload: hold the admitted upload for chunk batches,
    // then answer with the executor's initial
    // acknowledgement as the single start record.
    let TransferStartBody::Upload { request } = start else {
        return error_response(ServerError::Malformed);
    };
    let session = Arc::new(tokio::sync::Mutex::new(UploadSession {
        relay: relay.clone(),
        events,
        jti: claims.jti.clone(),
        purpose: request.proof.payload.purpose.clone(),
        size: request.body.size,
        sha384: request.body.sha384.clone(),
        body: request.body,
        acked: 0,
        expires_at: claims.exp,
    }));
    lock_unpoisoned(&state.upload_sessions).insert(transfer_id.clone(), Arc::clone(&session));
    let mut session = session.lock().await;
    // Bounded start-acknowledgement wait (#547): a silent
    // executor must not hold the session lock and the HTTP
    // request forever.
    let event = recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await;
    match event {
        Some(Some(crate::pending_transfers::TransferEvent::Ack(ack))) => {
            session.acked = ack.next_offset;
            ndjson_lines_response(vec![transfer_event_line(
                &crate::pending_transfers::TransferEvent::Ack(ack),
            )])
        }
        Some(Some(event @ crate::pending_transfers::TransferEvent::Abort { .. })) => {
            drop(session);
            remove_upload_session(&state, &transfer_id);
            ndjson_lines_response(vec![transfer_event_line(&event)])
        }
        None => {
            relay.dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Cancelled);
            drop(session);
            remove_upload_session(&state, &transfer_id);
            ndjson_lines_response(vec![transfer_error_line("ack_timeout", &transfer_id)])
        }
        _ => {
            relay.dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Policy);
            drop(session);
            remove_upload_session(&state, &transfer_id);
            ndjson_lines_response(vec![transfer_error_line("malformed", &transfer_id)])
        }
    }
}

fn remove_upload_session(state: &AppState, transfer_id: &str) {
    lock_unpoisoned(&state.upload_sessions).remove(transfer_id);
    state.pending_transfers.cancel(transfer_id);
}

/// Relay one dispatched download to the client: chunk,
/// complete, and abort events stream as NDJSON records;
/// the bounded queues backpressure the executor when the
/// client is slow. A client disconnect aborts the
/// transfer on the executor; the relay registration is
/// dropped on every exit.
async fn transfer_download_task(
    relay: TransferRelay,
    mut events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    line_tx: tokio::sync::mpsc::Sender<axum::body::Bytes>,
    session_remaining: Duration,
) {
    use crate::pending_transfers::TransferEvent;

    let expiry = tokio::time::sleep(session_remaining);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            () = &mut expiry => {
                // Session expiry bounds the download (#428),
                // like revocation: abort on the executor and
                // end the body with an explicit error record.
                relay.dispatch_abort(
                    musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                );
                let _ = line_tx
                    .send(transfer_error_line("session_expired", &relay.transfer_id))
                    .await;
                break;
            }
            () = line_tx.closed() => {
                relay.dispatch_abort(
                    musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                );
                break;
            }
            event = events.recv() => match event {
                None => {
                    relay.dispatch_abort(
                        musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                    );
                    // A relay cancelled for a full queue
                    // names itself (#547); other closures
                    // (revocation) keep the generic record.
                    let error = if relay.pending_transfers.take_stalled(&relay.transfer_id) {
                        "relay_stalled"
                    } else {
                        "transfer_closed"
                    };
                    let _ = line_tx
                        .send(transfer_error_line(error, &relay.transfer_id))
                        .await;
                    break;
                }
                Some(TransferEvent::Ack(_)) => {
                    relay.dispatch_abort(
                        musecutor_protocol::transfer::TransferAbortReason::Policy,
                    );
                    let _ = line_tx
                        .send(transfer_error_line("malformed", &relay.transfer_id))
                        .await;
                    break;
                }
                Some(event @ TransferEvent::Chunk(_)) => {
                    if line_tx.send(transfer_event_line(&event)).await.is_err() {
                        relay.dispatch_abort(
                            musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                        );
                        break;
                    }
                }
                Some(event @ (TransferEvent::Complete(_) | TransferEvent::Abort { .. })) => {
                    let _ = line_tx.send(transfer_event_line(&event)).await;
                    break;
                }
            },
        }
    }
    relay.pending_transfers.cancel(&relay.transfer_id);
    relay.pending_transfers.take_stalled(&relay.transfer_id);
}

/// One windowed upload chunk batch (#337):
/// `POST /v1/transfers/{transfer_id}/chunks`.
///
/// The body is `{"proof": ProofOfPossession, "batch":
/// {"chunks": [...], "trailer": ...}}`; the proof is
/// dual-signed fresh per batch over the canonical
/// re-serialization of the batch object, bound to the
/// session `jti`, this route path, and the start
/// purpose, verified against the registry session keys
/// before any chunk dispatches, so the transfer ID in the
/// route alone is never authority to inject chunks.
///
/// Chunks dispatch one at a time, each answered by the
/// executor's acknowledgement before the next dispatches:
/// a gap or regressed acknowledgement ends the batch
/// answer with that ack record, and the client resends
/// the remainder (or restarts from the regressed offset)
/// in the next batch. The response is NDJSON ack records
/// ending at end of body, or a terminal complete record
/// once a trailer batch lands the file, or abort/error.
/// An unknown transfer ID is a 404; a refused proof is a
/// 401 and dispatches nothing.
#[allow(clippy::too_many_lines)]
async fn transfer_chunks(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    use crate::pending_transfers::TransferEvent;
    use musecutor_protocol::transfer::TransferAbortReason;

    sweep_expired_uploads(&state);
    let Some(session) = lock_unpoisoned(&state.upload_sessions)
        .get(&transfer_id)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown_transfer"})),
        )
            .into_response();
    };
    let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let (Some(proof_value), Some(batch_value)) = (
        envelope.get("proof").cloned(),
        envelope.get("batch").cloned(),
    ) else {
        return error_response(ServerError::Malformed);
    };
    if envelope.as_object().is_none_or(|object| object.len() != 2) {
        return error_response(ServerError::Malformed);
    }
    let (Ok(proof), Ok(batch)) = (
        serde_json::from_value::<ProofOfPossession>(proof_value),
        serde_json::from_value::<UploadBatch>(batch_value.clone()),
    ) else {
        return error_response(ServerError::Malformed);
    };
    let Ok(batch_bytes) = serde_json::to_vec(&batch_value) else {
        return error_response(ServerError::Malformed);
    };
    // Chunk-size intake cap before proof verification
    // records the batch nonce (#545): an oversized chunk is
    // refused by its encoded length, without decoding it
    // and without burning the single-use proof.
    if batch
        .chunks
        .iter()
        .any(|chunk| chunk.data.len() > musecutor_protocol::chunking::MAX_CHUNK_DATA_CHARS)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "chunk_too_large",
                "max_chunk_raw_bytes": musecutor_protocol::chunking::CHUNK_RAW_BYTES,
            })),
        )
            .into_response();
    }
    let mut session = session.lock().await;
    let path = format!("/v1/transfers/{transfer_id}/chunks");
    // Signature verification runs outside the store lock
    // (#552); the proxy locks only for registry lookup, the
    // still-active re-check, and nonce recording.
    let verified = crate::proxy::verify_transfer_batch(
        &state.store,
        &session.jti,
        &proof,
        &path,
        &batch_bytes,
        &session.purpose,
        now(),
    );
    if let Err(err) = verified {
        return error_response(err);
    }
    // Validate the whole batch before dispatching any of
    // it: bounded count, this transfer, non-empty chunks
    // within the start body size, and a trailer only as
    // the start body's own.
    let batch_end = batch
        .chunks
        .last()
        .and_then(musecutor_protocol::transfer::TransferChunk::next_offset);
    let valid = batch.chunks.len() <= TRANSFER_BATCH_CHUNKS
        && batch.chunks.iter().all(|chunk| {
            chunk.transfer_id == transfer_id
                && chunk
                    .next_offset()
                    .is_some_and(|next| next > chunk.offset && next <= session.size)
        })
        && batch.trailer.as_ref().is_none_or(|trailer| {
            trailer.transfer_id == transfer_id
                && trailer.size == session.size
                && trailer.sha384 == session.sha384
                && batch_end.is_none_or(|end| end == session.size)
        });
    if !valid {
        return error_response(ServerError::Malformed);
    }

    let mut lines: Vec<axum::body::Bytes> = Vec::new();
    let mut terminal = false;
    for chunk in batch.chunks {
        let next_offset = chunk.next_offset().unwrap_or(session.acked);
        // Expect this chunk's acknowledgement even when it
        // does not advance (gap or duplicate), so the batch
        // answer is deterministic instead of waiting for an
        // ack the relay registry would suppress.
        session
            .relay
            .pending_transfers
            .expect_ack(&transfer_id)
            .await;
        if !session
            .relay
            .dispatch(ChannelFrame::TransferChunk { chunk })
        {
            lines.push(transfer_error_line("executor_offline", &transfer_id));
            terminal = true;
            break;
        }
        match recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await {
            Some(Some(TransferEvent::Ack(ack))) => {
                session.acked = ack.next_offset;
                let covered = ack.next_offset >= next_offset;
                lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                if !covered {
                    // Gap or regressed retained state: answer
                    // with this ack; the client resends the
                    // remainder in the next batch. Remaining
                    // chunks in this batch are not
                    // dispatched, they would only gap again.
                    return ndjson_lines_response(lines);
                }
            }
            Some(Some(event @ TransferEvent::Abort { .. })) => {
                lines.push(transfer_event_line(&event));
                terminal = true;
                break;
            }
            None => {
                // No acknowledgement within the deadline
                // (#547): answer ack_timeout and release
                // the held upload instead of holding the
                // session lock forever.
                session.relay.dispatch_abort(TransferAbortReason::Cancelled);
                lines.push(transfer_error_line("ack_timeout", &transfer_id));
                terminal = true;
                break;
            }
            _ => {
                session.relay.dispatch_abort(TransferAbortReason::Policy);
                let error = if session.relay.pending_transfers.take_stalled(&transfer_id) {
                    "relay_stalled"
                } else {
                    "malformed"
                };
                lines.push(transfer_error_line(error, &transfer_id));
                terminal = true;
                break;
            }
        }
    }
    if !terminal {
        if let Some(trailer) = batch.trailer {
            if session.acked < session.size {
                // Trailer before every byte is acknowledged:
                // answer with the current ack and keep the
                // upload held; the client resends from the
                // acknowledged offset with the trailer on
                // its final batch again.
                if lines.is_empty() {
                    lines.push(transfer_event_line(&TransferEvent::Ack(
                        musecutor_protocol::transfer::TransferAck {
                            transfer_id: transfer_id.clone(),
                            next_offset: session.acked,
                        },
                    )));
                }
                return ndjson_lines_response(lines);
            }
            // The completion acknowledgement repeats the full
            // size; expect it before dispatching so it relays
            // as the landing confirmation.
            session
                .relay
                .pending_transfers
                .expect_ack(&transfer_id)
                .await;
            if session
                .relay
                .dispatch(ChannelFrame::TransferComplete { trailer })
            {
                match recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await {
                    Some(Some(TransferEvent::Ack(ack))) if ack.next_offset == session.size => {
                        session.acked = ack.next_offset;
                        lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                        lines.push(transfer_event_line(&TransferEvent::Complete(
                            musecutor_protocol::transfer::TransferTrailer {
                                transfer_id: transfer_id.clone(),
                                size: session.size,
                                sha384: session.sha384.clone(),
                            },
                        )));
                        terminal = true;
                    }
                    Some(Some(TransferEvent::Ack(ack))) => {
                        // Incomplete on the executor: answer
                        // with its received offset and keep
                        // the upload held for resend.
                        session.acked = ack.next_offset;
                        lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                        return ndjson_lines_response(lines);
                    }
                    Some(Some(event @ TransferEvent::Abort { .. })) => {
                        lines.push(transfer_event_line(&event));
                        terminal = true;
                    }
                    None => {
                        session.relay.dispatch_abort(TransferAbortReason::Cancelled);
                        lines.push(transfer_error_line("ack_timeout", &transfer_id));
                        terminal = true;
                    }
                    _ => {
                        session.relay.dispatch_abort(TransferAbortReason::Policy);
                        let error = if session.relay.pending_transfers.take_stalled(&transfer_id) {
                            "relay_stalled"
                        } else {
                            "malformed"
                        };
                        lines.push(transfer_error_line(error, &transfer_id));
                        terminal = true;
                    }
                }
            } else {
                lines.push(transfer_error_line("executor_offline", &transfer_id));
                terminal = true;
            }
        } else if lines.is_empty() {
            // An empty batch without a trailer still answers
            // with the current acknowledgement, never an
            // empty body the client would read as truncated.
            lines.push(transfer_event_line(&TransferEvent::Ack(
                musecutor_protocol::transfer::TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: session.acked,
                },
            )));
        }
    }
    if terminal {
        drop(session);
        remove_upload_session(&state, &transfer_id);
    }
    ndjson_lines_response(lines)
}

/// Authenticity token for forms, or empty on the (unreachable)
/// HMAC failure; verification will then fail closed.
fn csrf_form_token(token: &CsrfToken) -> String {
    token.authenticity_token().unwrap_or_default()
}

fn csrf_ok(token: &CsrfToken, presented: &str) -> bool {
    token.verify(presented).is_ok()
}

/// Unauthenticated UI requests go to the login route, which
/// starts the OIDC flow, instead of a plain 401 body a browser
/// cannot act on. `Redirect::to` is 303 See Other, so a POST
/// becomes a GET on `/ui/login`.
fn login_redirect() -> Response {
    axum::response::Redirect::to("/ui/login").into_response()
}

/// Fresh-login redirect for stale-sudo re-authentication
/// (#430): the login route starts a `prompt=login` authorize
/// request and the callback returns to this pending request.
/// `request_id` is server-generated and path-safe; the login
/// route still validates the return path before storing it.
fn stale_sudo_redirect(request_id: &str) -> Response {
    axum::response::Redirect::to(&format!(
        "/ui/login?fresh=1&return_to=/ui/requests/{request_id}"
    ))
    .into_response()
}

async fn ui_request_page(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    // Fetch under the lock, render after releasing it
    // (#552): HTML rendering never holds the store mutex.
    let request = lock_unpoisoned(&state.store).get_request(&request_id, now());
    match request {
        Ok(Some(request)) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_pending(&request, &csrf_form_token(&csrf))),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such request").into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    ttl_secs: i64,
    sudo: Option<String>,
}

#[derive(Deserialize)]
struct DenyForm {
    csrf: String,
}

async fn ui_approve(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<ApproveForm>,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let Some(issuer) = &state.issuer_signing else {
        return error_response(ServerError::Store);
    };
    // Intent validation and approval preparation under the
    // lock; signing and notifications outside it (#552), so
    // a slow webhook cannot stall revocation or polls
    // behind this approval.
    let prepared = {
        let mut store = lock_unpoisoned(&state.store);
        // Sudo approval fails fast when the matching executor
        // instance does not advertise elevation availability.
        if form.sudo.is_some() {
            let request = store.get_request(&request_id, now()).ok().flatten();
            let available = request.as_ref().is_some_and(|request| {
                lock_unpoisoned(&state.channel_registry)
                    .elevation_available(&request.machine, &request.user)
            });
            if !available {
                return error_response(ServerError::Policy);
            }
        }
        let intent = match crate::ui::approve(
            &mut store,
            &session,
            &request_id,
            form.ttl_secs,
            form.sudo.is_some(),
            state
                .oidc
                .as_ref()
                .and_then(|config| config.two_factor_acr.as_deref()),
            now(),
        ) {
            Ok(intent) => intent,
            // Stale second factor on a sudo approval is the one
            // Unauthorized `approve` returns: send the approver
            // through a fresh provider login and back to this
            // request instead of a dead-end 401 (#430). Non-sudo
            // approval never reaches this branch.
            Err(ServerError::Unauthorized) if form.sudo.is_some() => {
                return stale_sudo_redirect(&request_id);
            }
            Err(err) => return error_response(err),
        };
        match store.prepare_approve(&state.config, &intent, &state.iss, now()) {
            Ok(prepared) => (intent, prepared),
            Err(err) => return error_response(err),
        }
    };
    let (intent, prepared) = prepared;
    let token = match prepared.sign(issuer) {
        Ok(token) => token,
        Err(err) => return error_response(err),
    };
    let minted = lock_unpoisoned(&state.store).finish_approve(&intent, &prepared, token, now());
    match minted {
        Ok((jti, _token)) => {
            notify_mint(&state, &jti, &prepared.request);
            (StatusCode::OK, "approved").into_response()
        }
        Err(err) => error_response(err),
    }
}

/// Fire the mint notifications on a blocking task (#552),
/// mirroring the create and deny paths: the webhook calls
/// carry 10-second timeouts and must never run under the
/// store lock or on the approval request path. Failure is
/// silent, as before: the approval already landed.
fn notify_mint(state: &AppState, jti: &str, request: &crate::StoredRequest) {
    let Some(notifier) = &state.notifier else {
        return;
    };
    let notifier = Arc::clone(notifier);
    let store = Arc::clone(&state.store);
    let jti = jti.to_owned();
    let request = request.clone();
    tokio::task::spawn_blocking(move || {
        // Fetch the record in its own scope: a guard bound
        // by `if let` would live across the webhook call and
        // re-create the lock stall this task removes (#552).
        let record = lock_unpoisoned(&store).registry_record(&jti);
        if let Ok(Some(record)) = record {
            let _ = notifier.send(&crate::notify::mint_message(&record));
        }
        if let Some(message_id) = &request.discord_message_id {
            let _ = notifier.edit(
                message_id,
                &crate::notify::status_message(&request, "approved"),
            );
        }
    });
}

async fn ui_deny(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<DenyForm>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let mut store = lock_unpoisoned(&state.store);
    let request = store.get_request(&request_id, now()).ok().flatten();
    match crate::ui::deny(&mut store, &request_id, now()) {
        Ok(_) => {
            if let (Some(notifier), Some(request)) = (&state.notifier, request)
                && let Some(message_id) = &request.discord_message_id
            {
                let notifier = Arc::clone(notifier);
                let message_id = message_id.clone();
                let message = crate::notify::status_message(&request, "denied");
                tokio::task::spawn_blocking(move || {
                    let _ = notifier.edit(&message_id, &message);
                });
            }
            (StatusCode::OK, "denied").into_response()
        }
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    fresh: Option<String>,
    return_to: Option<String>,
}

async fn ui_login(State(state): State<AppState>, Query(query): Query<LoginQuery>) -> Response {
    let (Some(config), Some(secret)) = (&state.oidc, &state.oidc_client_secret) else {
        return error_response(ServerError::Store);
    };
    // Bound concurrent login starts (#553): each runs on a
    // blocking thread, so an unauthenticated flood must not
    // queue unbounded blocking work. Provider metadata is
    // cached, so a start is milliseconds of local work on a
    // warm cache and slots free quickly; refusal is a
    // retryable 503, never a lockout. The pending-auth cap
    // evicts oldest instead of refusing (see PendingAuths).
    let Some(_login_permit) = state.login_gate.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many logins in progress; retry shortly",
        )
            .into_response();
    };
    // Building the authorization request is blocking work
    // (cached provider metadata; a cold cache fetches once,
    // single-flight), like the callback token exchange.
    let config = config.clone();
    let secret = secret.clone();
    let metadata_cache = Arc::clone(&state.oidc_metadata);
    // Fresh second-factor login only on explicit request
    // (#430); the return path is validated to an internal UI
    // path or dropped, never trusted as given. The pending-auth
    // cap above bounds fresh logins like normal ones.
    let fresh = query.fresh.is_some();
    let return_to = query
        .return_to
        .as_deref()
        .and_then(crate::oidc::validated_return_path);
    let request = tokio::task::spawn_blocking(move || {
        crate::oidc::begin_auth(&config, &secret, &metadata_cache, fresh, return_to)
    })
    .await;
    let Ok(Ok(request)) = request else {
        return error_response(ServerError::Store);
    };
    let url = request.authorize_url.clone();
    let mut pending = lock_unpoisoned(&state.pending_auths);
    // Insert always stores the request, evicting the oldest
    // in-flight login at the cap (#553), so the redirect below
    // never carries a state value that was not stored.
    pending.insert(request, now());
    axum::response::Redirect::to(&url).into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn ui_callback(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let (Some(config), Some(secret)) = (&state.oidc, &state.oidc_client_secret) else {
        return error_response(ServerError::Store);
    };
    let pending = { lock_unpoisoned(&state.pending_auths).take(&query.state, now()) };
    let Some(pending) = pending else {
        return (StatusCode::UNAUTHORIZED, "unknown state").into_response();
    };
    let config = config.clone();
    let secret = secret.clone();
    let metadata_cache = Arc::clone(&state.oidc_metadata);
    let code = query.code.clone();
    let return_to = pending
        .return_to
        .as_deref()
        .and_then(crate::oidc::validated_return_path)
        .unwrap_or_else(|| "/ui/audit".to_owned());
    let principal = tokio::task::spawn_blocking(move || {
        crate::oidc::exchange_code(&config, &secret, &metadata_cache, &pending, &code)
    })
    .await;
    let Ok(Ok(principal)) = principal else {
        return (StatusCode::UNAUTHORIZED, "login failed").into_response();
    };
    match crate::ui::store_session(&ui_session, principal, now()).await {
        Ok(()) => axum::response::Redirect::to(&return_to).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf: String,
}

async fn ui_logout(
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<LogoutForm>,
) -> Response {
    // Logout is state-changing: require the CSRF token like
    // every other UI POST.
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    // Flush deletes the record from the store; the layer then
    // removes the cookie.
    let _ = ui_session.flush().await;
    axum::response::Redirect::to("/ui/login").into_response()
}

async fn ui_pending(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let requests = lock_unpoisoned(&state.store).list_pending(now());
    match requests {
        Ok(requests) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_pending_list(
                &requests,
                &csrf_form_token(&csrf),
            )),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_sessions(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let sessions = lock_unpoisoned(&state.store).list_sessions(200);
    match sessions {
        Ok(sessions) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_sessions(
                &sessions,
                &csrf_form_token(&csrf),
                now(),
            )),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    csrf_token: String,
}

async fn ui_revoke(
    State(state): State<AppState>,
    Path(jti): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf_token) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let mut store = lock_unpoisoned(&state.store);
    match store.revoke(&jti) {
        Ok(_) => {
            // Cancel in-flight work while still holding the
            // store lock (#428): command and transfer starts
            // register and dispatch under the same lock, so
            // nothing admitted under this session can slip
            // past the flip unregistered. Cancelling is
            // non-blocking queue sends only.
            let _ = cancel_in_flight(&state, &jti);
            axum::response::Redirect::to("/ui/sessions").into_response()
        }
        Err(err) => error_response(err),
    }
}

async fn ui_audit(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    // Bounded page (#552): each entry can carry 128 KiB of
    // recorded output, so 200 entries rendered a ~25 MB page
    // under the store lock; 50 newest entries, fetched under
    // the lock and rendered after releasing it.
    let entries = lock_unpoisoned(&state.store).recent_audit(50);
    match entries {
        Ok(entries) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_audit(&entries, &csrf_form_token(&csrf))),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_executors(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let executors = lock_unpoisoned(&state.channel_registry).connected();
    (
        csrf.clone(),
        axum::response::Html(crate::ui::render_executors(
            &executors,
            &csrf_form_token(&csrf),
        )),
    )
        .into_response()
}

/// Move everything dispatch already queued into the priority
/// backlog. Called before choosing each frame to write and
/// again after every send, so a control frame (cancel, stream
/// ack, pong) that arrived while a bulk frame was being
/// written is chosen before bulk frames queued earlier (#223).
fn drain_dispatch(
    queue: &mut PriorityQueue<ChannelFrame>,
    receiver: &std::sync::mpsc::Receiver<ChannelFrame>,
) {
    while let Ok(frame) = receiver.try_recv() {
        queue.push(frame_priority(&frame), frame);
    }
}

/// Offer one executor stream frame to the pending-stream relay
/// and return the frame to send back, if any (#68/#181).
///
/// Queued, duplicate, gap, and malformed chunks are answered
/// with a stream ack at the receiver state, so the executor
/// drops duplicates and resumes from the gap after a channel
/// drop. An unknown command is never acknowledged. A relay
/// consumer that is gone (client disconnect) answers with the
/// highest-priority cancel frame. Frames are bound to the
/// authenticated instance that sent them (#542): a relay
/// admitted for another instance refuses the frame, which is
/// dropped unacknowledged and logged. The final frame records
/// the audit report (deduped by `command_id`, like results)
/// only when it completes a relay admitted for the sending
/// instance and session; an unknown-command final records no
/// audit row, so forged finals cannot grow or falsify the
/// coordinator audit trail, but is still acked so a resent
/// final whose relay already completed drops from the
/// executor buffer.
async fn handle_stream_frame(
    state: &AppState,
    source: &FrameSource,
    frame: ChannelFrame,
) -> Option<ChannelFrame> {
    use crate::pending_streams::{FinalOutcome, RelayOutcome};

    match frame {
        ChannelFrame::Stream { command_id, chunk } => {
            match state
                .pending_streams
                .offer_chunk(source, &command_id, chunk)
                .await
            {
                RelayOutcome::Queued { ack }
                | RelayOutcome::Duplicate { ack }
                | RelayOutcome::Gap { ack }
                | RelayOutcome::Malformed { ack } => {
                    Some(ChannelFrame::StreamAck { command_id, ack })
                }
                RelayOutcome::UnknownCommand => None,
                RelayOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: stream chunk for {command_id} from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // Gone or stalled (#547): cancel the command
                // on the executor; the relay is already
                // removed either way.
                RelayOutcome::ReceiverGone | RelayOutcome::ReceiverStalled => {
                    Some(ChannelFrame::Cancel { command_id })
                }
            }
        }
        ChannelFrame::StreamFinal {
            command_id,
            stream_final,
            audit,
        } => {
            let outcome: FinalOutcome = state
                .pending_streams
                .offer_final(source, &command_id, stream_final.clone(), audit.clone())
                .await;
            if matches!(outcome, FinalOutcome::WrongInstance) {
                eprintln!(
                    "musecutor-server: stream final for {command_id} from wrong instance {}/{} dropped",
                    source.machine, source.user
                );
                return None;
            }
            // Audit only an identity-verified final that
            // completed (or outlived) its relay; an unknown
            // command records nothing (#542).
            if !matches!(outcome, FinalOutcome::UnknownCommand) {
                // The final frame's completion metadata (exit
                // state, byte counts, output hashes) plus the
                // recorded output prefixes accumulated from
                // relayed chunks (#405) land in the coordinator
                // audit entry beside the executor's report.
                let mut completion = crate::AuditCompletion::from(&stream_final);
                if let FinalOutcome::Queued {
                    recorded_stdout,
                    recorded_stderr,
                    ..
                } = &outcome
                {
                    completion.attach_recorded_output(recorded_stdout, recorded_stderr);
                }
                let _ = lock_unpoisoned(&state.store).record_audit(
                    &command_id,
                    &audit.jti,
                    &audit.machine,
                    &audit.user,
                    audit.sudo,
                    &audit.purpose,
                    &audit.command,
                    audit.at,
                    Some(&completion),
                    audit.rejection_reason.as_deref(),
                );
            }
            Some(ChannelFrame::Ack { command_id })
        }
        _ => None,
    }
}

/// Offer one executor transfer frame to the pending-transfer
/// relay and return the frame to send back, if any (#58/#181).
///
/// Queued, duplicate, gap, and malformed download chunks are
/// answered with a transfer ack at the receiver state, so the
/// executor drops duplicates and resumes from the gap after a
/// channel drop. An unknown transfer is never acknowledged.
/// A relay consumer that is gone (client disconnect) answers
/// with a cancelled transfer abort. Upload acknowledgements,
/// completion trailers, and aborts relay toward the client
/// and need no reply. Frames are bound to the authenticated
/// instance that sent them (#542): a relay admitted for
/// another instance refuses the frame, which is dropped
/// unacknowledged and logged, so a forged acknowledgement
/// cannot confirm a landing that never happened.
async fn handle_transfer_frame(
    state: &AppState,
    source: &FrameSource,
    frame: ChannelFrame,
) -> Option<ChannelFrame> {
    use musecutor_protocol::transfer::{TransferAbortReason, TransferAck};

    use crate::pending_transfers::{AckOutcome, ChunkOutcome, TerminalOutcome};

    match frame {
        ChannelFrame::TransferChunk { chunk } => {
            let transfer_id = chunk.transfer_id.clone();
            match state.pending_transfers.offer_chunk(source, chunk).await {
                ChunkOutcome::Queued { ack }
                | ChunkOutcome::Duplicate { ack }
                | ChunkOutcome::Gap { ack }
                | ChunkOutcome::Malformed { ack } => Some(ChannelFrame::TransferAck {
                    ack: TransferAck {
                        transfer_id,
                        next_offset: ack,
                    },
                }),
                ChunkOutcome::UnknownTransfer => None,
                ChunkOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: transfer chunk for {transfer_id} from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // Gone or stalled (#547): abort the transfer
                // on the executor; the relay is already
                // removed either way.
                ChunkOutcome::ReceiverGone | ChunkOutcome::ReceiverStalled => {
                    Some(ChannelFrame::TransferAbort {
                        transfer_id,
                        reason: TransferAbortReason::Cancelled,
                    })
                }
            }
        }
        ChannelFrame::TransferAck { ack } => {
            let transfer_id = ack.transfer_id.clone();
            match state.pending_transfers.offer_ack(source, ack).await {
                AckOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: transfer ack from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // A stalled acknowledgement relay is already
                // removed (#547); abort on the executor so
                // it frees the upload instead of holding it
                // for a client that stopped reading.
                AckOutcome::ReceiverStalled => Some(ChannelFrame::TransferAbort {
                    transfer_id,
                    reason: TransferAbortReason::Cancelled,
                }),
                _ => None,
            }
        }
        ChannelFrame::TransferComplete { trailer } => {
            if state
                .pending_transfers
                .offer_complete(source, trailer)
                .await
                == TerminalOutcome::WrongInstance
            {
                eprintln!(
                    "musecutor-server: transfer complete from wrong instance {}/{} dropped",
                    source.machine, source.user
                );
            }
            None
        }
        ChannelFrame::TransferAbort {
            transfer_id,
            reason,
        } => {
            if state
                .pending_transfers
                .offer_abort(source, &transfer_id, reason)
                .await
                == TerminalOutcome::WrongInstance
            {
                eprintln!(
                    "musecutor-server: transfer abort for {transfer_id} from wrong instance {}/{} dropped",
                    source.machine, source.user
                );
            }
            None
        }
        _ => None,
    }
}

/// Executor channel endpoint: WebSocket upgrade carrying the
/// Noise XK handshake and encrypted frames.
async fn channel(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    // Cap concurrent pre-registration handshakes before the
    // upgrade (#399): over-cap attempts queue FIFO for a slot
    // instead of being refused outright, so held unauthenticated
    // handshakes cannot lock out an executor reconnect (#553).
    // The permit moves into the socket task and is released
    // once the executor registers, or when the handshake fails.
    let Some(permit) = state.channel_handshakes.acquire().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody { error: "busy" }),
        )
            .into_response();
    };
    // Cap the WebSocket layer at the largest legitimate Noise
    // wire frame, not the 64 MiB/16 MiB library defaults, so an
    // unauthenticated peer cannot make the coordinator buffer a
    // multi-megabyte message before the handshake (#344).
    ws.max_message_size(musecutor_protocol::noise_channel::MAX_WIRE_FRAME_BYTES)
        .max_frame_size(musecutor_protocol::noise_channel::MAX_WIRE_FRAME_BYTES)
        .on_upgrade(move |socket| handle_channel_socket(socket, state, permit))
}

/// The Refused frame for a Hello announcing `actual` protocol
/// version, or `None` when it matches and the channel may
/// register (#539).
fn protocol_refusal(actual: u32) -> Option<ChannelFrame> {
    (actual != PROTOCOL_VERSION).then(|| ChannelFrame::Refused {
        reason: "protocol_version_mismatch".to_owned(),
        expected_protocol_version: PROTOCOL_VERSION,
        actual_protocol_version: actual,
    })
}

/// Pre-registration channel phase: Noise XK, the encrypted
/// Hello, the allowlist check, and the Welcome send. Runs
/// under `HANDSHAKE_DEADLINE` (#365) so an unauthenticated
/// peer cannot hold an upgraded socket open indefinitely
/// before the allowlist check; `None` drops the socket.
async fn channel_handshake(
    socket: &mut WebSocket,
    state: &AppState,
) -> Option<(
    musecutor_protocol::noise_channel::TransportState,
    String,
    String,
    bool,
    u32,
    String,
)> {
    use musecutor_protocol::noise_channel as noise;

    let private_key = state.channel_private_key.clone()?;
    let Ok(mut handshake) = noise::coordinator_handshake(&private_key) else {
        return None;
    };
    // XK: read initiator hello, write responder, read initiator static.
    let mut buf = vec![0_u8; 4096];
    for step in 0..3 {
        if step % 2 == 0 {
            let Some(Ok(Message::Binary(data))) = socket.recv().await else {
                return None;
            };
            if handshake.read_message(&data, &mut []).is_err() {
                return None;
            }
        } else {
            let Ok(written) = handshake.write_message(&[], &mut buf) else {
                return None;
            };
            if socket
                .send(Message::Binary(buf[..written].to_vec().into()))
                .await
                .is_err()
            {
                return None;
            }
        }
    }
    if !handshake.is_handshake_finished() {
        return None;
    }
    let remote = noise::remote_static(&handshake)?;
    let Ok(mut transport) = noise::into_transport(handshake) else {
        return None;
    };
    // First encrypted frame must be Hello naming an allowlisted
    // (machine, user) instance.
    let Some(Ok(Message::Binary(data))) = socket.recv().await else {
        return None;
    };
    let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
        return None;
    };
    let Ok(ChannelFrame::Hello {
        machine,
        user,
        elevation_available,
        version,
        protocol_version,
    }) = serde_json::from_slice(&plain)
    else {
        return None;
    };
    if !state.executor_allowlist.allows(&machine, &user, &remote) {
        return None;
    }
    // Lockstep upgrades (#539): a protocol mismatch is refused
    // by name, logged here and reported to the executor in a
    // Refused frame, instead of registering a peer whose frames
    // may not parse. A pre-#539 executor announces no protocol
    // version, which parses as 0.
    if let Some(refused) = protocol_refusal(protocol_version) {
        eprintln!(
            "channel refused for ({machine}, {user}): protocol_version_mismatch, executor protocol {protocol_version} (package {version}), coordinator requires protocol {PROTOCOL_VERSION}; upgrade both in lockstep"
        );
        if let Ok(json) = serde_json::to_vec(&refused)
            && let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json)
        {
            let _ = socket.send(Message::Binary(ciphertext.into())).await;
        }
        return None;
    }
    let welcome = ChannelFrame::Welcome {
        now: now(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    };
    let Ok(json) = serde_json::to_vec(&welcome) else {
        return None;
    };
    let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json) else {
        return None;
    };
    if socket
        .send(Message::Binary(ciphertext.into()))
        .await
        .is_err()
    {
        return None;
    }
    Some((
        transport,
        machine,
        user,
        elevation_available,
        protocol_version,
        version,
    ))
}

#[allow(clippy::too_many_lines)]
async fn handle_channel_socket(
    mut socket: WebSocket,
    state: AppState,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    use musecutor_protocol::noise_channel as noise;

    let handshake = tokio::time::timeout(
        noise::HANDSHAKE_DEADLINE,
        channel_handshake(&mut socket, &state),
    )
    .await;
    let Ok(Some((mut transport, machine, user, elevation_available, protocol_version, version))) =
        handshake
    else {
        return;
    };
    let (sender, receiver) = std::sync::mpsc::channel::<ChannelFrame>();
    let notify = Arc::new(tokio::sync::Notify::new());
    let (generation, close, superseded) = lock_unpoisoned(&state.channel_registry).register(
        &machine,
        &user,
        elevation_available,
        protocol_version,
        &version,
        now(),
        sender,
        Arc::clone(&notify),
    );
    // Terminate the superseded connection actively (#542):
    // its pump exits on the close signal instead of lingering
    // able to inject frames. `notify_one` stores a permit if
    // that pump is between waits, so the signal is not lost.
    if let Some(superseded_close) = &superseded {
        superseded_close.notify_one();
    }
    let source = FrameSource {
        machine: machine.clone(),
        user: user.clone(),
        generation,
    };
    // Registered: the connection is now bounded by its
    // allowlist identity, so the handshake slot frees for the
    // next reconnect (#399).
    drop(permit);
    if superseded.is_some() {
        let _ = lock_unpoisoned(&state.store).record_audit(
            "",
            "",
            &machine,
            &user,
            false,
            "Executor channel reconnect superseded previous connection.",
            "channel-reconnect",
            now(),
            None,
            None,
        );
    }
    // Pump dispatched frames out and executor frames in. The
    // queue drains unconditionally at the top of every
    // iteration, then the pump waits in `select!` on either an
    // inbound socket frame or the dispatch `Notify`: no
    // polling timeout, and no lost wakeup, because a dispatch
    // during the drain or the inbound handling stores a
    // `Notify` permit that the next wait consumes immediately,
    // and a dispatch racing a ready socket frame is picked up
    // by the next drain either way. Cancelling `socket.recv()`
    // when the `Notify` wins is safe: it is a stream
    // `poll_next`, and the previous 100 ms timeout cancelled
    // it on every idle iteration.
    // Outbound frames wait in a priority backlog, mirroring
    // the executor writer: control first, then stream chunks,
    // stream finals, dispatch, file chunks, FIFO
    // within a class. The backlog re-drains after every send,
    // so control arriving mid-write jumps queued bulk; a frame
    // already being written is never preempted.
    let mut outbound = PriorityQueue::default();
    'pump: loop {
        drain_dispatch(&mut outbound, &receiver);
        while let Some(frame) = outbound.pop() {
            let encoded = serde_json::to_vec(&frame).ok().and_then(|json| {
                let len = json.len();
                noise::encrypt_frame(&mut transport, &json)
                    .ok()
                    .map(|ciphertext| (len, ciphertext))
                    .or_else(|| {
                        eprintln!(
                            "channel frame encode failed: {len} bytes over \
                                 the {}-byte frame cap; failing its relay",
                            noise::MAX_FRAME_BYTES
                        );
                        None
                    })
            });
            let Some((_len, ciphertext)) = encoded else {
                // Never silently drop a frame its relay is
                // waiting on (#545): cancel the relay so the
                // client fails fast instead of waiting out a
                // deadline.
                match &frame {
                    ChannelFrame::Dispatch { command_id, .. } => {
                        state.pending_streams.cancel(command_id);
                    }
                    ChannelFrame::TransferChunk { chunk } => {
                        state.pending_transfers.cancel(&chunk.transfer_id);
                    }
                    ChannelFrame::TransferComplete { trailer } => {
                        state.pending_transfers.cancel(&trailer.transfer_id);
                    }
                    ChannelFrame::UploadStart { request } => {
                        state.pending_transfers.cancel(&request.body.transfer_id);
                    }
                    ChannelFrame::DownloadStart { request } => {
                        state.pending_transfers.cancel(&request.body.transfer_id);
                    }
                    _ => {}
                }
                drain_dispatch(&mut outbound, &receiver);
                continue;
            };
            if socket
                .send(Message::Binary(ciphertext.into()))
                .await
                .is_err()
            {
                break 'pump;
            }
            drain_dispatch(&mut outbound, &receiver);
        }
        let message = tokio::select! {
            () = close.notified() => break 'pump,
            () = notify.notified() => continue 'pump,
            message = socket.recv() => message,
        };
        match message {
            Some(Ok(Message::Binary(data))) => {
                lock_unpoisoned(&state.channel_registry).touch(&machine, &user, generation, now());
                let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
                    break;
                };
                let Ok(frame) = serde_json::from_slice::<ChannelFrame>(&plain) else {
                    break;
                };
                match frame {
                    ChannelFrame::Ping { sequence } => {
                        let pong = ChannelFrame::Pong { sequence };
                        outbound.push(frame_priority(&pong), pong);
                    }
                    frame @ (ChannelFrame::Stream { .. } | ChannelFrame::StreamFinal { .. }) => {
                        // A superseded generation injects
                        // nothing, even before its close signal
                        // is observed (#542).
                        if !state
                            .channel_registry
                            .lock()
                            .is_ok_and(|registry| registry.is_current(&machine, &user, generation))
                        {
                            break;
                        }
                        if let Some(reply) = handle_stream_frame(&state, &source, frame).await {
                            outbound.push(frame_priority(&reply), reply);
                        }
                    }
                    frame @ (ChannelFrame::TransferChunk { .. }
                    | ChannelFrame::TransferAck { .. }
                    | ChannelFrame::TransferComplete { .. }
                    | ChannelFrame::TransferAbort { .. }) => {
                        if !state
                            .channel_registry
                            .lock()
                            .is_ok_and(|registry| registry.is_current(&machine, &user, generation))
                        {
                            break;
                        }
                        if let Some(reply) = handle_transfer_frame(&state, &source, frame).await {
                            outbound.push(frame_priority(&reply), reply);
                        }
                    }
                    _ => {}
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                // Answer executor keepalive pings so neither
                // direction of the channel idles out at a
                // reverse proxy.
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    let was_current =
        lock_unpoisoned(&state.channel_registry).unregister(&machine, &user, generation);
    if was_current {
        // This instance has no live connection now (#599).
        // Give a live executor its reconnect window to resume
        // in-flight relays (#68); if it is still absent after
        // the grace, fail those relays promptly instead of
        // leaving clients on the 130-second deadline. A
        // superseded pump unregisters nothing and schedules
        // nothing: the replacement connection owns the relays.
        let state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(EXECUTOR_DISCONNECT_GRACE).await;
            fail_disconnected_instance(&state, &machine, &user);
        });
    }
}

/// Drain newly expired session requests after each HTTP
/// request and edit their Discord messages to the expired
/// status (#288), mirroring the approval and denial edits.
/// Expiry is lazy, so the edit fires on the first request that
/// applies it; edit failure never affects the response.
async fn drain_expired_notifications(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let response = next.run(request).await;
    let expired = lock_unpoisoned(&state.store).take_expired_unnotified();
    if let Some(notifier) = &state.notifier
        && !expired.is_empty()
    {
        let notifier = Arc::clone(notifier);
        tokio::task::spawn_blocking(move || {
            for request in &expired {
                if let Some(message_id) = &request.discord_message_id {
                    let _ = notifier.edit(
                        message_id,
                        &crate::notify::status_message(request, "expired"),
                    );
                }
            }
        });
    }
    response
}

/// Security headers on every response (#362): the approval
/// UI is a clickjacking target, UI/callback URLs carry
/// request IDs and OIDC codes a `Referer` could leak, JSON
/// and NDJSON bodies must not be sniffed as HTML, and poll
/// responses carry the minted capability token, which no
/// cache may store.
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Body cap for the small JSON routes (session-request
/// create and poll). The largest legitimate body carries an
/// ML-DSA-65 public key and a dual-signed proof, a few KiB
/// of base64url; 32 KiB is several times that and far below
/// the extractor default (#363).
const SMALL_JSON_BODY_LIMIT: usize = 32 * 1024;

/// Body cap for UI form posts: a CSRF token and at most a
/// TTL and a sudo flag (#363).
const UI_FORM_BODY_LIMIT: usize = 4 * 1024;

/// Body cap for the command and transfer-start routes
/// (#384): a capability token, a dual-signed proof or
/// start body, and the command argv or transfer purpose.
/// The signed material is several KiB of base64url; 128
/// KiB leaves generous argv headroom while refusing an
/// unauthenticated caller a large buffered body before
/// verification runs.
const SIGNED_ENVELOPE_BODY_LIMIT: usize = 128 * 1024;

/// Body cap for one windowed upload chunk batch (#384):
/// `TRANSFER_BATCH_CHUNKS` chunks at the protocol chunk
/// size of 18 KiB raw (24 KiB base64url each) plus the
/// per-batch dual-signed proof, near 800 KiB legitimate;
/// 1 MiB bounds the buffered body without refusing a
/// full batch.
const TRANSFER_BATCH_BODY_LIMIT: usize = 1024 * 1024;

/// Whether the configured subsystems are internally complete
/// (#554): startup refuses partial configuration groups, and
/// `/healthz` re-checks the same invariants so a state built
/// around that validation still cannot report ready while a
/// subsystem is half-configured. A subsystem that is entirely
/// absent is complete; half of one is not.
fn config_complete(state: &AppState) -> bool {
    !state.config.allowed_machines.is_empty()
        && !state.config.allowed_users.is_empty()
        && state.issuer.is_some() == state.issuer_signing.is_some()
        && state.oidc.is_some() == state.oidc_client_secret.is_some()
        && state.channel_private_key.is_some() != state.executor_allowlist.instances().is_empty()
        && (state.notifier.is_none() || !state.approval_base.is_empty())
}

/// Readiness probe (#554): `ok` only when the store answers
/// with its schema intact and the configuration is complete.
/// The failure body names no detail: this route is
/// unauthenticated, so it reports readiness, not diagnosis.
async fn healthz(State(state): State<AppState>) -> (StatusCode, &'static str) {
    let store_ok = state
        .store
        .lock()
        .is_ok_and(|store| store.health_check().is_ok());
    if store_ok && config_complete(&state) {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    }
}

/// Build the public API router. No route can mint a token or assert
/// approval; approval and command routes land in later issues.
/// Every body-bearing route carries an explicit body cap
/// sized from its legitimate body (#363, #384); the
/// channel route is a WebSocket upgrade with its own
/// wire-frame caps.
pub fn router(state: AppState) -> Router {
    let session_store = state.session_store.clone();
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/v1/session-requests",
            post(create).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/v1/session-requests/{request_id}/poll",
            post(poll).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/v1/commands",
            post(command).layer(DefaultBodyLimit::max(SIGNED_ENVELOPE_BODY_LIMIT)),
        )
        .route(
            "/v1/transfers",
            post(transfer_start).layer(DefaultBodyLimit::max(SIGNED_ENVELOPE_BODY_LIMIT)),
        )
        .route(
            "/v1/transfers/{transfer_id}/chunks",
            post(transfer_chunks).layer(DefaultBodyLimit::max(TRANSFER_BATCH_BODY_LIMIT)),
        )
        .route("/v1/channel", get(channel))
        .route("/ui/requests/{request_id}", get(ui_request_page))
        .route(
            "/ui/requests/{request_id}/approve",
            post(ui_approve).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/requests/{request_id}/deny",
            post(ui_deny).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route("/ui/audit", get(ui_audit))
        .route("/ui/executors", get(ui_executors))
        .route("/ui/sessions", get(ui_sessions))
        .route("/ui/pending", get(ui_pending))
        .route(
            "/ui/logout",
            post(ui_logout).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/sessions/{jti}/revoke",
            post(ui_revoke).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route("/ui/login", get(ui_login))
        .route("/ui/callback", get(ui_callback))
        .layer(axum_csrf::CsrfLayer::new(
            axum_csrf::CsrfConfig::default()
                .with_cookie_name("musecutor_csrf")
                .with_cookie_path("/")
                .with_secure(true)
                .with_http_only(true)
                .with_cookie_same_site(axum_csrf::SameSite::Lax)
                .with_prefix_with_host(true),
        ))
        .layer(crate::ui::session_layer(session_store))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            drain_expired_notifications,
        ))
        // Outermost, so error and redirect responses from the
        // inner layers carry the headers too.
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;
    use crate::tests::{TOKEN, config, request};

    fn frame_source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    /// Source matching `approved_transfer_state`'s scope.
    fn transfer_frame_source() -> FrameSource {
        FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    #[test]
    fn concurrent_command_ids_in_one_session_are_unique() {
        // Same session, minted concurrently (the same-second
        // dispatch case): every identifier must be distinct,
        // or pending-result waiters and audit dedup cross-talk.
        let handles: Vec<_> = (0..64)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..64)
                        .map(|_| new_command_id("session-jti").unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut seen = std::collections::HashSet::new();
        for handle in handles {
            for command_id in handle.join().unwrap() {
                assert!(command_id.starts_with("session-jti-"));
                assert!(seen.insert(command_id));
            }
        }
        assert_eq!(seen.len(), 64 * 64);
    }

    #[test]
    fn command_timing_line_carries_stages_and_no_secrets() {
        let line = super::command_timing_line(
            "completed",
            crate::proxy::CommandTiming {
                token_verify: std::time::Duration::from_micros(1500),
                registry: std::time::Duration::from_micros(250),
                proof_verify: std::time::Duration::from_micros(2000),
                nonce: std::time::Duration::from_micros(100),
            },
            std::time::Duration::from_millis(42),
            std::time::Duration::from_millis(50),
        );
        assert_eq!(
            line,
            "command timing outcome=completed token_verify_ms=1.500 registry_ms=0.250 \
             proof_verify_ms=2.000 nonce_ms=0.100 dispatch_wait_ms=42.000 total_ms=50.000"
        );
    }

    #[test]
    fn dispatch_drain_orders_control_before_bulk() {
        // Queued bulk-first, as a backlog behind a blocked send
        // would accumulate: the drain must hand the pump
        // control first, then stream, FIFO within a class.
        let (sender, receiver) = std::sync::mpsc::channel();
        sender
            .send(ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: musecutor_protocol::stream::StreamChunk::new(
                    musecutor_protocol::stream::OutputStream::Stdout,
                    0,
                    b"x",
                ),
            })
            .unwrap();
        sender
            .send(ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            })
            .unwrap();
        sender.send(ChannelFrame::Ping { sequence: 7 }).unwrap();
        let mut queue = PriorityQueue::default();
        drain_dispatch(&mut queue, &receiver);
        assert!(matches!(queue.pop(), Some(ChannelFrame::Cancel { .. })));
        assert!(matches!(queue.pop(), Some(ChannelFrame::Ping { .. })));
        assert!(matches!(queue.pop(), Some(ChannelFrame::Stream { .. })));
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn transfer_ack_wait_times_out_without_an_event() {
        // #547: an upload acknowledgement that never
        // arrives must end the wait at the deadline instead
        // of holding the session lock forever; an event
        // inside the deadline and a closed relay both
        // answer immediately.
        let (_sender, mut events) = tokio::sync::mpsc::channel(1);
        let short = std::time::Duration::from_millis(50);
        assert!(
            super::recv_transfer_event(&mut events, short)
                .await
                .is_none()
        );
        let (sender, mut events) = tokio::sync::mpsc::channel(1);
        sender
            .send(crate::pending_transfers::TransferEvent::Ack(
                musecutor_protocol::transfer::TransferAck {
                    transfer_id: "t1".to_owned(),
                    next_offset: 0,
                },
            ))
            .await
            .unwrap();
        assert!(matches!(
            super::recv_transfer_event(&mut events, short).await,
            Some(Some(crate::pending_transfers::TransferEvent::Ack(_)))
        ));
        drop(sender);
        assert!(
            super::recv_transfer_event(&mut events, short)
                .await
                .is_some_and(|event| event.is_none())
        );
    }

    #[tokio::test]
    async fn stream_frames_relay_ack_and_final() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let state = test_state(tower_sessions::MemoryStore::default());
        let mut events = state.pending_streams.register("c1").unwrap();
        let chunk = || ChannelFrame::Stream {
            command_id: "c1".to_owned(),
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
        };
        // Queued chunk and its duplicate resend are both
        // acknowledged at the advanced offset; only one event
        // is relayed.
        for _ in 0..2 {
            let reply = handle_stream_frame(&state, &frame_source(), chunk()).await;
            let Some(ChannelFrame::StreamAck { command_id, ack }) = reply else {
                panic!("stream ack expected");
            };
            assert_eq!(command_id, "c1");
            assert_eq!(ack.next_offset, 5);
        }
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_streams::StreamEvent::Chunk(_))
        ));
        // Unknown commands are never acknowledged.
        let unknown = ChannelFrame::Stream {
            command_id: "nope".to_owned(),
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"x"),
        };
        assert!(
            handle_stream_frame(&state, &frame_source(), unknown)
                .await
                .is_none()
        );
        // The final frame relays, records audit, and is acked.
        let reply = handle_stream_frame(
            &state,
            &frame_source(),
            ChannelFrame::StreamFinal {
                command_id: "c1".to_owned(),
                stream_final: StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    signal: None,
                    stdout_bytes: 5,
                    stderr_bytes: 0,
                    stdout_sha384_hex: "ab".repeat(48),
                    stderr_sha384_hex: "cd".repeat(48),
                },
                audit: AuditReport {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                    sudo: false,
                    purpose: "Test.".to_owned(),
                    command: "true".to_owned(),
                    at: 0,
                    rejection_reason: None,
                },
            },
        )
        .await;
        assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_streams::StreamEvent::Final { complete: true, .. })
        ));
        // The coordinator audit entry carries the final frame's
        // completion metadata (#367).
        let entries = state.store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        let completion = entries[0].completion.as_ref().unwrap();
        assert_eq!(completion.exit_code, Some(0));
        assert_eq!(completion.stdout_bytes, 5);
        assert_eq!(completion.stderr_bytes, 0);
        assert_eq!(
            completion.stdout_sha384_hex.as_deref(),
            Some("ab".repeat(48).as_str())
        );
    }

    #[tokio::test]
    async fn unknown_and_cross_instance_finals_record_no_audit() {
        // #542: forged finals with unique command IDs create
        // no coordinator audit rows, and a final from another
        // instance for a live relay is dropped unacknowledged
        // with no audit row; the admitted instance's final
        // still records exactly one.
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::StreamFinal;

        let state = test_state(tower_sessions::MemoryStore::default());
        let final_frame = |command_id: &str, machine: &str| ChannelFrame::StreamFinal {
            command_id: command_id.to_owned(),
            stream_final: StreamFinal {
                exit_code: Some(0),
                signal: None,
                timed_out: false,
                cancelled: false,
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".repeat(48),
                stderr_sha384_hex: "cd".repeat(48),
            },
            audit: AuditReport {
                jti: "j".to_owned(),
                machine: machine.to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Forged.".to_owned(),
                command: "true".to_owned(),
                at: 0,
                rejection_reason: None,
            },
        };
        for index in 0..16 {
            let reply = handle_stream_frame(
                &state,
                &frame_source(),
                final_frame(&format!("forged-{index}"), "host-a"),
            )
            .await;
            // Acked so a legitimate resent final drops from
            // the executor buffer, but nothing is recorded.
            assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        }
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .recent_audit(100)
                .unwrap()
                .is_empty()
        );

        let mut events = state
            .pending_streams
            .register_for_session(
                "c1",
                crate::pending_streams::RelaySession {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
            )
            .unwrap();
        let intruder = FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        };
        assert!(
            handle_stream_frame(&state, &intruder, final_frame("c1", "host-b"))
                .await
                .is_none()
        );
        assert!(events.try_recv().is_err());
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .recent_audit(100)
                .unwrap()
                .is_empty()
        );
        let reply = handle_stream_frame(&state, &frame_source(), final_frame("c1", "host-a")).await;
        assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        assert_eq!(
            state.store.lock().unwrap().recent_audit(100).unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn transfer_frames_relay_ack_and_terminal() {
        use musecutor_protocol::transfer::{
            TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
        };

        let state = test_state(tower_sessions::MemoryStore::default());
        let mut events = state.pending_transfers.register("t1").unwrap();
        let chunk = || ChannelFrame::TransferChunk {
            chunk: TransferChunk::new("t1".to_owned(), 0, b"hello"),
        };
        // Queued chunk and its duplicate resend are both
        // acknowledged at the advanced offset; only one event
        // is relayed.
        for _ in 0..2 {
            let reply = handle_transfer_frame(&state, &frame_source(), chunk()).await;
            let Some(ChannelFrame::TransferAck { ack }) = reply else {
                panic!("transfer ack expected");
            };
            assert_eq!(ack.transfer_id, "t1");
            assert_eq!(ack.next_offset, 5);
        }
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Chunk(_))
        ));
        // Unknown transfers are never acknowledged.
        let unknown = ChannelFrame::TransferChunk {
            chunk: TransferChunk::new("nope".to_owned(), 0, b"x"),
        };
        assert!(
            handle_transfer_frame(&state, &frame_source(), unknown)
                .await
                .is_none()
        );
        // Upload acks and the completion trailer relay toward
        // the client with no reply frame.
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferAck {
                    ack: TransferAck {
                        transfer_id: "t1".to_owned(),
                        next_offset: 5,
                    },
                },
            )
            .await
            .is_none()
        );
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferComplete {
                    trailer: TransferTrailer {
                        transfer_id: "t1".to_owned(),
                        size: 5,
                        sha384: "A".repeat(64),
                    },
                },
            )
            .await
            .is_none()
        );
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Ack(_))
        ));
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Complete(_))
        ));
        // A gone relay consumer answers a download chunk with
        // a cancelled abort.
        let gone = state.pending_transfers.register("t2").unwrap();
        drop(gone);
        let reply = handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferChunk {
                chunk: TransferChunk::new("t2".to_owned(), 0, b"x"),
            },
        )
        .await;
        assert!(matches!(
            reply,
            Some(ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Cancelled,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn revoke_cancels_in_flight_command_and_download() {
        // #428: cancelling a session drops only its relays,
        // dispatches Cancel for its command and a cancelled
        // TransferAbort for its download, and ends the
        // command relay body promptly with an explicit
        // session_revoked error instead of the relay
        // deadline.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) = std::sync::mpsc::channel();
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            1,
            "0.1.0",
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let session = |jti: &str| crate::pending_streams::RelaySession {
            jti: jti.to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
        };
        let command_events = state
            .pending_streams
            .register_for_session("c1", session("jti-1"))
            .unwrap();
        let _other_command = state
            .pending_streams
            .register_for_session("c2", session("jti-2"))
            .unwrap();
        let transfer_session = |jti: &str| crate::pending_transfers::RelaySession {
            jti: jti.to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
        };
        let mut download_events = state
            .pending_transfers
            .register_at_for_session("t1", 0, transfer_session("jti-1"))
            .unwrap();
        let _other_download = state
            .pending_transfers
            .register_at_for_session("t2", 0, transfer_session("jti-2"))
            .unwrap();
        let response = command_relay_response(
            &state,
            "c1".to_owned(),
            session("jti-1"),
            command_events,
            crate::proxy::CommandTiming::default(),
            Instant::now(),
            Instant::now(),
        );
        assert_eq!(cancel_in_flight(&state, "jti-1"), (1, 1));
        // Executor frames: cancel the command, abort the
        // download, nothing for the other session.
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::Cancel { command_id }) if command_id == "c1"
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::TransferAbort {
                transfer_id,
                reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
            }) if transfer_id == "t1"
        ));
        assert!(receiver.try_recv().is_err());
        // The download relay queue closes; the other
        // session's relays stay registered.
        assert!(download_events.recv().await.is_none());
        assert!(state.pending_streams.cancel("c2"));
        assert!(state.pending_transfers.cancel("t2"));
        // The command body ends now, not at the deadline.
        let body = tokio::time::timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(response.into_body(), 4096),
        )
        .await
        .expect("relay ends promptly on revocation")
        .unwrap();
        let line: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(line["type"], "error");
        assert_eq!(line["error"], "session_revoked");
        assert_eq!(line["command_id"], "c1");
    }

    #[tokio::test]
    async fn command_disconnect_dispatches_cancel_for_silent_command() {
        // #546: no chunk ever arrives; dropping the response
        // (client disconnect) must still dispatch Cancel to
        // the executor promptly and unregister the relay.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) = std::sync::mpsc::channel();
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            musecutor_protocol::channel::PROTOCOL_VERSION,
            env!("CARGO_PKG_VERSION"),
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let events = state
            .pending_streams
            .register_for_session(
                "c1",
                crate::pending_streams::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
            )
            .unwrap();
        let response = command_relay_response(
            &state,
            "c1".to_owned(),
            crate::pending_streams::RelaySession {
                jti: "jti-1".to_owned(),
                machine: "host-a".to_owned(),
                user: "carol".to_owned(),
            },
            events,
            crate::proxy::CommandTiming::default(),
            Instant::now(),
            Instant::now(),
        );
        drop(response);
        // The relay task runs on the runtime; poll briefly
        // for the dispatched cancel instead of sleeping.
        let mut cancel = None;
        for _ in 0..200 {
            match receiver.try_recv() {
                Ok(frame) => {
                    cancel = Some(frame);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
        assert!(matches!(
            cancel,
            Some(ChannelFrame::Cancel { command_id }) if command_id == "c1"
        ));
        assert!(!state.pending_streams.cancel("c1"), "relay unregistered");
    }

    #[tokio::test]
    async fn download_expiry_aborts_and_ends_body() {
        // #428: session expiry bounds an in-flight download
        // like revocation does: a cancelled abort reaches
        // the executor, the body ends with an explicit
        // session_expired error, and the relay unregisters.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) = std::sync::mpsc::channel();
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            1,
            "0.1.0",
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let events = state
            .pending_transfers
            .register_at_for_session(
                "t1",
                0,
                crate::pending_transfers::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
            )
            .unwrap();
        let relay = TransferRelay {
            channel_registry: Arc::clone(&state.channel_registry),
            pending_transfers: Arc::clone(&state.pending_transfers),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            transfer_id: "t1".to_owned(),
        };
        let (line_tx, mut line_rx) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn(transfer_download_task(
            relay,
            events,
            line_tx,
            Duration::from_millis(20),
        ));
        let line = tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .expect("expiry ends the download promptly")
            .expect("error line");
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "error");
        assert_eq!(value["error"], "session_expired");
        assert_eq!(value["transfer_id"], "t1");
        task.await.unwrap();
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::TransferAbort {
                transfer_id,
                reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
            }) if transfer_id == "t1"
        ));
        assert!(!state.pending_transfers.cancel("t1"));
    }

    #[test]
    fn relay_lines_frame_chunks_and_final() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        use crate::pending_streams::StreamEvent;

        let audit = AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
            rejection_reason: None,
        };
        // Chunk line: protocol chunk unchanged, binary-safe
        // base64url, newline-terminated NDJSON.
        let line = super::stream_event_line(&StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stdout,
            3,
            &[0, 159, 255],
        )));
        assert!(line.ends_with(b"\n"));
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "chunk");
        assert_eq!(value["chunk"]["stream"], "stdout");
        assert_eq!(value["chunk"]["offset"], 3);
        let chunk: StreamChunk = serde_json::from_value(value["chunk"].clone()).unwrap();
        assert_eq!(chunk.data_bytes().unwrap(), vec![0, 159, 255]);
        // Final line carries totals, audit, and completeness.
        let line = super::stream_event_line(&StreamEvent::Final {
            stream_final: StreamFinal {
                exit_code: Some(3),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 5,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: Box::new(audit.clone()),
            complete: false,
        });
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "final");
        assert_eq!(value["stream_final"]["exit_code"], 3);
        assert_eq!(value["audit"]["jti"], "j");
        assert_eq!(value["complete"], false);
    }

    #[test]
    fn protocol_mismatch_refused_by_name_match_admitted() {
        assert!(protocol_refusal(PROTOCOL_VERSION).is_none());
        for actual in [0, PROTOCOL_VERSION + 1] {
            assert!(matches!(
                protocol_refusal(actual),
                Some(ChannelFrame::Refused {
                    expected_protocol_version: PROTOCOL_VERSION,
                    actual_protocol_version,
                    ..
                }) if actual_protocol_version == actual
            ));
        }
    }

    #[test]
    fn channel_handshake_gate_caps_and_releases() {
        let gate = ChannelHandshakeGate::default();
        let permits: Vec<_> = (0..MAX_CONCURRENT_CHANNEL_HANDSHAKES)
            .map(|_| gate.try_acquire().expect("under the cap"))
            .collect();
        assert!(
            gate.try_acquire().is_none(),
            "past the cap is refused, not queued"
        );
        drop(permits);
        assert!(gate.try_acquire().is_some(), "released slots admit again");
    }

    #[tokio::test]
    async fn channel_handshake_gate_queues_waiter_until_slot_frees() {
        // A legitimate reconnect arriving at a full gate waits
        // FIFO and is admitted when a held handshake ends,
        // instead of being refused for the flood's duration
        // (#553).
        let gate = Arc::new(ChannelHandshakeGate::with_limits(
            1,
            4,
            Duration::from_secs(5),
        ));
        let held = gate.try_acquire().unwrap();
        let waiter_gate = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { waiter_gate.acquire().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "waiter admitted past the cap");
        drop(held);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(permit.is_some(), "queued waiter never admitted");
    }

    #[tokio::test]
    async fn channel_handshake_gate_bounds_waiters_and_wait_time() {
        // The queue itself is bounded: past the waiter cap an
        // attempt is refused at once, and a waiter whose slot
        // never frees is refused at the queue-wait bound, so
        // neither sockets nor tasks accumulate without limit.
        let gate = Arc::new(ChannelHandshakeGate::with_limits(
            1,
            1,
            Duration::from_millis(100),
        ));
        let _held = gate.try_acquire().unwrap();
        let waiter_gate = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { waiter_gate.acquire().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            gate.acquire().await.is_none(),
            "attempt past the waiter cap queued anyway"
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(outcome.is_none(), "waiter outlived the queue-wait bound");
    }

    #[test]
    fn login_gate_caps_and_releases() {
        let gate = LoginGate::default();
        let permits: Vec<_> = (0..MAX_CONCURRENT_LOGINS)
            .map(|_| gate.try_acquire().expect("under the cap"))
            .collect();
        assert!(gate.try_acquire().is_none(), "past the cap is refused");
        drop(permits);
        assert!(gate.try_acquire().is_some(), "released slots admit again");
    }

    #[tokio::test]
    async fn channel_upgrade_refused_when_handshake_cap_full() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut state = test_state(tower_sessions::MemoryStore::default());
        // A gate with no waiter queue: exhaust it and the next
        // attempt is refused immediately instead of queueing.
        // The held permits stand in for in-flight handshakes.
        state.channel_handshakes = Arc::new(ChannelHandshakeGate::with_limits(
            MAX_CONCURRENT_CHANNEL_HANDSHAKES,
            0,
            Duration::from_millis(50),
        ));
        let _permits: Vec<_> = (0..MAX_CONCURRENT_CHANNEL_HANDSHAKES)
            .map(|_| state.channel_handshakes.try_acquire().unwrap())
            .collect();
        // A real listener, not `oneshot`: the WebSocket
        // extractor needs the hyper upgrade extension only a
        // served connection carries.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(state)).await;
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /v1/channel HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  \r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        let mut buf = [0_u8; 1024];
        while !response.windows(4).any(|w| w == b"\r\n\r\n") {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .expect("response within deadline")
                    .unwrap();
            assert!(read > 0, "connection closed without a response");
            response.extend_from_slice(&buf[..read]);
        }
        server.abort();
        let status_line = String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        assert!(
            status_line.contains("503"),
            "over-cap upgrade refused before upgrade, got: {status_line}"
        );
    }

    #[tokio::test]
    async fn create_requires_bearer_and_accepts_valid() {
        let state = AppState {
            config: Arc::new(config()),
            store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
            notifier: None,
            approval_base: "https://musecutor.example".to_owned(),
            issuer: None,
            session_store: tower_sessions::MemoryStore::default(),
            issuer_signing: None,
            iss: "musecutor".to_owned(),
            oidc: None,
            oidc_client_secret: None,
            pending_auths: Arc::new(Mutex::new(crate::oidc::PendingAuths::default())),
            oidc_metadata: Arc::new(crate::oidc::ProviderMetadataCache::default()),
            login_gate: Arc::new(LoginGate::default()),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::default()),
            pending_transfers: Arc::new(crate::pending_transfers::PendingTransfers::default()),
            upload_sessions: Arc::new(Mutex::new(std::collections::HashMap::new())),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            channel_handshakes: Arc::new(ChannelHandshakeGate::default()),
        };
        let app = router(state);
        let body = serde_json::to_string(&request(false, None)).unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // The fixture proof is dated at the test epoch, so a valid
        // create is exercised at store level; here a stale proof
        // must be rejected, not stored.
        let response = app
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ui_csrf_double_submit() {
        let session_store = tower_sessions::MemoryStore::default();
        let seed = tower_sessions::Session::new(
            None,
            std::sync::Arc::new(session_store.clone()),
            Some(tower_sessions::Expiry::OnInactivity(
                time::Duration::seconds(crate::ui::SESSION_TTL_SECS),
            )),
        );
        crate::ui::store_session(
            &seed,
            crate::ui::Principal {
                subject: "admin".to_owned(),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: now(),
                amr: std::collections::HashSet::from(["pwd".to_owned()]),
                acr: None,
            },
            now(),
        )
        .await
        .unwrap();
        seed.save().await.unwrap();
        let session_cookie = seed.id().unwrap().to_string();
        let app = router(test_state(session_store));
        let session_header = format!("musecutor_session={session_cookie}");
        // GET page sets the __Host- CSRF cookie and embeds the
        // authenticity token in the logout form.
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/audit")
                    .header("cookie", &session_header)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let csrf_cookie = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with("__Host-musecutor_csrf="))
            .expect("csrf cookie set")
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        let form_token = html
            .split("name=csrf value='")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .expect("form token embedded")
            // minijinja HTML-escapes base64 punctuation in the
            // attribute; a browser submits the unescaped value.
            .replace("&#x2f;", "/")
            .replace("&#x2F;", "/")
            .replace("&#x2b;", "+")
            .replace("&#x2B;", "+");
        let logout = |cookie: String, form: String| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::post("/ui/logout")
                        .header("cookie", cookie)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        // Bad token rejected even with both cookies.
        assert_eq!(
            logout(
                format!("{session_header}; {csrf_cookie}"),
                "csrf=wrong".to_owned()
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        // Matching double-submit token logs out.
        assert_eq!(
            logout(
                format!("{session_header}; {csrf_cookie}"),
                format!("csrf={}", urlencoding(&form_token))
            )
            .await,
            StatusCode::SEE_OTHER
        );
    }

    #[tokio::test]
    async fn every_response_carries_security_headers() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        for path in ["/healthz", "/ui/pending"] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let headers = response.headers();
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
            assert_eq!(headers[header::REFERRER_POLICY], "no-referrer", "{path}");
            assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
            assert_eq!(
                headers[header::CONTENT_SECURITY_POLICY],
                "frame-ancestors 'none'",
                "{path}"
            );
            assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{path}");
        }
    }

    #[tokio::test]
    async fn healthz_ok_only_when_store_and_config_complete() {
        // Complete (subsystems entirely absent) + live store: ok.
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        let response = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Half a channel (key without allowlist): not ready.
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.channel_private_key = Some(Arc::new([7_u8; 32]));
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Empty machine allowlist rejects everything: not ready.
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.config = Arc::new(Config {
            master_token_sha384: [0_u8; 48],
            allowed_machines: std::collections::HashSet::new(),
            allowed_users: std::collections::HashSet::from(["carol".to_owned()]),
        });
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn healthz_fails_when_store_lock_is_poisoned() {
        // A wedged store must not report ready (#554).
        let state = test_state(tower_sessions::MemoryStore::default());
        let store = state.store.clone();
        let poisoner = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the store lock");
        });
        assert!(poisoner.join().is_err());
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn small_routes_refuse_oversized_bodies() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        // Oversized create and poll bodies are refused by the
        // extractor limit before any handler runs.
        for path in ["/v1/session-requests", "/v1/session-requests/req-1/poll"] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .extension(ConnectInfo(
                            "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                        ))
                        .body(Body::from("x".repeat(SMALL_JSON_BODY_LIMIT + 1)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        // An oversized UI form post is refused the same way.
        let response = app
            .clone()
            .oneshot(
                Request::post("/ui/logout")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "csrf={}",
                        "x".repeat(UI_FORM_BODY_LIMIT)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // Oversized command, transfer-start, and chunk-batch
        // bodies are refused the same way, before any
        // verification of the (absent) signed material.
        for (path, limit) in [
            ("/v1/commands", SIGNED_ENVELOPE_BODY_LIMIT),
            ("/v1/transfers", SIGNED_ENVELOPE_BODY_LIMIT),
            ("/v1/transfers/transfer-1/chunks", TRANSFER_BATCH_BODY_LIMIT),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from("x".repeat(limit + 1)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        // A legitimate-size command body still reaches the
        // handler (malformed signed material, not a size
        // refusal).
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/commands")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // A legitimate-size create body still reaches the
        // handler (unauthorized without a bearer token, not a
        // size refusal).
        let body = serde_json::to_string(&request(false, None)).unwrap();
        assert!(body.len() < SMALL_JSON_BODY_LIMIT);
        let response = app
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unauthenticated_ui_routes_redirect_to_login() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        for path in [
            "/ui/pending",
            "/ui/sessions",
            "/ui/audit",
            "/ui/executors",
            "/ui/requests/some-request",
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                "/ui/login",
                "{path}"
            );
        }
        for (path, form) in [
            ("/ui/logout", "csrf=x"),
            ("/ui/requests/some-request/approve", "csrf=x&ttl_secs=60"),
            ("/ui/requests/some-request/deny", "csrf=x"),
            ("/ui/sessions/some-jti/revoke", "csrf_token=x"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                "/ui/login",
                "{path}"
            );
        }
    }

    fn test_state(session_store: tower_sessions::MemoryStore) -> AppState {
        AppState {
            config: Arc::new(config()),
            store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
            notifier: None,
            approval_base: "https://musecutor.example".to_owned(),
            issuer: None,
            session_store,
            issuer_signing: None,
            iss: "musecutor".to_owned(),
            oidc: None,
            oidc_client_secret: None,
            pending_auths: Arc::new(Mutex::new(crate::oidc::PendingAuths::default())),
            oidc_metadata: Arc::new(crate::oidc::ProviderMetadataCache::default()),
            login_gate: Arc::new(LoginGate::default()),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::default()),
            pending_transfers: Arc::new(crate::pending_transfers::PendingTransfers::default()),
            upload_sessions: Arc::new(Mutex::new(std::collections::HashMap::new())),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            channel_handshakes: Arc::new(ChannelHandshakeGate::default()),
        }
    }

    #[derive(Default)]
    struct RecordingNotifier {
        edits: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl crate::notify::Notifier for RecordingNotifier {
        fn send(&self, _message: &str) -> Result<(), String> {
            Ok(())
        }

        fn edit(&self, message_id: &str, message: &str) -> Result<(), String> {
            self.edits
                .lock()
                .unwrap()
                .push((message_id.to_owned(), message.to_owned()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn expiry_edits_discord_message() {
        let notifier = Arc::new(RecordingNotifier::default());
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.notifier = Some(Arc::clone(&notifier) as Arc<dyn crate::notify::Notifier>);
        // Seed a pending request dated at the test epoch, long
        // past its pending expiry by wall-clock time, with a
        // recorded Discord message.
        {
            let mut store = state.store.lock().unwrap();
            store
                .create_request(
                    &config(),
                    TOKEN,
                    &request(false, None),
                    None,
                    None,
                    crate::tests::NOW,
                )
                .unwrap();
            store.set_discord_message_id("req-1", "msg-1").unwrap();
        }
        let app = router(state);
        // Polling applies lazy expiry; the proof is stale so the
        // poll itself is rejected, but the expiry edit must fire.
        let body = serde_json::json!({ "proof": request(false, None).proof }).to_string();
        let response = app
            .oneshot(
                Request::post("/v1/session-requests/req-1/poll")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // The edit runs on a blocking task; wait for it.
        for _ in 0..100 {
            if !notifier.edits.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let edits = notifier.edits.lock().unwrap().clone();
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].0, "msg-1");
        assert!(edits[0].1.contains("expired"), "{}", edits[0].1);
        assert!(edits[0].1.contains("carol@host-b"), "{}", edits[0].1);
    }

    /// Notifier whose `send` blocks until released, standing
    /// in for a slow webhook (#552).
    struct BlockingNotifier {
        entered: std::sync::mpsc::Sender<()>,
        release: Arc<std::sync::Barrier>,
    }

    impl crate::notify::Notifier for BlockingNotifier {
        fn send(&self, _message: &str) -> Result<(), String> {
            let _ = self.entered.send(());
            self.release.wait();
            Ok(())
        }

        fn edit(&self, _message_id: &str, _message: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn slow_mint_notifier_does_not_block_revocation() {
        // #552: mint notifications run on a blocking task
        // outside the store lock, so revocation completes
        // while the webhook call is still stuck.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new(std::sync::Barrier::new(2));
        let notifier = Arc::new(BlockingNotifier {
            entered: entered_tx,
            release: Arc::clone(&release),
        });
        let (mut state, _token, jti, _receiver) = approved_transfer_state(false);
        state.notifier = Some(notifier as Arc<dyn crate::notify::Notifier>);
        let request = lock_unpoisoned(&state.store)
            .get_request("req-1", now())
            .unwrap()
            .unwrap();
        notify_mint(&state, &jti, &request);
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("notifier entered");

        let store = Arc::clone(&state.store);
        let revoke_jti = jti.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let revoked = lock_unpoisoned(&store).revoke(&revoke_jti);
            let _ = done_tx.send(revoked);
        });
        let revoked = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("revocation completes while notifier is blocked");
        assert!(revoked.unwrap());
        release.wait();
    }

    #[test]
    fn poisoned_store_and_registry_locks_recover() {
        // #552: a panic while holding the store or registry
        // lock must not wedge later requests.
        let state = test_state(tower_sessions::MemoryStore::default());
        let store = Arc::clone(&state.store);
        let _ = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the store lock");
        })
        .join();
        assert!(lock_unpoisoned(&state.store).list_pending(now()).is_ok());

        let registry = Arc::clone(&state.channel_registry);
        let _ = std::thread::spawn(move || {
            let _guard = registry.lock().unwrap();
            panic!("poison the registry lock");
        })
        .join();
        assert_eq!(
            lock_unpoisoned(&state.channel_registry).connected().len(),
            0
        );
    }

    fn transfer_issuer() -> musecutor_protocol::jws::IssuerSigningKey {
        use ed25519_dalek::SigningKey as EdSigningKey;
        use ml_dsa::{Seed, SigningKey as MlSigningKey};

        musecutor_protocol::jws::IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(&Seed::from(
                [9; 32],
            )),
        }
    }

    /// Approved session at wall-clock time (the route verifies
    /// against `now()`), with a fake executor channel capturing
    /// dispatched frames when `executor` is set.
    fn approved_transfer_state(
        executor: bool,
    ) -> (
        AppState,
        String,
        String,
        std::sync::mpsc::Receiver<ChannelFrame>,
    ) {
        use musecutor_protocol::pop::sign_pop;

        use crate::tests::{TOKEN, config, session};
        use crate::{SessionRequest, SessionRequestBody};

        let wall = now();
        let key = session();
        let verifying = key.verifying_key();
        let body = SessionRequestBody {
            request_id: "req-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            ttl_secs: None,
            purpose: "Transfer a report.".to_owned(),
            ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
            ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
                verifying.ml_dsa_65.encode().as_slice(),
            ),
        };
        let proof = sign_pop(
            &key,
            &body.request_id,
            "POST",
            "/v1/session-requests",
            &serde_json::to_vec(&body).unwrap(),
            wall,
            &[5; 16],
            &body.purpose,
        )
        .unwrap();
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(
                &config(),
                TOKEN,
                &SessionRequest { body, proof },
                None,
                None,
                wall,
            )
            .unwrap();
        let intent = crate::ui::ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: wall,
            approver_amr: vec!["pwd".to_owned()],
            approver_acr: None,
        };
        let (jti, token) = store
            .approve_and_mint(
                &config(),
                &intent,
                &transfer_issuer(),
                "musecutor",
                wall,
                None,
            )
            .unwrap();
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.store = Arc::new(Mutex::new(store));
        state.issuer = Some(Arc::new(transfer_issuer().verifying_key()));
        let (sender, receiver) = std::sync::mpsc::channel();
        if executor {
            state.channel_registry.lock().unwrap().register(
                "host-b",
                "carol",
                false,
                1,
                "0.1.0",
                wall,
                sender,
                Arc::new(tokio::sync::Notify::new()),
            );
        }
        (state, token, jti, receiver)
    }

    fn upload_body(contents: &[u8]) -> musecutor_protocol::transfer::UploadStart {
        use sha2::{Digest, Sha384};

        musecutor_protocol::transfer::UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            size: u64::try_from(contents.len()).unwrap(),
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(contents)),
            mode: None,
            overwrite: false,
        }
    }

    fn upload_start_body(token: &str, jti: &str, contents: &[u8], nonce: u8) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::TRANSFER_START_PATH;

        let verifying = crate::tests::session().verifying_key();
        let body = upload_body(contents);
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({
            "kind": "upload",
            "request": {
                "token": token,
                "proof": proof,
                "body": body,
                "session_ed25519_public_key":
                    Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
                "session_ml_dsa_65_public_key":
                    Base64UrlUnpadded::encode_string(verifying.ml_dsa_65.encode().as_slice()),
            },
        })
        .to_string()
    }

    fn download_start_body(token: &str, jti: &str, offset: u64, nonce: u8) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::{DownloadStart, TRANSFER_START_PATH};

        let verifying = crate::tests::session().verifying_key();
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            offset,
        };
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({
            "kind": "download",
            "request": {
                "token": token,
                "proof": proof,
                "body": body,
                "session_ed25519_public_key":
                    Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
                "session_ml_dsa_65_public_key":
                    Base64UrlUnpadded::encode_string(verifying.ml_dsa_65.encode().as_slice()),
            },
        })
        .to_string()
    }

    fn transfer_batch_body(
        jti: &str,
        transfer_id: &str,
        chunks: &[musecutor_protocol::transfer::TransferChunk],
        trailer: Option<&musecutor_protocol::transfer::TransferTrailer>,
        nonce: u8,
    ) -> String {
        use musecutor_protocol::pop::sign_pop;

        let batch = serde_json::json!({"chunks": chunks, "trailer": trailer});
        let batch_bytes = serde_json::to_vec(&batch).unwrap();
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            &format!("/v1/transfers/{transfer_id}/chunks"),
            &batch_bytes,
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({"proof": proof, "batch": batch}).to_string()
    }

    async fn next_dispatched_frame(
        receiver: &mut std::sync::mpsc::Receiver<ChannelFrame>,
    ) -> ChannelFrame {
        for _ in 0..500 {
            match receiver.try_recv() {
                Ok(frame) => return frame,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("executor frame channel disconnected")
                }
            }
        }
        panic!("no executor frame dispatched");
    }

    async fn response_lines(response: Response) -> Vec<serde_json::Value> {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(body.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn transfer_body_shapes_reject_unknown_fields() {
        let mut start: serde_json::Value =
            serde_json::from_str(&upload_start_body("token", "jti", b"hello", 71)).unwrap();
        assert!(serde_json::from_value::<TransferStartBody>(start.clone()).is_ok());
        start["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<TransferStartBody>(start).is_err());

        let batch = serde_json::json!({"chunks": [], "trailer": null});
        assert!(serde_json::from_value::<UploadBatch>(batch.clone()).is_ok());
        let mut extra = batch;
        extra["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<UploadBatch>(extra).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upload_start_and_windowed_batches_relay_acks_and_completion() {
        use musecutor_protocol::transfer::{TransferAck, TransferChunk, TransferTrailer};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let body = upload_body(b"hello");
        let transfer_id = body.transfer_id.clone();
        let trailer = TransferTrailer {
            transfer_id: transfer_id.clone(),
            size: 5,
            sha384: body.sha384.clone(),
        };
        let app = router(state);
        // Start is its own request; the response waits for
        // the executor's initial acknowledgement, so drive
        // it concurrently with the fake executor.
        let start_app = app.clone();
        let start_body = upload_start_body(&token, &jti, b"hello", 72);
        let start = tokio::spawn(async move {
            start_app
                .oneshot(
                    Request::post("/v1/transfers")
                        .header("content-type", "application/json")
                        .body(Body::from(start_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::UploadStart { request } = frame else {
            panic!("upload start expected, got {frame:?}");
        };
        assert_eq!(request.body, body);
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 0,
                },
            )
            .await;
        let response = start.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-ndjson"
        );
        let lines = response_lines(response).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["type"], "ack");
        assert_eq!(lines[0]["ack"]["next_offset"], 0);

        // A batch with a proof for another purpose is
        // refused and dispatches nothing.
        let bad = {
            use musecutor_protocol::pop::sign_pop;
            let batch = serde_json::json!({"chunks": [], "trailer": null});
            let proof = sign_pop(
                &crate::tests::session(),
                &jti,
                "POST",
                &format!("/v1/transfers/{transfer_id}/chunks"),
                &serde_json::to_vec(&batch).unwrap(),
                now(),
                &[41; 16],
                "Another purpose entirely.",
            )
            .unwrap();
            serde_json::json!({"proof": proof, "batch": batch}).to_string()
        };
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
                    .body(Body::from(bad))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());

        // A gap chunk batch answers with the expected offset
        // and keeps the upload held for resend.
        let gap = TransferChunk::new(transfer_id.clone(), 3, b"lo");
        let batch_app = app.clone();
        let batch_body = transfer_batch_body(&jti, &transfer_id, &[gap], None, 42);
        let batch_path = format!("/v1/transfers/{transfer_id}/chunks");
        let batch = tokio::spawn(async move {
            batch_app
                .oneshot(
                    Request::post(batch_path)
                        .body(Body::from(batch_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferChunk { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 0,
                },
            )
            .await;
        let lines = response_lines(batch.await.unwrap()).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["ack"]["next_offset"], 0);

        // The real chunk plus trailer in one batch: chunk
        // ack, completion ack, terminal complete record.
        let chunk = TransferChunk::new(transfer_id.clone(), 0, b"hello");
        let batch_app = app.clone();
        let batch_body = transfer_batch_body(&jti, &transfer_id, &[chunk], Some(&trailer), 43);
        let batch_path = format!("/v1/transfers/{transfer_id}/chunks");
        let batch = tokio::spawn(async move {
            batch_app
                .oneshot(
                    Request::post(batch_path)
                        .body(Body::from(batch_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferChunk { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 5,
                },
            )
            .await;
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferComplete { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 5,
                },
            )
            .await;
        let lines = response_lines(batch.await.unwrap()).await;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["ack"]["next_offset"], 5);
        assert_eq!(lines[1]["ack"]["next_offset"], 5);
        assert_eq!(lines[2]["type"], "complete");
        assert_eq!(lines[2]["trailer"]["size"], 5);

        // Completion removed the held upload: a further
        // batch is an unknown transfer.
        let response = app
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
                    .body(Body::from(transfer_batch_body(
                        &jti,
                        &transfer_id,
                        &[],
                        None,
                        44,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn upload_start_fresh_proof_resumes_held_upload_and_replay_refuses() {
        use musecutor_protocol::transfer::TransferAck;

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = upload_body(b"hello").transfer_id;
        let app = router(state);
        let mut last_start_body = String::new();
        for (nonce, retained) in [(73_u8, 0_u64), (74, 3)] {
            let start_app = app.clone();
            let start_body = upload_start_body(&token, &jti, b"hello", nonce);
            last_start_body.clone_from(&start_body);
            let start = tokio::spawn(async move {
                start_app
                    .oneshot(
                        Request::post("/v1/transfers")
                            .body(Body::from(start_body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            });
            assert!(matches!(
                next_dispatched_frame(&mut frames).await,
                ChannelFrame::UploadStart { .. }
            ));
            pending
                .offer_ack(
                    &transfer_frame_source(),
                    TransferAck {
                        transfer_id: transfer_id.clone(),
                        next_offset: retained,
                    },
                )
                .await;
            let lines = response_lines(start.await.unwrap()).await;
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0]["ack"]["next_offset"], retained);
        }
        // Replaying the captured start refuses on the proof
        // nonce (#550) and dispatches nothing.
        let replay = app
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(last_start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test]
    async fn download_start_streams_chunks_from_resume_offset() {
        use musecutor_protocol::transfer::{TransferChunk, TransferTrailer};
        use sha2::{Digest, Sha384};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let app = router(state);
        let start_body = download_start_body(&token, &jti, 2, 61);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Replaying the captured start body refuses on the
        // proof nonce (#549) and dispatches nothing new.
        let replay = app
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        // The dispatched start carries the proof-bound offset
        // so the executor streams only the tail.
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::DownloadStart { request } = frame else {
            panic!("download start expected, got {frame:?}");
        };
        assert_eq!(request.body.offset, 2);
        assert_eq!(request.body.transfer_id, transfer_id);
        // A resent chunk at or below the resume offset
        // dedups in the relay; only the next chunk streams.
        assert_eq!(
            pending
                .offer_chunk(
                    &transfer_frame_source(),
                    TransferChunk::new(transfer_id.clone(), 0, b"he")
                )
                .await,
            crate::pending_transfers::ChunkOutcome::Duplicate { ack: 2 }
        );
        pending
            .offer_chunk(
                &transfer_frame_source(),
                TransferChunk::new(transfer_id.clone(), 2, b"llo"),
            )
            .await;
        pending
            .offer_complete(
                &transfer_frame_source(),
                TransferTrailer {
                    transfer_id,
                    size: 5,
                    sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(b"hello")),
                },
            )
            .await;
        let lines = response_lines(response).await;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["type"], "chunk");
        let chunk: TransferChunk = serde_json::from_value(lines[0]["chunk"].clone()).unwrap();
        assert_eq!(chunk.offset, 2);
        assert_eq!(chunk.data_bytes().unwrap(), b"llo");
        assert_eq!(lines[1]["type"], "complete");
        assert_eq!(lines[1]["trailer"]["size"], 5);
    }

    #[tokio::test]
    async fn transfer_route_refusals_are_http_statuses() {
        // Malformed start body.
        let (state, _token, _jti, _frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from("not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // An upload start naming a resume offset is
        // malformed: the executor reports the upload resume
        // offset in the start acknowledgement, and unknown
        // fields do not deserialize.
        let (state, token, jti, frames) = approved_transfer_state(true);
        let mut start: serde_json::Value =
            serde_json::from_str(&upload_start_body(&token, &jti, b"hello", 75)).unwrap();
        start["resume_offset"] = serde_json::json!(3);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(frames.try_recv().is_err());
        // Executor offline fails fast and frees the relay
        // registration.
        let (state, token, jti, _frames) = approved_transfer_state(false);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 62)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "executor_offline");
        assert_eq!(value["verified"], true);
        assert!(pending.register(&transfer_id).is_ok());
        // A relay already registered for the transfer ID is a
        // conflict, and nothing dispatches.
        let (state, token, jti, frames) = approved_transfer_state(true);
        let _held = state
            .pending_transfers
            .register(&Base64UrlUnpadded::encode_string(&[7; 16]))
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 63)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(frames.try_recv().is_err());
        // A batch for an unknown transfer is a 404.
        let (state, _token, jti, _frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers/unknown-transfer-id/chunks")
                    .body(Body::from(transfer_batch_body(
                        &jti,
                        "unknown-transfer-id",
                        &[],
                        None,
                        45,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn command_dispatch_refusals_are_enumerated() {
        use musecutor_protocol::pop::sign_pop_elevated;

        // Connected instance without a root helper: an
        // elevate-flagged command is elevation_unavailable,
        // not executor_offline (#560).
        for (executor, expected) in [(true, "elevation_unavailable"), (false, "executor_offline")] {
            let (state, token, jti, frames) = approved_transfer_state(executor);
            let command = serde_json::json!({
                "argv": ["id"],
                "cwd": "/srv/work dir",
                "env": [["MODE", "x y"]],
                "timeout_secs": 120,
            });
            let proof = sign_pop_elevated(
                &crate::tests::session(),
                &jti,
                "POST",
                "/v1/commands",
                &serde_json::to_vec(&command).unwrap(),
                now(),
                &[11; 16],
                "Check root identity.",
                true,
            )
            .unwrap();
            let body =
                serde_json::json!({"token": token, "proof": proof, "command": command}).to_string();
            let response = router(state)
                .oneshot(
                    Request::post("/v1/commands")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"], expected);
            assert!(
                value["message"].as_str().unwrap().starts_with(expected),
                "{value}"
            );
            assert!(frames.try_recv().is_err(), "nothing dispatched");
        }
    }

    #[tokio::test]
    async fn download_disconnect_cancels_on_executor() {
        use musecutor_protocol::transfer::TransferAbortReason;

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 64)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::DownloadStart { .. }
        ));
        drop(response);
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Cancelled,
                ..
            }
        ));
    }

    fn urlencoding(value: &str) -> String {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (byte as char).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect()
    }
}
