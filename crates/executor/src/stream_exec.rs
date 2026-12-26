//! Tokio streaming command execution (#223 + #68 first slice).
//!
//! Library-level core only: the dial-out loop, coordinator relay,
//! and client consumption are later slices. A command runs as a
//! process-group leader under `tokio::process`; stdout/stderr are
//! read as produced and emitted as offset-tagged
//! [`StreamChunk`]s into a caller-provided bounded queue.
//!
//! Backpressure never drops: while a chunk waits for queue space
//! neither pipe is read, so the command blocks on write like a
//! local pipe. The timeout and cancellation still apply while
//! blocked. Cancellation (the `cancel` watch turning true, its
//! sender dropping, or the chunk receiver dropping, which is how
//! a client disconnect reaches this core) kills the whole
//! process group. Channel-drop resume is a transport concern:
//! chunks already queued stay queued for the caller, and the
//! per-stream offsets plus [`StreamAck`] are the resume keys.
//!
//! [`StreamAck`]: musecutor_protocol::stream::StreamAck

use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;
use std::time::Duration;

use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};
use sha2::{Digest, Sha384};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::{CommandSpec, ExecutorError, MAX_TIMEOUT_SECS};

/// Recommended bounded-queue capacity, in chunks, for one
/// command's stream. At [`CHUNK_RAW_BYTES`] per chunk this bounds
/// executor-side buffering near 144 KiB per command before
/// backpressure stops pipe reads.
pub const STREAM_CHUNK_QUEUE_CAPACITY: usize = 8;

/// After the child exits, how long to keep draining pipes a
/// grandchild may still hold open before abandoning them, so a
/// daemonizing grandchild cannot hang the command past its own
/// lifetime. Bytes still unread after the grace are not counted;
/// a chunk read but not yet queued when the grace expires is
/// abandoned and shows as a gap against the final totals.
const EXIT_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Per-stream running total and hash for the final frame/audit.
#[derive(Clone)]
pub(crate) struct StreamStats {
    pub(crate) bytes: u64,
    hasher: Sha384,
}

impl StreamStats {
    pub(crate) fn new() -> Self {
        Self {
            bytes: 0,
            hasher: Sha384::new(),
        }
    }

    pub(crate) fn record(&mut self, data: &[u8]) {
        self.bytes += u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.hasher.update(data);
    }

    fn sha384_hex(&self) -> String {
        use std::fmt::Write as _;
        let mut hex = String::new();
        for byte in self.hasher.clone().finalize() {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

/// Kills the command's process group if the execution future is
/// dropped (task abort) before the child is reaped, so dropping
/// the future cannot orphan the group.
struct ProcessGroupGuard {
    pid: Option<i32>,
}

impl ProcessGroupGuard {
    fn kill_group(&self) {
        if let Some(pid) = self.pid {
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

pub(crate) fn final_frame(
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    stdout: &StreamStats,
    stderr: &StreamStats,
) -> StreamFinal {
    StreamFinal {
        exit_code,
        timed_out,
        cancelled,
        signal,
        stdout_bytes: stdout.bytes,
        stderr_bytes: stderr.bytes,
        stdout_sha384_hex: stdout.sha384_hex(),
        stderr_sha384_hex: stderr.sha384_hex(),
    }
}

/// Execute a verified command, streaming offset-tagged output
/// chunks into the bounded `chunks` queue as they are produced,
/// and return the final frame. Same argv, environment, working
/// directory, null stdin, process-group, and timeout rules as
/// [`crate::execute`]; identity was validated by
/// [`crate::validate_execution_identity`] and this core never
/// switches uid/gid.
///
/// The caller owns the queue bound: a full queue stops pipe
/// reads (backpressure, never dropping). Setting `cancel` true,
/// dropping its sender, or dropping the chunk receiver cancels:
/// the process group is killed and the final frame reports
/// `cancelled`. Timeout likewise kills the group and reports
/// `timed_out`, including while blocked on a full queue; a chunk
/// read but not yet queued at that point is abandoned and shows
/// as a gap against the final totals, which count every byte
/// read. Dropping this future before it returns also kills the
/// process group.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] for an empty argv or a
/// timeout above the cap, and [`ExecutorError::Unauthorized`]
/// when spawning fails. Nothing is queued on error.
#[allow(clippy::too_many_lines)]
pub async fn execute_streaming(
    spec: &CommandSpec,
    chunks: mpsc::Sender<StreamChunk>,
    mut cancel: watch::Receiver<bool>,
) -> Result<StreamFinal, ExecutorError> {
    let (program, args) = spec.argv.split_first().ok_or(ExecutorError::Policy)?;
    if spec.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(ExecutorError::Policy);
    }
    let stdout_stats = StreamStats::new();
    let stderr_stats = StreamStats::new();
    if *cancel.borrow() {
        return Ok(final_frame(
            None,
            None,
            false,
            true,
            &stdout_stats,
            &stderr_stats,
        ));
    }
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(|_| ExecutorError::Unauthorized)?;
    let mut guard = ProcessGroupGuard {
        pid: child.id().and_then(|id| i32::try_from(id).ok()),
    };
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if stdout_pipe.is_none() || stderr_pipe.is_none() {
        guard.kill_group();
        let _ = child.wait().await;
        guard.disarm();
        return Err(ExecutorError::Unauthorized);
    }

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut stdout_stats = stdout_stats;
    let mut stderr_stats = stderr_stats;
    let mut pending: Option<StreamChunk> = None;
    let mut status: Option<std::process::ExitStatus> = None;
    let mut grace_deadline: Option<Instant> = None;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut stdout_buffer = vec![0_u8; CHUNK_RAW_BYTES];
    let mut stderr_buffer = vec![0_u8; CHUNK_RAW_BYTES];

    loop {
        if status.is_some() && stdout_pipe.is_none() && stderr_pipe.is_none() && pending.is_none() {
            break;
        }
        if *cancel.borrow() || chunks.is_closed() {
            cancelled = true;
            break;
        }
        tokio::select! {
            biased;
            // Cancellation and timeout outrank delivery, and apply
            // while blocked on a full queue.
            changed = cancel.changed() => {
                // A dropped cancel sender is a disconnect too.
                if changed.is_err() || *cancel.borrow() {
                    cancelled = true;
                    break;
                }
            }
            () = chunks.closed() => {
                cancelled = true;
                break;
            }
            () = tokio::time::sleep_until(deadline) => {
                timed_out = true;
                break;
            }
            () = tokio::time::sleep_until(grace_deadline.unwrap_or(deadline)),
                if grace_deadline.is_some() =>
            {
                // Child exited but a grandchild holds a pipe (or a
                // chunk is stuck behind a full queue): abandon the
                // drain rather than hang past the command.
                break;
            }
            // Reserve before moving the chunk: dropping a reserve
            // future loses nothing, unlike dropping a send future
            // that owns the chunk.
            permit = chunks.reserve(), if pending.is_some() => {
                if let Ok(permit) = permit {
                    if let Some(chunk) = pending.take() {
                        permit.send(chunk);
                    }
                } else {
                    cancelled = true;
                    break;
                }
            }
            // While a chunk waits for queue space neither pipe is
            // read: backpressure, never dropping.
            read = async {
                match stdout_pipe.as_mut() {
                    Some(pipe) => pipe.read(&mut stdout_buffer).await,
                    None => std::future::pending().await,
                }
            }, if pending.is_none() && stdout_pipe.is_some() => {
                match read {
                    Ok(0) | Err(_) => stdout_pipe = None,
                    Ok(read) => {
                        let offset = stdout_stats.bytes;
                        stdout_stats.record(&stdout_buffer[..read]);
                        pending = Some(StreamChunk::new(
                            OutputStream::Stdout,
                            offset,
                            &stdout_buffer[..read],
                        ));
                    }
                }
            }
            read = async {
                match stderr_pipe.as_mut() {
                    Some(pipe) => pipe.read(&mut stderr_buffer).await,
                    None => std::future::pending().await,
                }
            }, if pending.is_none() && stderr_pipe.is_some() => {
                match read {
                    Ok(0) | Err(_) => stderr_pipe = None,
                    Ok(read) => {
                        let offset = stderr_stats.bytes;
                        stderr_stats.record(&stderr_buffer[..read]);
                        pending = Some(StreamChunk::new(
                            OutputStream::Stderr,
                            offset,
                            &stderr_buffer[..read],
                        ));
                    }
                }
            }
            waited = child.wait(), if status.is_none() => {
                if let Ok(found) = waited {
                    status = Some(found);
                    if stdout_pipe.is_some() || stderr_pipe.is_some() {
                        grace_deadline = Some(Instant::now() + EXIT_DRAIN_GRACE);
                    }
                } else {
                    guard.kill_group();
                    guard.disarm();
                    return Err(ExecutorError::Unauthorized);
                }
            }
        }
    }

    if timed_out || cancelled {
        guard.kill_group();
    }
    // Reap the child on every path that has not observed its
    // exit; on the grace path it has already exited.
    let status = match status {
        Some(found) => Some(found),
        None => child.wait().await.ok(),
    };
    guard.disarm();
    Ok(final_frame(
        status.and_then(|found| found.code()),
        status.and_then(|found| found.signal()),
        timed_out,
        cancelled,
        &stdout_stats,
        &stderr_stats,
    ))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha384};

    use super::*;
    use crate::DEFAULT_TIMEOUT_SECS;

    fn spec(argv: &[&str]) -> CommandSpec {
        CommandSpec {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    fn sha384_hex(data: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut hex = String::new();
        for byte in Sha384::digest(data) {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Drain chunks while the command runs; return reassembled
    /// per-stream bytes and the final frame, asserting offsets
    /// are contiguous per stream.
    async fn run_collect(spec: &CommandSpec, capacity: usize) -> (Vec<u8>, Vec<u8>, StreamFinal) {
        let (sender, mut receiver) = mpsc::channel(capacity);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let run = tokio::spawn({
            let spec = spec.clone();
            async move { execute_streaming(&spec, sender, cancel_rx).await }
        });
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            let data = chunk.data_bytes().unwrap();
            let target = match chunk.stream {
                OutputStream::Stdout => &mut stdout,
                OutputStream::Stderr => &mut stderr,
            };
            assert_eq!(
                chunk.offset,
                u64::try_from(target.len()).unwrap(),
                "offset gap or duplicate on {:?}",
                chunk.stream
            );
            target.extend_from_slice(&data);
        }
        let final_frame = run.await.unwrap().unwrap();
        (stdout, stderr, final_frame)
    }

    #[tokio::test]
    async fn streams_offset_chunks_and_final_totals() {
        let (stdout, stderr, final_frame) = run_collect(
            &spec(&["sh", "-c", "printf hello; printf oops >&2; exit 3"]),
            STREAM_CHUNK_QUEUE_CAPACITY,
        )
        .await;
        assert_eq!(stdout, b"hello");
        assert_eq!(stderr, b"oops");
        assert_eq!(final_frame.exit_code, Some(3));
        assert!(!final_frame.timed_out);
        assert!(!final_frame.cancelled);
        assert_eq!(final_frame.stdout_bytes, 5);
        assert_eq!(final_frame.stderr_bytes, 4);
        assert_eq!(final_frame.stdout_sha384_hex, sha384_hex(b"hello"));
        assert_eq!(final_frame.stderr_sha384_hex, sha384_hex(b"oops"));
    }

    #[tokio::test]
    async fn signal_death_reports_signal_number() {
        // A command that kills itself reports the signal, so
        // the client can tell signal death from refusal (#557).
        let (_, _, final_frame) = run_collect(
            &spec(&["sh", "-c", "kill -9 $$"]),
            STREAM_CHUNK_QUEUE_CAPACITY,
        )
        .await;
        assert_eq!(final_frame.exit_code, None);
        assert_eq!(final_frame.signal, Some(9));
        assert!(!final_frame.timed_out);
        assert!(!final_frame.cancelled);
    }

    #[tokio::test]
    async fn binary_output_is_byte_exact() {
        let (stdout, _, final_frame) =
            run_collect(&spec(&["sh", "-c", r"printf '\000\377\376\n'"]), 2).await;
        assert_eq!(stdout, [0_u8, 0xff, 0xfe, b'\n']);
        assert_eq!(final_frame.stdout_bytes, 4);
    }

    #[tokio::test]
    async fn large_output_backpressures_without_dropping() {
        // 256 KiB per stream through a 2-chunk queue: far beyond
        // the pipe buffer, so completion proves backpressure
        // blocks instead of dropping or deadlocking.
        let (stdout, stderr, final_frame) = run_collect(
            &spec(&[
                "sh",
                "-c",
                "head -c 262144 /dev/zero | tr '\\0' a; \
                 head -c 262144 /dev/zero | tr '\\0' b >&2",
            ]),
            2,
        )
        .await;
        assert_eq!(stdout, vec![b'a'; 262_144]);
        assert_eq!(stderr, vec![b'b'; 262_144]);
        assert_eq!(final_frame.exit_code, Some(0));
        assert_eq!(final_frame.stdout_bytes, 262_144);
        assert_eq!(final_frame.stderr_bytes, 262_144);
    }

    #[tokio::test]
    async fn full_queue_blocks_command_until_drained() {
        let (sender, mut receiver) = mpsc::channel(1);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let run = tokio::spawn(async move {
            execute_streaming(
                &spec(&["sh", "-c", "head -c 262144 /dev/zero | tr '\\0' a"]),
                sender,
                cancel_rx,
            )
            .await
        });
        // Nobody drains: the command must still be blocked, not
        // finished with output dropped.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!run.is_finished(), "command finished despite full queue");
        let mut total = 0_u64;
        while let Some(chunk) = receiver.recv().await {
            assert_eq!(chunk.offset, total);
            total += u64::try_from(chunk.data_bytes().unwrap().len()).unwrap();
        }
        let final_frame = run.await.unwrap().unwrap();
        assert_eq!(total, 262_144);
        assert_eq!(final_frame.stdout_bytes, 262_144);
        assert_eq!(final_frame.exit_code, Some(0));
    }

    #[tokio::test]
    async fn timeout_kills_process_group() {
        let pid_file = std::env::temp_dir().join(format!(
            "musecutor-stream-grandchild-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        let mut slow = spec(&[
            "sh",
            "-c",
            "printf started; sleep 30 & echo $! > \"$1\"; wait",
            "sh",
            pid_file.to_str().unwrap(),
        ]);
        slow.timeout_secs = 1;
        let started = Instant::now();
        let (stdout, _, final_frame) = run_collect(&slow, 2).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(stdout, b"started");
        assert!(final_frame.timed_out);
        assert!(!final_frame.cancelled);
        assert_eq!(final_frame.stdout_bytes, 7);
        let grandchild: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&pid_file);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match nix::sys::signal::kill(nix::unistd::Pid::from_raw(grandchild), None) {
                Err(nix::errno::Errno::ESRCH) => break,
                _ if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => panic!("grandchild {grandchild} survived timeout kill: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn cancel_and_receiver_drop_kill_command() {
        // Explicit cancel.
        let (sender, mut receiver) = mpsc::channel(2);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let run = tokio::spawn(async move {
            execute_streaming(&spec(&["sleep", "30"]), sender, cancel_rx).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel_tx.send(true).unwrap();
        let final_frame = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(final_frame.cancelled);
        assert!(!final_frame.timed_out);
        assert!(receiver.recv().await.is_none());

        // Receiver drop is the client-disconnect path.
        let (sender, receiver) = mpsc::channel(2);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let run = tokio::spawn(async move {
            execute_streaming(&spec(&["sleep", "30"]), sender, cancel_rx).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(receiver);
        let final_frame = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(final_frame.cancelled);
    }

    #[tokio::test]
    async fn timeout_applies_while_blocked_on_full_queue() {
        let (sender, _receiver) = mpsc::channel(1);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut flooding = spec(&["sh", "-c", "while :; do printf 'aaaaaaaaaaaaaaaa'; done"]);
        flooding.timeout_secs = 1;
        let final_frame = tokio::time::timeout(
            Duration::from_secs(10),
            execute_streaming(&flooding, sender, cancel_rx),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(final_frame.timed_out);
        assert!(final_frame.stdout_bytes > 0);
    }

    #[tokio::test]
    async fn empty_argv_and_long_timeout_refused() {
        let (sender, _receiver) = mpsc::channel(1);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        assert_eq!(
            execute_streaming(&spec(&[]), sender, cancel_rx.clone())
                .await
                .unwrap_err(),
            ExecutorError::Policy
        );
        let (sender, _receiver) = mpsc::channel(1);
        let mut long = spec(&["true"]);
        long.timeout_secs = MAX_TIMEOUT_SECS + 1;
        assert_eq!(
            execute_streaming(&long, sender, cancel_rx)
                .await
                .unwrap_err(),
            ExecutorError::Policy
        );
    }
}
