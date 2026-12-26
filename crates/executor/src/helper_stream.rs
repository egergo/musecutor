//! Synchronous streaming execution for the root helper (#68).
//!
//! The helper stays runtime-free (#223), so this is the
//! `poll(2)` counterpart of the executor's tokio streaming
//! core: one thread polls the child's stdout/stderr pipes and
//! the executor connection together, writes each output chunk
//! to the connection as an offset-tagged `stream_chunk` reply
//! frame as it is produced, and returns the final frame for
//! the caller to send after the audit completion record.
//!
//! Backpressure never drops: at most one chunk frame is
//! buffered awaiting socket space, and while it waits neither
//! pipe is read, so the command blocks on write like a local
//! pipe. The command timeout and connection close are polled
//! in the same loop, so both apply while blocked on a full
//! socket buffer or a silent command. Closing the connection
//! (or sending anything further on it: the protocol is one
//! request per connection) cancels the command and kills its
//! process group. A pending frame that makes no write
//! progress for the caller's stall timeout abandons the
//! connection the same way, bounding how long a dead but
//! open consumer can hold the sequential helper; the chunk
//! then shows as a gap against the final totals, and no
//! final reply is sent on a connection reported gone.
//! SIGTERM/SIGINT to the helper cancel the same way (#546):
//! the process group is killed and the caller writes the
//! completion audit before the helper exits.

use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::time::{Duration, Instant};

use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use musecutor_protocol::helper::HelperReply;
use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use crate::stream_exec::{StreamStats, final_frame};
use crate::{
    AUDIT_OUTPUT_CAP_BYTES, CommandSpec, ExecutorError, kill_process_group, spawn_command,
};

/// After the child exits, how long to keep draining pipes a
/// grandchild may still hold open before abandoning them,
/// mirroring the tokio streaming core. Bytes still unread
/// after the grace are not counted.
const EXIT_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Outcome of one synchronous streamed execution.
pub struct StreamedExecution {
    /// How the command ended and how much it produced.
    pub stream_final: StreamFinal,
    /// Whether the executor connection closed, broke, or
    /// stalled past the stall timeout, so the caller must not
    /// try to send the final reply on it.
    pub peer_gone: bool,
    /// Recorded stdout prefix for the audit completion
    /// record, capped at [`AUDIT_OUTPUT_CAP_BYTES`].
    pub(crate) recorded_stdout: Vec<u8>,
    /// Recorded stderr prefix for the audit completion
    /// record, capped at [`AUDIT_OUTPUT_CAP_BYTES`].
    pub(crate) recorded_stderr: Vec<u8>,
}

impl std::fmt::Debug for StreamedExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Recorded output content stays out of debug output.
        f.debug_struct("StreamedExecution")
            .field("stream_final", &self.stream_final)
            .field("peer_gone", &self.peer_gone)
            .field("recorded_stdout_len", &self.recorded_stdout.len())
            .field("recorded_stderr_len", &self.recorded_stderr.len())
            .finish()
    }
}

/// One encoded chunk frame awaiting socket space.
struct PendingFrame {
    bytes: Vec<u8>,
    written: usize,
    last_progress: Instant,
}

fn set_nonblocking(fd: i32) -> Result<(), ExecutorError> {
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|_| ExecutorError::Unauthorized)?;
    let flags = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
    fcntl(fd, FcntlArg::F_SETFL(flags)).map_err(|_| ExecutorError::Unauthorized)?;
    Ok(())
}

/// Read once from a ready nonblocking pipe. Returns the
/// bytes read, or `None` when nothing was read; EOF and read
/// errors close the pipe.
fn read_pipe<R: Read>(pipe: &mut Option<R>, events: Option<PollFlags>) -> Option<Vec<u8>> {
    let events = events?;
    if events.is_empty() {
        return None;
    }
    let reader = pipe.as_mut()?;
    let mut buffer = vec![0_u8; CHUNK_RAW_BYTES];
    match reader.read(&mut buffer) {
        Ok(0) => {
            *pipe = None;
            None
        }
        Ok(read) => {
            buffer.truncate(read);
            Some(buffer)
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted =>
        {
            None
        }
        Err(_) => {
            *pipe = None;
            None
        }
    }
}

/// Execute a verified command, streaming offset-tagged chunk
/// reply frames to `peer` as output is produced, and return
/// the final frame plus the recorded audit prefixes. Same
/// argv, environment, working directory, null stdin,
/// process-group, and timeout rules as [`crate::execute`];
/// identity was validated by
/// [`crate::validate_execution_identity`] and this core never
/// switches uid/gid. `peer` is switched to nonblocking.
///
/// The caller sends the `stream_final` reply itself (after
/// appending the audit completion record) unless
/// [`StreamedExecution::peer_gone`] is set. Cancellation by
/// connection close and timeout both kill the whole process
/// group and are reported in the final frame; a chunk frame
/// still pending at that point is abandoned and shows as a
/// gap against the final totals, which count every byte read.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] for an empty argv or a
/// timeout above the cap, and [`ExecutorError::Unauthorized`]
/// when spawning or polling fails. Nothing is written on
/// error before spawn.
#[allow(clippy::too_many_lines)]
pub fn execute_streaming_sync(
    spec: &CommandSpec,
    peer: &UnixStream,
    stall_timeout: Duration,
) -> Result<StreamedExecution, ExecutorError> {
    // A mutable copy of the reference: `Write` for
    // `&UnixStream` takes `&mut self`.
    let mut peer = peer;
    let mut child = spawn_command(spec)?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let setup = (|| {
        for fd in [
            stdout_pipe.as_ref().map(AsRawFd::as_raw_fd),
            stderr_pipe.as_ref().map(AsRawFd::as_raw_fd),
        ]
        .into_iter()
        .flatten()
        {
            set_nonblocking(fd)?;
        }
        peer.set_nonblocking(true)
            .map_err(|_| ExecutorError::Unauthorized)
    })();
    if setup.is_err() || stdout_pipe.is_none() || stderr_pipe.is_none() {
        kill_process_group(&mut child);
        let _ = child.wait();
        return Err(ExecutorError::Unauthorized);
    }

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut stdout_stats = StreamStats::new();
    let mut stderr_stats = StreamStats::new();
    let mut recorded_stdout: Vec<u8> = Vec::new();
    let mut recorded_stderr: Vec<u8> = Vec::new();
    let mut pending: Option<PendingFrame> = None;
    let mut status: Option<std::process::ExitStatus> = None;
    let mut grace_deadline: Option<Instant> = None;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut peer_gone = false;

    loop {
        // Supervisor shutdown (#546): kill the process group
        // like a connection-close cancel, so the caller still
        // writes the completion audit before the helper exits
        // instead of orphaning a root command.
        if crate::shutdown::shutdown_requested() {
            peer_gone = true;
            if status.is_none() {
                cancelled = true;
                kill_process_group(&mut child);
                status = child.wait().ok();
            }
            break;
        }
        if status.is_some() && stdout_pipe.is_none() && stderr_pipe.is_none() && pending.is_none() {
            break;
        }
        // A frame that cannot move is a dead consumer: abandon
        // the connection instead of holding the helper.
        if let Some(frame) = &pending
            && frame.last_progress.elapsed() > stall_timeout
        {
            peer_gone = true;
            if status.is_none() {
                cancelled = true;
                kill_process_group(&mut child);
                status = child.wait().ok();
            }
            break;
        }
        if status.is_none() {
            if let Ok(found) = child.try_wait() {
                status = found;
                if status.is_some() && (stdout_pipe.is_some() || stderr_pipe.is_some()) {
                    grace_deadline = Some(Instant::now() + EXIT_DRAIN_GRACE);
                }
            } else {
                kill_process_group(&mut child);
                let _ = child.wait();
                return Err(ExecutorError::Unauthorized);
            }
        }
        if status.is_none() && Instant::now() >= deadline {
            timed_out = true;
            kill_process_group(&mut child);
            status = child.wait().ok();
            // Pipes may still hold buffered output; the grace
            // drain below reads what is already there, but a
            // pending frame first has to move, bounded by the
            // stall timeout.
            if stdout_pipe.is_some() || stderr_pipe.is_some() {
                grace_deadline = Some(Instant::now() + EXIT_DRAIN_GRACE);
            }
        }
        if let Some(grace) = grace_deadline
            && Instant::now() >= grace
        {
            // Child ended but a grandchild holds a pipe: abandon
            // the drain rather than hang past the command. A
            // pending frame still flushes, stall-bounded.
            stdout_pipe = None;
            stderr_pipe = None;
            grace_deadline = None;
            if pending.is_none() {
                break;
            }
        }

        let mut peer_flags = PollFlags::POLLIN;
        if pending.is_some() {
            peer_flags |= PollFlags::POLLOUT;
        }
        let mut poll_fds = vec![PollFd::new(peer.as_fd(), peer_flags)];
        // While a frame waits for socket space neither pipe is
        // read: backpressure, never dropping.
        let read_pipes = pending.is_none();
        if read_pipes && let Some(pipe) = &stdout_pipe {
            poll_fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        if read_pipes && let Some(pipe) = &stderr_pipe {
            poll_fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        // Wake periodically to check exit, deadline, grace,
        // and stall even when everything is silent.
        let ready = match poll(&mut poll_fds, PollTimeout::from(10_u16)) {
            Ok(ready) => ready,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => {
                if status.is_none() {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                }
                return Err(ExecutorError::Unauthorized);
            }
        };
        let revents: Vec<PollFlags> = poll_fds
            .iter()
            .map(|fd| fd.revents().unwrap_or_else(PollFlags::empty))
            .collect();
        drop(poll_fds);
        if ready == 0 {
            continue;
        }

        let peer_events = revents[0];
        if peer_events.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) {
            // The executor sends nothing after its request, so
            // a readable connection is a close (the cancellation
            // signal) or a protocol violation; both cancel a
            // running command.
            peer_gone = true;
            if status.is_none() {
                cancelled = true;
                kill_process_group(&mut child);
                status = child.wait().ok();
            }
            break;
        }
        if peer_events.contains(PollFlags::POLLOUT)
            && let Some(frame) = &mut pending
        {
            match peer.write(&frame.bytes[frame.written..]) {
                Ok(0) => {
                    peer_gone = true;
                    if status.is_none() {
                        cancelled = true;
                        kill_process_group(&mut child);
                        status = child.wait().ok();
                    }
                    break;
                }
                Ok(written) => {
                    frame.written += written;
                    frame.last_progress = Instant::now();
                    if frame.written == frame.bytes.len() {
                        pending = None;
                    }
                    continue;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    peer_gone = true;
                    if status.is_none() {
                        cancelled = true;
                        kill_process_group(&mut child);
                        status = child.wait().ok();
                    }
                    break;
                }
            }
        }

        // One pipe read per round, stdout first; the other
        // stream is read once this frame has moved, so arrival
        // order stays approximate like the tokio core.
        let mut pipe_events = revents[1..].iter().copied();
        let stdout_events = if read_pipes && stdout_pipe.is_some() {
            pipe_events.next()
        } else {
            None
        };
        let stderr_events = if read_pipes && stderr_pipe.is_some() {
            pipe_events.next()
        } else {
            None
        };
        let mut read_chunk = None;
        if let Some(data) = read_pipe(&mut stdout_pipe, stdout_events) {
            read_chunk = Some((OutputStream::Stdout, data));
        } else if let Some(data) = read_pipe(&mut stderr_pipe, stderr_events) {
            read_chunk = Some((OutputStream::Stderr, data));
        }
        if let Some((stream, data)) = read_chunk {
            let (totals, recorded) = match stream {
                OutputStream::Stdout => (&mut stdout_stats, &mut recorded_stdout),
                OutputStream::Stderr => (&mut stderr_stats, &mut recorded_stderr),
            };
            let offset = totals.bytes;
            totals.record(&data);
            if recorded.len() < AUDIT_OUTPUT_CAP_BYTES {
                let take = data.len().min(AUDIT_OUTPUT_CAP_BYTES - recorded.len());
                recorded.extend_from_slice(&data[..take]);
            }
            let reply = HelperReply::StreamChunk {
                chunk: StreamChunk::new(stream, offset, &data),
            };
            let Ok(mut bytes) = serde_json::to_vec(&reply) else {
                if status.is_none() {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                }
                return Err(ExecutorError::Unauthorized);
            };
            bytes.push(b'\n');
            pending = Some(PendingFrame {
                bytes,
                written: 0,
                last_progress: Instant::now(),
            });
        }
    }

    // Reap on every path that has not observed the exit.
    let status = match status {
        Some(found) => Some(found),
        None => child.wait().ok(),
    };
    Ok(StreamedExecution {
        stream_final: final_frame(
            status.and_then(|found| found.code()),
            status.and_then(|found| found.signal()),
            timed_out,
            cancelled,
            &stdout_stats,
            &stderr_stats,
        ),
        peer_gone,
        recorded_stdout,
        recorded_stderr,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use musecutor_protocol::helper::HelperReply;
    use musecutor_protocol::stream::OutputStream;

    use super::execute_streaming_sync;
    use crate::{CommandSpec, DEFAULT_TIMEOUT_SECS};

    fn spec(argv: &[&str]) -> CommandSpec {
        CommandSpec {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Run streaming into one end of a socket pair while a
    /// reader thread collects chunk frames from the other;
    /// return reassembled per-stream bytes and the outcome,
    /// asserting contiguous per-stream offsets.
    fn run_collect(spec: &CommandSpec) -> (Vec<u8>, Vec<u8>, super::StreamedExecution) {
        let (helper_end, executor_end) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            for line in BufReader::new(executor_end).lines() {
                let line = line.unwrap();
                let HelperReply::StreamChunk { chunk } = serde_json::from_str(&line).unwrap()
                else {
                    panic!("expected stream_chunk reply, got {line}");
                };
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
                target.extend_from_slice(&chunk.data_bytes().unwrap());
            }
            (stdout, stderr)
        });
        let outcome = execute_streaming_sync(spec, &helper_end, Duration::from_secs(10)).unwrap();
        drop(helper_end);
        let (stdout, stderr) = reader.join().unwrap();
        (stdout, stderr, outcome)
    }

    #[test]
    fn streams_offset_chunks_and_final_totals() {
        let (stdout, stderr, outcome) = run_collect(&spec(&[
            "sh",
            "-c",
            "printf hello; printf oops >&2; exit 3",
        ]));
        assert_eq!(stdout, b"hello");
        assert_eq!(stderr, b"oops");
        assert!(!outcome.peer_gone);
        assert_eq!(outcome.stream_final.exit_code, Some(3));
        assert!(!outcome.stream_final.timed_out);
        assert!(!outcome.stream_final.cancelled);
        assert_eq!(outcome.stream_final.stdout_bytes, 5);
        assert_eq!(outcome.stream_final.stderr_bytes, 4);
        assert_eq!(outcome.recorded_stdout, b"hello");
        assert_eq!(outcome.recorded_stderr, b"oops");
    }

    #[test]
    fn large_output_streams_without_dropping() {
        // 256 KiB per stream, far beyond pipe and socket
        // buffers: completion proves backpressure blocks
        // instead of dropping or deadlocking.
        let (stdout, stderr, outcome) = run_collect(&spec(&[
            "sh",
            "-c",
            "head -c 262144 /dev/zero | tr '\\0' a; \
             head -c 262144 /dev/zero | tr '\\0' b >&2",
        ]));
        assert_eq!(stdout, vec![b'a'; 262_144]);
        assert_eq!(stderr, vec![b'b'; 262_144]);
        assert_eq!(outcome.stream_final.exit_code, Some(0));
        assert_eq!(outcome.stream_final.stdout_bytes, 262_144);
        assert_eq!(outcome.stream_final.stderr_bytes, 262_144);
        // Recorded audit prefix is capped, totals are not.
        assert_eq!(outcome.recorded_stdout.len(), crate::AUDIT_OUTPUT_CAP_BYTES);
    }

    #[test]
    fn connection_close_cancels_and_kills_process_group() {
        let pid_file = std::env::temp_dir().join(format!(
            "musecutor-helper-stream-grandchild-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        let (helper_end, executor_end) = UnixStream::pair().unwrap();
        let slow = spec(&[
            "sh",
            "-c",
            "sleep 30 & echo $! > \"$1\"; wait",
            "sh",
            pid_file.to_str().unwrap(),
        ]);
        let run = std::thread::spawn(move || {
            execute_streaming_sync(&slow, &helper_end, Duration::from_secs(10))
        });
        // Wait until the grandchild exists, then close: the
        // cancellation signal.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pid_file.exists() {
            assert!(Instant::now() < deadline, "grandchild never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let started = Instant::now();
        drop(executor_end);
        let outcome = run.join().unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(outcome.peer_gone);
        assert!(outcome.stream_final.cancelled);
        assert!(!outcome.stream_final.timed_out);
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
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => panic!("grandchild {grandchild} survived cancel kill: {other:?}"),
            }
        }
    }

    #[test]
    fn timeout_kills_silent_command() {
        let mut slow = spec(&["sleep", "30"]);
        slow.timeout_secs = 1;
        let started = Instant::now();
        let (stdout, _, outcome) = run_collect(&slow);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(stdout, Vec::<u8>::new());
        assert!(outcome.stream_final.timed_out);
        assert!(!outcome.stream_final.cancelled);
        assert!(!outcome.peer_gone);
    }

    #[test]
    fn stalled_consumer_abandons_connection() {
        // Nobody reads the executor end: once socket buffers
        // fill, the pending frame stalls and the helper
        // abandons the connection instead of holding forever,
        // killing the flooding command.
        let (helper_end, _executor_end) = UnixStream::pair().unwrap();
        let flooding = spec(&["sh", "-c", "while :; do printf 'aaaaaaaaaaaaaaaa'; done"]);
        let started = Instant::now();
        let outcome =
            execute_streaming_sync(&flooding, &helper_end, Duration::from_millis(300)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(outcome.peer_gone);
        assert!(outcome.stream_final.cancelled);
        assert!(outcome.stream_final.stdout_bytes > 0);
    }

    #[test]
    fn empty_argv_and_long_timeout_refused() {
        let (helper_end, _executor_end) = UnixStream::pair().unwrap();
        assert_eq!(
            execute_streaming_sync(&spec(&[]), &helper_end, Duration::from_secs(1)).unwrap_err(),
            crate::ExecutorError::Policy
        );
        let mut long = spec(&["true"]);
        long.timeout_secs = crate::MAX_TIMEOUT_SECS + 1;
        assert_eq!(
            execute_streaming_sync(&long, &helper_end, Duration::from_secs(1)).unwrap_err(),
            crate::ExecutorError::Policy
        );
    }
}
