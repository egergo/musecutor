//! Root-helper synchronous `poll(2)` loop (#223).
//!
//! The helper stays runtime-free: one thread polls the Unix
//! listener plus every pending client with nonblocking fds via
//! `nix`, accumulates one newline-delimited JSON request per
//! connection, and handles completed requests sequentially.
//! A client that connects and stalls therefore cannot block
//! other clients' requests from being read, and every pending
//! request is bounded in count, size, and time. Execution
//! itself remains sequential: at most one elevated command
//! runs at a time. The handler answers on the connection
//! itself, so a streaming execution writes chunk replies as
//! output is produced instead of returning one reply at the
//! end (#68).

use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use musecutor_protocol::helper::{HelperReply, HelperRequest};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

/// Bounds for pending helper requests.
#[derive(Clone, Copy, Debug)]
pub struct HelperLoopConfig {
    /// Maximum clients with an incomplete request line.
    pub max_pending: usize,
    /// Maximum request line length in bytes, newline excluded.
    pub max_request_bytes: usize,
    /// Time from accept to a complete request line.
    pub request_deadline: Duration,
    /// Time allowed to write one reply.
    pub reply_timeout: Duration,
}

impl Default for HelperLoopConfig {
    fn default() -> Self {
        Self {
            max_pending: 16,
            max_request_bytes: 1024 * 1024,
            request_deadline: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(30),
        }
    }
}

struct Pending {
    stream: UnixStream,
    buffer: Vec<u8>,
    deadline: Instant,
}

/// One completed request line, or a rejection to send as-is.
enum Completed {
    Line(Vec<u8>),
    Oversized,
}

/// One accepted executor connection, handed to the handler
/// to answer on. Replies are written with `poll(2)` on the
/// nonblocking socket: a reply that makes no write progress
/// for the configured reply timeout is abandoned instead of
/// holding the sequential helper, and the handler can also
/// stream chunk replies through the raw peer (see
/// `helper_stream`) under the same stall bound.
pub struct HelperConnection {
    stream: UnixStream,
    reply_timeout: Duration,
}

impl HelperConnection {
    /// The executor connection, for streaming execution that
    /// polls it together with the command pipes.
    #[must_use]
    pub fn peer(&self) -> &UnixStream {
        &self.stream
    }

    /// How long a reply write may make no progress before
    /// the connection is abandoned.
    #[must_use]
    pub fn reply_timeout(&self) -> Duration {
        self.reply_timeout
    }

    /// Write one reply line. Returns false when the peer is
    /// gone or the write stalls past the reply timeout; the
    /// caller then sends nothing further on this connection.
    pub fn send(&mut self, reply: &HelperReply) -> bool {
        let Ok(mut bytes) = serde_json::to_vec(reply) else {
            return false;
        };
        bytes.push(b'\n');
        let mut written = 0;
        let mut last_progress = Instant::now();
        while written < bytes.len() {
            match self.stream.write(&bytes[written..]) {
                Ok(count) if count > 0 => {
                    written += count;
                    last_progress = Instant::now();
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if last_progress.elapsed() > self.reply_timeout {
                        return false;
                    }
                    let mut poll_fds = [PollFd::new(self.stream.as_fd(), PollFlags::POLLOUT)];
                    match poll(&mut poll_fds, PollTimeout::from(10_u16)) {
                        Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                        Err(_) => return false,
                    }
                }
                Ok(_) | Err(_) => return false,
            }
        }
        true
    }
}

/// Synchronous poll loop over the helper listener and clients.
pub struct HelperLoop<F> {
    listener: UnixListener,
    pending: Vec<Pending>,
    config: HelperLoopConfig,
    handler: F,
}

impl<F> HelperLoop<F>
where
    F: FnMut(HelperRequest, &mut HelperConnection),
{
    /// Take over `listener`, switching it to nonblocking.
    ///
    /// # Errors
    ///
    /// Returns the OS error when the listener cannot be made
    /// nonblocking.
    pub fn new(
        listener: UnixListener,
        config: HelperLoopConfig,
        handler: F,
    ) -> std::io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            pending: Vec::new(),
            config,
            handler,
        })
    }

    /// Poll once, accept and read what is ready, then handle
    /// every completed request sequentially. Returns how many
    /// requests were handled or rejected in this step.
    ///
    /// # Errors
    ///
    /// Returns the OS error when `poll(2)` itself fails other
    /// than by interruption; per-client errors drop that client.
    pub fn step(&mut self, timeout: Duration) -> std::io::Result<usize> {
        self.expire_pending();
        let wait = self
            .pending
            .iter()
            .map(|pending| pending.deadline.saturating_duration_since(Instant::now()))
            .min()
            .map_or(timeout, |nearest| timeout.min(nearest));
        let mut poll_fds = Vec::with_capacity(self.pending.len() + 1);
        poll_fds.push(PollFd::new(self.listener.as_fd(), PollFlags::POLLIN));
        for pending in &self.pending {
            poll_fds.push(PollFd::new(pending.stream.as_fd(), PollFlags::POLLIN));
        }
        let timeout_ms = u16::try_from(wait.as_millis()).unwrap_or(u16::MAX);
        let ready = match poll(&mut poll_fds, PollTimeout::from(timeout_ms)) {
            Ok(ready) => ready,
            Err(nix::errno::Errno::EINTR) => return Ok(0),
            Err(errno) => return Err(errno.into()),
        };
        let revents: Vec<PollFlags> = poll_fds
            .iter()
            .map(|fd| fd.revents().unwrap_or_else(PollFlags::empty))
            .collect();
        drop(poll_fds);
        if ready == 0 {
            self.expire_pending();
            return Ok(0);
        }
        if !revents[0].is_empty() {
            self.accept_ready();
        }
        // Read clients that existed before this step's accepts;
        // freshly accepted clients are polled next step.
        let existing = revents.len() - 1;
        let mut completed: Vec<(usize, Completed)> = Vec::new();
        let mut dropped: Vec<usize> = Vec::new();
        for index in 0..existing {
            if revents[index + 1].is_empty() {
                continue;
            }
            match self.read_pending(index) {
                ReadOutcome::Incomplete => {}
                ReadOutcome::Completed(done) => completed.push((index, done)),
                ReadOutcome::Dropped => dropped.push(index),
            }
        }
        let handled = completed.len();
        // Handle in accept order; removing from the back keeps
        // earlier indices valid while replies go out in order
        // of completion collection below.
        let mut completed: std::collections::BTreeMap<usize, Completed> =
            completed.into_iter().collect();
        let mut remove: Vec<usize> = dropped;
        remove.extend(completed.keys().copied());
        remove.sort_unstable();
        let mut replies: Vec<(UnixStream, Completed)> = Vec::new();
        for index in remove.into_iter().rev() {
            let pending = self.pending.remove(index);
            if let Some(done) = completed.remove(&index) {
                replies.push((pending.stream, done));
            }
        }
        replies.reverse();
        for (stream, done) in replies {
            self.reply(stream, done);
        }
        Ok(handled)
    }

    fn expire_pending(&mut self) {
        let now = Instant::now();
        self.pending.retain(|pending| pending.deadline > now);
    }

    fn accept_ready(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if self.pending.len() >= self.config.max_pending {
                        // Excess clients are refused outright
                        // rather than queued without bound.
                        drop(stream);
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    self.pending.push(Pending {
                        stream,
                        buffer: Vec::new(),
                        deadline: Instant::now() + self.config.request_deadline,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }

    fn read_pending(&mut self, index: usize) -> ReadOutcome {
        let pending = &mut self.pending[index];
        // Bounded per step so one flooding client cannot starve
        // the others or the deadline check.
        for _ in 0..16 {
            let mut chunk = [0_u8; 8192];
            match pending.stream.read(&mut chunk) {
                Ok(0) => {
                    return if pending.buffer.is_empty() {
                        ReadOutcome::Dropped
                    } else {
                        // EOF terminates the request line, as the
                        // previous blocking read_line allowed.
                        ReadOutcome::Completed(Completed::Line(std::mem::take(&mut pending.buffer)))
                    };
                }
                Ok(read) => {
                    pending.buffer.extend_from_slice(&chunk[..read]);
                    if let Some(newline) = pending.buffer.iter().position(|byte| *byte == b'\n') {
                        if newline > self.config.max_request_bytes {
                            return ReadOutcome::Completed(Completed::Oversized);
                        }
                        let line = pending.buffer[..newline].to_vec();
                        return ReadOutcome::Completed(Completed::Line(line));
                    }
                    if pending.buffer.len() > self.config.max_request_bytes {
                        return ReadOutcome::Completed(Completed::Oversized);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    return ReadOutcome::Incomplete;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return ReadOutcome::Dropped,
            }
        }
        ReadOutcome::Incomplete
    }

    fn reply(&mut self, stream: UnixStream, completed: Completed) {
        let mut connection = HelperConnection {
            stream,
            reply_timeout: self.config.reply_timeout,
        };
        match completed {
            Completed::Oversized => {
                connection.send(&HelperReply::Rejected {
                    reason: "oversized".to_owned(),
                });
            }
            Completed::Line(line) => match serde_json::from_slice::<HelperRequest>(&line) {
                Ok(request) => (self.handler)(request, &mut connection),
                Err(_) => {
                    connection.send(&HelperReply::Rejected {
                        reason: "malformed".to_owned(),
                    });
                }
            },
        }
    }
}

enum ReadOutcome {
    Incomplete,
    Completed(Completed),
    Dropped,
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use musecutor_protocol::helper::{HelperReply, HelperRequest};

    use super::{HelperLoop, HelperLoopConfig};

    fn config() -> HelperLoopConfig {
        HelperLoopConfig {
            max_pending: 4,
            max_request_bytes: 64,
            request_deadline: Duration::from_millis(300),
            reply_timeout: Duration::from_secs(5),
        }
    }

    fn serve(name: &str) -> (std::path::PathBuf, std::sync::Arc<AtomicBool>) {
        let path = std::env::temp_dir().join(format!(
            "musecutor-helper-loop-{}-{name}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        std::thread::spawn(move || {
            let mut helper =
                HelperLoop::new(listener, config(), |request, connection| match request {
                    HelperRequest::Ping => {
                        connection.send(&HelperReply::Pong);
                    }
                    HelperRequest::ExecuteStreaming { .. } => {
                        connection.send(&HelperReply::Rejected {
                            reason: "rejected".to_owned(),
                        });
                    }
                })
                .unwrap();
            while !thread_stop.load(Ordering::Relaxed) {
                helper.step(Duration::from_millis(10)).unwrap();
            }
        });
        (path, stop)
    }

    fn round_trip(path: &std::path::Path, line: &str) -> String {
        let mut stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        writeln!(stream, "{line}").unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        reply
    }

    #[test]
    fn ping_and_malformed() {
        let (path, stop) = serve("ping");
        assert!(round_trip(&path, r#"{"type":"ping"}"#).contains("pong"));
        assert!(round_trip(&path, "not json").contains("malformed"));
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn stalled_client_does_not_block_ping() {
        let (path, stop) = serve("stalled");
        let mut stalled = UnixStream::connect(&path).unwrap();
        write!(stalled, "{{\"type\":\"pin").unwrap();
        // The stalled partial line must not delay another client.
        assert!(round_trip(&path, r#"{"type":"ping"}"#).contains("pong"));
        drop(stalled);
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn oversized_line_is_rejected() {
        let (path, stop) = serve("oversized");
        let reply = round_trip(&path, &"x".repeat(200));
        assert!(reply.contains("oversized"), "{reply}");
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn handler_streams_multiple_replies_on_one_connection() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let path = std::env::temp_dir().join(format!(
            "musecutor-helper-loop-{}-streaming.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        std::thread::spawn(move || {
            let mut config = config();
            config.max_request_bytes = 4096;
            let mut helper =
                HelperLoop::new(listener, config, |request, connection| match request {
                    HelperRequest::ExecuteStreaming { .. } => {
                        assert!(connection.send(&HelperReply::StreamChunk {
                            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hel"),
                        }));
                        assert!(connection.send(&HelperReply::StreamChunk {
                            chunk: StreamChunk::new(OutputStream::Stdout, 3, b"lo"),
                        }));
                        assert!(connection.send(&HelperReply::StreamFinal {
                            stream_final: StreamFinal {
                                exit_code: Some(0),
                                timed_out: false,
                                cancelled: false,
                                signal: None,
                                stdout_bytes: 5,
                                stderr_bytes: 0,
                                stdout_sha384_hex: "ab".to_owned(),
                                stderr_sha384_hex: "cd".to_owned(),
                            },
                            audit: Box::new(AuditReport {
                                jti: "j".to_owned(),
                                machine: "host-a".to_owned(),
                                user: "alice".to_owned(),
                                sudo: true,
                                purpose: "Test.".to_owned(),
                                command: "true".to_owned(),
                                at: 0,
                                rejection_reason: None,
                            }),
                        }));
                    }
                    HelperRequest::Ping => {
                        connection.send(&HelperReply::Pong);
                    }
                })
                .unwrap();
            while !thread_stop.load(Ordering::Relaxed) {
                helper.step(Duration::from_millis(10)).unwrap();
            }
        });
        let mut stream = UnixStream::connect(&path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        writeln!(
            stream,
            r#"{{"type":"execute_streaming","request":{{"token":"t","session_ed25519_public_key":"AA","session_ml_dsa_65_public_key":"AA","proof":{{"payload":{{"jti":"j","method":"POST","path":"/v1/commands","body_sha384":"AA","iat":0,"nonce":"AA","purpose":"p","elevate":true}},"ed25519_signature":"AA","ml_dsa_65_signature":"AA"}},"command":{{"argv":["true"]}}}}}}"#
        )
        .unwrap();
        let mut lines = BufReader::new(stream).lines();
        let first = lines.next().unwrap().unwrap();
        assert!(first.contains(r#""type":"stream_chunk""#), "{first}");
        let second = lines.next().unwrap().unwrap();
        assert!(second.contains(r#""offset":3"#), "{second}");
        let third = lines.next().unwrap().unwrap();
        assert!(third.contains(r#""type":"stream_final""#), "{third}");
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn idle_client_is_dropped_at_deadline() {
        let (path, stop) = serve("idle");
        let idle = UnixStream::connect(&path).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // No request bytes: the helper closes at the deadline
        // instead of holding the connection forever.
        let mut reply = String::new();
        let read = BufReader::new(&idle).read_line(&mut reply);
        assert!(matches!(read, Ok(0)), "{read:?}");
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(path);
    }
}
