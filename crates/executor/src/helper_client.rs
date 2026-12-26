//! Forward elevated commands to the root helper.

use std::io::{BufRead, BufReader, Read as _, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use musecutor_protocol::channel::{AuditReport, CommandRequest};
use musecutor_protocol::helper::{HelperReply, HelperRequest};
use musecutor_protocol::stream::{
    ChunkOutcome, OutputStream, StreamChunk, StreamFinal, StreamReceiver,
};

/// Why forwarding an elevated command to the root helper did
/// not produce an execution result. The classes stay coarse:
/// the helper reply reason is deliberately not propagated, so
/// the client learns that nothing executed, not which check
/// failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelperForwardError {
    /// Helper unreachable or its reply unreadable: connect,
    /// write, read, or decode failure, or a streaming reply
    /// sequence that violates offset order or final totals.
    Unavailable,
    /// Helper answered `Rejected`: verification or policy
    /// refused the command and nothing executed.
    Rejected,
    /// The chunk consumer went away mid-stream; the helper
    /// connection was dropped, which is the cancellation
    /// signal to the helper.
    Cancelled,
}

impl HelperForwardError {
    /// Stderr marker streamed to the client with the
    /// rejection final frame, instead of hanging the
    /// coordinator waiter until its timeout.
    #[must_use]
    pub fn rejection_stderr(self) -> &'static str {
        match self {
            Self::Unavailable => {
                "[musecutor: root helper unavailable; elevated command not executed]"
            }
            Self::Rejected => {
                "[musecutor: root helper rejected the elevated command; not executed]"
            }
            Self::Cancelled => "[musecutor: elevated command cancelled; output consumer went away]",
        }
    }
}

/// Maximum helper reply line length. A chunk reply carries
/// at most one 18 KiB raw chunk base64url-encoded plus
/// framing, and a final reply is small; 1 MiB is generous
/// headroom that still bounds a fake or broken helper.
const MAX_HELPER_REPLY_BYTES: u64 = 1024 * 1024;

fn send_execute(
    socket_path: &std::path::Path,
    request: &CommandRequest,
    expected_helper_uid: u32,
) -> Result<BufReader<UnixStream>, HelperForwardError> {
    let mut stream =
        UnixStream::connect(socket_path).map_err(|_| HelperForwardError::Unavailable)?;
    // Authenticate the helper before sending anything
    // (#555): the request carries a replayable sudo proof,
    // so a fake helper planted at the socket path must be
    // refused before it sees the request. Production
    // passes uid 0; the parameter exists so tests can run a
    // same-user fake helper through the same code path.
    let peer_uid =
        nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
            .map_err(|_| HelperForwardError::Unavailable)?
            .uid();
    if peer_uid != expected_helper_uid {
        return Err(HelperForwardError::Unavailable);
    }
    // Stall bound (#555): a helper that stops answering
    // must not hang the executor task forever. Silence is
    // legitimate for the command's whole timeout, so the
    // per-read deadline is that timeout plus grace.
    let timeout_secs = request
        .command
        .get("timeout_secs")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(3600)
        .clamp(1, 3600);
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(timeout_secs + 30)))
        .map_err(|_| HelperForwardError::Unavailable)?;
    let helper_request = HelperRequest::ExecuteStreaming {
        request: Box::new(request.clone()),
    };
    let json =
        serde_json::to_string(&helper_request).map_err(|_| HelperForwardError::Unavailable)?;
    writeln!(stream, "{json}").map_err(|_| HelperForwardError::Unavailable)?;
    Ok(BufReader::new(stream))
}

/// Send one elevated command to the helper and consume its
/// streaming replies (#68): each chunk is validated against
/// per-stream offset order and handed to `on_chunk` in
/// arrival order; returning `false` from `on_chunk` drops
/// the connection (the helper's cancellation signal) and
/// reports [`HelperForwardError::Cancelled`]. The `cancel`
/// watch turning true shuts the helper socket down from a
/// watcher thread (#546), so a silent elevated command is
/// cancelled promptly instead of only when its next chunk
/// arrives; the helper sees the close, kills the process
/// group, and writes its completion audit. The final
/// reply's per-stream totals must equal the bytes received,
/// so a helper that loses output mid-stream fails closed
/// instead of presenting truncated output as complete.
///
/// Dial-out dispatch routes elevate-flagged commands
/// through this consumer, and the helper streams chunk
/// replies for this request.
///
/// # Errors
///
/// Returns [`HelperForwardError::Rejected`] when the helper
/// refuses before any chunk, [`HelperForwardError::Cancelled`]
/// when the consumer goes away, and
/// [`HelperForwardError::Unavailable`] on transport failure
/// or a malformed reply sequence.
pub fn forward_elevated_streaming(
    socket_path: &std::path::Path,
    request: &CommandRequest,
    expected_helper_uid: u32,
    cancel: tokio::sync::watch::Receiver<bool>,
    on_chunk: &mut dyn FnMut(StreamChunk) -> bool,
) -> Result<(StreamFinal, AuditReport), HelperForwardError> {
    let reader = send_execute(socket_path, request, expected_helper_uid)?;
    // Watcher thread: on cancel, shut the socket down so the
    // blocking reply read ends at once and the helper sees
    // the connection close that cancels the command (#546).
    // Detached: it ends when the cancel sender drops at
    // command cleanup, and joining it here would wait for
    // exactly that sender.
    let watcher_stream = reader
        .get_ref()
        .try_clone()
        .map_err(|_| HelperForwardError::Unavailable)?;
    let watcher_cancel = cancel.clone();
    std::thread::spawn(move || {
        loop {
            if *watcher_cancel.borrow() {
                let _ = watcher_stream.shutdown(Shutdown::Both);
                return;
            }
            // Sender dropped at command cleanup: nothing left
            // to cancel. Polling at 10 ms keeps cancel latency
            // far below any command timeout without a runtime.
            if watcher_cancel.has_changed().is_err() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let result = read_streaming_replies(reader, on_chunk);
    // A read that ends because the watcher shut the socket
    // down is a cancellation, not a helper failure.
    let was_cancelled = *cancel.borrow();
    drop(cancel);
    match result {
        Err(HelperForwardError::Unavailable) if was_cancelled => Err(HelperForwardError::Cancelled),
        other => other,
    }
}

fn read_streaming_replies(
    mut reader: impl BufRead,
    on_chunk: &mut dyn FnMut(StreamChunk) -> bool,
) -> Result<(StreamFinal, AuditReport), HelperForwardError> {
    let mut receiver = StreamReceiver::default();
    let mut saw_chunk = false;
    loop {
        let mut line = String::new();
        // Capped read (#555): one reply line past the cap
        // is a broken or fake helper, not a chunk.
        let read = reader
            .by_ref()
            .take(MAX_HELPER_REPLY_BYTES + 1)
            .read_line(&mut line)
            .map_err(|_| HelperForwardError::Unavailable)?;
        if u64::try_from(read).unwrap_or(u64::MAX) > MAX_HELPER_REPLY_BYTES {
            return Err(HelperForwardError::Unavailable);
        }
        if read == 0 {
            // EOF before the final reply: output may be lost.
            return Err(HelperForwardError::Unavailable);
        }
        match serde_json::from_str::<HelperReply>(&line) {
            Ok(HelperReply::StreamChunk { chunk }) => {
                if receiver.accept(&chunk) != ChunkOutcome::Accepted {
                    return Err(HelperForwardError::Unavailable);
                }
                saw_chunk = true;
                if !on_chunk(chunk) {
                    return Err(HelperForwardError::Cancelled);
                }
            }
            Ok(HelperReply::StreamFinal {
                stream_final,
                audit,
            }) => {
                if stream_final.total_bytes(OutputStream::Stdout)
                    != receiver.next_offset(OutputStream::Stdout)
                    || stream_final.total_bytes(OutputStream::Stderr)
                        != receiver.next_offset(OutputStream::Stderr)
                {
                    return Err(HelperForwardError::Unavailable);
                }
                return Ok((stream_final, *audit));
            }
            Ok(HelperReply::Rejected { .. }) if !saw_chunk => {
                return Err(HelperForwardError::Rejected);
            }
            _ => return Err(HelperForwardError::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn audit() -> AuditReport {
        AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            sudo: true,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
            rejection_reason: None,
        }
    }

    fn lines(replies: &[HelperReply]) -> Cursor<Vec<u8>> {
        let mut bytes = Vec::new();
        for reply in replies {
            bytes.extend_from_slice(serde_json::to_string(reply).unwrap().as_bytes());
            bytes.push(b'\n');
        }
        Cursor::new(bytes)
    }

    fn final_reply(stdout_bytes: u64, stderr_bytes: u64) -> HelperReply {
        HelperReply::StreamFinal {
            stream_final: StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes,
                stderr_bytes,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: Box::new(audit()),
        }
    }

    #[test]
    fn streaming_replies_forward_chunks_in_order_to_final() {
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hel"),
            },
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stderr, 0, b"e"),
            },
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 3, b"lo"),
            },
            final_reply(5, 1),
        ]);
        let mut seen = Vec::new();
        let (stream_final, report) = read_streaming_replies(reader, &mut |chunk| {
            seen.push((chunk.stream, chunk.offset));
            true
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (OutputStream::Stdout, 0),
                (OutputStream::Stderr, 0),
                (OutputStream::Stdout, 3),
            ]
        );
        assert_eq!(stream_final.stdout_bytes, 5);
        assert!(report.sudo);
    }

    #[test]
    fn streaming_replies_fail_closed_on_gap_totals_and_eof() {
        // Gap: first chunk does not start at offset zero.
        let reader = lines(&[HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stdout, 3, b"lo"),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // Final totals claim bytes that never arrived.
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            },
            final_reply(5, 0),
        ]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // EOF before the final reply.
        let reader = lines(&[HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // A non-streaming reply is not a streaming sequence.
        let reader = lines(&[HelperReply::Pong]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
    }

    #[test]
    fn streaming_replies_rejection_and_consumer_cancel() {
        let reader = lines(&[HelperReply::Rejected {
            reason: "policy".to_owned(),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Rejected)
        ));
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            },
            final_reply(2, 0),
        ]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| false),
            Err(HelperForwardError::Cancelled)
        ));
    }

    #[test]
    fn oversized_reply_line_fails_closed() {
        // #555: a reply line past the cap is refused, not
        // buffered unboundedly.
        let mut bytes = vec![b'x'; usize::try_from(MAX_HELPER_REPLY_BYTES).unwrap() + 2];
        bytes.push(b'\n');
        assert!(matches!(
            read_streaming_replies(Cursor::new(bytes), &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
    }

    #[test]
    fn fake_helper_uid_is_refused_before_request_is_sent() {
        // #555: a socket peer whose uid is not the expected
        // helper uid never receives the request, so the
        // replayable sudo proof is not disclosed to it.
        use std::io::Read as _;
        use std::os::unix::net::UnixListener;

        if nix::unistd::getuid().is_root() {
            return;
        }
        let path = std::env::temp_dir().join(format!(
            "musecutor-fake-helper-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let _ = stream.read_to_end(&mut received);
            received
        });
        let request: CommandRequest = serde_json::from_value(serde_json::json!({
            "token": "t",
            "session_ed25519_public_key": "AA",
            "session_ml_dsa_65_public_key": "AA",
            "proof": {
                "payload": {
                    "jti": "j1", "method": "POST", "path": "/v1/commands",
                    "body_sha384": "AA", "iat": 0, "nonce": "AA",
                    "purpose": "Test.", "elevate": true
                },
                "ed25519_signature": "AA",
                "ml_dsa_65_signature": "AA"
            },
            "command": {"argv": ["true"], "cwd": null, "env": [], "timeout_secs": 5}
        }))
        .unwrap();
        // Expect root; the fake helper runs as this user.
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let result = forward_elevated_streaming(&path, &request, 0, cancel_rx, &mut |_| true);
        assert!(matches!(result, Err(HelperForwardError::Unavailable)));
        let received = server.join().unwrap();
        assert!(received.is_empty(), "request must not reach a fake helper");
        let _ = std::fs::remove_file(&path);
    }
}
