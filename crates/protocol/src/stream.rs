//! Streaming command-output frame types (#68, decided 2026-12-24).
//!
//! Streaming is the only output mode: the executor emits
//! stdout/stderr chunks as produced, each tagged by its command
//! (the enclosing channel frame), its stream, and its byte offset
//! within that stream. The offset is the dedup key (#181): a
//! duplicate chunk carries an already-seen offset, a gap means
//! wait or declare loss, and resume after a channel drop starts
//! from the last acknowledged offset per stream. A final frame
//! reports exit status, timeout/cancellation state, and total
//! bytes per stream; audit records those byte counts and the
//! per-stream SHA-384 of the output, not the output content.
//! Stdout/stderr interleaving is executor arrival order and is
//! explicitly approximate.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};

/// Which output stream of a command a chunk or ack belongs to.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// One streamed output chunk. The enclosing channel frame tags it
/// with the command identifier; `offset` is the byte offset of
/// `data` within `stream`, starting at 0, and is the dedup and
/// resume key for the stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamChunk {
    /// Stream this chunk belongs to.
    pub stream: OutputStream,
    /// Byte offset of this chunk within its stream.
    pub offset: u64,
    /// Chunk bytes, unpadded base64url (binary-safe).
    pub data: String,
}

impl StreamChunk {
    /// Build a chunk from raw bytes at `offset` within `stream`.
    #[must_use]
    pub fn new(stream: OutputStream, offset: u64, data: &[u8]) -> Self {
        Self {
            stream,
            offset,
            data: Base64UrlUnpadded::encode_string(data),
        }
    }

    /// Decode the chunk bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError::MalformedData`] when `data` is not
    /// unpadded base64url.
    pub fn data_bytes(&self) -> Result<Vec<u8>, StreamError> {
        Base64UrlUnpadded::decode_vec(&self.data).map_err(|_| StreamError::MalformedData)
    }

    /// Offset one past this chunk's last byte, or `None` when the
    /// data does not decode or the offset arithmetic overflows.
    #[must_use]
    pub fn next_offset(&self) -> Option<u64> {
        let len = u64::try_from(self.data_bytes().ok()?.len()).ok()?;
        self.offset.checked_add(len)
    }
}

/// Why a stream frame could not be interpreted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamError {
    /// Chunk data is not unpadded base64url.
    MalformedData,
}

/// Final frame of one streamed command: how it ended and how
/// much it produced. Totals count every byte the executor read
/// from the pipes, so a receiver that holds fewer bytes than the
/// total knows output was lost rather than silently truncated.
/// The hashes let audit record output identity without content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamFinal {
    /// Process exit code, or `None` when killed by a signal,
    /// timeout, or cancellation.
    pub exit_code: Option<i32>,
    /// Whether the timeout killed the command.
    pub timed_out: bool,
    /// Whether cancellation (client disconnect or an explicit
    /// cancel frame) killed the command.
    pub cancelled: bool,
    /// Signal number that killed the command, when it died by
    /// signal; `None` on normal exit, timeout, cancellation,
    /// or refusal (no process ran). Distinguishes signal death
    /// from refusal, which also carries no exit code.
    pub signal: Option<i32>,
    /// Total stdout bytes read from the pipe.
    pub stdout_bytes: u64,
    /// Total stderr bytes read from the pipe.
    pub stderr_bytes: u64,
    /// SHA-384 hex of all stdout bytes, in offset order.
    pub stdout_sha384_hex: String,
    /// SHA-384 hex of all stderr bytes, in offset order.
    pub stderr_sha384_hex: String,
}

impl StreamFinal {
    /// Total bytes read from `stream`.
    #[must_use]
    pub const fn total_bytes(&self, stream: OutputStream) -> u64 {
        match stream {
            OutputStream::Stdout => self.stdout_bytes,
            OutputStream::Stderr => self.stderr_bytes,
        }
    }
}

/// Coordinator acknowledgement of streamed output: every byte of
/// `stream` below `next_offset` is durably received, so after a
/// channel drop the executor resumes that stream from
/// `next_offset` and the receiver dedups anything below it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamAck {
    /// Stream being acknowledged.
    pub stream: OutputStream,
    /// Offset one past the last acknowledged byte.
    pub next_offset: u64,
}

/// Outcome of offering one chunk to a [`StreamReceiver`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkOutcome {
    /// Chunk is the next expected bytes; receiver advanced.
    Accepted,
    /// Chunk was already received (resend after reconnect);
    /// receiver unchanged, caller drops it and re-acks.
    Duplicate,
    /// Chunk starts past the next expected offset; receiver
    /// unchanged, caller waits for or re-requests the gap.
    Gap {
        /// Offset the receiver is waiting for.
        expected: u64,
    },
    /// Chunk partially overlaps received bytes, is empty, or
    /// does not decode; a conforming sender never emits it.
    Malformed,
}

/// Receiver-side dedup state for one command's two streams
/// (#181): the next expected byte offset per stream. This is
/// the application-key dedup the design chose over envelope
/// sequence numbers; the same offsets are the resume keys
/// after a channel drop.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamReceiver {
    stdout_next: u64,
    stderr_next: u64,
}

impl StreamReceiver {
    /// Next expected offset for `stream`; also the ack value.
    #[must_use]
    pub const fn next_offset(&self, stream: OutputStream) -> u64 {
        match stream {
            OutputStream::Stdout => self.stdout_next,
            OutputStream::Stderr => self.stderr_next,
        }
    }

    /// Acknowledgement frame for `stream` at the current state.
    #[must_use]
    pub const fn ack(&self, stream: OutputStream) -> StreamAck {
        StreamAck {
            stream,
            next_offset: self.next_offset(stream),
        }
    }

    /// Classify one chunk against the current state without
    /// advancing it. A relay that must reserve queue space
    /// before committing to a chunk classifies first, then
    /// accepts once the space is held.
    #[must_use]
    pub fn classify(&self, chunk: &StreamChunk) -> ChunkOutcome {
        let expected = self.next_offset(chunk.stream);
        let Some(end) = chunk.next_offset() else {
            return ChunkOutcome::Malformed;
        };
        if end == chunk.offset {
            return ChunkOutcome::Malformed;
        }
        if end <= expected {
            return ChunkOutcome::Duplicate;
        }
        if chunk.offset > expected {
            return ChunkOutcome::Gap { expected };
        }
        if chunk.offset < expected {
            return ChunkOutcome::Malformed;
        }
        ChunkOutcome::Accepted
    }

    /// Offer one chunk. Only [`ChunkOutcome::Accepted`]
    /// advances state, exactly to the chunk's end offset.
    pub fn accept(&mut self, chunk: &StreamChunk) -> ChunkOutcome {
        let outcome = self.classify(chunk);
        if outcome == ChunkOutcome::Accepted
            && let Some(end) = chunk.next_offset()
        {
            match chunk.stream {
                OutputStream::Stdout => self.stdout_next = end,
                OutputStream::Stderr => self.stderr_next = end,
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ChunkOutcome, OutputStream, StreamAck, StreamChunk, StreamError, StreamFinal,
        StreamReceiver,
    };

    #[test]
    fn chunk_is_binary_safe_and_offset_tagged() {
        let bytes = [0_u8, 0xff, 0xfe, b'\n', 0x80];
        let chunk = StreamChunk::new(OutputStream::Stderr, 41, &bytes);
        assert_eq!(chunk.data_bytes().unwrap(), bytes);
        assert_eq!(chunk.next_offset(), Some(46));
        let json = serde_json::to_string(&chunk).unwrap();
        assert!(json.contains(r#""stream":"stderr""#), "{json}");
        assert!(json.contains(r#""offset":41"#), "{json}");
        let back: StreamChunk = serde_json::from_str(&json).unwrap();
        assert_eq!(back, chunk);
    }

    #[test]
    fn chunk_rejects_unknown_fields_streams_and_bad_data() {
        assert!(
            serde_json::from_str::<StreamChunk>(
                r#"{"stream":"stdout","offset":0,"data":"","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StreamChunk>(r#"{"stream":"stdin","offset":0,"data":""}"#)
                .is_err()
        );
        let bad = StreamChunk {
            stream: OutputStream::Stdout,
            offset: 0,
            data: "not!base64url".to_owned(),
        };
        assert_eq!(bad.data_bytes(), Err(StreamError::MalformedData));
        assert_eq!(bad.next_offset(), None);
    }

    #[test]
    fn final_and_ack_round_trip() {
        let final_frame = StreamFinal {
            exit_code: None,
            timed_out: false,
            cancelled: true,
            signal: None,
            stdout_bytes: 10,
            stderr_bytes: 3,
            stdout_sha384_hex: "ab".to_owned(),
            stderr_sha384_hex: "cd".to_owned(),
        };
        assert_eq!(final_frame.total_bytes(OutputStream::Stdout), 10);
        assert_eq!(final_frame.total_bytes(OutputStream::Stderr), 3);
        let back: StreamFinal =
            serde_json::from_str(&serde_json::to_string(&final_frame).unwrap()).unwrap();
        assert_eq!(back, final_frame);

        let ack = StreamAck {
            stream: OutputStream::Stdout,
            next_offset: 10,
        };
        let back: StreamAck = serde_json::from_str(&serde_json::to_string(&ack).unwrap()).unwrap();
        assert_eq!(back, ack);
        assert!(
            serde_json::from_str::<StreamAck>(r#"{"stream":"stdout","next_offset":10,"extra":1}"#)
                .is_err()
        );
    }

    #[test]
    fn receiver_dedups_gaps_and_acks_per_stream() {
        let mut receiver = StreamReceiver::default();
        let first = StreamChunk::new(OutputStream::Stdout, 0, b"hello");
        // Classification does not advance state.
        assert_eq!(receiver.classify(&first), ChunkOutcome::Accepted);
        assert_eq!(receiver.next_offset(OutputStream::Stdout), 0);
        assert_eq!(receiver.accept(&first), ChunkOutcome::Accepted);
        assert_eq!(receiver.accept(&first), ChunkOutcome::Duplicate);
        let gap = StreamChunk::new(OutputStream::Stdout, 10, b"world");
        assert_eq!(receiver.accept(&gap), ChunkOutcome::Gap { expected: 5 });
        let overlap = StreamChunk::new(OutputStream::Stdout, 3, b"lo wo");
        assert_eq!(receiver.accept(&overlap), ChunkOutcome::Malformed);
        let empty = StreamChunk::new(OutputStream::Stdout, 5, b"");
        assert_eq!(receiver.accept(&empty), ChunkOutcome::Malformed);
        let next = StreamChunk::new(OutputStream::Stdout, 5, b"world");
        assert_eq!(receiver.accept(&next), ChunkOutcome::Accepted);
        assert_eq!(
            receiver.ack(OutputStream::Stdout),
            StreamAck {
                stream: OutputStream::Stdout,
                next_offset: 10
            }
        );
        // Streams advance independently.
        assert_eq!(receiver.next_offset(OutputStream::Stderr), 0);
        let err = StreamChunk::new(OutputStream::Stderr, 0, b"e");
        assert_eq!(receiver.accept(&err), ChunkOutcome::Accepted);
        assert_eq!(receiver.next_offset(OutputStream::Stdout), 10);
    }
}
