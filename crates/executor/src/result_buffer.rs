//! In-memory command outcome buffer.
//!
//! Streamed chunks and stream finals live only in executor
//! memory until the coordinator acknowledges
//! them; a restart loses them by design. On reconnect,
//! unacknowledged chunks resend in their original order before
//! unacknowledged finals, so a channel drop resumes each stream
//! from the last acknowledged offset (#68/#181) and a resent
//! final completes the coordinator waiter and records audit even
//! when the first final was lost with the channel.

use std::collections::{HashMap, VecDeque};

use musecutor_protocol::channel::AuditReport;
use musecutor_protocol::stream::{StreamAck, StreamChunk, StreamFinal};

/// One buffered stream final awaiting coordinator ack.
#[derive(Clone, Debug)]
pub struct BufferedStreamFinal {
    /// How the streamed command ended and how much it produced.
    pub stream_final: StreamFinal,
    /// Audit report for the server-side table.
    pub audit: AuditReport,
}

/// Maximum stream finals retained awaiting coordinator ack.
/// A coordinator that never acks plus sequential commands
/// (including concurrency-rejection finals from a dispatch
/// flood) otherwise grows executor memory without bound in a
/// long-lived process (#551). At the cap the channel loop
/// refuses new dispatches and sends finals unretained instead
/// of buffering them.
pub const MAX_UNACKED_FINALS: usize = 64;

/// Stream finals keyed by command identifier. Stream chunks
/// are kept in emission order across commands until a stream
/// ack covers them or the final ack ends the command.
#[derive(Default)]
pub struct ResultBuffer {
    finals: HashMap<String, BufferedStreamFinal>,
    chunks: VecDeque<(String, StreamChunk)>,
}

impl ResultBuffer {
    /// Store a stream final until acknowledged. Returns
    /// `false` without storing when the buffer already holds
    /// [`MAX_UNACKED_FINALS`] other finals: the caller still
    /// sends the frame, it just cannot promise a resend.
    /// Replacing an already-buffered final always succeeds.
    pub fn store_final(&mut self, command_id: &str, buffered: BufferedStreamFinal) -> bool {
        if !self.finals.contains_key(command_id) && self.finals.len() >= MAX_UNACKED_FINALS {
            return false;
        }
        self.finals.insert(command_id.to_owned(), buffered);
        true
    }

    /// Whether the finals buffer is at its cap, so a new
    /// dispatch's final could not be retained for resend.
    #[must_use]
    pub fn finals_full(&self) -> bool {
        self.finals.len() >= MAX_UNACKED_FINALS
    }

    /// Retain one emitted stream chunk until a stream ack
    /// covers it. Retention happens before the frame is queued
    /// for the writer, so a chunk lost with the channel is
    /// still here to resend after reconnect.
    pub fn store_chunk(&mut self, command_id: &str, chunk: StreamChunk) {
        self.chunks.push_back((command_id.to_owned(), chunk));
    }

    /// Drop retained chunks a stream ack covers: same command,
    /// same stream, and the chunk ends at or below the
    /// acknowledged next offset. A partial ack keeps the chunk
    /// whole, since the relay acknowledges whole chunks and
    /// dedups a resend by offset. Returns how many dropped.
    pub fn ack_stream(&mut self, command_id: &str, ack: StreamAck) -> usize {
        let before = self.chunks.len();
        self.chunks.retain(|(id, chunk)| {
            id != command_id
                || chunk.stream != ack.stream
                || chunk
                    .next_offset()
                    .is_none_or(|next| next > ack.next_offset)
        });
        before - self.chunks.len()
    }

    /// Unacknowledged stream chunks to resend after reconnect,
    /// in original emission order.
    #[must_use]
    pub fn pending_chunks(&self) -> Vec<(String, StreamChunk)> {
        self.chunks.iter().cloned().collect()
    }

    /// Number of retained unacknowledged stream chunks.
    #[must_use]
    pub fn chunk_len(&self) -> usize {
        self.chunks.len()
    }

    /// Drop a stream final on coordinator ack, with any
    /// chunks the final ack makes moot: the
    /// coordinator completed the waiter, so resending output
    /// for it would only answer unknown-command. Returns
    /// whether an outcome existed.
    pub fn ack(&mut self, command_id: &str) -> bool {
        let streamed = self.finals.remove(command_id).is_some();
        self.chunks.retain(|(id, _)| id != command_id);
        streamed
    }

    /// Unacknowledged stream finals to resend after reconnect.
    #[must_use]
    pub fn pending_finals(&self) -> Vec<(&str, &BufferedStreamFinal)> {
        self.finals
            .iter()
            .map(|(id, buffered)| (id.as_str(), buffered))
            .collect()
    }

    /// Number of unacknowledged outcomes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.finals.len()
    }

    /// Whether nothing awaits ack.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.finals.is_empty() && self.chunks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::AuditReport;
    use musecutor_protocol::stream::{OutputStream, StreamAck, StreamChunk};

    use super::{BufferedStreamFinal, MAX_UNACKED_FINALS, ResultBuffer};

    fn audit() -> AuditReport {
        AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
            rejection_reason: None,
        }
    }

    fn buffered_final() -> BufferedStreamFinal {
        BufferedStreamFinal {
            stream_final: musecutor_protocol::stream::StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 3,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: audit(),
        }
    }

    #[test]
    fn store_final_ack_pending() {
        let mut buffer = ResultBuffer::default();
        assert!(buffer.is_empty());
        buffer.store_final("c1", buffered_final());
        buffer.store_final("c2", buffered_final());
        assert_eq!(buffer.len(), 2);
        assert_eq!(buffer.pending_finals().len(), 2);
        assert!(buffer.ack("c1"));
        assert!(!buffer.ack("c1"));
        assert_eq!(buffer.len(), 1);
    }

    #[test]
    fn stream_chunks_prune_by_ack_and_resend_in_order() {
        let mut buffer = ResultBuffer::default();
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stdout, 0, b"hello"));
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stderr, 0, b"err"));
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stdout, 5, b"world"));
        buffer.store_chunk("c2", StreamChunk::new(OutputStream::Stdout, 0, b"other"));
        assert_eq!(buffer.chunk_len(), 4);
        assert!(!buffer.is_empty());

        // A partial ack keeps the chunk whole; the relay
        // acknowledges whole chunks, never half of one.
        let partial = StreamAck {
            stream: OutputStream::Stdout,
            next_offset: 3,
        };
        assert_eq!(buffer.ack_stream("c1", partial), 0);
        // Covering the first stdout chunk prunes only it: the
        // stderr chunk and the other command stay retained.
        let covered = StreamAck {
            stream: OutputStream::Stdout,
            next_offset: 5,
        };
        assert_eq!(buffer.ack_stream("c1", covered), 1);
        let pending = buffer.pending_chunks();
        assert_eq!(pending.len(), 3);
        assert_eq!(pending[0].1.stream, OutputStream::Stderr);
        assert_eq!(pending[1].1.offset, 5);
        assert_eq!(pending[2].0, "c2");

        // The final ack drops the command's remaining chunks
        // with its outcome; the other command is untouched.
        buffer.store_final(
            "c1",
            BufferedStreamFinal {
                stream_final: musecutor_protocol::stream::StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    signal: None,
                    stdout_bytes: 10,
                    stderr_bytes: 3,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                audit: audit(),
            },
        );
        assert!(buffer.ack("c1"));
        assert_eq!(buffer.chunk_len(), 1);
        assert_eq!(buffer.pending_chunks()[0].0, "c2");
    }

    #[test]
    fn finals_buffer_refuses_past_cap() {
        let mut buffer = ResultBuffer::default();
        for i in 0..MAX_UNACKED_FINALS {
            assert!(buffer.store_final(&format!("c{i}"), buffered_final()));
        }
        assert!(buffer.finals_full());
        assert_eq!(buffer.len(), MAX_UNACKED_FINALS);
        // A new final past the cap is refused, not buffered, so a
        // never-acking coordinator cannot grow this without bound.
        assert!(!buffer.store_final("overflow", buffered_final()));
        assert_eq!(buffer.len(), MAX_UNACKED_FINALS);
        // Replacing a buffered final and acking both still work,
        // and an ack frees room for a new final.
        assert!(buffer.store_final("c0", buffered_final()));
        assert!(buffer.ack("c0"));
        assert!(!buffer.finals_full());
        assert!(buffer.store_final("overflow", buffered_final()));
        assert_eq!(buffer.len(), MAX_UNACKED_FINALS);
    }
}
