//! Pending streamed commands awaiting executor output (#68).
//!
//! The command route registers a bounded relay queue by
//! `command_id` before dispatch; the channel handler offers
//! stream chunks and the final frame to it as they arrive.
//! Chunk dedup is by per-stream byte offset (#181): only the
//! next expected chunk is queued, duplicates and gaps are
//! answered with the current acknowledgement offset so the
//! executor can drop or resume correctly after a reconnect.
//! A full queue suspends the offering task instead of
//! dropping output, which is the coordinator half of the
//! decided backpressure rule; the HTTP relay draining the
//! queue is what ultimately unblocks the executor. The
//! suspension is bounded by [`RELAY_OFFER_DEADLINE`]: the
//! channel pump offers inline, so an unbounded wait would
//! let one non-reading client stall pings, acks, and cancel
//! frames for every command on that executor (#547). A
//! relay that cannot accept in time is cancelled instead:
//! its queue closes, the client body ends with a
//! `relay_stalled` error record, and the caller answers the
//! executor with a cancel frame.
//!
//! The channel handler offers stream and stream-final
//! frames to this registry and answers with stream acks
//! (#181); the command route registers relays before
//! dispatch and drains them incrementally over chunked
//! NDJSON HTTP (#68).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use musecutor_protocol::channel::AuditReport;
use musecutor_protocol::stream::{
    ChunkOutcome, OutputStream, StreamAck, StreamChunk, StreamFinal, StreamReceiver,
};
use tokio::sync::mpsc;

use crate::channel_registry::FrameSource;

/// Relay queue capacity in events per command. At the
/// protocol chunk size of 18 KiB raw this bounds queued
/// output near 144 KiB per command while absorbing bursts.
pub const STREAM_RELAY_QUEUE_CAPACITY: usize = 8;

/// Live relay cap for the registry (#396). Each entry queues
/// at most `STREAM_RELAY_QUEUE_CAPACITY` events (~144 KiB),
/// so 64 entries bound queued output near 9 MiB while staying
/// far above any executor's concurrent-command limit; an
/// approved session opening relays faster than they complete
/// is refused instead of growing coordinator memory.
pub const MAX_PENDING_STREAMS: usize = 64;

/// Longest an offer may wait for relay queue space before
/// the relay is cancelled as stalled (#547). The channel
/// pump offers inline, so this bounds how long one
/// non-reading client can delay pings, acks, other relays,
/// and cancel frames on the same executor channel; it sits
/// well under the executor's 20-second pong deadline, and
/// a client draining steadily frees a queue slot far
/// sooner than this.
pub const RELAY_OFFER_DEADLINE: Duration = Duration::from_secs(5);

/// Recorded output cap per stream for coordinator audit
/// (#405), matching the executor-local audit cap.
pub const AUDIT_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Why relay registration was refused (#396).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// A relay is already registered for this command.
    Duplicate,
    /// The registry already holds `MAX_PENDING_STREAMS`
    /// live relays.
    Full,
}

/// One event relayed toward the client for a streamed
/// command, in executor arrival order.
#[derive(Clone, Debug)]
pub enum StreamEvent {
    /// Next expected output chunk for its stream.
    Chunk(StreamChunk),
    /// End of the command. `complete` is whether every byte
    /// counted in the final totals was received; `false`
    /// means output was lost (for example a chunk abandoned
    /// at timeout) and the totals say how much.
    Final {
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report for the server-side table.
        audit: Box<AuditReport>,
        /// Whether received bytes match the final totals.
        complete: bool,
    },
}

/// Outcome of offering one chunk to the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayOutcome {
    /// Chunk queued; acknowledge `ack` to the executor.
    Queued {
        /// Acknowledgement at the new receiver state.
        ack: StreamAck,
    },
    /// Chunk already received (resend after reconnect); not
    /// queued again, acknowledge `ack` so the executor can
    /// drop it.
    Duplicate {
        /// Acknowledgement at the current receiver state.
        ack: StreamAck,
    },
    /// Chunk starts past the expected offset; not queued,
    /// acknowledge `ack` so the executor resumes from the
    /// gap instead of past it.
    Gap {
        /// Acknowledgement naming the expected offset.
        ack: StreamAck,
    },
    /// Chunk partially overlaps received bytes, is empty, or
    /// does not decode; not queued. A conforming executor
    /// never emits it.
    Malformed {
        /// Acknowledgement at the unchanged receiver state.
        ack: StreamAck,
    },
    /// No relay is registered for this command; nothing was
    /// queued and nothing may be acknowledged.
    UnknownCommand,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, never
    /// acknowledged, relay untouched (#542).
    WrongInstance,
    /// The relay consumer is gone (client disconnect); the
    /// entry is removed and the caller should cancel the
    /// command on the executor.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`] (client not reading); the
    /// entry is removed, its queue closes after the
    /// buffered events, and the caller should cancel the
    /// command on the executor (#547).
    ReceiverStalled,
}

/// Outcome of offering the final frame to the relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FinalOutcome {
    /// Final event queued and the entry removed.
    Queued {
        /// Whether received bytes match the final totals.
        complete: bool,
        /// Recorded stdout prefix from accepted chunks,
        /// capped at [`AUDIT_OUTPUT_CAP_BYTES`].
        recorded_stdout: Vec<u8>,
        /// Recorded stderr prefix, as stdout.
        recorded_stderr: Vec<u8>,
    },
    /// No relay is registered for this command.
    UnknownCommand,
    /// The frame's authenticated instance (or the audit
    /// report's identity) is not the instance/session the
    /// relay was admitted for; dropped, no audit row, relay
    /// untouched (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled,
}

/// Session a relay was admitted under, so revoking that
/// session can find and cancel its in-flight relays (#428).
#[derive(Clone, Debug)]
pub struct RelaySession {
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the relay dispatched to.
    pub machine: String,
    /// Executor user the relay dispatched to.
    pub user: String,
}

struct PendingStream {
    receiver: StreamReceiver,
    sender: mpsc::Sender<StreamEvent>,
    recorded_stdout: Vec<u8>,
    recorded_stderr: Vec<u8>,
}

/// One registry entry: the relay queue plus the session it
/// was admitted under, kept outside the async mutex so
/// revocation can match it without waiting on a chunk offer.
struct StreamEntry {
    session: Option<RelaySession>,
    pending: Arc<tokio::sync::Mutex<PendingStream>>,
}

/// Relay queues by command identifier. Interior locking
/// keeps registration synchronous while offering a chunk may
/// suspend on a full queue without holding the registry.
#[derive(Default)]
pub struct PendingStreams {
    entries: Mutex<HashMap<String, StreamEntry>>,
    /// Commands whose relay was cancelled as stalled, so
    /// the relay task ending their client body can name
    /// `relay_stalled` instead of `session_revoked` (#547).
    /// Taken by that task on every exit path.
    stalled: Mutex<HashSet<String>>,
    /// Commands whose relay was cancelled because their
    /// executor instance disconnected and did not reconnect
    /// within the grace period, so the relay task ending
    /// their client body can name `executor_disconnected`
    /// instead of `session_revoked` (#599). Taken by that
    /// task on every exit path.
    disconnected: Mutex<HashSet<String>>,
}

impl PendingStreams {
    /// Register a relay for `command_id` with the default
    /// queue capacity.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Duplicate`] when a relay is already
    /// registered for the command, [`RegisterError::Full`]
    /// at the live-relay cap.
    pub fn register(&self, command_id: &str) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_with_capacity(command_id, STREAM_RELAY_QUEUE_CAPACITY)
    }

    /// Register a relay admitted under an approved session,
    /// so session revocation can cancel it (#428).
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingStreams::register`].
    pub fn register_for_session(
        &self,
        command_id: &str,
        session: RelaySession,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_inner(command_id, STREAM_RELAY_QUEUE_CAPACITY, Some(session))
    }

    /// Register a relay with an explicit queue capacity.
    /// A capacity of zero is treated as one, matching the
    /// bounded-channel minimum.
    ///
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingStreams::register`].
    pub fn register_with_capacity(
        &self,
        command_id: &str,
        capacity: usize,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_inner(command_id, capacity, None)
    }

    fn register_inner(
        &self,
        command_id: &str,
        capacity: usize,
        session: Option<RelaySession>,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let entry = StreamEntry {
            session,
            pending: Arc::new(tokio::sync::Mutex::new(PendingStream {
                receiver: StreamReceiver::default(),
                sender,
                recorded_stdout: Vec::new(),
                recorded_stderr: Vec::new(),
            })),
        };
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries.contains_key(command_id) {
            return Err(RegisterError::Duplicate);
        }
        if entries.len() >= MAX_PENDING_STREAMS {
            return Err(RegisterError::Full);
        }
        entries.insert(command_id.to_owned(), entry);
        Ok(receiver)
    }

    /// Drop the relay for `command_id`, closing its event
    /// queue. Returns whether one existed. The consumer
    /// sees the queue end without a final event.
    ///
    pub fn cancel(&self, command_id: &str) -> bool {
        crate::lock_unpoisoned(&self.entries)
            .remove(command_id)
            .is_some()
    }

    /// Drop every relay admitted under session `jti`,
    /// closing their event queues, and return each dropped
    /// relay's `(command_id, session)` so the caller can
    /// dispatch a cancel frame to its executor (#428).
    /// Relays of other sessions and relays registered
    /// without a session are untouched.
    ///
    pub fn cancel_session(&self, jti: &str) -> Vec<(String, RelaySession)> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .session
                    .as_ref()
                    .is_some_and(|session| session.jti == jti)
            })
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| {
                entries
                    .remove(&id)
                    .and_then(|entry| entry.session.map(|session| (id, session)))
            })
            .collect()
    }

    /// Whether `command_id`'s relay was cancelled as
    /// stalled, clearing the mark (#547). The relay task
    /// calls this when its event queue ends and again on
    /// exit, so marks never accumulate.
    pub fn take_stalled(&self, command_id: &str) -> bool {
        crate::lock_unpoisoned(&self.stalled).remove(command_id)
    }

    /// Drop every relay dispatched to executor instance
    /// `(machine, user)`, closing their event queues and
    /// marking each `executor_disconnected` for its relay
    /// task (#599). Called only after the instance's channel
    /// closed and no reconnect arrived within the grace
    /// period, so a transient channel drop still resumes
    /// (#68) while a dead executor fails its in-flight
    /// commands promptly instead of at the relay deadline.
    /// Returns the dropped command identifiers.
    pub fn cancel_instance(&self, machine: &str, user: &str) -> Vec<String> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .session
                    .as_ref()
                    .is_some_and(|session| session.machine == machine && session.user == user)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut disconnected = crate::lock_unpoisoned(&self.disconnected);
        for id in &ids {
            entries.remove(id);
            disconnected.insert(id.clone());
        }
        ids
    }

    /// Whether `command_id`'s relay was cancelled for
    /// executor disconnect, clearing the mark (#599).
    pub fn take_disconnected(&self, command_id: &str) -> bool {
        crate::lock_unpoisoned(&self.disconnected).remove(command_id)
    }

    fn mark_stalled(&self, command_id: &str) {
        crate::lock_unpoisoned(&self.stalled).insert(command_id.to_owned());
    }

    fn entry(
        &self,
        command_id: &str,
    ) -> Option<(Option<RelaySession>, Arc<tokio::sync::Mutex<PendingStream>>)> {
        crate::lock_unpoisoned(&self.entries)
            .get(command_id)
            .map(|entry| (entry.session.clone(), Arc::clone(&entry.pending)))
    }

    /// Whether `source` may feed a relay admitted under
    /// `session`. Production relays always carry a session;
    /// a sessionless relay exists only in tests and is
    /// unbound.
    fn source_admitted(session: Option<&RelaySession>, source: &FrameSource) -> bool {
        session
            .is_none_or(|session| session.machine == source.machine && session.user == source.user)
    }

    fn remove_if_same(&self, command_id: &str, entry: &Arc<tokio::sync::Mutex<PendingStream>>) {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries
            .get(command_id)
            .is_some_and(|current| Arc::ptr_eq(&current.pending, entry))
        {
            entries.remove(command_id);
        }
    }

    /// Offer one chunk from the executor. Only the next
    /// expected chunk per stream is queued; queueing
    /// suspends while the bounded relay queue is full, and
    /// the receiver state advances only once queue space is
    /// reserved, so a consumer disappearing mid-wait does
    /// not acknowledge bytes nobody received.
    pub async fn offer_chunk(
        &self,
        source: &FrameSource,
        command_id: &str,
        chunk: StreamChunk,
    ) -> RelayOutcome {
        self.offer_chunk_with_deadline(source, command_id, chunk, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_chunk_with_deadline(
        &self,
        source: &FrameSource,
        command_id: &str,
        chunk: StreamChunk,
        deadline: Duration,
    ) -> RelayOutcome {
        let Some((session, entry)) = self.entry(command_id) else {
            return RelayOutcome::UnknownCommand;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return RelayOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        let ack = pending.receiver.ack(chunk.stream);
        match pending.receiver.classify(&chunk) {
            ChunkOutcome::Duplicate => RelayOutcome::Duplicate { ack },
            ChunkOutcome::Gap { .. } => RelayOutcome::Gap { ack },
            ChunkOutcome::Malformed => RelayOutcome::Malformed { ack },
            ChunkOutcome::Accepted => {
                // Clone the sender so the permit does not borrow
                // `pending` while the receiver state advances.
                let sender = pending.sender.clone();
                let permit = match tokio::time::timeout(deadline, sender.reserve()).await {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        drop(pending);
                        self.remove_if_same(command_id, &entry);
                        return RelayOutcome::ReceiverGone;
                    }
                    Err(_elapsed) => {
                        drop(pending);
                        self.remove_if_same(command_id, &entry);
                        self.mark_stalled(command_id);
                        return RelayOutcome::ReceiverStalled;
                    }
                };
                let outcome = pending.receiver.accept(&chunk);
                debug_assert_eq!(outcome, ChunkOutcome::Accepted);
                // Record the capped prefix for coordinator
                // audit (#405) from accepted chunks only, so
                // duplicates and gaps never double-record.
                if let Ok(bytes) = chunk.data_bytes() {
                    let recorded = match chunk.stream {
                        OutputStream::Stdout => &mut pending.recorded_stdout,
                        OutputStream::Stderr => &mut pending.recorded_stderr,
                    };
                    let room = AUDIT_OUTPUT_CAP_BYTES.saturating_sub(recorded.len());
                    recorded.extend_from_slice(&bytes[..bytes.len().min(room)]);
                }
                let ack = pending.receiver.ack(chunk.stream);
                permit.send(StreamEvent::Chunk(chunk));
                RelayOutcome::Queued { ack }
            }
        }
    }

    /// Offer the final frame. The final event is queued
    /// after every accepted chunk and the entry is removed;
    /// queueing suspends while the relay queue is full.
    pub async fn offer_final(
        &self,
        source: &FrameSource,
        command_id: &str,
        stream_final: StreamFinal,
        audit: AuditReport,
    ) -> FinalOutcome {
        self.offer_final_with_deadline(
            source,
            command_id,
            stream_final,
            audit,
            RELAY_OFFER_DEADLINE,
        )
        .await
    }

    async fn offer_final_with_deadline(
        &self,
        source: &FrameSource,
        command_id: &str,
        stream_final: StreamFinal,
        audit: AuditReport,
        deadline: Duration,
    ) -> FinalOutcome {
        let Some((session, entry)) = self.entry(command_id) else {
            return FinalOutcome::UnknownCommand;
        };
        // The audit report must name the sending instance and,
        // for a session relay, the session it was admitted
        // under; anything else is a forged final (#542).
        let audit_admitted = audit.machine == source.machine
            && audit.user == source.user
            && session
                .as_ref()
                .is_none_or(|session| session.jti == audit.jti);
        if !Self::source_admitted(session.as_ref(), source) || !audit_admitted {
            return FinalOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        let complete = pending.receiver.next_offset(OutputStream::Stdout)
            == stream_final.stdout_bytes
            && pending.receiver.next_offset(OutputStream::Stderr) == stream_final.stderr_bytes;
        let sender = pending.sender.clone();
        let permit = match tokio::time::timeout(deadline, sender.reserve()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                drop(pending);
                self.remove_if_same(command_id, &entry);
                return FinalOutcome::ReceiverGone;
            }
            Err(_elapsed) => {
                drop(pending);
                self.remove_if_same(command_id, &entry);
                self.mark_stalled(command_id);
                return FinalOutcome::ReceiverStalled;
            }
        };
        permit.send(StreamEvent::Final {
            stream_final,
            audit: Box::new(audit),
            complete,
        });
        let recorded_stdout = std::mem::take(&mut pending.recorded_stdout);
        let recorded_stderr = std::mem::take(&mut pending.recorded_stderr);
        drop(pending);
        self.remove_if_same(command_id, &entry);
        FinalOutcome::Queued {
            complete,
            recorded_stdout,
            recorded_stderr,
        }
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::AuditReport;
    use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

    use crate::channel_registry::FrameSource;

    use super::{
        FinalOutcome, MAX_PENDING_STREAMS, PendingStreams, RegisterError, RelayOutcome,
        RelaySession, StreamEvent,
    };

    fn source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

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

    fn final_frame(stdout_bytes: u64, stderr_bytes: u64) -> StreamFinal {
        StreamFinal {
            exit_code: Some(0),
            timed_out: false,
            cancelled: false,
            signal: None,
            stdout_bytes,
            stderr_bytes,
            stdout_sha384_hex: "ab".to_owned(),
            stderr_sha384_hex: "cd".to_owned(),
        }
    }

    #[tokio::test]
    async fn chunks_dedup_gap_and_ack_per_stream() {
        let pending = PendingStreams::default();
        let mut events = pending.register("c1").unwrap();
        assert_eq!(pending.register("c1").err(), Some(RegisterError::Duplicate));

        let first = StreamChunk::new(OutputStream::Stdout, 0, b"hello");
        let RelayOutcome::Queued { ack } =
            pending.offer_chunk(&source(), "c1", first.clone()).await
        else {
            panic!("first chunk queued");
        };
        assert_eq!(ack.next_offset, 5);
        // Resend after reconnect: dropped, re-acknowledged.
        let RelayOutcome::Duplicate { ack } = pending.offer_chunk(&source(), "c1", first).await
        else {
            panic!("duplicate chunk");
        };
        assert_eq!(ack.next_offset, 5);
        let gap = StreamChunk::new(OutputStream::Stdout, 10, b"world");
        let RelayOutcome::Gap { ack } = pending.offer_chunk(&source(), "c1", gap).await else {
            panic!("gap chunk");
        };
        assert_eq!(ack.next_offset, 5);
        let overlap = StreamChunk::new(OutputStream::Stdout, 3, b"lo wo");
        assert!(matches!(
            pending.offer_chunk(&source(), "c1", overlap).await,
            RelayOutcome::Malformed { .. }
        ));
        // Stderr advances independently.
        let err = StreamChunk::new(OutputStream::Stderr, 0, b"e");
        assert!(matches!(
            pending.offer_chunk(&source(), "c1", err).await,
            RelayOutcome::Queued { .. }
        ));
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "nope",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::UnknownCommand
        );

        // Only accepted chunks were queued, in arrival order.
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn final_reports_completeness_and_removes_entry() {
        let pending = PendingStreams::default();
        let mut events = pending.register("c1").unwrap();
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
            )
            .await;
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(5, 0), audit())
                .await,
            FinalOutcome::Queued {
                complete: true,
                recorded_stdout: b"hello".to_vec(),
                recorded_stderr: Vec::new(),
            }
        );
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        let Some(StreamEvent::Final { complete, .. }) = events.recv().await else {
            panic!("final event");
        };
        assert!(complete);
        // Entry removed: a resent final is unknown, and the
        // queue closes after the final event.
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(5, 0), audit())
                .await,
            FinalOutcome::UnknownCommand
        );
        assert!(events.recv().await.is_none());

        // Totals beyond received bytes declare the loss.
        let mut events = pending.register("c2").unwrap();
        pending
            .offer_chunk(
                &source(),
                "c2",
                StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            )
            .await;
        assert_eq!(
            pending
                .offer_final(&source(), "c2", final_frame(9, 0), audit())
                .await,
            FinalOutcome::Queued {
                complete: false,
                recorded_stdout: b"hi".to_vec(),
                recorded_stderr: Vec::new(),
            }
        );
        events.recv().await;
        let Some(StreamEvent::Final { complete, .. }) = events.recv().await else {
            panic!("final event");
        };
        assert!(!complete);
    }

    #[tokio::test]
    async fn full_queue_suspends_until_drained() {
        let pending = std::sync::Arc::new(PendingStreams::default());
        let mut events = pending.register_with_capacity("c1", 1).unwrap();
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        // A duplicate is answered without queue space.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"a")
                )
                .await,
            RelayOutcome::Duplicate { .. }
        ));
        let offering = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move {
                pending
                    .offer_chunk(
                        &source(),
                        "c1",
                        StreamChunk::new(OutputStream::Stdout, 1, b"b"),
                    )
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!offering.is_finished());
        events.recv().await;
        assert!(matches!(
            offering.await.unwrap(),
            RelayOutcome::Queued { .. }
        ));
        let Some(StreamEvent::Chunk(chunk)) = events.recv().await else {
            panic!("second chunk");
        };
        assert_eq!(chunk.offset, 1);
    }

    #[tokio::test]
    async fn receiver_gone_and_cancel_close_the_relay() {
        let pending = PendingStreams::default();
        let events = pending.register("c1").unwrap();
        drop(events);
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::ReceiverGone
        );
        // Entry removed with the gone receiver.
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(0, 0), audit())
                .await,
            FinalOutcome::UnknownCommand
        );

        let mut events = pending.register("c2").unwrap();
        assert!(pending.cancel("c2"));
        assert!(!pending.cancel("c2"));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test]
    async fn stalled_relay_is_cancelled_and_others_unaffected() {
        // #547: a non-reading client fills its relay queue;
        // the next offer must time out and cancel only that
        // relay instead of suspending the channel pump
        // behind it, while a concurrent command still relays.
        let pending = PendingStreams::default();
        let mut stalled_events = pending.register_with_capacity("c1", 1).unwrap();
        let mut other_events = pending.register("c2").unwrap();
        let short = std::time::Duration::from_millis(50);
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        assert_eq!(
            pending
                .offer_chunk_with_deadline(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 1, b"b"),
                    short,
                )
                .await,
            RelayOutcome::ReceiverStalled
        );
        assert!(pending.take_stalled("c1"));
        assert!(!pending.take_stalled("c1"));
        // Buffered events still drain, then the queue closes
        // so the client body ends instead of hanging.
        assert!(matches!(
            stalled_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        assert!(stalled_events.recv().await.is_none());
        // The entry is gone: later frames are unknown, never
        // acknowledged.
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 1, b"b")
                )
                .await,
            RelayOutcome::UnknownCommand
        );
        // A concurrent command relays normally.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c2",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(
            other_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        // A final offered to a full queue stalls the same way.
        let mut final_events = pending.register_with_capacity("c3", 1).unwrap();
        pending
            .offer_chunk(
                &source(),
                "c3",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        assert_eq!(
            pending
                .offer_final_with_deadline(&source(), "c3", final_frame(1, 0), audit(), short)
                .await,
            FinalOutcome::ReceiverStalled
        );
        assert!(matches!(
            final_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        assert!(final_events.recv().await.is_none());
    }

    #[tokio::test]
    async fn cancel_instance_drops_only_that_instances_relays() {
        // #599: executor disconnect past the reconnect grace
        // fails only that instance's in-flight relays, each
        // marked so its client body names
        // `executor_disconnected`.
        let pending = PendingStreams::default();
        let session = |machine: &str| RelaySession {
            jti: "j".to_owned(),
            machine: machine.to_owned(),
            user: "carol".to_owned(),
        };
        let mut dead = pending
            .register_for_session("c1", session("host-a"))
            .unwrap();
        let mut live = pending
            .register_for_session("c2", session("host-b"))
            .unwrap();
        assert_eq!(pending.cancel_instance("host-a", "carol"), vec!["c1"]);
        assert!(dead.recv().await.is_none());
        assert!(pending.take_disconnected("c1"));
        assert!(!pending.take_disconnected("c1"));
        assert!(!pending.take_disconnected("c2"));
        // The other instance's relay still completes.
        assert!(matches!(
            pending
                .offer_chunk(
                    &FrameSource {
                        machine: "host-b".to_owned(),
                        user: "carol".to_owned(),
                        generation: 1,
                    },
                    "c2",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x"),
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(live.recv().await, Some(StreamEvent::Chunk(_))));
        // Cancelling again is a no-op.
        assert_eq!(
            pending.cancel_instance("host-a", "carol"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn registration_refuses_past_the_live_relay_cap() {
        let pending = PendingStreams::default();
        let mut held = Vec::new();
        for index in 0..MAX_PENDING_STREAMS {
            held.push(pending.register(&format!("c{index}")).unwrap());
        }
        assert_eq!(
            pending.register("one-too-many").err(),
            Some(RegisterError::Full)
        );
        // A duplicate at the cap still reports as duplicate,
        // and freeing one entry admits a new relay.
        assert_eq!(pending.register("c0").err(), Some(RegisterError::Duplicate));
        assert!(pending.cancel("c0"));
        held.push(pending.register("one-too-many").unwrap());
    }

    #[tokio::test]
    async fn cross_instance_frames_are_refused_and_relay_untouched() {
        // #542: a relay admitted for host-a/carol refuses
        // chunks and finals from another allowlisted instance,
        // and a final whose audit report names another
        // session; the legitimate instance still completes it.
        let pending = PendingStreams::default();
        let mut events = pending
            .register_for_session(
                "c1",
                RelaySession {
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
        assert_eq!(
            pending
                .offer_chunk(
                    &intruder,
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"evil"),
                )
                .await,
            RelayOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_final(&intruder, "c1", final_frame(4, 0), audit())
                .await,
            FinalOutcome::WrongInstance
        );
        // Right instance, wrong session in the audit report.
        let mut forged = audit();
        forged.jti = "other-session".to_owned();
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(0, 0), forged)
                .await,
            FinalOutcome::WrongInstance
        );
        assert!(events.try_recv().is_err());
        // The admitted instance completes normally afterwards.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(
            pending
                .offer_final(&source(), "c1", final_frame(5, 0), audit())
                .await,
            FinalOutcome::Queued { complete: true, .. }
        ));
    }
}
