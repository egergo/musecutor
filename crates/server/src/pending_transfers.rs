//! Pending file transfers awaiting executor frames (#58).
//!
//! A transfer route registers a bounded relay queue by
//! transfer ID before dispatch; the channel handler offers
//! executor transfer acknowledgements, download chunks,
//! completion trailers, and aborts to it as they arrive.
//! Download chunk dedup is by byte offset (#181): only the
//! next expected chunk is queued, and duplicates, gaps, and
//! malformed chunks are answered with the current
//! acknowledgement offset so the executor can drop or resume
//! correctly after a reconnect. Upload acknowledgements are
//! relayed when they advance, so a resent or regressed
//! acknowledgement cannot move a client resume point
//! backwards; the first acknowledgement and one explicitly
//! expected acknowledgement are relayed even when they do
//! not advance, because the start acknowledgement (the
//! admission and resume offset, possibly zero) and the
//! completion acknowledgement (the full size, already
//! acknowledged by the last chunk) are the only signals
//! those transitions happened. A full queue suspends the
//! offering task instead of dropping a frame, which is the
//! coordinator half of the decided backpressure rule; the
//! HTTP relay draining the queue is what ultimately
//! unblocks the executor. The suspension is bounded by
//! [`RELAY_OFFER_DEADLINE`]: the channel pump offers
//! inline, so an unbounded wait would let one non-reading
//! client, or a flood of advancing acknowledgements, stall
//! pings, acks, and aborts for every transfer on that
//! executor (#547). A relay that cannot accept in time is
//! cancelled instead: its queue closes and the caller
//! aborts the transfer on the executor.
//!
//! The channel handler offers transfer frames to this
//! registry and answers download chunks with transfer acks
//! (#181). The transfer routes register and drain relays
//! (#336); client transport is a later #58 slice.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use musecutor_protocol::transfer::{
    TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
};
use tokio::sync::mpsc;

use crate::channel_registry::FrameSource;

/// Relay queue capacity in events per transfer. At the
/// protocol chunk size of 18 KiB raw this bounds queued
/// download data near 144 KiB per transfer while absorbing
/// bursts.
pub const TRANSFER_RELAY_QUEUE_CAPACITY: usize = 8;

/// Live relay cap for the registry (#396). Each entry queues
/// at most `TRANSFER_RELAY_QUEUE_CAPACITY` events (~144 KiB
/// of download data), so 64 entries bound queued data near
/// 9 MiB; an approved session opening transfers faster than
/// they complete is refused instead of growing coordinator
/// memory without bound.
pub const MAX_PENDING_TRANSFERS: usize = 64;

/// Longest an offer may wait for relay queue space before
/// the relay is cancelled as stalled (#547), matching the
/// pending-stream offer deadline: the channel pump offers
/// inline, so this bounds how long one non-reading client
/// or acknowledgement flood can delay pings and other
/// relays on the same executor channel.
pub const RELAY_OFFER_DEADLINE: Duration = Duration::from_secs(5);

/// Why relay registration was refused (#396).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// A relay is already registered for this transfer.
    Duplicate,
    /// The registry already holds `MAX_PENDING_TRANSFERS`
    /// live relays.
    Full,
}

/// One event relayed toward the client for a file transfer,
/// in executor arrival order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferEvent {
    /// Advancing upload acknowledgement from the executor.
    Ack(TransferAck),
    /// Next expected download chunk.
    Chunk(TransferChunk),
    /// End of the transfer with actual size and whole-file
    /// SHA-384. Terminal: the relay entry is removed.
    Complete(TransferTrailer),
    /// Transfer aborted before completion. Terminal: the
    /// relay entry is removed.
    Abort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
}

/// Outcome of offering one download chunk to the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkOutcome {
    /// Chunk queued; acknowledge `ack` to the executor.
    Queued {
        /// Acknowledgement at the new receiver state.
        ack: u64,
    },
    /// Chunk already received (resend after reconnect); not
    /// queued again, acknowledge `ack` so the executor can
    /// drop it.
    Duplicate {
        /// Acknowledgement at the current receiver state.
        ack: u64,
    },
    /// Chunk starts past the expected offset; not queued,
    /// acknowledge `ack` so the executor resumes from the
    /// gap instead of past it.
    Gap {
        /// Acknowledgement naming the expected offset.
        ack: u64,
    },
    /// Chunk partially overlaps received bytes, is empty,
    /// does not decode, or exceeds the chunk cap; not
    /// queued. A conforming executor never emits it.
    Malformed {
        /// Acknowledgement at the unchanged receiver state.
        ack: u64,
    },
    /// No relay is registered for this transfer; nothing
    /// was queued and nothing may be acknowledged.
    UnknownTransfer,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, never
    /// acknowledged, relay untouched (#542).
    WrongInstance,
    /// The relay consumer is gone (client disconnect); the
    /// entry is removed and the caller should abort the
    /// transfer on the executor.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`] (client not reading); the
    /// entry is removed, its queue closes after the
    /// buffered events, and the caller should abort the
    /// transfer on the executor (#547).
    ReceiverStalled,
}

/// Outcome of offering one upload acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    /// Acknowledgement queued for the client: it advanced,
    /// or it was the first or an explicitly expected
    /// acknowledgement.
    Queued,
    /// Acknowledgement did not advance past the last relayed
    /// offset and none was expected; not queued again.
    Duplicate,
    /// No relay is registered for this transfer.
    UnknownTransfer,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, relay untouched
    /// (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled,
}

/// Outcome of offering a terminal completion or abort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalOutcome {
    /// Terminal event queued and the entry removed.
    Queued,
    /// Completion trailer hash is malformed; not queued
    /// and the entry remains registered.
    Malformed,
    /// No relay is registered for this transfer.
    UnknownTransfer,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, relay untouched
    /// (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled,
}

/// Session a download relay was admitted under, so
/// revoking that session can find and abort it (#428).
#[derive(Clone, Debug)]
pub struct RelaySession {
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the relay dispatched to.
    pub machine: String,
    /// Executor user the relay dispatched to.
    pub user: String,
}

/// Why a bounded queue-space reservation was refused
/// (#547).
enum ReserveRefusal {
    ReceiverGone,
    ReceiverStalled,
}

struct PendingTransfer {
    next_chunk_offset: u64,
    acked_offset: u64,
    // Relay the next acknowledgement even when it does not
    // advance: set at registration for the start
    // acknowledgement and by `expect_ack` before a completion
    // trailer is dispatched, cleared once one is queued.
    relay_next_ack: bool,
    sender: mpsc::Sender<TransferEvent>,
}

/// One registry entry: the relay queue plus the session it
/// was admitted under, kept outside the async mutex so
/// revocation can match it without waiting on a chunk offer.
struct TransferEntry {
    session: Option<RelaySession>,
    pending: Arc<tokio::sync::Mutex<PendingTransfer>>,
}

/// Relay queues by transfer identifier. Interior locking
/// keeps registration synchronous while offering a frame may
/// suspend on a full queue without holding the registry.
#[derive(Default)]
pub struct PendingTransfers {
    entries: Mutex<HashMap<String, TransferEntry>>,
    /// Transfers whose relay was cancelled as stalled, so
    /// the consumer ending the client body can name
    /// `relay_stalled` (#547). Taken by that consumer.
    stalled: Mutex<HashSet<String>>,
}

impl PendingTransfers {
    /// Register a relay for `transfer_id` with the default
    /// queue capacity.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Duplicate`] when a relay is already
    /// registered for the transfer, [`RegisterError::Full`]
    /// at the live-relay cap.
    ///
    pub fn register(
        &self,
        transfer_id: &str,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity(transfer_id, TRANSFER_RELAY_QUEUE_CAPACITY)
    }

    /// Register a download relay at the client's resume
    /// offset: chunks the executor resends at or below it
    /// dedup as duplicates and are acknowledged at the
    /// resume offset, and only the next expected chunk
    /// queues toward the client (#337).
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_at(
        &self,
        transfer_id: &str,
        resume_offset: u64,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity_at(transfer_id, TRANSFER_RELAY_QUEUE_CAPACITY, resume_offset)
    }

    /// Register a download relay at the client's resume
    /// offset, admitted under an approved session, so
    /// session revocation can abort it (#428).
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_at_for_session(
        &self,
        transfer_id: &str,
        resume_offset: u64,
        session: RelaySession,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_inner(
            transfer_id,
            TRANSFER_RELAY_QUEUE_CAPACITY,
            resume_offset,
            Some(session),
        )
    }

    /// Register a relay with an explicit queue capacity.
    /// A capacity of zero is treated as one, matching the
    /// bounded-channel minimum.
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_with_capacity(
        &self,
        transfer_id: &str,
        capacity: usize,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity_at(transfer_id, capacity, 0)
    }

    fn register_with_capacity_at(
        &self,
        transfer_id: &str,
        capacity: usize,
        resume_offset: u64,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_inner(transfer_id, capacity, resume_offset, None)
    }

    fn register_inner(
        &self,
        transfer_id: &str,
        capacity: usize,
        resume_offset: u64,
        session: Option<RelaySession>,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let entry = TransferEntry {
            session,
            pending: Arc::new(tokio::sync::Mutex::new(PendingTransfer {
                next_chunk_offset: resume_offset,
                acked_offset: 0,
                relay_next_ack: true,
                sender,
            })),
        };
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries.contains_key(transfer_id) {
            return Err(RegisterError::Duplicate);
        }
        if entries.len() >= MAX_PENDING_TRANSFERS {
            return Err(RegisterError::Full);
        }
        entries.insert(transfer_id.to_owned(), entry);
        Ok(receiver)
    }

    /// Drop the relay for `transfer_id`, closing its event
    /// queue. Returns whether one existed. The consumer
    /// sees the queue end without a terminal event.
    ///
    pub fn cancel(&self, transfer_id: &str) -> bool {
        crate::lock_unpoisoned(&self.entries)
            .remove(transfer_id)
            .is_some()
    }

    /// Drop every relay admitted under session `jti`,
    /// closing their event queues, and return each dropped
    /// relay's `(transfer_id, session)` so the caller can
    /// dispatch a transfer abort to its executor (#428).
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

    /// Drop every relay dispatched to executor instance
    /// `(machine, user)`, closing their event queues (#599).
    /// Called only after the instance's channel closed and
    /// no reconnect arrived within the grace period, so a
    /// transient channel drop still resumes (#181) while a
    /// dead executor ends its in-flight transfer bodies
    /// promptly instead of at their deadlines. Held uploads
    /// are not relays and stay resumable under a fresh
    /// session (#550). Returns the dropped transfer
    /// identifiers.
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
        for id in &ids {
            entries.remove(id);
        }
        ids
    }

    /// Expect one acknowledgement for `transfer_id` to be
    /// relayed even when it does not advance past the last
    /// relayed offset. The transfer route calls this before
    /// dispatching an upload completion trailer: the
    /// executor answers a landed upload with an
    /// acknowledgement at the full size, which the last chunk
    /// acknowledgement already reached, and that answer is
    /// the only landing confirmation. Returns whether a
    /// relay is registered for the transfer.
    pub async fn expect_ack(&self, transfer_id: &str) -> bool {
        let Some((_, entry)) = self.entry(transfer_id) else {
            return false;
        };
        entry.lock().await.relay_next_ack = true;
        true
    }

    /// Whether `transfer_id`'s relay was cancelled as
    /// stalled, clearing the mark (#547).
    pub fn take_stalled(&self, transfer_id: &str) -> bool {
        crate::lock_unpoisoned(&self.stalled).remove(transfer_id)
    }

    fn mark_stalled(&self, transfer_id: &str) {
        crate::lock_unpoisoned(&self.stalled).insert(transfer_id.to_owned());
    }

    fn entry(
        &self,
        transfer_id: &str,
    ) -> Option<(
        Option<RelaySession>,
        Arc<tokio::sync::Mutex<PendingTransfer>>,
    )> {
        crate::lock_unpoisoned(&self.entries)
            .get(transfer_id)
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

    fn remove_if_same(&self, transfer_id: &str, entry: &Arc<tokio::sync::Mutex<PendingTransfer>>) {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries
            .get(transfer_id)
            .is_some_and(|current| Arc::ptr_eq(&current.pending, entry))
        {
            entries.remove(transfer_id);
        }
    }

    /// Reserve relay queue space within `deadline`,
    /// cancelling the relay as stalled when the queue stays
    /// full (#547).
    async fn reserve_bounded(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        sender: mpsc::Sender<TransferEvent>,
        deadline: Duration,
    ) -> Result<mpsc::OwnedPermit<TransferEvent>, ReserveRefusal> {
        match tokio::time::timeout(deadline, sender.reserve_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => {
                self.remove_if_same(transfer_id, entry);
                Err(ReserveRefusal::ReceiverGone)
            }
            Err(_elapsed) => {
                self.remove_if_same(transfer_id, entry);
                self.mark_stalled(transfer_id);
                Err(ReserveRefusal::ReceiverStalled)
            }
        }
    }

    /// Offer one download chunk from the executor. Only the
    /// next expected chunk is queued; queueing suspends
    /// while the bounded relay queue is full, and the
    /// receiver state advances only once queue space is
    /// reserved, so a consumer disappearing mid-wait does
    /// not acknowledge bytes nobody received.
    pub async fn offer_chunk(&self, source: &FrameSource, chunk: TransferChunk) -> ChunkOutcome {
        self.offer_chunk_with_deadline(source, chunk, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_chunk_with_deadline(
        &self,
        source: &FrameSource,
        chunk: TransferChunk,
        deadline: Duration,
    ) -> ChunkOutcome {
        let transfer_id = chunk.transfer_id.clone();
        let Some((session, entry)) = self.entry(&transfer_id) else {
            return ChunkOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return ChunkOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        let ack = pending.next_chunk_offset;
        let Some(next_offset) = chunk.next_offset() else {
            return ChunkOutcome::Malformed { ack };
        };
        if chunk.offset == next_offset {
            return ChunkOutcome::Malformed { ack };
        }
        if chunk.offset > ack {
            return ChunkOutcome::Gap { ack };
        }
        if next_offset <= ack {
            return ChunkOutcome::Duplicate { ack };
        }
        if chunk.offset < ack {
            return ChunkOutcome::Malformed { ack };
        }
        // Clone the sender so the permit does not borrow
        // `pending` while the receiver state advances.
        let sender = pending.sender.clone();
        let permit = match self
            .reserve_bounded(&transfer_id, &entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return ChunkOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return ChunkOutcome::ReceiverStalled;
            }
        };
        pending.next_chunk_offset = next_offset;
        permit.send(TransferEvent::Chunk(chunk));
        ChunkOutcome::Queued { ack: next_offset }
    }

    /// Offer one upload acknowledgement from the executor.
    /// An acknowledgement advancing past the last relayed
    /// offset is queued, as is the first acknowledgement and
    /// one made expected with [`Self::expect_ack`]; any other
    /// non-advancing acknowledgement is a duplicate. Queueing
    /// suspends while the bounded relay queue is full, and
    /// the relayed offset advances only once queue space is
    /// reserved.
    pub async fn offer_ack(&self, source: &FrameSource, ack: TransferAck) -> AckOutcome {
        self.offer_ack_with_deadline(source, ack, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_ack_with_deadline(
        &self,
        source: &FrameSource,
        ack: TransferAck,
        deadline: Duration,
    ) -> AckOutcome {
        let transfer_id = ack.transfer_id.clone();
        let Some((session, entry)) = self.entry(&transfer_id) else {
            return AckOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return AckOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        if ack.next_offset <= pending.acked_offset && !pending.relay_next_ack {
            return AckOutcome::Duplicate;
        }
        let sender = pending.sender.clone();
        let permit = match self
            .reserve_bounded(&transfer_id, &entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return AckOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return AckOutcome::ReceiverStalled;
            }
        };
        pending.acked_offset = pending.acked_offset.max(ack.next_offset);
        pending.relay_next_ack = false;
        permit.send(TransferEvent::Ack(ack));
        AckOutcome::Queued
    }

    /// Offer the completion trailer. A malformed trailer
    /// hash is refused without queueing or removing the
    /// entry. A queued completion is terminal: it follows
    /// every accepted chunk and the entry is removed.
    pub async fn offer_complete(
        &self,
        source: &FrameSource,
        trailer: TransferTrailer,
    ) -> TerminalOutcome {
        let transfer_id = trailer.transfer_id.clone();
        let Some((session, entry)) = self.entry(&transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return TerminalOutcome::WrongInstance;
        }
        if !trailer.sha384_well_formed() {
            return TerminalOutcome::Malformed;
        }
        self.offer_terminal(&transfer_id, &entry, TransferEvent::Complete(trailer))
            .await
    }

    /// Offer an abort. A queued abort is terminal: it
    /// follows every accepted chunk and the entry is
    /// removed.
    pub async fn offer_abort(
        &self,
        source: &FrameSource,
        transfer_id: &str,
        reason: TransferAbortReason,
    ) -> TerminalOutcome {
        let Some((session, entry)) = self.entry(transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return TerminalOutcome::WrongInstance;
        }
        self.offer_terminal(
            transfer_id,
            &entry,
            TransferEvent::Abort {
                transfer_id: transfer_id.to_owned(),
                reason,
            },
        )
        .await
    }

    async fn offer_terminal(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        event: TransferEvent,
    ) -> TerminalOutcome {
        self.offer_terminal_with_deadline(transfer_id, entry, event, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_terminal_with_deadline(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        event: TransferEvent,
        deadline: Duration,
    ) -> TerminalOutcome {
        let pending = entry.lock().await;
        let sender = pending.sender.clone();
        let permit = match self
            .reserve_bounded(transfer_id, entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return TerminalOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return TerminalOutcome::ReceiverStalled;
            }
        };
        permit.send(event);
        drop(pending);
        self.remove_if_same(transfer_id, entry);
        TerminalOutcome::Queued
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::transfer::{
        TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
    };

    use crate::channel_registry::FrameSource;

    use super::{
        AckOutcome, ChunkOutcome, MAX_PENDING_TRANSFERS, PendingTransfers, RegisterError,
        RelaySession, TerminalOutcome, TransferEvent,
    };

    fn source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    fn trailer(transfer_id: &str) -> TransferTrailer {
        TransferTrailer {
            transfer_id: transfer_id.to_owned(),
            size: 5,
            // Unpadded base64url for 48 zero bytes.
            sha384: "A".repeat(64),
        }
    }

    #[tokio::test]
    async fn chunks_dedup_gap_and_ack_by_offset() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        assert_eq!(pending.register("t1").err(), Some(RegisterError::Duplicate));

        let first = TransferChunk::new("t1".to_owned(), 0, b"hello");
        assert_eq!(
            pending.offer_chunk(&source(), first.clone()).await,
            ChunkOutcome::Queued { ack: 5 }
        );
        // Resend after reconnect: dropped, re-acknowledged.
        assert_eq!(
            pending.offer_chunk(&source(), first).await,
            ChunkOutcome::Duplicate { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 10, b"world"))
                .await,
            ChunkOutcome::Gap { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 3, b"lo wo"))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 5, b""))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("nope".to_owned(), 0, b"x"))
                .await,
            ChunkOutcome::UnknownTransfer
        );

        // Only the accepted chunk was queued.
        assert!(matches!(events.recv().await, Some(TransferEvent::Chunk(_))));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn acks_relay_only_when_advancing() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let ack = |next_offset| TransferAck {
            transfer_id: "t1".to_owned(),
            next_offset,
        };
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(3)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(9)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending
                .offer_ack(
                    &source(),
                    TransferAck {
                        transfer_id: "nope".to_owned(),
                        next_offset: 1,
                    }
                )
                .await,
            AckOutcome::UnknownTransfer
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Ack(TransferAck { next_offset: 5, .. }))
        ));
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Ack(TransferAck { next_offset: 9, .. }))
        ));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn first_and_expected_acks_relay_without_advancing() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let ack = |next_offset| TransferAck {
            transfer_id: "t1".to_owned(),
            next_offset,
        };
        // The start acknowledgement at zero is the admission
        // signal and relays even though nothing advanced.
        assert_eq!(
            pending.offer_ack(&source(), ack(0)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(0)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        // The completion acknowledgement repeats the full
        // size; expected, it relays once as the landing
        // confirmation, then duplicates drop again.
        assert!(pending.expect_ack("t1").await);
        assert!(!pending.expect_ack("nope").await);
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        let mut offsets = Vec::new();
        while let Ok(event) = events.try_recv() {
            let TransferEvent::Ack(ack) = event else {
                panic!("ack event expected");
            };
            offsets.push(ack.next_offset);
        }
        assert_eq!(offsets, vec![0, 5, 5]);
    }

    #[tokio::test]
    async fn terminal_events_remove_entry_and_malformed_trailer_does_not() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let mut bad = trailer("t1");
        bad.sha384 = "not-a-hash".to_owned();
        assert_eq!(
            pending.offer_complete(&source(), bad).await,
            TerminalOutcome::Malformed
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t1")).await,
            TerminalOutcome::Queued
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Complete(_))
        ));
        // Entry removed: resent terminal frames are unknown
        // and the queue closes after the terminal event.
        assert_eq!(
            pending
                .offer_abort(&source(), "t1", TransferAbortReason::Cancelled)
                .await,
            TerminalOutcome::UnknownTransfer
        );
        assert!(events.recv().await.is_none());

        let mut events = pending.register("t2").unwrap();
        assert_eq!(
            pending
                .offer_abort(&source(), "t2", TransferAbortReason::Policy)
                .await,
            TerminalOutcome::Queued
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Abort {
                reason: TransferAbortReason::Policy,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn full_queue_suspends_until_drained_and_receiver_gone_removes() {
        let pending = std::sync::Arc::new(PendingTransfers::default());
        let mut events = pending.register_with_capacity("t1", 1).unwrap();
        pending
            .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"a"))
            .await;
        // A duplicate is answered without queue space.
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"a"))
                .await,
            ChunkOutcome::Duplicate { ack: 1 }
        );
        let offering = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move {
                pending
                    .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 1, b"b"))
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!offering.is_finished());
        events.recv().await;
        assert_eq!(offering.await.unwrap(), ChunkOutcome::Queued { ack: 2 });

        let events = pending.register("t2").unwrap();
        drop(events);
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t2".to_owned(), 0, b"x"))
                .await,
            ChunkOutcome::ReceiverGone
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t2")).await,
            TerminalOutcome::UnknownTransfer
        );

        let mut events = pending.register("t3").unwrap();
        assert!(pending.cancel("t3"));
        assert!(!pending.cancel("t3"));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test]
    async fn stalled_relay_is_cancelled_and_others_unaffected() {
        // #547: a flood of advancing acknowledgements fills
        // the relay queue; the next offer must time out and
        // cancel only that relay instead of suspending the
        // channel pump behind it, while a concurrent
        // transfer still relays.
        let pending = PendingTransfers::default();
        let ack = |transfer_id: &str, next_offset: u64| TransferAck {
            transfer_id: transfer_id.to_owned(),
            next_offset,
        };
        let short = std::time::Duration::from_millis(50);
        let mut ack_events = pending.register_with_capacity("t1", 1).unwrap();
        assert_eq!(
            pending.offer_ack(&source(), ack("t1", 5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending
                .offer_ack_with_deadline(&source(), ack("t1", 9), short)
                .await,
            AckOutcome::ReceiverStalled
        );
        assert!(pending.take_stalled("t1"));
        assert!(matches!(
            ack_events.recv().await,
            Some(TransferEvent::Ack(_))
        ));
        assert!(ack_events.recv().await.is_none());
        assert_eq!(
            pending.offer_ack(&source(), ack("t1", 9)).await,
            AckOutcome::UnknownTransfer
        );
        // A download chunk offered to a full queue stalls
        // the same way.
        let mut chunk_events = pending.register_with_capacity("t2", 1).unwrap();
        pending
            .offer_chunk(&source(), TransferChunk::new("t2".to_owned(), 0, b"a"))
            .await;
        assert_eq!(
            pending
                .offer_chunk_with_deadline(
                    &source(),
                    TransferChunk::new("t2".to_owned(), 1, b"b"),
                    short,
                )
                .await,
            ChunkOutcome::ReceiverStalled
        );
        assert!(matches!(
            chunk_events.recv().await,
            Some(TransferEvent::Chunk(_))
        ));
        assert!(chunk_events.recv().await.is_none());
        // A concurrent transfer relays normally.
        let mut other_events = pending.register("t3").unwrap();
        assert_eq!(
            pending.offer_ack(&source(), ack("t3", 0)).await,
            AckOutcome::Queued
        );
        assert!(matches!(
            other_events.recv().await,
            Some(TransferEvent::Ack(_))
        ));
    }

    #[test]
    fn registration_refuses_past_the_live_relay_cap() {
        let pending = PendingTransfers::default();
        let mut held = Vec::new();
        for index in 0..MAX_PENDING_TRANSFERS {
            held.push(pending.register(&format!("t{index}")).unwrap());
        }
        assert_eq!(
            pending.register("one-too-many").err(),
            Some(RegisterError::Full)
        );
        assert_eq!(pending.register("t0").err(), Some(RegisterError::Duplicate));
        assert!(pending.cancel("t0"));
        held.push(pending.register("one-too-many").unwrap());
    }

    #[tokio::test]
    async fn cross_instance_frames_are_refused_and_relay_untouched() {
        // #542: download chunks, upload acks, completion, and
        // abort from another allowlisted instance never reach
        // a relay admitted for host-a/carol; in particular a
        // forged full-size ack cannot confirm a landing.
        let pending = PendingTransfers::default();
        let mut events = pending
            .register_at_for_session(
                "t1",
                0,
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
                .offer_chunk(&intruder, TransferChunk::new("t1".to_owned(), 0, b"evil"),)
                .await,
            ChunkOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_ack(
                    &intruder,
                    TransferAck {
                        transfer_id: "t1".to_owned(),
                        next_offset: 5,
                    },
                )
                .await,
            AckOutcome::WrongInstance
        );
        assert_eq!(
            pending.offer_complete(&intruder, trailer("t1")).await,
            TerminalOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_abort(&intruder, "t1", TransferAbortReason::Cancelled)
                .await,
            TerminalOutcome::WrongInstance
        );
        assert!(events.try_recv().is_err());
        // The admitted instance still completes the transfer.
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"hello"),)
                .await,
            ChunkOutcome::Queued { ack: 5 }
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t1")).await,
            TerminalOutcome::Queued
        );
    }
}
