//! Frame priority for channel writer scheduling.
//!
//! Control frames (hello, welcome, ack, stream ack, transfer
//! ack, transfer abort, cancel, ping, pong) go first, then stream
//! chunks, then stream finals, then dispatch and transfer
//! starts, then transfer chunks, then transfer
//! trailers. Cancellation is highest priority (#68); a stream
//! final and a transfer trailer rank below the chunks they
//! terminate so queued chunks are written before them (#353).
//! Prevents bulk data from delaying acks, cancellation, and
//! keepalives.

use std::collections::{BTreeMap, VecDeque};

use crate::channel::ChannelFrame;

/// Scheduling priority, lower is sooner.
#[must_use]
pub fn frame_priority(frame: &ChannelFrame) -> u8 {
    match frame {
        ChannelFrame::Hello { .. }
        | ChannelFrame::Welcome { .. }
        | ChannelFrame::Refused { .. }
        | ChannelFrame::Ack { .. }
        | ChannelFrame::StreamAck { .. }
        | ChannelFrame::TransferAck { .. }
        | ChannelFrame::TransferAbort { .. }
        | ChannelFrame::Cancel { .. }
        | ChannelFrame::Ping { .. }
        | ChannelFrame::Pong { .. } => 0,
        ChannelFrame::Stream { .. } => 1,
        ChannelFrame::StreamFinal { .. } => 2,
        ChannelFrame::Dispatch { .. }
        | ChannelFrame::UploadStart { .. }
        | ChannelFrame::DownloadStart { .. } => 3,
        ChannelFrame::TransferChunk { .. } => 4,
        // Below the chunks it terminates: a trailer queued
        // behind a download backlog must never overtake them
        // (#353).
        ChannelFrame::TransferComplete { .. } => 5,
    }
}

/// Backlog queue for a channel writer: [`Self::pop`] returns
/// the lowest-priority-numbered item first, first-in-first-out
/// within one priority class, so a control frame queued behind
/// bulk data is written before it while same-class frames keep
/// their order (stream chunks before the final that ends them
/// is a class difference; chunks among themselves stay FIFO).
/// The writer drains whatever producers queued while it was
/// blocked on a send into this queue before choosing the next
/// frame, which is where the reordering happens; a frame
/// already being written is never preempted.
#[derive(Debug)]
pub struct PriorityQueue<T> {
    queues: BTreeMap<u8, VecDeque<T>>,
    len: usize,
}

impl<T> Default for PriorityQueue<T> {
    fn default() -> Self {
        Self {
            queues: BTreeMap::new(),
            len: 0,
        }
    }
}

impl<T> PriorityQueue<T> {
    /// Queue `item` at `priority` (lower is sooner, as
    /// [`frame_priority`] ranks frames).
    pub fn push(&mut self, priority: u8, item: T) {
        self.queues.entry(priority).or_default().push_back(item);
        self.len += 1;
    }

    /// Remove and return the soonest item: lowest priority
    /// number, oldest within that class. `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        let priority = *self.queues.keys().next()?;
        let queue = self.queues.get_mut(&priority)?;
        let item = queue.pop_front()?;
        self.len -= 1;
        if queue.is_empty() {
            self.queues.remove(&priority);
        }
        Some(item)
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many items are queued across all classes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use crate::channel::ChannelFrame;

    use super::{PriorityQueue, frame_priority};

    #[test]
    fn control_before_final_before_dispatch() {
        assert!(
            frame_priority(&ChannelFrame::Ack {
                command_id: "c".to_owned()
            }) < frame_priority(&ChannelFrame::Ping { sequence: 1 }) + 1
        );
        assert_eq!(frame_priority(&ChannelFrame::Ping { sequence: 1 }), 0);
        // Cancellation outranks stream data; a final frame ranks
        // below the chunks it terminates (#68).
        let cancel = frame_priority(&ChannelFrame::Cancel {
            command_id: "c".to_owned(),
        });
        let chunk = frame_priority(&ChannelFrame::Stream {
            command_id: "c".to_owned(),
            chunk: crate::stream::StreamChunk::new(crate::stream::OutputStream::Stdout, 0, b"x"),
        });
        assert!(cancel < chunk);
        // A transfer trailer ranks below the transfer chunks
        // it terminates, so a queued download backlog drains
        // before the trailer (#353).
        let transfer_chunk = frame_priority(&ChannelFrame::TransferChunk {
            chunk: crate::transfer::TransferChunk::new("t".to_owned(), 0, b"x"),
        });
        let trailer = frame_priority(&ChannelFrame::TransferComplete {
            trailer: crate::transfer::TransferTrailer {
                transfer_id: "t".to_owned(),
                size: 1,
                sha384: "A".repeat(64),
            },
        });
        assert!(transfer_chunk < trailer);
    }

    #[test]
    fn queue_pops_lowest_priority_first_fifo_within_class() {
        let mut queue = PriorityQueue::default();
        assert!(queue.is_empty());
        assert_eq!(queue.pop(), None::<&str>);
        // Queued bulk-first, as a backlog behind a blocked send
        // would accumulate: file, final, stream, control.
        queue.push(4, "file-1");
        queue.push(2, "final-1");
        queue.push(1, "stream-1");
        queue.push(0, "cancel-1");
        queue.push(1, "stream-2");
        queue.push(0, "pong-1");
        queue.push(3, "dispatch-1");
        assert_eq!(queue.len(), 7);
        let order: Vec<&str> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(
            order,
            [
                "cancel-1",
                "pong-1",
                "stream-1",
                "stream-2",
                "final-1",
                "dispatch-1",
                "file-1"
            ]
        );
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn queue_reopens_a_drained_class() {
        let mut queue = PriorityQueue::default();
        queue.push(0, "pong-1");
        assert_eq!(queue.pop(), Some("pong-1"));
        queue.push(4, "file-1");
        queue.push(0, "pong-2");
        assert_eq!(queue.pop(), Some("pong-2"));
        assert_eq!(queue.pop(), Some("file-1"));
        assert_eq!(queue.pop(), None);
    }
}
