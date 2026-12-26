//! Executor-local file-transfer policy limits (issue #58).
//!
//! Library-level slice: the transfer routes and channel wiring
//! that admit transfers are later slices. This module is the
//! local policy half of the decided semantics — a maximum file
//! size and a maximum number of concurrently active transfers,
//! enforced by the executor regardless of what a verified
//! transfer asks for. The limits are explicit configuration;
//! this module invents no defaults, so wiring must supply them.
//!
//! Admission is by verified transfer record: an upload declares its size
//! up front and is refused before any byte lands when it
//! exceeds the cap. A download declares no size, so its permit
//! checks the cumulative streamed byte count against the same
//! cap. A transfer ID that is already active is refused, so a
//! resume cannot double-admit one transfer. Dropping the
//! permit — finish, abort, or channel loss — releases the slot.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use musecutor_protocol::transfer::TransferDirection;

use crate::AdmittedTransfer;

/// Explicit executor-local transfer limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferLimits {
    /// Largest single file, in bytes, in either direction.
    pub max_file_bytes: u64,
    /// Most transfers active at once on this executor.
    pub max_concurrent: usize,
}

/// Why a transfer was refused by local policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferPolicyError {
    /// Limits that can never admit a transfer.
    InvalidLimits,
    /// Declared or streamed size exceeds the local cap.
    TooLarge {
        /// Size that was refused, in bytes.
        size: u64,
        /// Configured cap, in bytes.
        max_file_bytes: u64,
    },
    /// The concurrency cap is already reached.
    ConcurrencyLimit {
        /// Configured cap on active transfers.
        max_concurrent: usize,
    },
    /// A transfer with this ID is already active.
    AlreadyActive,
    /// The admitted does not declare what its direction needs:
    /// an upload without a size cannot be checked up front.
    Malformed,
}

/// Shared admission state for one executor instance. Cheap to
/// clone; every clone admits against the same active set.
#[derive(Clone, Debug)]
pub struct TransferPolicy {
    limits: TransferLimits,
    active: Arc<Mutex<HashSet<String>>>,
}

/// One admitted transfer's slot. Dropping it releases the slot
/// and frees the transfer ID for a later resume.
#[derive(Debug)]
pub struct TransferPermit {
    limits: TransferLimits,
    active: Arc<Mutex<HashSet<String>>>,
    transfer_id: String,
}

impl TransferPolicy {
    /// Build a policy from explicit limits.
    ///
    /// # Errors
    ///
    /// [`TransferPolicyError::InvalidLimits`] when
    /// `max_concurrent` is zero, which would refuse every
    /// transfer and can only be a configuration mistake. A
    /// zero `max_file_bytes` is valid and admits only empty
    /// files.
    pub fn new(limits: TransferLimits) -> Result<Self, TransferPolicyError> {
        if limits.max_concurrent == 0 {
            return Err(TransferPolicyError::InvalidLimits);
        }
        Ok(Self {
            limits,
            active: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    /// The configured limits.
    #[must_use]
    pub fn limits(&self) -> TransferLimits {
        self.limits
    }

    /// Transfers currently holding a slot.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.lock().map_or(0, |active| active.len())
    }

    /// Admit one verified admitted against local policy.
    ///
    /// The caller verifies the JWT, registry record,
    /// session-key binding, and admitted signatures first;
    /// this checks only size and concurrency.
    ///
    /// # Errors
    ///
    /// [`TransferPolicyError::TooLarge`] for an upload over
    /// the cap, [`TransferPolicyError::Malformed`] for an
    /// upload with no declared size,
    /// [`TransferPolicyError::AlreadyActive`] for a transfer
    /// ID already holding a slot, and
    /// [`TransferPolicyError::ConcurrencyLimit`] when every
    /// slot is taken. A refused admission holds no slot.
    pub fn admit(
        &self,
        admitted: &AdmittedTransfer,
    ) -> Result<TransferPermit, TransferPolicyError> {
        if admitted.direction == TransferDirection::Upload {
            let size = admitted.size.ok_or(TransferPolicyError::Malformed)?;
            self.check_size(size)?;
        }
        let mut active = self
            .active
            .lock()
            .map_err(|_| TransferPolicyError::ConcurrencyLimit {
                max_concurrent: self.limits.max_concurrent,
            })?;
        if active.contains(&admitted.transfer_id) {
            return Err(TransferPolicyError::AlreadyActive);
        }
        if active.len() >= self.limits.max_concurrent {
            return Err(TransferPolicyError::ConcurrencyLimit {
                max_concurrent: self.limits.max_concurrent,
            });
        }
        active.insert(admitted.transfer_id.clone());
        Ok(TransferPermit {
            limits: self.limits,
            active: Arc::clone(&self.active),
            transfer_id: admitted.transfer_id.clone(),
        })
    }

    fn check_size(&self, size: u64) -> Result<(), TransferPolicyError> {
        if size > self.limits.max_file_bytes {
            return Err(TransferPolicyError::TooLarge {
                size,
                max_file_bytes: self.limits.max_file_bytes,
            });
        }
        Ok(())
    }
}

impl TransferPermit {
    /// Check a cumulative streamed byte count against the cap.
    /// Downloads declare no size in the admitted, so the sender
    /// checks its running total as chunks stream; uploads can
    /// use it as a belt-and-braces check on received bytes.
    ///
    /// # Errors
    ///
    /// [`TransferPolicyError::TooLarge`] past the cap. The
    /// permit still holds its slot; the caller aborts the
    /// transfer and drops it.
    pub fn check_streamed(&self, streamed_bytes: u64) -> Result<(), TransferPolicyError> {
        if streamed_bytes > self.limits.max_file_bytes {
            return Err(TransferPolicyError::TooLarge {
                size: streamed_bytes,
                max_file_bytes: self.limits.max_file_bytes,
            });
        }
        Ok(())
    }

    /// The admitted transfer's ID.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.transfer_id
    }
}

impl Drop for TransferPermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&self.transfer_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted(id: &str, direction: TransferDirection, size: Option<u64>) -> AdmittedTransfer {
        AdmittedTransfer {
            transfer_id: id.to_owned(),
            direction,
            path: "/tmp/file".to_owned(),
            size,
            sha384: None,
            mode: None,
            overwrite: false,
            purpose: "Policy test transfer.".to_owned(),
        }
    }

    fn policy() -> TransferPolicy {
        TransferPolicy::new(TransferLimits {
            max_file_bytes: 100,
            max_concurrent: 2,
        })
        .expect("valid limits")
    }

    #[test]
    fn zero_concurrency_is_invalid_limits() {
        assert_eq!(
            TransferPolicy::new(TransferLimits {
                max_file_bytes: 100,
                max_concurrent: 0,
            })
            .err(),
            Some(TransferPolicyError::InvalidLimits)
        );
    }

    #[test]
    fn upload_at_cap_admitted_over_cap_refused_without_slot() {
        let policy = policy();
        let permit = policy
            .admit(&admitted("a", TransferDirection::Upload, Some(100)))
            .expect("at cap");
        assert_eq!(permit.transfer_id(), "a");
        assert_eq!(
            policy
                .admit(&admitted("b", TransferDirection::Upload, Some(101)))
                .err(),
            Some(TransferPolicyError::TooLarge {
                size: 101,
                max_file_bytes: 100,
            })
        );
        assert_eq!(policy.active_count(), 1);
    }

    #[test]
    fn upload_without_size_is_malformed() {
        assert_eq!(
            policy()
                .admit(&admitted("a", TransferDirection::Upload, None))
                .err(),
            Some(TransferPolicyError::Malformed)
        );
    }

    #[test]
    fn concurrency_cap_and_duplicate_id_refused_drop_releases() {
        let policy = policy();
        let first = policy
            .admit(&admitted("a", TransferDirection::Upload, Some(1)))
            .expect("first");
        let _second = policy
            .admit(&admitted("b", TransferDirection::Download, None))
            .expect("second");
        assert_eq!(
            policy
                .admit(&admitted("a", TransferDirection::Upload, Some(1)))
                .err(),
            Some(TransferPolicyError::AlreadyActive)
        );
        assert_eq!(
            policy
                .admit(&admitted("c", TransferDirection::Download, None))
                .err(),
            Some(TransferPolicyError::ConcurrencyLimit { max_concurrent: 2 })
        );
        drop(first);
        assert_eq!(policy.active_count(), 1);
        policy
            .admit(&admitted("a", TransferDirection::Upload, Some(1)))
            .expect("resume after drop");
    }

    #[test]
    fn download_streamed_bytes_checked_against_cap() {
        let policy = policy();
        let permit = policy
            .admit(&admitted("a", TransferDirection::Download, None))
            .expect("download admitted without declared size");
        permit.check_streamed(100).expect("at cap");
        assert_eq!(
            permit.check_streamed(101).err(),
            Some(TransferPolicyError::TooLarge {
                size: 101,
                max_file_bytes: 100,
            })
        );
    }
}
