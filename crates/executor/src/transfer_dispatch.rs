//! Executor file-transfer channel dispatch (issues #58/#181).
//!
//! The dial-out loop feeds `UploadStart`, `TransferChunk`,
//! `TransferAck`, `TransferComplete`, and `TransferAbort`
//! frames here. Uploads are verified and admitted before
//! anything opens, chunks are acknowledged by next expected
//! offset (accepted, duplicate, and gap alike), completion
//! lands the file through the upload receiver, and every
//! terminal outcome appends its audit record. Downloads are
//! verified and admitted the same way, then stream from the
//! download sender in one task per transfer through the
//! dial-out loop's bounded frame queue, ending with the
//! size/SHA-384 trailer; acknowledgements advance the
//! recorded received offset, and an abort cancels the task.
//!
//! Active transfers live across channel reconnects in the
//! dial-out loop, so a repeated upload start re-presenting
//! the identical verified body under a fresh proof (#550)
//! resumes instead of double-admitting: it answers with the
//! received offset, under a fresh session too. An upload
//! past its session expiry or idle cap is retained, not
//! deleted: the temp file and admitted body stay for a
//! fresh-session resume, and a changed body under the same
//! transfer ID is refused as a conflict. A download start
//! is a command-shaped proof over `{transfer_id, path,
//! offset}` (#549): the sender opens at the offset,
//! rehashing the prefix without emitting it, so a download
//! resumed after its task ended streams only the
//! unacknowledged tail. A repeated download start for an
//! active transfer under a fresh proof keeps streaming
//! without re-admitting or re-auditing; a replayed proof is
//! ignored while that download is active and refused
//! otherwise.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::channel::ChannelFrame;
use musecutor_protocol::jws::IssuerVerifyingKey;
use musecutor_protocol::pop::NonceStore;
use musecutor_protocol::transfer::{
    DownloadRequest, TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
    UploadRequest,
};

use crate::transfer_policy::{TransferPermit, TransferPolicy};
use crate::transfer_receiver::{UploadChunkOutcome, UploadError, UploadReceiver};
use crate::transfer_sender::{DownloadError, DownloadSender};
use crate::{AdmittedTransfer, Policy, PreparedTransfer};

/// Idle cap for an active transfer: no chunk, completion,
/// acknowledgement, or resume activity for this long aborts
/// the transfer and releases its permit, so an abandoned
/// start cannot hold a `max_concurrent` slot until executor
/// restart. Session expiry (`claims.exp`) is the hard
/// deadline regardless of activity (#548).
pub const TRANSFER_IDLE_SECS: i64 = 300;

struct ActiveUpload {
    prepared: PreparedTransfer,
    receiver: UploadReceiver,
    last_activity: i64,
    // Held for the transfer's life; dropping releases the
    // local-policy slot and frees the transfer ID for resume.
    _permit: TransferPermit,
}

/// Why a download task should stop, and whether it should
/// still queue an abort frame: an inbound abort is answered
/// with silence, a locally detected protocol violation with
/// the abort frame the caller already returns.
#[derive(Clone, Copy)]
struct DownloadCancel {
    reason: TransferAbortReason,
    report: bool,
}

struct ActiveDownload {
    admitted: AdmittedTransfer,
    cancel: tokio::sync::watch::Sender<Option<DownloadCancel>>,
    sent: Arc<AtomicU64>,
    acknowledged: Arc<AtomicU64>,
    expires_at: i64,
    last_activity: Arc<AtomicI64>,
    task: tokio::task::JoinHandle<()>,
}

/// Whether a transfer admitted under a session expiring at
/// `expires_at`, last active at `last_activity`, is past
/// either deadline at `now`.
fn past_deadline(expires_at: i64, last_activity: i64, now: i64) -> bool {
    now >= expires_at || now.saturating_sub(last_activity) > TRANSFER_IDLE_SECS
}

enum ActiveTransfer {
    Upload(Box<ActiveUpload>),
    Download(Box<ActiveDownload>),
}

/// Retained uploads kept for fresh-session resume (#550):
/// admitted bodies whose temp files survive session expiry
/// or the idle cap. Bounded; the oldest retained upload is
/// evicted (temp file deleted) past the cap.
pub const MAX_RETAINED_UPLOADS: usize = 64;

/// Whether two admitted records name the identical upload
/// body. Purpose is excluded: a fresh session re-authorizes
/// the same transfer under its own purpose.
fn same_upload_body(a: &AdmittedTransfer, b: &AdmittedTransfer) -> bool {
    a.transfer_id == b.transfer_id
        && a.direction == b.direction
        && a.path == b.path
        && a.size == b.size
        && a.sha384 == b.sha384
        && a.mode == b.mode
        && a.overwrite == b.overwrite
}

/// Transfers currently open on this executor instance, by
/// transfer ID, plus retained uploads awaiting resume.
#[derive(Default)]
pub struct Transfers {
    active: HashMap<String, ActiveTransfer>,
    retained: Vec<(String, AdmittedTransfer)>,
}

fn ack(transfer_id: &str, next_offset: u64) -> ChannelFrame {
    ChannelFrame::TransferAck {
        ack: TransferAck {
            transfer_id: transfer_id.to_owned(),
            next_offset,
        },
    }
}

fn abort(transfer_id: &str, reason: TransferAbortReason) -> ChannelFrame {
    ChannelFrame::TransferAbort {
        transfer_id: transfer_id.to_owned(),
        reason,
    }
}

fn upload_reason(error: UploadError) -> TransferAbortReason {
    match error {
        UploadError::HashMismatch => TransferAbortReason::HashMismatch,
        UploadError::Io => TransferAbortReason::Io,
        UploadError::Exists => TransferAbortReason::DestinationExists,
        UploadError::ParentMissing => TransferAbortReason::ParentMissing,
        UploadError::ModeInvalid => TransferAbortReason::ModeInvalid,
        UploadError::Malformed | UploadError::Incomplete { .. } => TransferAbortReason::Policy,
    }
}

fn download_reason(error: &DownloadError) -> TransferAbortReason {
    match error {
        DownloadError::ChangedDuringRead => TransferAbortReason::ChangedWhileReading,
        DownloadError::Io(err) if err.kind() == std::io::ErrorKind::NotFound => {
            TransferAbortReason::PathNotFound
        }
        DownloadError::Io(_) => TransferAbortReason::Io,
        DownloadError::Symlink | DownloadError::NotRegularFile => {
            TransferAbortReason::NotRegularFile
        }
        DownloadError::OffsetBeyondEnd | DownloadError::Incomplete => TransferAbortReason::Policy,
    }
}

fn record_outcome(audit_log: &std::path::Path, entry: &crate::AuditTransferOutcome) {
    if crate::append_audit_transfer_outcome(audit_log, entry).is_err() {
        eprintln!("transfer outcome audit append failed; start entry remains the record");
    }
}

/// Trailer for a finished download: the sender reports the
/// whole-file SHA-384 as hex, the wire trailer carries
/// unpadded base64url like every other transfer hash.
fn download_trailer(
    transfer_id: &str,
    trailer: &crate::transfer_sender::DownloadTrailer,
) -> Option<TransferTrailer> {
    let bytes = (0..trailer.sha384_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(trailer.sha384_hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some(TransferTrailer {
        transfer_id: transfer_id.to_owned(),
        size: trailer.size,
        sha384: Base64UrlUnpadded::encode_string(&bytes),
    })
}

/// Cancellation value from the watch channel, defaulting to
/// an unreported cancellation when the sender dropped
/// without setting one.
fn cancel_value(
    cancel_rx: &tokio::sync::watch::Receiver<Option<DownloadCancel>>,
) -> DownloadCancel {
    (*cancel_rx.borrow()).unwrap_or(DownloadCancel {
        reason: TransferAbortReason::Cancelled,
        report: false,
    })
}

/// Stream one admitted download to completion, abort, or
/// cancellation. Chunks and the trailer go through the
/// bounded frame queue, so a slow or dropped channel parks
/// this task instead of buffering the file; the permit is
/// held until the task ends, whatever the outcome.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_download(
    prepared: PreparedTransfer,
    mut sender: DownloadSender,
    permit: TransferPermit,
    audit_log: std::path::PathBuf,
    frame_tx: tokio::sync::mpsc::Sender<ChannelFrame>,
    mut cancel_rx: tokio::sync::watch::Receiver<Option<DownloadCancel>>,
    sent: Arc<AtomicU64>,
    last_activity: Arc<AtomicI64>,
    now: i64,
) {
    // Deadlines on the monotonic clock, derived from the
    // injected start time: session expiry is hard, the idle
    // cap measures time since the last queued chunk or
    // acknowledgement (#548).
    let started = tokio::time::Instant::now();
    let expiry = started
        + std::time::Duration::from_secs(
            u64::try_from(prepared.claims.exp.saturating_sub(now)).unwrap_or(0),
        );
    let idle_expired = |last_activity: &AtomicI64| {
        let elapsed = i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX);
        now.saturating_add(elapsed)
            .saturating_sub(last_activity.load(Ordering::Relaxed))
            > TRANSFER_IDLE_SECS
    };
    let transfer_id = prepared.admitted.transfer_id.clone();
    // Seeded at the resume offset: acknowledgement caps and
    // abort byte counts are whole-file positions.
    let mut sent_offset = sent.load(Ordering::Relaxed);
    let outcome: Result<TransferTrailer, (TransferAbortReason, bool)> = async {
        loop {
            if tokio::time::Instant::now() >= expiry || idle_expired(&last_activity) {
                return Err((TransferAbortReason::Policy, true));
            }
            let chunk = tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    let cancel = cancel_value(&cancel_rx);
                    return Err((cancel.reason, cancel.report));
                }
                () = tokio::time::sleep_until(expiry) => {
                    return Err((TransferAbortReason::Policy, true));
                }
                chunk = sender.next_chunk() => chunk,
            };
            let chunk = match chunk {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(error) => return Err((download_reason(&error), true)),
            };
            let next_offset = chunk.offset + u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
            if permit.check_streamed(next_offset).is_err() {
                return Err((TransferAbortReason::SizeCapExceeded, true));
            }
            let frame = ChannelFrame::TransferChunk {
                chunk: TransferChunk::new(transfer_id.clone(), chunk.offset, &chunk.data),
            };
            // Parked behind a full queue, the idle deadline
            // still applies; an acknowledgement landing while
            // parked extends it, so re-check before aborting
            // and keep selecting on the same send future.
            let send_fut = frame_tx.send(frame);
            tokio::pin!(send_fut);
            loop {
                let idle_deadline = started
                    + std::time::Duration::from_secs(
                        u64::try_from(
                            last_activity
                                .load(Ordering::Relaxed)
                                .saturating_add(TRANSFER_IDLE_SECS)
                                .saturating_sub(now),
                        )
                        .unwrap_or(0),
                    );
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        let cancel = cancel_value(&cancel_rx);
                        return Err((cancel.reason, cancel.report));
                    }
                    () = tokio::time::sleep_until(expiry) => {
                        return Err((TransferAbortReason::Policy, true));
                    }
                    () = tokio::time::sleep_until(idle_deadline) => {
                        if idle_expired(&last_activity) {
                            return Err((TransferAbortReason::Policy, true));
                        }
                    }
                    sent_frame = &mut send_fut => {
                        if sent_frame.is_err() {
                            return Err((TransferAbortReason::Io, false));
                        }
                        break;
                    }
                }
            }
            last_activity.store(
                now.saturating_add(i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX)),
                Ordering::Relaxed,
            );
            sent_offset = next_offset;
            sent.store(sent_offset, Ordering::Relaxed);
        }
        if tokio::time::Instant::now() >= expiry || idle_expired(&last_activity) {
            return Err((TransferAbortReason::Policy, true));
        }
        let trailer = tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                let cancel = cancel_value(&cancel_rx);
                return Err((cancel.reason, cancel.report));
            }
            () = tokio::time::sleep_until(expiry) => {
                return Err((TransferAbortReason::Policy, true));
            }
            trailer = sender.finish() => trailer,
        };
        match trailer {
            Ok(trailer) => {
                download_trailer(&transfer_id, &trailer).ok_or((TransferAbortReason::Io, true))
            }
            Err(error) => Err((download_reason(&error), true)),
        }
    }
    .await;
    match outcome {
        Ok(trailer) => {
            let frame = ChannelFrame::TransferComplete {
                trailer: trailer.clone(),
            };
            // The trailer send races cancellation like the
            // chunk sends: a trailer parked behind a full
            // queue must not queue after an inbound abort.
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    let cancel = cancel_value(&cancel_rx);
                    record_outcome(
                        &audit_log,
                        &prepared.abort_entry(now, cancel.reason, sent_offset),
                    );
                    if cancel.report {
                        let _ = frame_tx.send(abort(&transfer_id, cancel.reason)).await;
                    }
                }
                () = tokio::time::sleep_until(expiry) => {
                    record_outcome(
                        &audit_log,
                        &prepared.abort_entry(now, TransferAbortReason::Policy, sent_offset),
                    );
                    let _ = frame_tx
                        .send(abort(&transfer_id, TransferAbortReason::Policy))
                        .await;
                }
                sent_frame = frame_tx.send(frame) => {
                    if sent_frame.is_ok() {
                        if let Ok(entry) = prepared.completion_entry(now, &trailer) {
                            record_outcome(&audit_log, &entry);
                        }
                    } else {
                        record_outcome(
                            &audit_log,
                            &prepared.abort_entry(now, TransferAbortReason::Io, sent_offset),
                        );
                    }
                }
            }
        }
        Err((reason, report)) => {
            record_outcome(&audit_log, &prepared.abort_entry(now, reason, sent_offset));
            if report {
                let _ = frame_tx.send(abort(&transfer_id, reason)).await;
            }
        }
    }
    drop(permit);
}

impl Transfers {
    /// Transfers currently holding an open receiver or a
    /// running download task. Finished downloads are pruned.
    pub fn active_count(&mut self) -> usize {
        self.prune_finished();
        self.active.len()
    }

    fn prune_finished(&mut self) {
        self.active.retain(|_, active| match active {
            ActiveTransfer::Upload(_) => true,
            ActiveTransfer::Download(download) => !download.task.is_finished(),
        });
    }

    /// End every active transfer past its session expiry or
    /// idle cap (#548): uploads are retained for
    /// fresh-session resume (#550) — temp file and admitted
    /// body kept, abort audited, abort frame answered —
    /// downloads are cancelled and their task audits and
    /// queues its own abort frame. Either way the permit
    /// releases without executor restart. Called on the
    /// channel keepalive tick, so abandoned slots free up
    /// on their own.
    pub async fn expire(&mut self, audit_log: &std::path::Path, now: i64) -> Vec<ChannelFrame> {
        self.prune_finished();
        let stale: Vec<String> = self
            .active
            .iter()
            .filter(|(_, active)| match active {
                ActiveTransfer::Upload(upload) => {
                    past_deadline(upload.prepared.claims.exp, upload.last_activity, now)
                }
                ActiveTransfer::Download(download) => past_deadline(
                    download.expires_at,
                    download.last_activity.load(Ordering::Relaxed),
                    now,
                ),
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut frames = Vec::new();
        for id in stale {
            match self.active.get(&id) {
                Some(ActiveTransfer::Upload(_)) => {
                    frames.push(self.retain_upload(audit_log, &id, now).await);
                }
                Some(ActiveTransfer::Download(_)) => {
                    self.cancel_download(&id, TransferAbortReason::Policy, true);
                }
                None => {}
            }
        }
        frames
    }

    /// Handle one `UploadStart` (#550): verify the token,
    /// binding, root refusal, and proof of possession over
    /// the start body (freshness and nonce replay included),
    /// admit against the explicit local limits, append the
    /// audit start entry, then open the upload receiver.
    /// Answers with the received offset (non-zero when a
    /// retained temp file resumes). Refusals answer
    /// `TransferAbort` naming only the failure class; a
    /// refused start opens nothing and writes no audit entry
    /// before the start append. A repeated start for an
    /// active or retained upload re-presenting the identical
    /// body under a fresh proof — a fresh session included —
    /// is the resume path: it acknowledges the current
    /// offset without double-admitting, auditing the new
    /// session's start when the session changed. A changed
    /// body under the same transfer ID refuses as
    /// `transfer_id_conflict` and keeps the retained temp
    /// file for the original upload.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_upload_start(
        &mut self,
        policy: &Policy,
        issuer: &IssuerVerifyingKey,
        audit_log: &std::path::Path,
        limits: Option<&TransferPolicy>,
        request: &UploadRequest,
        nonces: &Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>>,
        _frame_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
        now: i64,
    ) -> Option<ChannelFrame> {
        self.prune_finished();
        let transfer_id = request.body.transfer_id.clone();
        let prepared = {
            let mut nonces = nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::prepare_upload(
                policy,
                issuer,
                &request.token,
                &request.session_ed25519_public_key,
                &request.session_ml_dsa_65_public_key,
                &request.proof,
                &request.body,
                now,
                &mut **nonces,
            )
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(crate::ExecutorError::TransferRefused(reason)) => {
                return Some(abort(&transfer_id, reason));
            }
            Err(_) => return Some(abort(&transfer_id, TransferAbortReason::Policy)),
        };
        if let Some(active) = self.active.get_mut(&transfer_id) {
            return match active {
                ActiveTransfer::Upload(upload)
                    if same_upload_body(&upload.prepared.admitted, &prepared.admitted) =>
                {
                    // Fresh session resuming an active upload:
                    // audit its start and take over the
                    // admitted record; same session just
                    // refreshes activity.
                    if upload.prepared.claims.jti != prepared.claims.jti {
                        if crate::append_audit(audit_log, &prepared.entry).is_err() {
                            return Some(abort(&transfer_id, TransferAbortReason::Io));
                        }
                        upload.prepared = prepared;
                    }
                    upload.last_activity = now;
                    Some(ack(&transfer_id, upload.receiver.received()))
                }
                _ => Some(abort(&transfer_id, TransferAbortReason::TransferIdConflict)),
            };
        }
        if let Some(position) = self.retained.iter().position(|(id, _)| id == &transfer_id) {
            if !same_upload_body(&self.retained[position].1, &prepared.admitted) {
                return Some(abort(&transfer_id, TransferAbortReason::TransferIdConflict));
            }
            self.retained.remove(position);
        }
        let Some(limits) = limits else {
            return Some(abort(
                &transfer_id,
                TransferAbortReason::TransfersNotConfigured,
            ));
        };
        let permit = match limits.admit(&prepared.admitted) {
            Ok(permit) => permit,
            Err(crate::transfer_policy::TransferPolicyError::TooLarge { .. }) => {
                return Some(abort(&transfer_id, TransferAbortReason::SizeCapExceeded));
            }
            Err(crate::transfer_policy::TransferPolicyError::ConcurrencyLimit { .. }) => {
                return Some(abort(&transfer_id, TransferAbortReason::ConcurrencyLimit));
            }
            Err(_) => return Some(abort(&transfer_id, TransferAbortReason::Policy)),
        };
        if crate::append_audit(audit_log, &prepared.entry).is_err() {
            return Some(abort(&transfer_id, TransferAbortReason::Io));
        }
        let receiver = match UploadReceiver::open(&prepared.admitted).await {
            Ok(receiver) => receiver,
            Err(error) => {
                let reason = upload_reason(error);
                record_outcome(audit_log, &prepared.abort_entry(now, reason, 0));
                return Some(abort(&transfer_id, reason));
            }
        };
        let next_offset = receiver.received();
        self.active.insert(
            transfer_id.clone(),
            ActiveTransfer::Upload(Box::new(ActiveUpload {
                prepared,
                receiver,
                last_activity: now,
                _permit: permit,
            })),
        );
        Some(ack(&transfer_id, next_offset))
    }

    /// Handle one `DownloadStart` (#549): verify the token,
    /// binding, root refusal, and proof of possession
    /// (freshness and nonce replay included), admit against
    /// the explicit local limits, append the audit start
    /// entry, then stream from the body's offset. Answers
    /// no frame once streaming; refusals answer
    /// `TransferAbort` naming only the failure class and
    /// open nothing. A repeated start for the active
    /// download with the same path and purpose, under a
    /// fresh proof, keeps streaming without re-admitting or
    /// re-auditing; an unverifiable start naming the active
    /// download is ignored rather than aborting the
    /// originally authorized stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_download_start(
        &mut self,
        policy: &Policy,
        issuer: &IssuerVerifyingKey,
        audit_log: &std::path::Path,
        limits: Option<&TransferPolicy>,
        request: &DownloadRequest,
        nonces: &Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>>,
        frame_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
        now: i64,
    ) -> Option<ChannelFrame> {
        self.prune_finished();
        let transfer_id = request.body.transfer_id.clone();
        let prepared = {
            let mut nonces = nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::prepare_download(
                policy,
                issuer,
                &request.token,
                &request.session_ed25519_public_key,
                &request.session_ml_dsa_65_public_key,
                &request.proof,
                &request.body,
                now,
                &mut **nonces,
            )
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                // An unverifiable start (replayed proof
                // included) naming the active download changes
                // nothing: the stream was authorized by its
                // original start.
                if matches!(
                    self.active.get(&transfer_id),
                    Some(ActiveTransfer::Download(download))
                        if download.admitted.path == request.body.path
                ) {
                    return None;
                }
                let reason = match error {
                    crate::ExecutorError::TransferRefused(reason) => reason,
                    _ => TransferAbortReason::Policy,
                };
                return Some(abort(&transfer_id, reason));
            }
        };
        if let Some(active) = self.active.get(&transfer_id) {
            return match active {
                ActiveTransfer::Download(download) if download.admitted == prepared.admitted => {
                    None
                }
                _ => Some(abort(&transfer_id, TransferAbortReason::Policy)),
            };
        }
        let Some(limits) = limits else {
            return Some(abort(
                &transfer_id,
                TransferAbortReason::TransfersNotConfigured,
            ));
        };
        let permit = match limits.admit(&prepared.admitted) {
            Ok(permit) => permit,
            Err(crate::transfer_policy::TransferPolicyError::TooLarge { .. }) => {
                return Some(abort(&transfer_id, TransferAbortReason::SizeCapExceeded));
            }
            Err(crate::transfer_policy::TransferPolicyError::ConcurrencyLimit { .. }) => {
                return Some(abort(&transfer_id, TransferAbortReason::ConcurrencyLimit));
            }
            Err(_) => return Some(abort(&transfer_id, TransferAbortReason::Policy)),
        };
        if crate::append_audit(audit_log, &prepared.entry).is_err() {
            return Some(abort(&transfer_id, TransferAbortReason::Io));
        }
        self.start_download(
            prepared,
            permit,
            audit_log,
            request.body.offset,
            frame_tx,
            now,
        )
        .await
    }

    /// Open one admitted download and spawn its streaming
    /// task. Answers an abort frame on open or cap refusal,
    /// no frame once streaming.
    async fn start_download(
        &mut self,
        prepared: PreparedTransfer,
        permit: TransferPermit,
        audit_log: &std::path::Path,
        resume_offset: u64,
        frame_tx: &tokio::sync::mpsc::Sender<ChannelFrame>,
        now: i64,
    ) -> Option<ChannelFrame> {
        let transfer_id = prepared.admitted.transfer_id.clone();
        let sender = match DownloadSender::open(
            std::path::Path::new(&prepared.admitted.path),
            resume_offset,
        )
        .await
        {
            Ok(sender) => sender,
            Err(error) => {
                let reason = download_reason(&error);
                record_outcome(audit_log, &prepared.abort_entry(now, reason, 0));
                return Some(abort(&transfer_id, reason));
            }
        };
        // The download declares no size, so the cap is
        // checked against the opened file before any
        // byte streams; the task re-checks per chunk.
        if permit.check_streamed(sender.size()).is_err() {
            record_outcome(
                audit_log,
                &prepared.abort_entry(now, TransferAbortReason::SizeCapExceeded, 0),
            );
            return Some(abort(&transfer_id, TransferAbortReason::SizeCapExceeded));
        }
        let admitted = prepared.admitted.clone();
        let expires_at = prepared.claims.exp;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(None);
        let sent = Arc::new(AtomicU64::new(resume_offset));
        let acknowledged = Arc::new(AtomicU64::new(resume_offset));
        let last_activity = Arc::new(AtomicI64::new(now));
        let task = tokio::spawn(run_download(
            prepared,
            sender,
            permit,
            audit_log.to_owned(),
            frame_tx.clone(),
            cancel_rx,
            Arc::clone(&sent),
            Arc::clone(&last_activity),
            now,
        ));
        self.active.insert(
            transfer_id,
            ActiveTransfer::Download(Box::new(ActiveDownload {
                admitted,
                cancel: cancel_tx,
                sent,
                acknowledged,
                expires_at,
                last_activity,
                task,
            })),
        );
        None
    }

    /// Handle one inbound `TransferAck` for a download: the
    /// acknowledged offset only advances, and never past the
    /// bytes queued so far. Acknowledgements for uploads and
    /// unknown transfers are ignored; no frame answers an
    /// acknowledgement.
    pub fn handle_ack(&mut self, ack: &TransferAck, now: i64) {
        self.prune_finished();
        if let Some(ActiveTransfer::Download(download)) = self.active.get(&ack.transfer_id) {
            if past_deadline(
                download.expires_at,
                download.last_activity.load(Ordering::Relaxed),
                now,
            ) {
                self.cancel_download(&ack.transfer_id, TransferAbortReason::Policy, true);
                return;
            }
            let sent = download.sent.load(Ordering::Relaxed);
            if ack.next_offset <= sent {
                download
                    .acknowledged
                    .fetch_max(ack.next_offset, Ordering::Relaxed);
                download.last_activity.store(now, Ordering::Relaxed);
            }
        }
    }

    /// Acknowledged download offset, when that download is
    /// still active. Resume wiring reads this after a drop.
    #[must_use]
    pub fn acknowledged_offset(&mut self, transfer_id: &str) -> Option<u64> {
        self.prune_finished();
        match self.active.get(transfer_id) {
            Some(ActiveTransfer::Download(download)) => {
                Some(download.acknowledged.load(Ordering::Relaxed))
            }
            _ => None,
        }
    }

    /// Handle one `TransferChunk`: accepted, duplicate, and
    /// gap chunks all answer with the next expected offset
    /// (#181), so the sender resumes from exactly there. A
    /// malformed or undecodable chunk, a chunk for an
    /// unknown transfer, or a chunk naming a download aborts;
    /// a malformed chunk on an active upload deletes its
    /// temp file and records the abort, per the
    /// explicit-abort semantics.
    pub async fn handle_chunk(
        &mut self,
        audit_log: &std::path::Path,
        chunk: &TransferChunk,
        now: i64,
    ) -> ChannelFrame {
        self.prune_finished();
        if matches!(
            self.active.get(&chunk.transfer_id),
            Some(ActiveTransfer::Download(_))
        ) {
            self.cancel_download(&chunk.transfer_id, TransferAbortReason::Policy, false);
            return abort(&chunk.transfer_id, TransferAbortReason::Policy);
        }
        let Ok(data) = chunk.data_bytes() else {
            return self
                .terminate_upload(
                    audit_log,
                    &chunk.transfer_id,
                    TransferAbortReason::Policy,
                    now,
                )
                .await;
        };
        let Some(ActiveTransfer::Upload(active)) = self.active.get_mut(&chunk.transfer_id) else {
            return abort(&chunk.transfer_id, TransferAbortReason::Policy);
        };
        if past_deadline(active.prepared.claims.exp, active.last_activity, now) {
            return self.retain_upload(audit_log, &chunk.transfer_id, now).await;
        }
        active.last_activity = now;
        match active.receiver.write_chunk(chunk.offset, &data).await {
            Ok(
                UploadChunkOutcome::Accepted { next_offset }
                | UploadChunkOutcome::Duplicate { next_offset }
                | UploadChunkOutcome::Gap {
                    expected_offset: next_offset,
                },
            ) => ack(&chunk.transfer_id, next_offset),
            Err(error) => {
                let reason = upload_reason(error);
                self.terminate_upload(audit_log, &chunk.transfer_id, reason, now)
                    .await
            }
        }
    }

    /// Handle one `TransferComplete`: the trailer must match
    /// the admitted start body, then the receiver verifies the
    /// whole-file hash and lands the file. An incomplete
    /// upload answers with the received offset and stays open
    /// for resume; terminal failures abort, delete the temp
    /// file, and record the abort. Success records completion
    /// and acknowledges the full size. A trailer naming a
    /// download is a protocol violation and cancels it.
    pub async fn handle_complete(
        &mut self,
        audit_log: &std::path::Path,
        trailer: &TransferTrailer,
        now: i64,
    ) -> ChannelFrame {
        self.prune_finished();
        if matches!(
            self.active.get(&trailer.transfer_id),
            Some(ActiveTransfer::Download(_))
        ) {
            self.cancel_download(&trailer.transfer_id, TransferAbortReason::Policy, false);
            return abort(&trailer.transfer_id, TransferAbortReason::Policy);
        }
        let Some(ActiveTransfer::Upload(active)) = self.active.get_mut(&trailer.transfer_id) else {
            return abort(&trailer.transfer_id, TransferAbortReason::Policy);
        };
        if past_deadline(active.prepared.claims.exp, active.last_activity, now) {
            return self
                .retain_upload(audit_log, &trailer.transfer_id, now)
                .await;
        }
        active.last_activity = now;
        let admitted = &active.prepared.admitted;
        if Some(trailer.size) != admitted.size || Some(&trailer.sha384) != admitted.sha384.as_ref()
        {
            return self
                .terminate_upload(
                    audit_log,
                    &trailer.transfer_id,
                    TransferAbortReason::Policy,
                    now,
                )
                .await;
        }
        match active.receiver.finish().await {
            Ok(_) => {
                let Some(ActiveTransfer::Upload(active)) = self.active.remove(&trailer.transfer_id)
                else {
                    return abort(&trailer.transfer_id, TransferAbortReason::Io);
                };
                if let Ok(entry) = active.prepared.completion_entry(now, trailer) {
                    record_outcome(audit_log, &entry);
                }
                ack(&trailer.transfer_id, trailer.size)
            }
            Err(UploadError::Incomplete { received, .. }) => ack(&trailer.transfer_id, received),
            Err(error) => {
                let reason = upload_reason(error);
                self.terminate_upload(audit_log, &trailer.transfer_id, reason, now)
                    .await
            }
        }
    }

    /// Handle one inbound `TransferAbort`: an upload deletes
    /// its temp file and records the abort with bytes
    /// received; a download task is cancelled and records
    /// its own abort with bytes queued. Unknown transfers
    /// are ignored; no frame answers an abort.
    pub async fn handle_abort(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) {
        self.prune_finished();
        // An explicit abort ends resume state too: the
        // retained record goes, and the temp file with the
        // active upload below. (Expiry never arrives here;
        // it retains instead, #550.)
        self.retained.retain(|(id, _)| id != transfer_id);
        match self.active.get(transfer_id) {
            Some(ActiveTransfer::Upload(_)) => {
                let _ = self
                    .terminate_upload(audit_log, transfer_id, reason, now)
                    .await;
            }
            Some(ActiveTransfer::Download(_)) => {
                self.cancel_download(transfer_id, reason, false);
            }
            None => {}
        }
    }

    fn cancel_download(&mut self, transfer_id: &str, reason: TransferAbortReason, report: bool) {
        if let Some(ActiveTransfer::Download(download)) = self.active.remove(transfer_id) {
            let _ = download
                .cancel
                .send(Some(DownloadCancel { reason, report }));
            // The task records the abort outcome and drops the
            // permit; detaching the handle lets it finish
            // without the registry holding the slot.
            drop(download.task);
        }
    }

    /// Retain one active upload past its deadline (#550):
    /// drop the receiver (the temp file stays), keep the
    /// admitted body for fresh-session resume, audit the
    /// abort, and answer the abort frame. Past
    /// [`MAX_RETAINED_UPLOADS`] the oldest retained upload
    /// is evicted and its temp file deleted.
    async fn retain_upload(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        now: i64,
    ) -> ChannelFrame {
        if let Some(ActiveTransfer::Upload(active)) = self.active.remove(transfer_id) {
            let received = active.receiver.received();
            let admitted = active.prepared.admitted.clone();
            drop(active.receiver);
            record_outcome(
                audit_log,
                &active
                    .prepared
                    .abort_entry(now, TransferAbortReason::Policy, received),
            );
            self.retained.retain(|(id, _)| id != transfer_id);
            self.retained.push((transfer_id.to_owned(), admitted));
            while self.retained.len() > MAX_RETAINED_UPLOADS {
                let (_, evicted) = self.retained.remove(0);
                if let Some(parent) = std::path::Path::new(&evicted.path).parent() {
                    let temp =
                        parent.join(format!(".musecutor-upload-{}.part", evicted.transfer_id));
                    let _ = tokio::fs::remove_file(temp).await;
                }
            }
        }
        abort(transfer_id, TransferAbortReason::Policy)
    }

    /// Remove one active upload terminally: delete its temp
    /// file, append the abort audit record, and answer the
    /// abort frame. The permit drops with the entry.
    async fn terminate_upload(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) -> ChannelFrame {
        if let Some(ActiveTransfer::Upload(active)) = self.active.remove(transfer_id) {
            let received = active.receiver.received();
            let _ = active.receiver.abort().await;
            record_outcome(
                audit_log,
                &active.prepared.abort_entry(now, reason, received),
            );
        }
        abort(transfer_id, reason)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::{MemoryNonceStore, SessionSigningKey, sign_pop};
    use musecutor_protocol::transfer::{
        DownloadRequest, DownloadStart, TRANSFER_START_PATH, UploadRequest, UploadStart,
    };
    use musecutor_protocol::types::{Claims, Cnf, Scope};
    use sha2::{Digest, Sha384};

    use super::*;
    use crate::transfer_policy::TransferLimits;

    const NOW: i64 = 1_800_000_000;
    const CONTENTS: &[u8] = b"transfer bytes\n";

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<ml_dsa::MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<ml_dsa::MlDsa65>::from_seed(&Seed::from([5; 32])),
        }
    }

    fn make_upload_request(dir: &std::path::Path, nonce: u8) -> (UploadRequest, Policy) {
        make_upload_request_full(dir, nonce, "jti-1", NOW, NOW + 900, CONTENTS)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_upload_request_full(
        dir: &std::path::Path,
        nonce: u8,
        jti: &str,
        iat: i64,
        exp: i64,
        contents: &[u8],
    ) -> (UploadRequest, Policy) {
        let me = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap()
            .name;
        let claims = Claims {
            iss: "musecutor".to_owned(),
            aud: "host-b".to_owned(),
            scope: Scope {
                machine: "host-b".to_owned(),
                user: me.clone(),
                sudo: false,
            },
            iat,
            exp,
            jti: jti.to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        let body = UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            size: u64::try_from(contents.len()).unwrap(),
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(contents)),
            mode: None,
            overwrite: false,
        };
        let proof = sign_pop(
            &session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            iat,
            &[nonce; 16],
            "Move the report for review.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        (
            UploadRequest {
                token: sign_claims(&issuer(), &claims).unwrap(),
                proof,
                body,
                session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
                session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
            },
            Policy {
                machine: "host-b".to_owned(),
                user: Some(me),
                sudo_allowed_users: HashSet::new(),
                allow_sudo: false,
                require_elevate: false,
            },
        )
    }

    fn make_download_request(
        dir: &std::path::Path,
        offset: u64,
        nonce: u8,
    ) -> (DownloadRequest, Policy) {
        make_download_request_exp(dir, offset, nonce, NOW + 900)
    }

    fn make_download_request_exp(
        dir: &std::path::Path,
        offset: u64,
        nonce: u8,
        exp: i64,
    ) -> (DownloadRequest, Policy) {
        let (upload, policy) = make_upload_request_full(dir, 99, "jti-1", NOW, exp, CONTENTS);
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            offset,
        };
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[nonce; 16],
            "Move the report for review.",
        )
        .unwrap();
        (
            DownloadRequest {
                token: upload.token,
                proof,
                body,
                session_ed25519_public_key: upload.session_ed25519_public_key,
                session_ml_dsa_65_public_key: upload.session_ml_dsa_65_public_key,
            },
            policy,
        )
    }

    fn nonce_store() -> Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>> {
        Arc::new(std::sync::Mutex::new(Box::new(MemoryNonceStore::default())))
    }

    fn limits() -> TransferPolicy {
        TransferPolicy::new(TransferLimits {
            max_file_bytes: 1024,
            max_concurrent: 2,
        })
        .unwrap()
    }

    fn ack_offset(frame: &ChannelFrame) -> u64 {
        match frame {
            ChannelFrame::TransferAck { ack } => ack.next_offset,
            other => panic!("expected transfer ack, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn start_refusals_name_the_enumerated_reason() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("musecutor-transfer-reasons-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);
        let reason_of = |frame: Option<ChannelFrame>| match frame {
            Some(ChannelFrame::TransferAbort { reason, .. }) => reason,
            other => panic!("expected abort frame, got {other:?}"),
        };

        // Size cap: declared size over the configured limit.
        let (request, policy) = make_upload_request(&dir, 41);
        let tiny = TransferPolicy::new(TransferLimits {
            max_file_bytes: 4,
            max_concurrent: 2,
        })
        .unwrap();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        assert_eq!(
            reason_of(
                transfers
                    .handle_upload_start(
                        &policy,
                        &issuer,
                        &audit,
                        Some(&tiny),
                        &request,
                        &nonces,
                        &frame_tx,
                        NOW
                    )
                    .await
            ),
            TransferAbortReason::SizeCapExceeded
        );

        // Destination exists without overwrite. Each attempt
        // presents a fresh proof; the refused start burned
        // its nonce.
        std::fs::write(dir.join("report.txt"), b"existing").unwrap();
        let (request, policy) = make_upload_request(&dir, 42);
        assert_eq!(
            reason_of(
                transfers
                    .handle_upload_start(
                        &policy,
                        &issuer,
                        &audit,
                        Some(&limits()),
                        &request,
                        &nonces,
                        &frame_tx,
                        NOW,
                    )
                    .await
            ),
            TransferAbortReason::DestinationExists
        );
        std::fs::remove_file(dir.join("report.txt")).unwrap();

        // Missing destination parent.
        let (request, policy) = make_upload_request(&dir.join("nope"), 43);
        assert_eq!(
            reason_of(
                transfers
                    .handle_upload_start(
                        &policy,
                        &issuer,
                        &audit,
                        Some(&limits()),
                        &request,
                        &nonces,
                        &frame_tx,
                        NOW,
                    )
                    .await
            ),
            TransferAbortReason::ParentMissing
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upload_dispatch_acks_lands_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_upload_request(&dir, 41);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);

        // No configured limits: refused before audit or open,
        // with its enumerated reason (#560).
        let frame = transfers
            .handle_upload_start(
                &policy, &issuer, &audit, None, &request, &nonces, &frame_tx, NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::TransfersNotConfigured,
                ..
            }
        ));
        assert!(!audit.exists());

        // Start acknowledges the resume offset; a gap and a
        // duplicate both answer the expected offset (#181).
        let (request, policy) = make_upload_request(&dir, 42);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        assert_eq!(ack_offset(&frame), 0);
        let gap = TransferChunk::new(id.clone(), 5, &CONTENTS[5..]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &gap, NOW).await),
            0
        );
        let first = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &first, NOW).await),
            5
        );
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &first, NOW).await),
            5
        );
        // Repeated start under a fresh proof (reconnect
        // resume) acks received and writes no second audit
        // entry; replaying that exact start refuses on the
        // burned nonce.
        let (request, policy) = make_upload_request(&dir, 43);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        assert_eq!(ack_offset(&frame), 5);
        assert_eq!(std::fs::read_to_string(&audit).unwrap().lines().count(), 1);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));

        // Incomplete completion stays open at the received
        // offset; the rest lands and completes with audit.
        let trailer = TransferTrailer {
            transfer_id: id.clone(),
            size: u64::try_from(CONTENTS.len()).unwrap(),
            sha384: request.body.sha384.clone(),
        };
        assert_eq!(
            ack_offset(&transfers.handle_complete(&audit, &trailer, NOW).await),
            5
        );
        let rest = TransferChunk::new(id.clone(), 5, &CONTENTS[5..]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &rest, NOW).await),
            15
        );
        assert_eq!(
            ack_offset(&transfers.handle_complete(&audit, &trailer, NOW).await),
            15
        );
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), CONTENTS);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.lines().count(), 2, "{logged}");
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );

        // Unknown chunks abort.
        let unknown = TransferChunk::new(id, 0, b"x");
        assert!(matches!(
            transfers.handle_chunk(&audit, &unknown, NOW).await,
            ChannelFrame::TransferAbort { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_dispatch_abort_deletes_temp_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-abort-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_upload_request(&dir, 41);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);
        transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        let chunk = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        transfers.handle_chunk(&audit, &chunk, NOW).await;
        transfers
            .handle_abort(&audit, &id, TransferAbortReason::Cancelled, NOW)
            .await;
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        assert!(!dir.join("report.txt").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(logged.contains("\"bytes_transferred\":5"), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn download_dispatch_streams_trailer_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-download-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_download_request(&dir, 0, 31);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        // Capacity 1: the chunk fills the queue and the trailer
        // parks behind it, so the download task cannot finish
        // and prune its entry before the acknowledgement
        // assertions below run.
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel(1);

        // No configured limits: refused before audit or open.
        let frame = transfers
            .handle_download_start(
                &policy, &issuer, &audit, None, &request, &nonces, &frame_tx, NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::TransfersNotConfigured,
                ..
            }
        ));
        assert!(!audit.exists());

        // Start answers no frame; chunks and trailer stream
        // through the frame queue. Each attempt presents a
        // fresh proof: the refused start above burned its
        // nonce, exactly as a re-prepared client start would
        // sign anew.
        let (request, policy) = make_download_request(&dir, 0, 32);
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &request,
                    &nonces,
                    &frame_tx,
                    NOW
                )
                .await
                .is_none()
        );
        // Repeated start while active under a fresh proof
        // neither re-admits nor re-audits; replaying the
        // active start's exact proof is ignored, not an
        // abort of the authorized stream.
        let (again, policy) = make_download_request(&dir, 0, 33);
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &again,
                    &nonces,
                    &frame_tx,
                    NOW
                )
                .await
                .is_none()
        );
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &request,
                    &nonces,
                    &frame_tx,
                    NOW
                )
                .await
                .is_none()
        );
        // Acknowledge while the trailer is parked: poll until
        // the task has queued the chunk (sent offset recorded),
        // which the parked trailer guarantees happens before
        // the entry can be pruned.
        for _ in 0..100 {
            transfers.handle_ack(
                &TransferAck {
                    transfer_id: id.clone(),
                    next_offset: u64::try_from(CONTENTS.len()).unwrap(),
                },
                NOW,
            );
            if transfers.acknowledged_offset(&id) == Some(u64::try_from(CONTENTS.len()).unwrap()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Acknowledgements never move backwards or past sent.
        transfers.handle_ack(
            &TransferAck {
                transfer_id: id.clone(),
                next_offset: 0,
            },
            NOW,
        );
        transfers.handle_ack(
            &TransferAck {
                transfer_id: id.clone(),
                next_offset: 999,
            },
            NOW,
        );
        assert_eq!(
            transfers.acknowledged_offset(&id),
            Some(u64::try_from(CONTENTS.len()).unwrap())
        );
        let chunk = frame_rx.recv().await.expect("chunk frame");
        let ChannelFrame::TransferChunk { chunk } = chunk else {
            panic!("expected transfer chunk, got {chunk:?}");
        };
        assert_eq!(chunk.transfer_id, id);
        assert_eq!(chunk.offset, 0);
        assert_eq!(chunk.data_bytes().unwrap(), CONTENTS);
        let complete = frame_rx.recv().await.expect("trailer frame");
        let ChannelFrame::TransferComplete { trailer } = complete else {
            panic!("expected transfer complete, got {complete:?}");
        };
        assert_eq!(trailer.transfer_id, id);
        assert_eq!(trailer.size, u64::try_from(CONTENTS.len()).unwrap());
        assert_eq!(
            trailer.sha384,
            Base64UrlUnpadded::encode_string(&Sha384::digest(CONTENTS))
        );
        // Completion audit lands after the trailer queues;
        // poll briefly for the task to finish and prune.
        for _ in 0..100 {
            if transfers.active_count() == 0 && limits.active_count() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.lines().count(), 2, "{logged}");
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        assert!(logged.contains("\"direction\":\"download\""), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_dispatch_abort_cancels_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-download-abort-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_download_request(&dir, 0, 41);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        // One queue slot: the chunk fills it and the trailer
        // parks, so the abort lands mid-stream.
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel(1);
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &request,
                    &nonces,
                    &frame_tx,
                    NOW
                )
                .await
                .is_none()
        );
        // Wait for the chunk to fill the single queue slot;
        // the trailer then parks behind it. Aborting before
        // receiving anything makes the outcome deterministic:
        // receiving the chunk first would free the slot and
        // let the trailer queue before the abort lands.
        for _ in 0..100 {
            if frame_rx.len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(frame_rx.len(), 1);
        transfers
            .handle_abort(&audit, &id, TransferAbortReason::Cancelled, NOW)
            .await;
        assert_eq!(transfers.active_count(), 0);
        let chunk = frame_rx.recv().await.expect("chunk frame");
        assert!(matches!(chunk, ChannelFrame::TransferChunk { .. }));
        // No trailer or abort frame answers an inbound abort;
        // the task records the abort outcome instead.
        for _ in 0..100 {
            if limits.active_count() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(limits.active_count(), 0);
        assert!(frame_rx.try_recv().is_err());
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(logged.contains("\"bytes_transferred\":15"), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn download_dispatch_resumes_from_start_offset() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-resume-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        // One queue slot parks the trailer behind the chunk, so
        // the entry cannot prune before the assertions below.
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel(1);

        // A resume offset past the end is refused; nothing
        // streams.
        let past_end = u64::try_from(CONTENTS.len()).unwrap() + 1;
        let (request, policy) = make_download_request(&dir, past_end, 51);
        let frame = transfers
            .handle_download_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        assert!(frame_rx.try_recv().is_err());
        assert_eq!(transfers.active_count(), 0);

        // Resume at 5 under a fresh proof: only the tail
        // streams, at its whole-file offset, and the trailer
        // still covers the whole file.
        let (request, policy) = make_download_request(&dir, 5, 52);
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &request,
                    &nonces,
                    &frame_tx,
                    NOW,
                )
                .await
                .is_none()
        );
        // Acknowledged tracking is seeded at the resume offset:
        // a regressed acknowledgement moves nothing.
        transfers.handle_ack(
            &TransferAck {
                transfer_id: id.clone(),
                next_offset: 3,
            },
            NOW,
        );
        assert_eq!(transfers.acknowledged_offset(&id), Some(5));
        let chunk = frame_rx.recv().await.expect("chunk frame");
        let ChannelFrame::TransferChunk { chunk } = chunk else {
            panic!("expected transfer chunk, got {chunk:?}");
        };
        assert_eq!(chunk.offset, 5);
        assert_eq!(chunk.data_bytes().unwrap(), &CONTENTS[5..]);
        let complete = frame_rx.recv().await.expect("trailer frame");
        let ChannelFrame::TransferComplete { trailer } = complete else {
            panic!("expected transfer complete, got {complete:?}");
        };
        assert_eq!(trailer.size, u64::try_from(CONTENTS.len()).unwrap());
        assert_eq!(
            trailer.sha384,
            Base64UrlUnpadded::encode_string(&Sha384::digest(CONTENTS))
        );

        for _ in 0..100 {
            if transfers.active_count() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(transfers.active_count(), 0);

        // An upload start against the existing destination
        // refuses enumerated; replaying its exact proof
        // refuses on the burned nonce instead (#550).
        let (upload, policy) = make_upload_request(&dir, 44);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &upload,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::DestinationExists,
                ..
            }
        ));
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &upload,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn upload_chunk_after_session_expiry_is_refused_and_audited() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-expiry-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_upload_request(&dir, 41);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);
        transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        // Drip activity keeps the idle cap away, but the
        // session expiry at NOW + 900 is a hard deadline.
        let chunk = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        for at in [NOW + 250, NOW + 500, NOW + 750] {
            assert_eq!(
                ack_offset(&transfers.handle_chunk(&audit, &chunk, at).await),
                5
            );
        }
        let frame = transfers.handle_chunk(&audit, &chunk, NOW + 900).await;
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        assert!(!dir.join("report.txt").exists());
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_upload_sweep_releases_the_slot() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-idle-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_upload_request(&dir, 41);
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);
        transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        // Still inside the idle cap: nothing expires.
        assert!(
            transfers
                .expire(&audit, NOW + TRANSFER_IDLE_SECS)
                .await
                .is_empty()
        );
        assert_eq!(transfers.active_count(), 1);
        // Past it: the abandoned upload aborts, audits, and
        // frees its permit without executor restart.
        let frames = transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            frames[0],
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn retained_upload_resumes_under_fresh_session_and_conflicts_on_changed_body() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-retained-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_upload_request(&dir, 51);
        let id = request.body.transfer_id.clone();
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, _frame_rx) = tokio::sync::mpsc::channel(16);
        transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &request,
                &nonces,
                &frame_tx,
                NOW,
            )
            .await
            .expect("ack frame");
        let first = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &first, NOW).await),
            5
        );
        // Session expiry retains the upload instead of
        // deleting it (#550): slot freed, temp file kept.
        let frames = transfers.expire(&audit, NOW + 901).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        let temp = dir.join(format!(".musecutor-upload-{id}.part"));
        assert_eq!(std::fs::read(&temp).unwrap(), &CONTENTS[..5]);

        // A fresh session presenting a changed file under
        // the same transfer ID conflicts; the retained temp
        // file stays for the original upload.
        let (changed, policy) = make_upload_request_full(
            &dir,
            52,
            "jti-2",
            NOW + 901,
            NOW + 1801,
            b"different bytes\n",
        );
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &changed,
                &nonces,
                &frame_tx,
                NOW + 901,
            )
            .await
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::TransferIdConflict,
                ..
            }
        ));
        assert_eq!(std::fs::read(&temp).unwrap(), &CONTENTS[..5]);

        // The identical body under the fresh session resumes
        // at the retained offset and lands byte-exact.
        let (resume, policy) =
            make_upload_request_full(&dir, 53, "jti-2", NOW + 901, NOW + 1801, CONTENTS);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer,
                &audit,
                Some(&limits),
                &resume,
                &nonces,
                &frame_tx,
                NOW + 901,
            )
            .await
            .expect("ack frame");
        assert_eq!(ack_offset(&frame), 5);
        let rest = TransferChunk::new(id.clone(), 5, &CONTENTS[5..]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &rest, NOW + 901).await),
            15
        );
        let trailer = TransferTrailer {
            transfer_id: id,
            size: u64::try_from(CONTENTS.len()).unwrap(),
            sha384: resume.body.sha384.clone(),
        };
        assert_eq!(
            ack_offset(&transfers.handle_complete(&audit, &trailer, NOW + 901).await),
            15
        );
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), CONTENTS);
        assert!(!temp.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_aborts_at_session_expiry_mid_stream() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-download-expiry-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        // One second of session left at start; the trailer
        // parks behind the chunk in the single queue slot, so
        // expiry lands mid-stream.
        let (request, policy) = make_download_request_exp(&dir, 0, 41, NOW + 1);
        let limits = limits();
        let nonces = nonce_store();
        let mut transfers = Transfers::default();
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel(1);
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer,
                    &audit,
                    Some(&limits),
                    &request,
                    &nonces,
                    &frame_tx,
                    NOW,
                )
                .await
                .is_none()
        );
        // Leave the chunk queued so the trailer stays parked
        // past expiry; receiving it first would free the slot
        // and let the trailer queue before expiry lands.
        for _ in 0..100 {
            if frame_rx.len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(frame_rx.len(), 1);
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let chunk = frame_rx.recv().await.expect("chunk frame");
        assert!(matches!(chunk, ChannelFrame::TransferChunk { .. }));
        // No trailer: an abort frame answers instead, the
        // abort audits, and the permit releases.
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), frame_rx.recv())
            .await
            .expect("abort within deadline")
            .expect("abort frame");
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        for _ in 0..100 {
            if limits.active_count() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(limits.active_count(), 0);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(
            !logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
