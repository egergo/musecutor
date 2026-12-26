//! Client-side transfer preparation (#58).
//!
//! Preparing an upload hashes the local source file by
//! streaming it (never buffering it whole), dual-signs a
//! proof of possession over the `{transfer_id, path, size,
//! sha384, mode, overwrite}` start body (#550) with the
//! ephemeral session key, and yields offset-tagged chunks
//! on demand. The proof is the authentication; chunks carry
//! only the transfer ID and offset, and the executor
//! verifies the whole-file SHA-384 before the file lands,
//! so a source file changed between hashing and sending
//! fails the executor hash check instead of landing wrong
//! bytes.
//!
//! Preparing a download dual-signs a proof of possession
//! over the `{transfer_id, path, offset}` start body (#549;
//! size and hash are executor facts reported in the trailer)
//! and opens the local
//! receiver: bytes land in a temp file in the destination
//! directory, sequential chunks append, exact resends dedup
//! against the stored bytes, gaps name the expected offset,
//! and the trailer size and whole-file SHA-384 verify
//! before the atomic landing. A retained temp file plus the
//! same transfer ID is the resume state; abort and hash
//! mismatch delete it, dropping the receiver retains it.
//!
//! The HTTP transport half lives here too: a prepared
//! request starts at `POST /v1/transfers`, a download
//! streams NDJSON chunk records back into the receiver,
//! and an upload streams windowed, proof-signed chunk
//! batches to `POST /v1/transfers/{transfer_id}/chunks`
//! following the executor's acknowledged offset.
//!
//! Resume is by transfer ID plus offset (#181): either
//! direction re-prepares under the same transfer ID, an
//! upload then records the executor's acknowledged next
//! offset monotonically (stale acknowledgements dedup and
//! never move the resume point backwards) and yields only
//! unacknowledged chunks, and a download reopens its
//! retained temp file and acknowledges its received length
//! while exact resends dedup against the stored bytes.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use musecutor_protocol::pop::sign_pop;
use musecutor_protocol::transfer::{
    DownloadRequest, DownloadStart, MAX_TRANSFER_MODE, MIN_TRANSFER_ID_LEN, TRANSFER_START_PATH,
    TransferAbortReason, TransferAck, TransferChunk, TransferStartError, TransferTrailer,
    UploadRequest, UploadStart, validate_download_start, validate_upload_start,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};

use crate::{ClientError, Session, bounded_lines};

/// Linux `O_NOFOLLOW`: refuse a symlink at open time
/// instead of following it (#555). This client is
/// Unix-only by design and has no libc dependency.
const O_NOFOLLOW: i32 = 0o400_000;
/// Linux `O_NONBLOCK`: a FIFO at the path cannot block
/// the open before the regular-file check refuses it.
const O_NONBLOCK: i32 = 0o4_000;

/// Hash read block size; hashing streams, so this bounds
/// memory regardless of file size.
const HASH_BLOCK_BYTES: usize = 64 * 1024;

/// Inputs for one upload preparation. `path` is the
/// destination on the executor; `source` is the local file
/// whose bytes and hash the start body names.
pub struct UploadParams<'a> {
    /// Approved session identifier the proof binds to.
    pub jti: &'a str,
    /// Proof issued-at time, seconds since the Unix epoch;
    /// the start must be presented inside the freshness
    /// window, so preparation and transport stay adjacent.
    pub iat: i64,
    /// Unix user on the target machine; must match the
    /// session scope and must not be `root` in v1. Machine
    /// and user authority come from the token claims; the
    /// user is checked here only to refuse root before
    /// anything is sent.
    pub user: &'a str,
    /// Absolute destination path on the executor.
    pub path: &'a str,
    /// Local source file to upload.
    pub source: &'a Path,
    /// Permission bits for the landed file, at most
    /// `0o777`; `None` lets the executor umask decide.
    pub mode: Option<u32>,
    /// Whether an existing destination may be replaced.
    /// Default refuse: `false` unless the caller decided.
    pub overwrite: bool,
    /// Existing transfer ID to resume the executor's
    /// retained temp file under, or `None` to generate a
    /// fresh one. A supplied ID must be unpadded base64url
    /// for at least 16 bytes, exactly as a generated one
    /// is. Re-preparing under the same ID re-presents the
    /// identical body under a fresh proof, a fresh session
    /// included; the executor's first acknowledgement then
    /// names the retained offset. A changed source under
    /// the same ID conflicts and names the fresh-ID remedy.
    pub transfer_id: Option<&'a str>,
    /// Mandatory one-sentence purpose summary, inside both
    /// proof signatures.
    pub purpose: &'a str,
}

/// Outcome of recording one upload acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadAckOutcome {
    /// Acknowledgement advanced the resume offset; send
    /// only chunks from `next_offset` on.
    Advanced {
        /// Next byte offset to send.
        next_offset: u64,
    },
    /// Acknowledgement resent or regressed past the
    /// recorded offset; nothing moved, and already
    /// acknowledged chunks are not resent.
    Duplicate {
        /// Next byte offset to send.
        next_offset: u64,
    },
}

/// One prepared upload: the signed request ready for the
/// transfer route, plus the local source the chunks are
/// read from. The transfer ID inside the start body names
/// the transfer for acknowledgements and resume.
pub struct PreparedUpload {
    request: UploadRequest,
    source: PathBuf,
    size: u64,
    acked: u64,
}

impl PreparedUpload {
    /// The signed upload request: capability token,
    /// dual-signed proof over the start body, and session
    /// public keys.
    #[must_use]
    pub const fn request(&self) -> &UploadRequest {
        &self.request
    }

    /// Client-generated transfer identifier from the start
    /// body.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.body.transfer_id
    }

    /// Retained temp path on the executor for this transfer,
    /// derived from the destination and transfer ID; named
    /// in conflict errors so the operator can find it.
    #[must_use]
    pub fn retained_temp_path(&self) -> String {
        let path = &self.request.body.path;
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        format!("{parent}/.musecutor-upload-{}.part", self.transfer_id())
    }

    /// Source file size in bytes, as named in the start body.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Acknowledged resume offset: bytes the executor has
    /// confirmed holding under this transfer ID, which are
    /// never resent. Zero until the first acknowledgement,
    /// including on a resumed transfer, whose first
    /// acknowledgement names the retained temp length.
    #[must_use]
    pub const fn resume_offset(&self) -> u64 {
        self.acked
    }

    /// Whether every signed byte is acknowledged.
    #[must_use]
    pub const fn is_fully_acked(&self) -> bool {
        self.acked == self.size
    }

    /// Record one executor acknowledgement. Only an
    /// acknowledgement past the recorded offset advances
    /// it; an equal or regressed acknowledgement is a
    /// duplicate and moves nothing, so a resent ack cannot
    /// make the client resend acknowledged chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] when the
    /// acknowledgement names another transfer or an offset
    /// past the start body size; the recorded offset is
    /// unchanged.
    pub fn acknowledge(&mut self, ack: &TransferAck) -> Result<UploadAckOutcome, ClientError> {
        if ack.transfer_id != self.transfer_id() || ack.next_offset > self.size {
            return Err(ClientError::Invalid);
        }
        if ack.next_offset <= self.acked {
            return Ok(UploadAckOutcome::Duplicate {
                next_offset: self.acked,
            });
        }
        self.acked = ack.next_offset;
        Ok(UploadAckOutcome::Advanced {
            next_offset: self.acked,
        })
    }

    /// Iterate only the chunks not yet acknowledged, from
    /// the recorded resume offset. This is the send set
    /// after a channel drop and re-preparation under the
    /// same transfer ID.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Io`] when the source cannot
    /// be opened or sought.
    pub fn chunks_to_send(&self) -> Result<UploadChunks, ClientError> {
        self.chunks_from(self.acked)
    }

    /// Iterate chunks from `offset`, the acknowledged
    /// resume point (`0` for a fresh upload). Each chunk
    /// carries at most the protocol raw chunk size; an
    /// empty file, or an offset exactly at end of file,
    /// yields no chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] when `offset` is
    /// past the start body size, and [`ClientError::Io`] when
    /// the source cannot be opened or sought.
    pub fn chunks_from(&self, offset: u64) -> Result<UploadChunks, ClientError> {
        if offset > self.size {
            return Err(ClientError::Invalid);
        }
        let mut file = File::open(&self.source).map_err(|_| ClientError::Io)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ClientError::Io)?;
        Ok(UploadChunks {
            file,
            transfer_id: self.transfer_id().to_owned(),
            offset,
            remaining: self.size - offset,
        })
    }
}

/// Offset-tagged upload chunks read from the source file
/// on demand. A source that shrank after preparation
/// yields one [`ClientError::Io`] item instead of a short
/// chunk the executor would reject as a gap.
pub struct UploadChunks {
    file: File,
    transfer_id: String,
    offset: u64,
    remaining: u64,
}

impl Iterator for UploadChunks {
    type Item = Result<TransferChunk, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let want =
            usize::try_from(self.remaining.min(CHUNK_RAW_BYTES as u64)).unwrap_or(CHUNK_RAW_BYTES);
        let mut data = vec![0_u8; want];
        if self.file.read_exact(&mut data).is_err() {
            self.remaining = 0;
            return Some(Err(ClientError::Io));
        }
        let chunk = TransferChunk::new(self.transfer_id.clone(), self.offset, &data);
        self.offset += want as u64;
        self.remaining -= want as u64;
        Some(Ok(chunk))
    }
}

/// Prepare one upload: stream-hash the local source,
/// generate the transfer ID, and dual-sign a proof of
/// possession over the start body with the session key.
/// Preparation refuses a malformed body and a `root` user
/// before anything is sent; executor verification
/// re-checks both and is authoritative.
///
/// # Errors
///
/// Returns [`ClientError::Invalid`] when the source is not
/// a regular file or the start body is malformed,
/// [`ClientError::Io`] on source read failure, and
/// [`ClientError::Random`] when transfer-ID or nonce
/// generation fails.
pub fn prepare_upload(
    session: &Session,
    token: &str,
    params: &UploadParams<'_>,
) -> Result<PreparedUpload, ClientError> {
    if params.user == "root" {
        return Err(ClientError::Refused(
            TransferAbortReason::RootRefused.message().to_owned(),
        ));
    }
    let transfer_id = match params.transfer_id {
        Some(id) => {
            validate_transfer_id(id).map_err(|_| {
                ClientError::Refused(
                    "transfer_id_invalid: transfer ID must be unpadded base64url for at least 16 bytes, as printed by the failed run"
                        .to_owned(),
                )
            })?;
            id.to_owned()
        }
        None => generate_transfer_id().map_err(|_| ClientError::Random)?,
    };
    let mut file = File::open(params.source).map_err(|_| ClientError::Io)?;
    if !file.metadata().map_err(|_| ClientError::Io)?.is_file() {
        return Err(ClientError::Refused(
            "not_regular_file: upload source is not a regular file; name the file directly"
                .to_owned(),
        ));
    }
    let mut hasher = Sha384::new();
    let mut size: u64 = 0;
    let mut block = vec![0_u8; HASH_BLOCK_BYTES];
    loop {
        let read = file.read(&mut block).map_err(|_| ClientError::Io)?;
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
        size = size.checked_add(read as u64).ok_or(ClientError::Invalid)?;
    }
    let body = UploadStart {
        transfer_id,
        path: params.path.to_owned(),
        size,
        sha384: Base64UrlUnpadded::encode_string(&hasher.finalize()),
        mode: params.mode,
        overwrite: params.overwrite,
    };
    validate_upload_start(&body).map_err(|error| {
        ClientError::Refused(
            match error {
                TransferStartError::PathInvalid => TransferAbortReason::PathInvalid.message(),
                TransferStartError::ModeInvalid => TransferAbortReason::ModeInvalid.message(),
                TransferStartError::Malformed => "malformed: upload start body is malformed",
            }
            .to_owned(),
        )
    })?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClientError::Random)?;
    let proof = sign_pop(
        &session.signing_key,
        params.jti,
        "POST",
        TRANSFER_START_PATH,
        &body.canonical_bytes().map_err(|_| ClientError::Invalid)?,
        params.iat,
        &nonce,
        params.purpose,
    )
    .map_err(crate::proof_error(params.purpose))?;
    let public = session.signing_key.verifying_key().public_key();
    Ok(PreparedUpload {
        request: UploadRequest {
            token: token.to_owned(),
            proof,
            body,
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
        },
        source: params.source.to_path_buf(),
        size,
        acked: 0,
    })
}

/// A supplied resume transfer ID has exactly the shape a
/// generated one does: unpadded base64url, at least 16
/// bytes decoded. The ID names retained temp files on
/// both sides, so nothing path-like may pass.
fn validate_transfer_id(id: &str) -> Result<(), DownloadReceiveError> {
    let decoded = Base64UrlUnpadded::decode_vec(id).map_err(|_| DownloadReceiveError::Malformed)?;
    if decoded.len() < MIN_TRANSFER_ID_LEN
        || id
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return Err(DownloadReceiveError::Malformed);
    }
    Ok(())
}

fn generate_transfer_id() -> Result<String, DownloadReceiveError> {
    let mut transfer_id = [0_u8; 16];
    getrandom::fill(&mut transfer_id).map_err(|_| DownloadReceiveError::Random)?;
    Ok(Base64UrlUnpadded::encode_string(&transfer_id))
}

/// Inputs for one download preparation. `path` is the source
/// on the executor; `destination` is the local file the
/// verified bytes land at.
pub struct DownloadParams<'a> {
    /// Approved session identifier the proof binds to.
    pub jti: &'a str,
    /// Proof issued-at time, seconds since the Unix epoch;
    /// the start must be presented inside the freshness
    /// window, so preparation and transport stay adjacent.
    pub iat: i64,
    /// Unix user on the target machine; must match the
    /// session scope and must not be `root` in v1. Machine
    /// and user authority come from the token claims; the
    /// user is checked here only to refuse root before any
    /// temp file is created.
    pub user: &'a str,
    /// Absolute source path on the executor.
    pub path: &'a str,
    /// Local destination file. Its parent must already
    /// exist; nothing creates directories.
    pub destination: &'a Path,
    /// Permission bits for the landed local file, at most
    /// `0o777`; `None` lets the local umask decide at temp
    /// creation. This is a local decision only and never
    /// enters the signed start body.
    pub mode: Option<u32>,
    /// Whether an existing local destination may be
    /// replaced. Default refuse: `false` unless the caller
    /// decided. Local only; it never enters the start body.
    pub overwrite: bool,
    /// Largest download the caller accepts, in bytes. A
    /// chunk crossing the cap aborts and deletes the temp
    /// file, so an unbounded sender cannot fill the disk
    /// before the trailer arrives. `None` is the caller's
    /// explicit decision to accept any size; there is no
    /// invented default.
    pub max_bytes: Option<u64>,
    /// Existing transfer ID to resume a retained temp file
    /// under, or `None` to generate a fresh one. A supplied
    /// ID must be unpadded base64url for at least 16 bytes,
    /// exactly as a generated one is.
    pub transfer_id: Option<&'a str>,
    /// Mandatory one-sentence purpose summary, inside both
    /// proof signatures.
    pub purpose: &'a str,
}

/// Outcome of offering one download chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadChunkOutcome {
    /// Chunk appended; acknowledge `next_offset`.
    Accepted {
        /// Next expected byte offset.
        next_offset: u64,
    },
    /// Chunk resends already-received bytes exactly; nothing
    /// was written, acknowledge `next_offset`.
    Duplicate {
        /// Next expected byte offset.
        next_offset: u64,
    },
    /// Chunk starts past the expected offset; nothing was
    /// written, resume from `expected_offset`.
    Gap {
        /// Offset the receiver is waiting for.
        expected_offset: u64,
    },
}

/// Why a download was refused or failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadReceiveError {
    /// Random generation for a fresh transfer ID failed.
    Random,
    /// The start body is malformed (including a `root` user),
    /// the destination parent is missing or not a directory,
    /// the destination or retained temp file is not a
    /// regular file, the supplied transfer ID or local mode
    /// is malformed, or a chunk or trailer names another
    /// transfer or is empty, partially overlapping,
    /// inconsistent with stored bytes, or undecodable.
    Malformed,
    /// Destination exists and the caller did not explicitly
    /// overwrite it.
    Exists,
    /// Purpose missing, empty, multi-line, or over the cap.
    PurposeInvalid,
    /// File transfer as root is refused.
    RootRefused,
    /// Executor path is not one absolute regular-file path,
    /// or the local destination names no file.
    PathInvalid,
    /// Local mode exceeds the permission-bit cap.
    ModeInvalid,
    /// Destination parent directory is missing or not a
    /// directory.
    ParentMissing,
    /// A chunk would cross the caller's `max_bytes` cap;
    /// the temp file was deleted.
    TooLarge,
    /// Received bytes do not match the trailer size and
    /// SHA-384; the temp file was deleted.
    HashMismatch,
    /// Finish was called before every trailer byte arrived;
    /// the temp file is retained for resume.
    Incomplete {
        /// Bytes received so far.
        received: u64,
        /// Trailer total size.
        size: u64,
    },
    /// Filesystem operation failed.
    Io,
}

impl std::fmt::Display for DownloadReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => write!(f, "random generation failed"),
            Self::Malformed => write!(f, "malformed download"),
            Self::Exists => write!(
                f,
                "destination_exists: download destination exists; pass --overwrite to replace it"
            ),
            Self::PurposeInvalid => write!(
                f,
                "purpose_invalid: purpose must be one non-empty line within the length cap; shorten it and retry"
            ),
            Self::RootRefused => write!(
                f,
                "root_refused: file transfer as root is refused; use a session for the file-owning user"
            ),
            Self::PathInvalid => write!(
                f,
                "path_invalid: path must be one absolute regular-file path; fix the path and retry"
            ),
            Self::ModeInvalid => write!(
                f,
                "mode_invalid: mode must be octal permission bits at most 777; fix --mode and retry"
            ),
            Self::ParentMissing => write!(
                f,
                "parent_missing: destination parent directory does not exist; create it first, nothing creates directories"
            ),
            Self::TooLarge => write!(f, "download exceeds the accepted size"),
            Self::HashMismatch => write!(f, "download hash mismatch"),
            Self::Incomplete { received, size } => {
                write!(f, "download incomplete: {received} of {size} bytes")
            }
            Self::Io => write!(f, "download I/O failed"),
        }
    }
}

impl std::error::Error for DownloadReceiveError {}

fn download_io<T>(result: std::io::Result<T>) -> Result<T, DownloadReceiveError> {
    result.map_err(|_| DownloadReceiveError::Io)
}

/// One prepared download: the proof-signed request ready
/// for the transfer route, plus the local temp file chunks
/// land in until the trailer verifies. The transfer ID
/// inside the start body names the transfer for
/// acknowledgements and resume.
pub struct PreparedDownload {
    request: DownloadRequest,
    destination: PathBuf,
    temp_path: PathBuf,
    file: File,
    mode: Option<u32>,
    /// Landed mode when no local mode is named: the umask
    /// result captured at temp creation.
    landed_mode: u32,
    overwrite: bool,
    max_bytes: Option<u64>,
    received: u64,
    hasher: Sha384,
    finished: bool,
}

impl PreparedDownload {
    /// The download request: capability token, dual-signed
    /// proof of possession over the start body, and session
    /// public keys.
    #[must_use]
    pub const fn request(&self) -> &DownloadRequest {
        &self.request
    }

    /// Client-generated transfer identifier from the start
    /// body.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.body.transfer_id
    }

    /// Local destination the verified bytes land at.
    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Retained temp file holding the bytes received so
    /// far, in the destination directory.
    #[must_use]
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Next expected byte offset: bytes received so far,
    /// which is also the resume offset after a channel drop.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Resume offset after a channel drop: the retained
    /// temp length on re-preparation under the same
    /// transfer ID, advancing as chunks append. Chunks at
    /// or below it dedup; only bytes from it on are wanted.
    #[must_use]
    pub const fn resume_offset(&self) -> u64 {
        self.received
    }

    /// Acknowledgement naming the resume offset, for the
    /// sender to resume from without resending received
    /// bytes.
    #[must_use]
    pub fn ack(&self) -> TransferAck {
        TransferAck {
            transfer_id: self.transfer_id().to_owned(),
            next_offset: self.resume_offset(),
        }
    }

    /// Offer one chunk. Only the next expected chunk
    /// appends; duplicates are verified byte-for-byte
    /// against the temp file before being acknowledged, and
    /// a gap is answered with the expected offset.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Malformed`] for a chunk
    /// naming another transfer or an empty, partially
    /// overlapping, inconsistent, or undecodable chunk (a
    /// malformed chunk writes nothing),
    /// [`DownloadReceiveError::TooLarge`] when the chunk
    /// crosses the caller's cap (the temp file is deleted),
    /// and [`DownloadReceiveError::Io`] on filesystem
    /// failure.
    pub fn write_chunk(
        &mut self,
        chunk: &TransferChunk,
    ) -> Result<DownloadChunkOutcome, DownloadReceiveError> {
        if self.finished || chunk.transfer_id != self.transfer_id() {
            return Err(DownloadReceiveError::Malformed);
        }
        let data = chunk
            .data_bytes()
            .map_err(|_| DownloadReceiveError::Malformed)?;
        if data.is_empty() {
            return Err(DownloadReceiveError::Malformed);
        }
        let len = u64::try_from(data.len()).map_err(|_| DownloadReceiveError::Malformed)?;
        let end = chunk
            .offset
            .checked_add(len)
            .ok_or(DownloadReceiveError::Malformed)?;
        if chunk.offset > self.received {
            return Ok(DownloadChunkOutcome::Gap {
                expected_offset: self.received,
            });
        }
        if chunk.offset < self.received {
            if end > self.received {
                return Err(DownloadReceiveError::Malformed);
            }
            // Duplicate: prove the resend matches what is
            // stored instead of trusting the offset alone.
            download_io(self.file.seek(SeekFrom::Start(chunk.offset)))?;
            let mut stored = vec![0_u8; data.len()];
            download_io(self.file.read_exact(&mut stored))?;
            download_io(self.file.seek(SeekFrom::End(0)))?;
            if stored != data {
                return Err(DownloadReceiveError::Malformed);
            }
            return Ok(DownloadChunkOutcome::Duplicate {
                next_offset: self.received,
            });
        }
        if self.max_bytes.is_some_and(|max| end > max) {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::TooLarge);
        }
        download_io(self.file.write_all(&data))?;
        self.hasher.update(&data);
        self.received = end;
        Ok(DownloadChunkOutcome::Accepted { next_offset: end })
    }

    /// Verify the trailer size and whole-file SHA-384
    /// against the received bytes, fsync, apply any local
    /// mode, and atomically land the file at the
    /// destination. Without explicit overwrite the landing
    /// is a hard link that fails if the destination appeared
    /// meanwhile, never a replacing rename.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Malformed`] for a trailer
    /// naming another transfer or with a malformed hash,
    /// [`DownloadReceiveError::Incomplete`] before all
    /// trailer bytes arrive (temp retained),
    /// [`DownloadReceiveError::HashMismatch`] when the
    /// received bytes do not match the trailer (temp
    /// deleted), [`DownloadReceiveError::Exists`] when the
    /// destination appeared without overwrite, and
    /// [`DownloadReceiveError::Io`] on filesystem failure. A
    /// second finish is
    /// [`DownloadReceiveError::Malformed`].
    pub fn finish(&mut self, trailer: &TransferTrailer) -> Result<PathBuf, DownloadReceiveError> {
        if self.finished
            || trailer.transfer_id != self.transfer_id()
            || !trailer.sha384_well_formed()
        {
            return Err(DownloadReceiveError::Malformed);
        }
        if self.received < trailer.size {
            return Err(DownloadReceiveError::Incomplete {
                received: self.received,
                size: trailer.size,
            });
        }
        let expected = Base64UrlUnpadded::decode_vec(&trailer.sha384)
            .map_err(|_| DownloadReceiveError::Malformed)?;
        if self.received != trailer.size
            || self.hasher.clone().finalize().as_slice() != expected.as_slice()
        {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::HashMismatch);
        }
        check_download_destination(&self.destination, self.overwrite)?;
        download_io(self.file.sync_all())?;
        {
            // Apply the local mode exactly, or the captured
            // umask mode when none was named; the temp file
            // was 0600 until this moment (#555).
            let mode = self.mode.unwrap_or(self.landed_mode);
            download_io(
                self.file
                    .set_permissions(std::fs::Permissions::from_mode(mode)),
            )?;
        }
        if self.overwrite {
            download_io(std::fs::rename(&self.temp_path, &self.destination))?;
        } else {
            match std::fs::hard_link(&self.temp_path, &self.destination) {
                Ok(()) => download_io(std::fs::remove_file(&self.temp_path))?,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(DownloadReceiveError::Exists);
                }
                Err(_) => return Err(DownloadReceiveError::Io),
            }
        }
        self.finished = true;
        // Make the landing itself durable, not just the bytes.
        if let Some(parent) = self.destination.parent()
            && let Ok(dir) = File::open(if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            })
        {
            let _ = dir.sync_all();
        }
        Ok(self.destination.clone())
    }

    /// Abandon the download and delete the temp file, so no
    /// resume state survives a cancel.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Io`] when the temp file
    /// cannot be removed.
    pub fn abort(mut self) -> Result<(), DownloadReceiveError> {
        self.finished = true;
        match std::fs::remove_file(&self.temp_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(DownloadReceiveError::Io),
        }
    }
}

/// Refuse a destination that exists without explicit
/// overwrite, and any existing destination that is not a
/// regular file (a symlink is never followed into place).
fn check_download_destination(
    destination: &Path,
    overwrite: bool,
) -> Result<(), DownloadReceiveError> {
    match std::fs::symlink_metadata(destination) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(DownloadReceiveError::Malformed);
            }
            if overwrite {
                Ok(())
            } else {
                Err(DownloadReceiveError::Exists)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(DownloadReceiveError::Io),
    }
}

/// Open and rehash a retained download temp file, resuming
/// from its length. Absent temp file is a fresh download.
fn open_retained_download_temp(
    temp_path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(File, u64, Sha384, u32)>, DownloadReceiveError> {
    let meta = match std::fs::symlink_metadata(temp_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DownloadReceiveError::Io),
    };
    if !meta.file_type().is_file() {
        return Err(DownloadReceiveError::Malformed);
    }
    if max_bytes.is_some_and(|max| meta.len() > max) {
        return Err(DownloadReceiveError::TooLarge);
    }
    // O_NOFOLLOW | O_NONBLOCK plus fstat identity (#555):
    // the retained temp checked is the file opened, with
    // one link, never a symlink swapped in after the check.
    // Linux flag values; this client is Unix-only by design.
    let mut file = download_io(
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(temp_path),
    )?;
    {
        let opened = download_io(file.metadata())?;
        if !opened.is_file()
            || opened.dev() != meta.dev()
            || opened.ino() != meta.ino()
            || opened.nlink() != 1
        {
            return Err(DownloadReceiveError::Malformed);
        }
    }
    // A retained temp from before the 0600 rule carries
    // its umask mode; remember it as the landed mode, then
    // tighten before any new byte lands.
    let landed_mode = download_io(file.metadata())?.permissions().mode() & 0o777;
    download_io(file.set_permissions(std::fs::Permissions::from_mode(0o600)))?;
    let mut hasher = Sha384::new();
    let mut received: u64 = 0;
    let mut block = vec![0_u8; HASH_BLOCK_BYTES];
    loop {
        let read = download_io(file.read(&mut block))?;
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
        received = received
            .checked_add(read as u64)
            .ok_or(DownloadReceiveError::Malformed)?;
    }
    if received != meta.len() {
        return Err(DownloadReceiveError::Malformed);
    }
    Ok(Some((file, received, hasher, landed_mode)))
}

/// Prepare one download: dual-sign the proof of possession
/// over the start body with the session key and open the
/// local receiver. Preparation refuses a malformed body, a
/// malformed purpose, and a `root` user before any temp
/// file is created; coordinator and executor verification
/// re-check all of it and are authoritative. A retained
/// temp file under a supplied transfer ID is rehashed and
/// resumed from its length, which becomes the body offset.
///
/// # Errors
///
/// Returns [`DownloadReceiveError::Malformed`] for a
/// malformed start body, purpose, transfer ID, or local
/// mode, a
/// missing destination parent, or a non-regular destination
/// or retained temp file,
/// [`DownloadReceiveError::Exists`] when the destination
/// exists without explicit overwrite,
/// [`DownloadReceiveError::TooLarge`] when a retained temp
/// file already crosses the caller's cap,
/// [`DownloadReceiveError::Random`] when transfer-ID
/// generation fails, and [`DownloadReceiveError::Io`] on
/// filesystem failure.
pub fn prepare_download(
    session: &Session,
    token: &str,
    params: &DownloadParams<'_>,
) -> Result<PreparedDownload, DownloadReceiveError> {
    if params.user == "root" {
        return Err(DownloadReceiveError::RootRefused);
    }
    if params.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE) {
        return Err(DownloadReceiveError::ModeInvalid);
    }
    if params.destination.file_name().is_none() {
        return Err(DownloadReceiveError::PathInvalid);
    }
    let transfer_id = match params.transfer_id {
        Some(id) => {
            validate_transfer_id(id)?;
            id.to_owned()
        }
        None => generate_transfer_id()?,
    };
    let destination = params.destination.to_path_buf();
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent_meta = match std::fs::metadata(&parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(DownloadReceiveError::ParentMissing);
        }
        Err(_) => return Err(DownloadReceiveError::Io),
    };
    if !parent_meta.is_dir() {
        return Err(DownloadReceiveError::ParentMissing);
    }
    check_download_destination(&destination, params.overwrite)?;
    let temp_path = parent.join(format!(".musecutor-download-{transfer_id}.part"));

    // Validate and rehash any retained temp file before
    // signing, so a refused preparation mutates nothing.
    let retained = open_retained_download_temp(&temp_path, params.max_bytes)?;

    let body = DownloadStart {
        transfer_id,
        path: params.path.to_owned(),
        offset: retained.as_ref().map_or(0, |(_, received, _, _)| *received),
    };
    validate_download_start(&body).map_err(|_| DownloadReceiveError::Malformed)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| DownloadReceiveError::Random)?;
    let proof = sign_pop(
        &session.signing_key,
        params.jti,
        "POST",
        TRANSFER_START_PATH,
        &body
            .canonical_bytes()
            .map_err(|_| DownloadReceiveError::Malformed)?,
        params.iat,
        &nonce,
        params.purpose,
    )
    .map_err(|_| DownloadReceiveError::Malformed)?;
    let public = session.signing_key.verifying_key().public_key();
    let request = DownloadRequest {
        token: token.to_owned(),
        proof,
        body,
        session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
        session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
    };

    let (mut file, received, hasher, landed_mode) = if let Some(retained) = retained {
        retained
    } else {
        // Create with 0o666 so the kernel umask decides
        // the landed mode, capture that mode from the empty
        // file, then tighten to 0600 before any byte lands
        // (#555): the partial is never readable by anyone
        // else, retained or not.
        let file = download_io(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o666)
                .open(&temp_path),
        )?;
        let landed_mode = download_io(file.metadata())?.permissions().mode() & 0o777;
        download_io(file.set_permissions(std::fs::Permissions::from_mode(0o600)))?;
        (file, 0, Sha384::new(), landed_mode)
    };
    download_io(file.seek(SeekFrom::End(0)))?;
    Ok(PreparedDownload {
        request,
        destination,
        temp_path,
        file,
        mode: params.mode,
        landed_mode,
        overwrite: params.overwrite,
        max_bytes: params.max_bytes,
        received,
        hasher,
        finished: false,
    })
}

/// Upload chunks per chunk-batch request. At the protocol
/// chunk size of 18 KiB raw this bounds one batch near
/// 576 KiB raw (about 768 KiB of base64url JSON), so the
/// client never buffers a whole file and the coordinator
/// never holds an unbounded request body, while still
/// amortizing one HTTP request over many chunks.
pub const UPLOAD_BATCH_CHUNKS: usize = 32;

/// One coordinator-to-client transfer record, one JSON
/// object per NDJSON line on the transfer routes. The
/// shapes mirror the command relay records: a `type` tag
/// plus the protocol payload unchanged.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TransferRecord {
    Ack {
        ack: TransferAck,
    },
    Chunk {
        chunk: TransferChunk,
    },
    Complete {
        trailer: TransferTrailer,
    },
    Abort {
        transfer_id: String,
        reason: TransferAbortReason,
    },
    Error {
        error: String,
    },
}

fn abort_reason_name(reason: TransferAbortReason) -> &'static str {
    reason.message()
}

/// Iterate NDJSON transfer records from a response body,
/// skipping blank lines. Lines are read through the shared
/// bounded relay-line reader (#366), so an over-cap line is a
/// transport error with bounded allocation. A malformed line
/// is likewise a transport error, never silently dropped: a
/// dropped chunk or ack would corrupt offset accounting.
fn transfer_records(
    reader: impl BufRead,
) -> impl Iterator<Item = Result<TransferRecord, ClientError>> {
    bounded_lines(reader).filter_map(|line| match line {
        Ok(line) if line.trim().is_empty() => None,
        Ok(line) => Some(
            serde_json::from_str(&line)
                .map_err(|e| ClientError::Transport(format!("malformed transfer record: {e}"))),
        ),
        Err(e) => Some(Err(e)),
    })
}

/// Body of `POST /v1/transfers` for an upload (#550): the
/// command-shaped proof request; the executor reports the
/// resume offset in the start acknowledgement.
#[must_use]
pub fn upload_start_body(request: &UploadRequest) -> serde_json::Value {
    serde_json::json!({
        "kind": "upload",
        "request": request,
    })
}

/// Body of `POST /v1/transfers` for a download (#549): the
/// command-shaped proof request, whose body carries the
/// resume offset inside the proof hash.
#[must_use]
pub fn download_start_body(request: &DownloadRequest) -> serde_json::Value {
    serde_json::json!({
        "kind": "download",
        "request": request,
    })
}

/// Consume the upload start response: exactly one record,
/// the executor's initial acknowledgement naming the
/// offset to stream from (its retained temp-file length
/// on resume, `0` fresh), or a terminal abort/error.
/// Anything else, including end of body with no record,
/// is a transport error.
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on abort, error,
/// malformed, truncated, or unexpected records, and on
/// an acknowledgement naming another transfer or an
/// offset past the start body size.
pub fn consume_upload_start(
    reader: impl BufRead,
    prepared: &PreparedUpload,
) -> Result<u64, ClientError> {
    let mut records = transfer_records(reader);
    let first = records.next().ok_or_else(|| {
        ClientError::Transport("transfer start ended without an acknowledgement".to_owned())
    })??;
    if records.next().is_some() {
        return Err(ClientError::Transport(
            "transfer start returned more than one record".to_owned(),
        ));
    }
    match first {
        TransferRecord::Ack { ack } => {
            if ack.transfer_id != prepared.transfer_id() {
                return Err(ClientError::Transport(
                    "transfer start acknowledgement names another transfer".to_owned(),
                ));
            }
            if ack.next_offset > prepared.size() {
                return Err(ClientError::Transport(format!(
                    "transfer start acknowledgement offset {} past start body size {}",
                    ack.next_offset,
                    prepared.size()
                )));
            }
            Ok(ack.next_offset)
        }
        TransferRecord::Abort {
            transfer_id,
            reason,
        } => Err(upload_abort_error(&transfer_id, reason, prepared)),
        TransferRecord::Error { error } => Err(ClientError::Transport(format!(
            "transfer relay error: {error}"
        ))),
        TransferRecord::Chunk { .. } | TransferRecord::Complete { .. } => Err(
            ClientError::Transport("unexpected record in transfer start response".to_owned()),
        ),
    }
}

fn abort_error(transfer_id: &str, reason: TransferAbortReason, expected_id: &str) -> ClientError {
    if transfer_id == expected_id {
        ClientError::Transport(format!("transfer aborted: {}", abort_reason_name(reason)))
    } else {
        ClientError::Transport("transfer abort names another transfer".to_owned())
    }
}

/// Upload abort error: a transfer-ID conflict additionally
/// names the retained temp path on the executor, so the
/// operator can find the original upload's resume state.
fn upload_abort_error(
    transfer_id: &str,
    reason: TransferAbortReason,
    prepared: &PreparedUpload,
) -> ClientError {
    if transfer_id == prepared.transfer_id() && reason == TransferAbortReason::TransferIdConflict {
        ClientError::Transport(format!(
            "transfer aborted: {}; retained temp file: {}",
            abort_reason_name(reason),
            prepared.retained_temp_path()
        ))
    } else {
        abort_error(transfer_id, reason, prepared.transfer_id())
    }
}

/// One upload chunk batch as sent to
/// `POST /v1/transfers/{transfer_id}/chunks`, before the
/// proof envelope. The trailer rides the final batch and
/// repeats the start body size and SHA-384; the
/// executor confirms both before landing.
#[derive(Serialize)]
struct UploadBatch {
    chunks: Vec<TransferChunk>,
    trailer: Option<TransferTrailer>,
}

/// Outcome of one upload batch response.
#[derive(Debug)]
pub enum UploadBatchOutcome {
    /// Batch acknowledged up to this offset; stream the
    /// next batch from here. The offset may lag the batch
    /// end (resend the remainder) or regress below the
    /// batch start (the executor lost its retained temp
    /// file; restart from the acknowledged offset).
    Acked(u64),
    /// Executor confirmed the landed file; terminal.
    Complete(TransferTrailer),
}

/// Consumer of one batch response body, handed to the
/// batch sender so the HTTP layer can stream the response
/// into it without buffering or returning a borrowed
/// reader.
pub type BatchResponseConsumer<'a> =
    &'a mut dyn FnMut(&mut dyn BufRead) -> Result<UploadBatchOutcome, ClientError>;

/// Consume one upload batch response: advancing
/// acknowledgement records, then either end of body
/// (batch acknowledged, possibly partially) or a
/// terminal complete/abort/error record. Acknowledgements
/// must name this transfer, never regress within the
/// response, and never pass the batch end or the signed
/// size; a completion must match the start body
/// size and SHA-384 and may only answer a batch that
/// carried the trailer.
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on abort, error,
/// malformed or truncated records, offset violations,
/// and a completion that does not match the start body.
pub fn consume_upload_batch(
    reader: impl BufRead,
    prepared: &PreparedUpload,
    batch_end: u64,
    sent_trailer: bool,
) -> Result<UploadBatchOutcome, ClientError> {
    let mut acked: Option<u64> = None;
    for record in transfer_records(reader) {
        match record? {
            TransferRecord::Ack { ack } => {
                if ack.transfer_id != prepared.transfer_id() {
                    return Err(ClientError::Transport(
                        "transfer acknowledgement names another transfer".to_owned(),
                    ));
                }
                if ack.next_offset > batch_end || ack.next_offset > prepared.size() {
                    return Err(ClientError::Transport(format!(
                        "transfer acknowledgement offset {} past batch end {batch_end}",
                        ack.next_offset
                    )));
                }
                if acked.is_some_and(|previous| ack.next_offset < previous) {
                    return Err(ClientError::Transport(
                        "transfer acknowledgement regressed within one response".to_owned(),
                    ));
                }
                acked = Some(ack.next_offset);
            }
            TransferRecord::Complete { trailer } => {
                let body = &prepared.request().body;
                if !sent_trailer
                    || trailer.transfer_id != prepared.transfer_id()
                    || trailer.size != body.size
                    || trailer.sha384 != body.sha384
                {
                    return Err(ClientError::Transport(
                        "transfer completion does not match the start body".to_owned(),
                    ));
                }
                return Ok(UploadBatchOutcome::Complete(trailer));
            }
            TransferRecord::Abort {
                transfer_id,
                reason,
            } => return Err(upload_abort_error(&transfer_id, reason, prepared)),
            TransferRecord::Error { error } => {
                return Err(ClientError::Transport(format!(
                    "transfer relay error: {error}"
                )));
            }
            TransferRecord::Chunk { .. } => {
                return Err(ClientError::Transport(
                    "unexpected chunk record in upload response".to_owned(),
                ));
            }
        }
    }
    acked.map(UploadBatchOutcome::Acked).ok_or_else(|| {
        ClientError::Transport(
            "transfer batch response ended without an acknowledgement".to_owned(),
        )
    })
}

/// Drive one prepared upload from the executor's initial
/// acknowledged offset: stream windowed chunk batches
/// through `send_batch`, each batch dual-signed with a
/// fresh proof of possession over the batch object (the
/// transfer ID in the route alone is never the authority
/// to inject chunks), and follow the acknowledged offset
/// until the executor confirms completion. A batch whose
/// acknowledgement does not advance is an error rather
/// than an infinite resend; re-running the upload with
/// the same prepared request resumes from the executor's
/// retained offset. `now` is called per batch so every
/// proof is fresh however long the upload runs.
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on abort, relay
/// error, malformed or truncated responses, offset
/// violations, and no-progress acknowledgements;
/// [`ClientError::Io`] when the source cannot be read;
/// and [`ClientError::Invalid`] when the initial offset
/// is past the start body size.
pub fn drive_upload(
    session: &Session,
    jti: &str,
    prepared: &PreparedUpload,
    initial_offset: u64,
    mut now: impl FnMut() -> i64,
    mut send_batch: impl FnMut(
        &[u8],
        BatchResponseConsumer<'_>,
    ) -> Result<UploadBatchOutcome, ClientError>,
) -> Result<TransferTrailer, ClientError> {
    if initial_offset > prepared.size() {
        return Err(ClientError::Invalid);
    }
    let body = &prepared.request().body;
    let trailer = TransferTrailer {
        transfer_id: prepared.transfer_id().to_owned(),
        size: body.size,
        sha384: body.sha384.clone(),
    };
    let path = format!("/v1/transfers/{}/chunks", prepared.transfer_id());
    let mut offset = initial_offset;
    loop {
        let chunks: Vec<TransferChunk> = prepared
            .chunks_from(offset)?
            .take(UPLOAD_BATCH_CHUNKS)
            .collect::<Result<_, _>>()?;
        let batch_end = match chunks.last() {
            Some(last) => {
                let len = last
                    .data_bytes()
                    .map_err(|_| ClientError::Transport("malformed local chunk".to_owned()))?
                    .len();
                last.offset + len as u64
            }
            None => offset,
        };
        let sent_trailer = batch_end == prepared.size();
        let batch = UploadBatch {
            chunks,
            trailer: sent_trailer.then(|| trailer.clone()),
        };
        // Serialize through a JSON value so the proof body
        // hash covers exactly the canonical re-serialization
        // the coordinator verifies, as on the command route.
        let batch_value = serde_json::to_value(&batch).map_err(|_| ClientError::Serialize)?;
        let batch_bytes = serde_json::to_vec(&batch_value).map_err(|_| ClientError::Serialize)?;
        let proof = crate::build_proof(
            session,
            jti,
            &path,
            &batch_bytes,
            &prepared.request().proof.payload.purpose,
            now(),
        )?;
        let envelope = serde_json::json!({ "proof": proof, "batch": batch_value });
        let envelope_bytes = serde_json::to_vec(&envelope).map_err(|_| ClientError::Serialize)?;
        let mut consume = |reader: &mut dyn BufRead| {
            consume_upload_batch(reader, prepared, batch_end, sent_trailer)
        };
        let outcome = send_batch(&envelope_bytes, &mut consume)?;
        match outcome {
            UploadBatchOutcome::Complete(trailer) => return Ok(trailer),
            UploadBatchOutcome::Acked(next) => {
                if next == offset {
                    return Err(ClientError::Transport(format!(
                        "transfer acknowledgement made no progress at offset {offset}; \
                         re-run the upload to resume"
                    )));
                }
                // Advance to the acknowledged offset, resend
                // a partially acknowledged remainder, or
                // restart from a regressed offset when the
                // executor lost its retained temp file. A
                // repeated regression reaches the
                // no-progress error above instead of looping.
                offset = next;
            }
        }
    }
}

/// Receive one download response into the prepared
/// receiver: chunk records append or dedup by byte
/// offset, a gap fails naming the expected offset with
/// the temp file retained for resume, an abort record
/// deletes the temp file (resume is only for channel
/// drops, never for an aborted transfer), and only a
/// completion trailer whose size and whole-file SHA-384
/// verify lands the file at the destination. End of body
/// without a completion is a truncated transfer; the
/// temp file is retained and re-preparing with the same
/// transfer ID resumes from [`PreparedDownload::received`].
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on abort, relay
/// error, malformed, gap, or truncated records, and on
/// receiver refusal (including hash mismatch, which
/// deletes the temp file).
pub fn receive_download(
    prepared: &mut PreparedDownload,
    reader: impl BufRead,
) -> Result<(PathBuf, TransferTrailer), ClientError> {
    for record in transfer_records(reader) {
        match record? {
            TransferRecord::Chunk { chunk } => match prepared.write_chunk(&chunk) {
                Ok(
                    DownloadChunkOutcome::Accepted { .. } | DownloadChunkOutcome::Duplicate { .. },
                ) => {}
                Ok(DownloadChunkOutcome::Gap { expected_offset }) => {
                    return Err(ClientError::Transport(format!(
                        "download chunk gap: expected offset {expected_offset}, got {}; \
                         temp file retained for resume",
                        chunk.offset
                    )));
                }
                Err(error) => {
                    return Err(ClientError::Transport(format!(
                        "download receive failed at offset {}: {error}",
                        prepared.received()
                    )));
                }
            },
            TransferRecord::Complete { trailer } => {
                let landed = prepared.finish(&trailer).map_err(|error| {
                    ClientError::Transport(format!(
                        "download finish failed at offset {}: {error}",
                        prepared.received()
                    ))
                })?;
                return Ok((landed, trailer));
            }
            TransferRecord::Abort {
                transfer_id,
                reason,
            } => {
                if transfer_id != prepared.transfer_id() {
                    return Err(ClientError::Transport(
                        "transfer abort names another transfer".to_owned(),
                    ));
                }
                // An aborted transfer never resumes: delete
                // the retained temp file like the executor
                // receiver does on abort.
                let _ = std::fs::remove_file(prepared.temp_path());
                prepared.finished = true;
                return Err(ClientError::Transport(format!(
                    "transfer aborted: {}",
                    abort_reason_name(reason)
                )));
            }
            TransferRecord::Error { error } => {
                return Err(ClientError::Transport(format!(
                    "transfer relay error at offset {}: {error}; temp file retained for resume",
                    prepared.received()
                )));
            }
            TransferRecord::Ack { .. } => {
                return Err(ClientError::Transport(
                    "unexpected acknowledgement record in download response".to_owned(),
                ));
            }
        }
    }
    Err(ClientError::Transport(format!(
        "download ended without a completion record at offset {}; \
         temp file retained for resume",
        prepared.received()
    )))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_source(bytes: &[u8]) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "musecutor-client-transfer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        path
    }

    fn params<'a>(source: &'a Path, user: &'a str) -> UploadParams<'a> {
        UploadParams {
            jti: "session-1",
            iat: 1_700_000_000,
            user,
            path: "/home/carol/report.bin",
            source,
            mode: Some(0o640),
            overwrite: false,
            transfer_id: None,
            purpose: "Upload the report for review.",
        }
    }

    #[test]
    fn prepared_upload_signs_proof_and_streams_chunks() {
        // Binary content past one chunk, so chunk offsets
        // and reassembly are exercised, not just one frame.
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 5)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let source = temp_source(&bytes);
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();

        assert_eq!(prepared.size(), bytes.len() as u64);
        let body = &prepared.request().body;
        assert_eq!(body.size, bytes.len() as u64);
        assert_eq!(
            body.sha384,
            Base64UrlUnpadded::encode_string(&Sha384::digest(&bytes))
        );
        // The proof binds jti, POST, the start route, and the
        // body hash; verifying it is the coordinator and
        // executor check.
        let mut nonces = musecutor_protocol::pop::MemoryNonceStore::default();
        musecutor_protocol::pop::verify_pop(
            &session.signing_key.verifying_key(),
            &prepared.request().proof,
            &musecutor_protocol::pop::ExpectedProof {
                jti: "session-1",
                method: "POST",
                path: TRANSFER_START_PATH,
            },
            &body.canonical_bytes().unwrap(),
            1_700_000_000,
            300,
            &mut nonces,
        )
        .unwrap();
        assert_eq!(prepared.request().proof.payload.jti, "session-1");
        assert_eq!(prepared.request().proof.payload.path, TRANSFER_START_PATH);

        let chunks: Vec<TransferChunk> = prepared
            .chunks_from(0)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[1].offset, CHUNK_RAW_BYTES as u64);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.transfer_id == prepared.transfer_id())
        );
        let reassembled: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.data_bytes().unwrap())
            .collect();
        assert_eq!(reassembled, bytes);

        // Resume from the acknowledged offset yields only
        // the unacknowledged tail.
        let tail: Vec<TransferChunk> = prepared
            .chunks_from(CHUNK_RAW_BYTES as u64)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].data_bytes().unwrap(), &bytes[CHUNK_RAW_BYTES..]);
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn prepared_upload_refuses_root_directory_and_past_end_offset() {
        let source = temp_source(b"hello");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        assert!(matches!(
            prepare_upload(&session, "token", &params(&source, "root")),
            Err(ClientError::Refused(message)) if message.starts_with("root_refused:")
        ));
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        assert!(matches!(
            prepared.chunks_from(prepared.size() + 1),
            Err(ClientError::Invalid)
        ));
        assert_eq!(prepared.chunks_from(prepared.size()).unwrap().count(), 0);
        std::fs::remove_file(&source).unwrap();

        let directory = std::env::temp_dir();
        assert!(matches!(
            prepare_upload(&session, "token", &params(&directory, "carol")),
            Err(ClientError::Refused(message)) if message.starts_with("not_regular_file:")
        ));
    }

    #[test]
    fn conflict_abort_names_retained_temp_path() {
        let source = temp_source(b"hello");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        let record = format!(
            "{{\"type\":\"abort\",\"transfer_id\":\"{}\",\"reason\":\"transfer_id_conflict\"}}\n",
            prepared.transfer_id()
        );
        let error = consume_upload_start(record.as_bytes(), &prepared).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("transfer_id_conflict"), "{message}");
        assert!(message.contains("fresh transfer ID"), "{message}");
        assert!(
            message.contains(&format!(
                "/home/carol/.musecutor-upload-{}.part",
                prepared.transfer_id()
            )),
            "{message}"
        );
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn preparation_refusals_name_the_enumerated_reason() {
        fn download(destination: &Path, mode: Option<u32>) -> DownloadParams<'_> {
            DownloadParams {
                jti: "session-1",
                iat: 1_700_000_000,
                user: "carol",
                path: "/home/carol/report.bin",
                destination,
                mode,
                overwrite: false,
                max_bytes: None,
                transfer_id: None,
                purpose: "Download the report for review.",
            }
        }
        let source = temp_source(b"hello");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let refused = |params: &UploadParams<'_>| match prepare_upload(&session, "token", params) {
            Err(ClientError::Refused(message)) => message,
            Err(other) => panic!("expected enumerated refusal, got {other}"),
            Ok(_) => panic!("expected refusal"),
        };
        let mut bad_path = params(&source, "carol");
        bad_path.path = "relative/path.bin";
        assert!(refused(&bad_path).starts_with("path_invalid:"));
        let mut bad_mode = params(&source, "carol");
        bad_mode.mode = Some(0o1000);
        assert!(refused(&bad_mode).starts_with("mode_invalid:"));
        let mut bad_purpose = params(&source, "carol");
        bad_purpose.purpose = "two\nlines";
        assert!(refused(&bad_purpose).starts_with("purpose_invalid:"));
        std::fs::remove_file(&source).unwrap();

        // Download preparation: missing parent, bad mode,
        // and existing destination are distinct reasons.
        let dir =
            std::env::temp_dir().join(format!("musecutor-client-reasons-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let destination = dir.join("out.bin");
        assert_eq!(
            prepare_download(
                &session,
                "token",
                &download(&dir.join("nope/out.bin"), None)
            )
            .err(),
            Some(DownloadReceiveError::ParentMissing)
        );
        assert_eq!(
            prepare_download(&session, "token", &download(&destination, Some(0o1000))).err(),
            Some(DownloadReceiveError::ModeInvalid)
        );
        std::fs::write(&destination, b"existing").unwrap();
        assert_eq!(
            prepare_download(&session, "token", &download(&destination, None)).err(),
            Some(DownloadReceiveError::Exists)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upload_resume_by_transfer_id_never_resends_acked_chunks() {
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 5)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let source = temp_source(&bytes);
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let mut resume_params = params(&source, "carol");
        resume_params.transfer_id = Some(&transfer_id);

        // Re-preparing under the same ID re-signs the same
        // start body facts and starts unacknowledged; the
        // executor's ack of its retained temp length is
        // what moves the resume point.
        let mut prepared = prepare_upload(&session, "token", &resume_params).unwrap();
        assert_eq!(prepared.transfer_id(), transfer_id);
        assert_eq!(prepared.resume_offset(), 0);
        assert!(!prepared.is_fully_acked());
        let ack = |next_offset| TransferAck {
            transfer_id: transfer_id.clone(),
            next_offset,
        };
        assert_eq!(
            prepared.acknowledge(&ack(CHUNK_RAW_BYTES as u64)).unwrap(),
            UploadAckOutcome::Advanced {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        // Resent and regressed acks dedup: the resume
        // point never moves backwards.
        assert_eq!(
            prepared.acknowledge(&ack(CHUNK_RAW_BYTES as u64)).unwrap(),
            UploadAckOutcome::Duplicate {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        assert_eq!(
            prepared.acknowledge(&ack(0)).unwrap(),
            UploadAckOutcome::Duplicate {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        // Only the unacknowledged tail is in the send set.
        let tail: Vec<TransferChunk> = prepared
            .chunks_to_send()
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].offset, CHUNK_RAW_BYTES as u64);
        assert_eq!(tail[0].data_bytes().unwrap(), &bytes[CHUNK_RAW_BYTES..]);

        // A wrong-transfer or past-size ack is refused and
        // moves nothing.
        assert!(matches!(
            prepared.acknowledge(&TransferAck {
                transfer_id: Base64UrlUnpadded::encode_string(&[8; 16]),
                next_offset: prepared.size(),
            }),
            Err(ClientError::Invalid)
        ));
        assert!(matches!(
            prepared.acknowledge(&ack(prepared.size() + 1)),
            Err(ClientError::Invalid)
        ));
        assert_eq!(prepared.resume_offset(), CHUNK_RAW_BYTES as u64);

        assert_eq!(
            prepared.acknowledge(&ack(prepared.size())).unwrap(),
            UploadAckOutcome::Advanced {
                next_offset: prepared.size(),
            }
        );
        assert!(prepared.is_fully_acked());
        assert_eq!(prepared.chunks_to_send().unwrap().count(), 0);

        // A malformed supplied resume ID is refused.
        let mut bad = params(&source, "carol");
        bad.transfer_id = Some("short");
        assert!(matches!(
            prepare_upload(&session, "token", &bad),
            Err(ClientError::Refused(message)) if message.starts_with("transfer_id_invalid:")
        ));
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn empty_upload_signs_zero_size_and_yields_no_chunks() {
        let source = temp_source(b"");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        assert_eq!(prepared.size(), 0);
        assert_eq!(prepared.chunks_from(0).unwrap().count(), 0);
        std::fs::remove_file(&source).unwrap();
    }
    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "musecutor-client-download-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn download_params<'a>(
        destination: &'a Path,
        user: &'a str,
        transfer_id: Option<&'a str>,
    ) -> DownloadParams<'a> {
        DownloadParams {
            jti: "jti-1",
            iat: 1_800_000_000,
            user,
            path: "/home/carol/report.bin",
            destination,
            mode: Some(0o640),
            overwrite: false,
            max_bytes: None,
            transfer_id,
            purpose: "Download the report for review.",
        }
    }

    fn trailer(prepared: &PreparedDownload, bytes: &[u8]) -> TransferTrailer {
        TransferTrailer {
            transfer_id: prepared.transfer_id().to_owned(),
            size: bytes.len() as u64,
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(bytes)),
        }
    }

    fn chunk(prepared: &PreparedDownload, offset: u64, bytes: &[u8]) -> TransferChunk {
        TransferChunk::new(prepared.transfer_id().to_owned(), offset, bytes)
    }

    #[test]
    fn prepared_download_signs_proof_receives_and_lands() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        std::fs::write(&destination, b"old").unwrap();
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut params = download_params(&destination, "carol", None);
        params.overwrite = true;
        let mut prepared = prepare_download(&session, "token", &params).unwrap();

        let request = prepared.request();
        assert_eq!(request.body.path, "/home/carol/report.bin");
        assert_eq!(request.body.offset, 0);
        assert_eq!(request.proof.payload.jti, "jti-1");
        assert_eq!(request.proof.payload.method, "POST");
        assert_eq!(request.proof.payload.path, TRANSFER_START_PATH);
        assert_eq!(
            request.proof.payload.purpose,
            "Download the report for review."
        );
        assert!(!request.proof.payload.elevate);
        musecutor_protocol::pop::verify_pop(
            &session.signing_key.verifying_key(),
            &request.proof,
            &musecutor_protocol::pop::ExpectedProof {
                jti: "jti-1",
                method: "POST",
                path: TRANSFER_START_PATH,
            },
            &request.body.canonical_bytes().unwrap(),
            1_800_000_000,
            60,
            &mut musecutor_protocol::pop::MemoryNonceStore::default(),
        )
        .unwrap();
        assert_eq!(prepared.received(), 0);
        assert_eq!(prepared.ack().next_offset, 0);

        // Binary content past one chunk, with a gap and an
        // exact duplicate before the tail lands.
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 5)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        assert_eq!(
            prepared
                .write_chunk(&chunk(
                    &prepared,
                    CHUNK_RAW_BYTES as u64,
                    &bytes[CHUNK_RAW_BYTES..],
                ))
                .unwrap(),
            DownloadChunkOutcome::Gap { expected_offset: 0 }
        );
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]))
                .unwrap(),
            DownloadChunkOutcome::Accepted {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]))
                .unwrap(),
            DownloadChunkOutcome::Duplicate {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        assert!(matches!(
            prepared.write_chunk(&chunk(&prepared, 0, b"wrong")),
            Err(DownloadReceiveError::Malformed)
        ));
        assert!(matches!(
            prepared.write_chunk(&chunk(
                &prepared,
                CHUNK_RAW_BYTES as u64 - 1,
                &bytes[CHUNK_RAW_BYTES - 1..],
            )),
            Err(DownloadReceiveError::Malformed)
        ));
        // Incomplete finish retains the temp file for resume.
        assert!(matches!(
            prepared.finish(&trailer(&prepared, &bytes)),
            Err(DownloadReceiveError::Incomplete { .. })
        ));
        assert!(prepared.temp_path().exists());

        prepared
            .write_chunk(&chunk(
                &prepared,
                CHUNK_RAW_BYTES as u64,
                &bytes[CHUNK_RAW_BYTES..],
            ))
            .unwrap();
        let landed = prepared.finish(&trailer(&prepared, &bytes)).unwrap();
        assert_eq!(landed, destination);
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
        assert!(!prepared.temp_path().exists());
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_resumes_retained_temp_by_transfer_id() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let transfer_id = Base64UrlUnpadded::encode_string(&[9; 16]);
        let bytes = b"resume me please";
        {
            let mut prepared = prepare_download(
                &session,
                "token",
                &download_params(&destination, "carol", Some(&transfer_id)),
            )
            .unwrap();
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..6]))
                .unwrap();
            // Dropping without finishing retains the temp file.
        }
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", Some(&transfer_id)),
        )
        .unwrap();
        assert_eq!(prepared.received(), 6);
        assert_eq!(prepared.resume_offset(), 6);
        // The resume offset rides inside the proof-bound body.
        assert_eq!(prepared.request().body.offset, 6);
        assert_eq!(prepared.ack().next_offset, 6);
        assert_eq!(prepared.ack().transfer_id, transfer_id);
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..6]))
                .unwrap(),
            DownloadChunkOutcome::Duplicate { next_offset: 6 }
        );
        prepared
            .write_chunk(&chunk(&prepared, 6, &bytes[6..]))
            .unwrap();
        prepared.finish(&trailer(&prepared, bytes)).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_refusals_and_abort() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);

        // Root is refused before any temp file is created.
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&destination, "root", None),
            ),
            Err(DownloadReceiveError::RootRefused)
        ));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        // Existing destination without explicit overwrite,
        // a missing parent, a malformed transfer ID, and a
        // malformed local mode are all refused.
        std::fs::write(&destination, b"old").unwrap();
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&destination, "carol", None),
            ),
            Err(DownloadReceiveError::Exists)
        ));
        assert_eq!(std::fs::read(&destination).unwrap(), b"old");
        let missing = dir.join("nope/report.bin");
        assert!(matches!(
            prepare_download(&session, "token", &download_params(&missing, "carol", None),),
            Err(DownloadReceiveError::ParentMissing)
        ));
        let other = dir.join("other.bin");
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&other, "carol", Some("short")),
            ),
            Err(DownloadReceiveError::Malformed)
        ));
        let mut params = download_params(&other, "carol", None);
        params.mode = Some(0o1000);
        assert!(matches!(
            prepare_download(&session, "token", &params),
            Err(DownloadReceiveError::ModeInvalid)
        ));

        // Abort deletes the temp file and lands nothing.
        let mut prepared =
            prepare_download(&session, "token", &download_params(&other, "carol", None)).unwrap();
        prepared
            .write_chunk(&chunk(&prepared, 0, b"partial"))
            .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        prepared.abort().unwrap();
        assert!(!temp_path.exists());
        assert!(!other.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_hash_mismatch_and_cap_delete_temp() {
        let dir = temp_dir();
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);

        let destination = dir.join("report.bin");
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        prepared
            .write_chunk(&chunk(&prepared, 0, b"hello"))
            .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        assert!(matches!(
            prepared.finish(&trailer(&prepared, b"world")),
            Err(DownloadReceiveError::HashMismatch)
        ));
        assert!(!temp_path.exists());
        assert!(!destination.exists());

        let capped = dir.join("capped.bin");
        let mut params = download_params(&capped, "carol", None);
        params.max_bytes = Some(5);
        let mut prepared = prepare_download(&session, "token", &params).unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        assert!(matches!(
            prepared.write_chunk(&chunk(&prepared, 0, b"123456")),
            Err(DownloadReceiveError::TooLarge)
        ));
        assert!(!temp_path.exists());
        assert!(!capped.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_download_lands_zero_bytes() {
        let dir = temp_dir();
        let destination = dir.join("empty.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        prepared.finish(&trailer(&prepared, b"")).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const TRANSPORT_NOW: i64 = 1_800_000_000;

    fn ack_record(transfer_id: &str, next_offset: u64) -> String {
        serde_json::json!({
            "type": "ack",
            "ack": { "transfer_id": transfer_id, "next_offset": next_offset },
        })
        .to_string()
    }

    #[test]
    fn upload_start_consumes_initial_ack_and_refuses_abort() {
        let source = temp_source(b"hello world");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        let id = prepared.transfer_id().to_owned();

        let body = ack_record(&id, 5);
        assert_eq!(
            consume_upload_start(std::io::Cursor::new(body), &prepared).unwrap(),
            5
        );
        // Abort, truncation, wrong transfer, and past-end
        // acknowledgements all fail before any chunk sends.
        let abort = serde_json::json!({
            "type": "abort", "transfer_id": id, "reason": "policy",
        })
        .to_string();
        let err = consume_upload_start(std::io::Cursor::new(abort), &prepared).unwrap_err();
        assert!(err.to_string().contains("aborted: policy"), "{err}");
        assert!(consume_upload_start(std::io::Cursor::new(""), &prepared).is_err());
        let wrong = ack_record("AAAAAAAAAAAAAAAAAAAAAA", 0);
        assert!(consume_upload_start(std::io::Cursor::new(wrong), &prepared).is_err());
        let past_end = ack_record(&id, prepared.size() + 1);
        assert!(consume_upload_start(std::io::Cursor::new(past_end), &prepared).is_err());
        // An over-cap relay line is refused with bounded
        // allocation instead of being buffered whole (#366).
        let oversized = "x".repeat(crate::MAX_RELAY_LINE_BYTES + 1);
        let err = consume_upload_start(std::io::Cursor::new(oversized), &prepared).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn drive_upload_streams_batches_with_verified_proofs() {
        use musecutor_protocol::pop::{
            ExpectedProof, MAX_PROOF_AGE_SECS, MemoryNonceStore, verify_pop,
        };

        // Past one batch window, so batching, per-batch
        // proofs, and reassembly are all exercised.
        let bytes: Vec<u8> = (0..UPLOAD_BATCH_CHUNKS * CHUNK_RAW_BYTES + 7)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let source = temp_source(&bytes);
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        let id = prepared.transfer_id().to_owned();

        let mut received: Vec<u8> = Vec::new();
        let mut batches = 0_usize;
        let mut nonces = MemoryNonceStore::default();
        let trailer = drive_upload(
            &session,
            "test-jti",
            &prepared,
            0,
            || TRANSPORT_NOW,
            |envelope, consume| {
                batches += 1;
                let envelope: serde_json::Value = serde_json::from_slice(envelope).unwrap();
                // Every batch proof verifies over the batch
                // object exactly as the coordinator would
                // re-serialize it, bound to the chunks route.
                let proof: musecutor_protocol::pop::ProofOfPossession =
                    serde_json::from_value(envelope["proof"].clone()).unwrap();
                assert_eq!(proof.payload.path, format!("/v1/transfers/{id}/chunks"));
                verify_pop(
                    &session.signing_key.verifying_key(),
                    &proof,
                    &ExpectedProof {
                        jti: "test-jti",
                        method: "POST",
                        path: &format!("/v1/transfers/{id}/chunks"),
                    },
                    &serde_json::to_vec(&envelope["batch"]).unwrap(),
                    TRANSPORT_NOW,
                    MAX_PROOF_AGE_SECS,
                    &mut nonces,
                )
                .unwrap();
                let chunks: Vec<TransferChunk> =
                    serde_json::from_value(envelope["batch"]["chunks"].clone()).unwrap();
                assert!(chunks.len() <= UPLOAD_BATCH_CHUNKS);
                for chunk in &chunks {
                    assert_eq!(chunk.offset, received.len() as u64);
                    received.extend_from_slice(&chunk.data_bytes().unwrap());
                }
                let response = if envelope["batch"]["trailer"].is_null() {
                    ack_record(&id, received.len() as u64)
                } else {
                    let trailer: TransferTrailer =
                        serde_json::from_value(envelope["batch"]["trailer"].clone()).unwrap();
                    assert_eq!(trailer.size, bytes.len() as u64);
                    format!(
                        "{}\n{}",
                        ack_record(&id, received.len() as u64),
                        serde_json::json!({ "type": "complete", "trailer": trailer }),
                    )
                };
                consume(&mut std::io::Cursor::new(response))
            },
        )
        .unwrap();
        assert_eq!(batches, 2);
        assert_eq!(received, bytes);
        assert_eq!(trailer.size, bytes.len() as u64);
        assert_eq!(
            trailer.sha384,
            Base64UrlUnpadded::encode_string(&Sha384::digest(&bytes))
        );
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn drive_upload_resumes_partial_ack_and_refuses_no_progress() {
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 100)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let source = temp_source(&bytes);
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        let id = prepared.transfer_id().to_owned();

        // Resume from a retained offset; the first batch is
        // acknowledged only partially, so the remainder is
        // resent from the acknowledged offset before the
        // trailer batch completes.
        let mut sent_offsets: Vec<u64> = Vec::new();
        let mut calls = 0_usize;
        let trailer = drive_upload(
            &session,
            "test-jti",
            &prepared,
            CHUNK_RAW_BYTES as u64,
            || TRANSPORT_NOW,
            |envelope, consume| {
                calls += 1;
                let envelope: serde_json::Value = serde_json::from_slice(envelope).unwrap();
                let chunks: Vec<TransferChunk> =
                    serde_json::from_value(envelope["batch"]["chunks"].clone()).unwrap();
                sent_offsets.push(chunks.first().map_or(bytes.len() as u64, |c| c.offset));
                let response = if calls == 1 {
                    ack_record(&id, CHUNK_RAW_BYTES as u64 + 40)
                } else {
                    let trailer: TransferTrailer =
                        serde_json::from_value(envelope["batch"]["trailer"].clone()).unwrap();
                    serde_json::json!({ "type": "complete", "trailer": trailer }).to_string()
                };
                consume(&mut std::io::Cursor::new(response))
            },
        )
        .unwrap();
        assert_eq!(
            sent_offsets,
            [CHUNK_RAW_BYTES as u64, CHUNK_RAW_BYTES as u64 + 40]
        );
        assert_eq!(trailer.size, bytes.len() as u64);

        // An acknowledgement that does not advance errors
        // instead of resending forever, and an abort record
        // surfaces its reason.
        let err = drive_upload(
            &session,
            "test-jti",
            &prepared,
            0,
            || TRANSPORT_NOW,
            |_envelope, consume| consume(&mut std::io::Cursor::new(ack_record(&id, 0))),
        )
        .unwrap_err();
        assert!(err.to_string().contains("no progress"), "{err}");
        let abort = serde_json::json!({
            "type": "abort", "transfer_id": id, "reason": "hash_mismatch",
        })
        .to_string();
        let err = drive_upload(
            &session,
            "test-jti",
            &prepared,
            0,
            || TRANSPORT_NOW,
            |_envelope, consume| consume(&mut std::io::Cursor::new(abort.clone())),
        )
        .unwrap_err();
        assert!(err.to_string().contains("aborted: hash_mismatch"), "{err}");
        std::fs::remove_file(&source).unwrap();
    }

    fn chunk_record(prepared: &PreparedDownload, offset: u64, data: &[u8]) -> String {
        serde_json::json!({
            "type": "chunk",
            "chunk": TransferChunk::new(prepared.transfer_id().to_owned(), offset, data),
        })
        .to_string()
    }

    #[test]
    fn receive_download_streams_dedups_and_lands() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 9)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let body = [
            chunk_record(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]),
            // Exact resend dedups instead of appending twice.
            chunk_record(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]),
            chunk_record(&prepared, CHUNK_RAW_BYTES as u64, &bytes[CHUNK_RAW_BYTES..]),
            serde_json::json!({
                "type": "complete",
                "trailer": trailer(&prepared, &bytes),
            })
            .to_string(),
        ]
        .join("\n");
        let (landed, trailer) =
            receive_download(&mut prepared, std::io::Cursor::new(body)).unwrap();
        assert_eq!(landed, destination);
        assert_eq!(trailer.size, bytes.len() as u64);
        assert_eq!(
            trailer.sha384,
            Base64UrlUnpadded::encode_string(&Sha384::digest(&bytes))
        );
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn receive_download_gap_and_truncation_retain_abort_deletes() {
        let dir = temp_dir();
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);

        // Gap: nothing lands, temp retained for resume.
        let destination = dir.join("gap.bin");
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        let body = chunk_record(&prepared, 5, b"world");
        let err = receive_download(&mut prepared, std::io::Cursor::new(body)).unwrap_err();
        assert!(err.to_string().contains("expected offset 0"), "{err}");
        assert!(temp_path.exists());
        assert!(!destination.exists());
        drop(prepared);
        std::fs::remove_file(&temp_path).unwrap();

        // Truncation after a chunk: temp retained with the
        // received offset for resume.
        let destination = dir.join("truncated.bin");
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        let body = chunk_record(&prepared, 0, b"hello");
        let err = receive_download(&mut prepared, std::io::Cursor::new(body)).unwrap_err();
        assert!(err.to_string().contains("offset 5"), "{err}");
        assert_eq!(prepared.received(), 5);
        assert!(temp_path.exists());
        drop(prepared);
        std::fs::remove_file(&temp_path).unwrap();

        // Abort: temp deleted, resume is never offered for
        // an aborted transfer.
        let destination = dir.join("aborted.bin");
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        let body = [
            chunk_record(&prepared, 0, b"hello"),
            serde_json::json!({
                "type": "abort",
                "transfer_id": prepared.transfer_id(),
                "reason": "changed_while_reading",
            })
            .to_string(),
        ]
        .join("\n");
        let err = receive_download(&mut prepared, std::io::Cursor::new(body)).unwrap_err();
        assert!(
            err.to_string().contains("aborted: changed_while_reading"),
            "{err}"
        );
        assert!(!temp_path.exists());
        assert!(!destination.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_mode_download_temp_is_0600_until_landing_and_symlink_temp_refused() {
        // #555: without a local mode the partial is still
        // owner-only while bytes land.
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut params = download_params(&destination, "carol", None);
        params.mode = None;
        let mut prepared = prepare_download(&session, "token", &params).unwrap();
        let bytes = b"partial secret";
        assert_eq!(
            std::fs::metadata(prepared.temp_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        prepared.write_chunk(&chunk(&prepared, 0, bytes)).unwrap();
        assert_eq!(
            std::fs::metadata(prepared.temp_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let landed = prepared.finish(&trailer(&prepared, bytes)).unwrap();
        assert_eq!(std::fs::read(&landed).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&landed).unwrap().permissions().mode() & 0o600,
            0o600
        );

        // A symlink planted at the retained temp path is
        // refused, never followed.
        let destination = dir.join("other.bin");
        let transfer_id = Base64UrlUnpadded::encode_string(&[11; 16]);
        let temp = dir.join(format!(".musecutor-download-{transfer_id}.part"));
        std::os::unix::fs::symlink(&landed, &temp).unwrap();
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&destination, "carol", Some(&transfer_id)),
            ),
            Err(DownloadReceiveError::Malformed)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
