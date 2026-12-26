//! Executor upload receiver (issue #58, dedup #181).
//!
//! Library-level slice: the transfer routes and channel wiring
//! that feed chunks here are later slices. The caller verifies
//! the JWT, registry record, session-key binding, and start
//! proof before constructing a receiver; this module trusts
//! the admitted fields it is handed and enforces the filesystem
//! half of the decided semantics:
//!
//! - The destination parent must already exist; nothing creates
//!   directories, and the destination must be absent (or a
//!   regular file the start body explicitly overwrites).
//! - Bytes land in a temporary file in the destination
//!   directory, named by transfer ID, so the final rename is
//!   same-filesystem and atomic, and a retained temp file is
//!   the resume state after a channel drop.
//! - Chunks are sequential by byte offset: the next expected
//!   chunk appends, an exact resend of already-received bytes
//!   is a duplicate (verified against the stored bytes, never
//!   trusted), a chunk past the expected offset is a gap
//!   naming that offset, and partial overlaps are malformed.
//! - The whole-file SHA-384 from the admitted start body is
//!   verified before the rename; a mismatch deletes the temp
//!   file so a poisoned resume cannot land later. An explicit
//!   abort deletes it too; dropping the receiver without
//!   finishing retains it for resume.
//! - The start-body mode is applied exactly at finish. The
//!   temp file is always `0o600` while bytes land (#555),
//!   so a retained partial is never world-readable; with
//!   no mode, the landed file carries the creation mode
//!   the executor umask would have produced, captured
//!   before the temp file is tightened.
//!
//! Transfer IO is tokio (`tokio::fs`), per the #223 event-loop
//! decision; the root helper never receives file chunks.

use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::transfer::{MAX_TRANSFER_MODE, TransferDirection};

use crate::AdmittedTransfer;
use sha2::{Digest, Sha384};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Outcome of offering one upload chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadChunkOutcome {
    /// Chunk appended; resume/acknowledge from `next_offset`.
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

/// Why an upload was refused or failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadError {
    /// Admitted record is not a well-formed upload, the destination
    /// parent is missing or not a directory, the destination
    /// is not a regular file, or a chunk is empty, partially
    /// overlapping, inconsistent with stored bytes, or past
    /// the admitted size.
    Malformed,
    /// Destination exists and the start body does not explicitly
    /// overwrite it.
    Exists,
    /// Destination parent directory is missing or not a
    /// directory.
    ParentMissing,
    /// Start-body mode exceeds the permission-bit cap.
    ModeInvalid,
    /// Received bytes do not hash to the admitted SHA-384;
    /// the temp file was deleted.
    HashMismatch,
    /// Finish was called before every admitted byte arrived;
    /// the temp file is retained for resume.
    Incomplete {
        /// Bytes received so far.
        received: u64,
        /// Admitted total size.
        size: u64,
    },
    /// Filesystem operation failed.
    Io,
}

fn io<T>(result: std::io::Result<T>) -> Result<T, UploadError> {
    result.map_err(|_| UploadError::Io)
}

/// One in-progress upload: a verified admitted record plus its temp
/// file in the destination directory.
pub struct UploadReceiver {
    destination: PathBuf,
    temp_path: PathBuf,
    file: tokio::fs::File,
    size: u64,
    sha384: Vec<u8>,
    mode: Option<u32>,
    /// Landed mode when the start body names none: the
    /// umask result captured at temp creation.
    landed_mode: u32,
    overwrite: bool,
    received: u64,
    hasher: Sha384,
    finished: bool,
}

impl UploadReceiver {
    /// Open (or resume) the upload a verified admitted record names.
    /// A retained temp file from an earlier attempt with the
    /// same transfer ID is rehashed and resumed from its
    /// length; a temp file longer than the admitted size is
    /// malformed, never truncated into agreement.
    ///
    /// # Errors
    ///
    /// [`UploadError::Malformed`] for a non-upload or
    /// inconsistent admitted record, a missing parent directory, or
    /// a non-regular destination/temp file;
    /// [`UploadError::Exists`] when the destination exists
    /// without explicit overwrite; [`UploadError::Io`] on
    /// filesystem failure.
    pub async fn open(admitted: &AdmittedTransfer) -> Result<Self, UploadError> {
        if admitted.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE) {
            return Err(UploadError::ModeInvalid);
        }
        if admitted.direction != TransferDirection::Upload
            || admitted
                .transfer_id
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            || admitted.transfer_id.is_empty()
        {
            return Err(UploadError::Malformed);
        }
        let size = admitted.size.ok_or(UploadError::Malformed)?;
        let sha384 = Base64UrlUnpadded::decode_vec(
            admitted.sha384.as_deref().ok_or(UploadError::Malformed)?,
        )
        .map_err(|_| UploadError::Malformed)?;
        if sha384.len() != 48 {
            return Err(UploadError::Malformed);
        }
        let destination = PathBuf::from(&admitted.path);
        let parent = destination.parent().ok_or(UploadError::Malformed)?;
        let parent_meta = match tokio::fs::metadata(parent).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(UploadError::ParentMissing);
            }
            Err(_) => return Err(UploadError::Io),
        };
        if !parent_meta.is_dir() {
            return Err(UploadError::ParentMissing);
        }
        check_destination(&destination, admitted.overwrite).await?;
        let temp_path = parent.join(format!(".musecutor-upload-{}.part", admitted.transfer_id));

        let (mut file, received, hasher, landed_mode) = open_upload_temp(&temp_path, size).await?;
        io(file.seek(std::io::SeekFrom::End(0)).await)?;
        Ok(Self {
            destination,
            temp_path,
            file,
            size,
            sha384,
            mode: admitted.mode,
            landed_mode,
            overwrite: admitted.overwrite,
            received,
            hasher,
            finished: false,
        })
    }

    /// Next expected byte offset: bytes received so far, which
    /// is also the resume offset after a channel drop.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Offer one chunk at `offset`. Only the next expected
    /// chunk appends; duplicates are verified byte-for-byte
    /// against the temp file before being acknowledged.
    ///
    /// # Errors
    ///
    /// [`UploadError::Malformed`] for an empty, partially
    /// overlapping, inconsistent, or over-size chunk;
    /// [`UploadError::Io`] on filesystem failure. A malformed
    /// chunk writes nothing.
    pub async fn write_chunk(
        &mut self,
        offset: u64,
        data: &[u8],
    ) -> Result<UploadChunkOutcome, UploadError> {
        if self.finished || data.is_empty() {
            return Err(UploadError::Malformed);
        }
        let len = u64::try_from(data.len()).map_err(|_| UploadError::Malformed)?;
        let end = offset.checked_add(len).ok_or(UploadError::Malformed)?;
        if offset > self.received {
            return Ok(UploadChunkOutcome::Gap {
                expected_offset: self.received,
            });
        }
        if offset < self.received {
            if end > self.received {
                return Err(UploadError::Malformed);
            }
            // Duplicate: prove the resend matches what is
            // stored instead of trusting the offset alone.
            io(self.file.seek(std::io::SeekFrom::Start(offset)).await)?;
            let mut stored = vec![0_u8; data.len()];
            io(self.file.read_exact(&mut stored).await)?;
            io(self.file.seek(std::io::SeekFrom::End(0)).await)?;
            if stored != data {
                return Err(UploadError::Malformed);
            }
            return Ok(UploadChunkOutcome::Duplicate {
                next_offset: self.received,
            });
        }
        if end > self.size {
            return Err(UploadError::Malformed);
        }
        io(self.file.write_all(data).await)?;
        // tokio::fs buffers writes; flush before acknowledging
        // so the retained temp file really is resume state.
        io(self.file.flush().await)?;
        self.hasher.update(data);
        self.received = end;
        Ok(UploadChunkOutcome::Accepted { next_offset: end })
    }

    /// Verify size and whole-file hash, fsync, apply any
    /// signed mode, and atomically land the file at the
    /// destination. Without explicit overwrite the landing is
    /// a hard link that fails if the destination appeared
    /// meanwhile, never a replacing rename.
    ///
    /// # Errors
    ///
    /// [`UploadError::Incomplete`] before all bytes arrive
    /// (temp retained), [`UploadError::HashMismatch`] on a
    /// wrong hash (temp deleted), [`UploadError::Exists`]
    /// when the destination appeared without overwrite,
    /// [`UploadError::Io`] on filesystem failure. A second
    /// finish is [`UploadError::Malformed`].
    pub async fn finish(&mut self) -> Result<PathBuf, UploadError> {
        if self.finished {
            return Err(UploadError::Malformed);
        }
        if self.received != self.size {
            return Err(UploadError::Incomplete {
                received: self.received,
                size: self.size,
            });
        }
        if self.hasher.clone().finalize().as_slice() != self.sha384.as_slice() {
            let _ = tokio::fs::remove_file(&self.temp_path).await;
            self.finished = true;
            return Err(UploadError::HashMismatch);
        }
        check_destination(&self.destination, self.overwrite).await?;
        io(self.file.sync_all().await)?;
        {
            // Apply the signed mode exactly, or the captured
            // umask mode when the start body named none; the
            // temp file was 0600 until this moment (#555).
            use std::os::unix::fs::PermissionsExt;
            let mode = self.mode.unwrap_or(self.landed_mode);
            io(self
                .file
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .await)?;
        }
        if self.overwrite {
            io(tokio::fs::rename(&self.temp_path, &self.destination).await)?;
        } else {
            match tokio::fs::hard_link(&self.temp_path, &self.destination).await {
                Ok(()) => io(tokio::fs::remove_file(&self.temp_path).await)?,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(UploadError::Exists);
                }
                Err(_) => return Err(UploadError::Io),
            }
        }
        self.finished = true;
        // Make the landing itself durable, not just the bytes.
        if let Some(parent) = self.destination.parent()
            && let Ok(dir) = tokio::fs::File::open(parent).await
        {
            let _ = dir.sync_all().await;
        }
        Ok(self.destination.clone())
    }

    /// Abandon the upload and delete the temp file, so no
    /// resume state survives a cancel.
    ///
    /// # Errors
    ///
    /// [`UploadError::Io`] when the temp file cannot be
    /// removed.
    pub async fn abort(mut self) -> Result<(), UploadError> {
        self.finished = true;
        match tokio::fs::remove_file(&self.temp_path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(UploadError::Io),
        }
    }
}

/// Open the upload temp file, resuming a retained one or
/// creating it fresh. Returns the file, bytes already
/// received, the hasher over those bytes, and the landed
/// mode to apply at finish when the start body names none.
///
/// A retained temp is opened `O_NOFOLLOW | O_NONBLOCK`
/// with device/inode/owner/single-link identity checked on
/// the handle (#555), so the file checked is the file
/// opened and a symlink swapped in after the path check is
/// refused. A fresh temp is created `0o666` so the kernel
/// umask decides the landed mode, captured from the empty
/// file before tightening. Either way the temp is `0600`
/// before any new byte lands, so a retained partial is
/// never readable by anyone else.
async fn open_upload_temp(
    temp_path: &Path,
    size: u64,
) -> Result<(tokio::fs::File, u64, Sha384, u32), UploadError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    match tokio::fs::symlink_metadata(temp_path).await {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() > size {
                return Err(UploadError::Malformed);
            }
            let mut file = io(tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .open(temp_path)
                .await)?;
            let opened = io(file.metadata().await)?;
            if !opened.is_file()
                || opened.dev() != meta.dev()
                || opened.ino() != meta.ino()
                || opened.uid() != nix::unistd::geteuid().as_raw()
                || opened.nlink() != 1
            {
                return Err(UploadError::Malformed);
            }
            // A retained temp from before the 0600 rule
            // carries its umask mode; remember it as the
            // landed mode, then tighten.
            let landed_mode = opened.permissions().mode() & 0o777;
            io(file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .await)?;
            let mut hasher = Sha384::new();
            let mut buffer = vec![0_u8; 64 * 1024];
            loop {
                let read = io(file.read(&mut buffer).await)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            Ok((file, meta.len(), hasher, landed_mode))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let file = io(tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o666)
                .open(temp_path)
                .await)?;
            let landed_mode = io(file.metadata().await)?.permissions().mode() & 0o777;
            io(file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .await)?;
            Ok((file, 0, Sha384::new(), landed_mode))
        }
        Err(_) => Err(UploadError::Io),
    }
}

/// Refuse a destination that exists without explicit
/// overwrite, and any existing destination that is not a
/// regular file (a symlink is never followed into place).
async fn check_destination(destination: &Path, overwrite: bool) -> Result<(), UploadError> {
    match tokio::fs::symlink_metadata(destination).await {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(UploadError::Malformed);
            }
            if overwrite {
                Ok(())
            } else {
                Err(UploadError::Exists)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(UploadError::Io),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn upload_admitted(dir: &Path, contents: &[u8]) -> AdmittedTransfer {
        AdmittedTransfer {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            direction: TransferDirection::Upload,
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            size: Some(u64::try_from(contents.len()).unwrap()),
            sha384: Some(Base64UrlUnpadded::encode_string(&Sha384::digest(contents))),
            mode: Some(0o640),
            overwrite: false,
            purpose: "Upload the report for review.".to_owned(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("musecutor-upload-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn sequential_chunks_land_with_mode_and_hash() {
        let dir = temp_dir("land");
        let contents = b"hello musecutor\n";
        let mut receiver = UploadReceiver::open(&upload_admitted(&dir, contents))
            .await
            .unwrap();
        assert_eq!(receiver.received(), 0);
        assert_eq!(
            receiver.write_chunk(6, &contents[6..]).await.unwrap(),
            UploadChunkOutcome::Gap { expected_offset: 0 }
        );
        assert_eq!(
            receiver.write_chunk(0, &contents[..6]).await.unwrap(),
            UploadChunkOutcome::Accepted { next_offset: 6 }
        );
        // Exact resend is a duplicate; a different resend and a
        // partial overlap are malformed and write nothing.
        assert_eq!(
            receiver.write_chunk(0, &contents[..6]).await.unwrap(),
            UploadChunkOutcome::Duplicate { next_offset: 6 }
        );
        assert_eq!(
            receiver.write_chunk(0, b"HELLO ").await.unwrap_err(),
            UploadError::Malformed
        );
        assert_eq!(
            receiver.write_chunk(3, &contents[3..9]).await.unwrap_err(),
            UploadError::Malformed
        );
        assert_eq!(
            receiver.finish().await.unwrap_err(),
            UploadError::Incomplete {
                received: 6,
                size: 16
            }
        );
        receiver.write_chunk(6, &contents[6..]).await.unwrap();
        let landed = receiver.finish().await.unwrap();
        assert_eq!(std::fs::read(&landed).unwrap(), contents);
        assert_eq!(
            std::fs::metadata(&landed).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(receiver.finish().await.unwrap_err(), UploadError::Malformed);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn retained_temp_resumes_and_abort_deletes() {
        let dir = temp_dir("resume");
        let contents = b"0123456789";
        let admitted = upload_admitted(&dir, contents);
        {
            let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
            receiver.write_chunk(0, &contents[..4]).await.unwrap();
            // Drop without finish: temp file is resume state.
        }
        let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
        assert_eq!(receiver.received(), 4);
        receiver.write_chunk(4, &contents[4..]).await.unwrap();
        receiver.finish().await.unwrap();
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), contents);

        // Abort removes the temp file; reopening starts at 0.
        let mut admitted = admitted;
        admitted.path = dir.join("other.txt").to_str().unwrap().to_owned();
        admitted.transfer_id = Base64UrlUnpadded::encode_string(&[8; 16]);
        let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
        receiver.write_chunk(0, &contents[..4]).await.unwrap();
        receiver.abort().await.unwrap();
        let receiver = UploadReceiver::open(&admitted).await.unwrap();
        assert_eq!(receiver.received(), 0);
        receiver.abort().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn hash_mismatch_deletes_temp_and_never_lands() {
        let dir = temp_dir("hash");
        let mut admitted = upload_admitted(&dir, b"expected bytes");
        admitted.size = Some(5);
        let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
        receiver.write_chunk(0, b"wrong").await.unwrap();
        assert_eq!(
            receiver.finish().await.unwrap_err(),
            UploadError::HashMismatch
        );
        assert!(!dir.join("report.txt").exists());
        // Temp deleted: reopening the same transfer starts at 0
        // instead of resuming poisoned bytes.
        let receiver = UploadReceiver::open(&admitted).await.unwrap();
        assert_eq!(receiver.received(), 0);
        receiver.abort().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn overwrite_is_explicit_and_destination_checked() {
        let dir = temp_dir("overwrite");
        std::fs::write(dir.join("report.txt"), b"old").unwrap();
        let contents = b"new contents";
        assert_eq!(
            UploadReceiver::open(&upload_admitted(&dir, contents))
                .await
                .err(),
            Some(UploadError::Exists)
        );
        let mut admitted = upload_admitted(&dir, contents);
        admitted.overwrite = true;
        let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
        receiver.write_chunk(0, contents).await.unwrap();
        receiver.finish().await.unwrap();
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), contents);

        // A directory destination and a missing parent refuse.
        let mut admitted = upload_admitted(&dir, contents);
        admitted.path = dir.to_str().unwrap().to_owned();
        admitted.overwrite = true;
        assert_eq!(
            UploadReceiver::open(&admitted).await.err(),
            Some(UploadError::Malformed)
        );
        admitted.path = dir.join("missing/report.txt").to_str().unwrap().to_owned();
        assert_eq!(
            UploadReceiver::open(&admitted).await.err(),
            Some(UploadError::ParentMissing)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn malformed_admitteds_and_chunks_refuse() {
        let dir = temp_dir("malformed");
        let contents = b"data";
        let mut download = upload_admitted(&dir, contents);
        download.direction = TransferDirection::Download;
        assert_eq!(
            UploadReceiver::open(&download).await.err(),
            Some(UploadError::Malformed)
        );
        let mut receiver = UploadReceiver::open(&upload_admitted(&dir, contents))
            .await
            .unwrap();
        assert_eq!(
            receiver.write_chunk(0, b"").await.unwrap_err(),
            UploadError::Malformed
        );
        assert_eq!(
            receiver.write_chunk(0, b"data!").await.unwrap_err(),
            UploadError::Malformed
        );
        receiver.abort().await.unwrap();

        // Zero-byte upload lands an empty file with no chunks.
        let mut receiver = UploadReceiver::open(&upload_admitted(&dir, b""))
            .await
            .unwrap();
        receiver.finish().await.unwrap();
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), b"");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn no_mode_temp_is_0600_until_landing_and_symlink_temp_refused() {
        // #555: without a signed mode the partial is still
        // owner-only while bytes land; the landed file
        // carries the captured umask mode.
        let dir = temp_dir("no-mode-temp");
        let contents = b"partial secret";
        let mut admitted = upload_admitted(&dir, contents);
        admitted.mode = None;
        let mut receiver = UploadReceiver::open(&admitted).await.unwrap();
        let temp = dir.join(format!(".musecutor-upload-{}.part", admitted.transfer_id));
        assert_eq!(
            std::fs::metadata(&temp).unwrap().permissions().mode() & 0o777,
            0o600
        );
        receiver.write_chunk(0, contents).await.unwrap();
        assert_eq!(
            std::fs::metadata(&temp).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let landed = receiver.finish().await.unwrap();
        let landed_mode = std::fs::metadata(&landed).unwrap().permissions().mode() & 0o777;
        assert_eq!(landed_mode & 0o600, 0o600);
        assert_eq!(std::fs::read(&landed).unwrap(), contents);

        // A symlink planted at the retained temp path is
        // refused, never followed.
        let mut admitted = upload_admitted(&dir, contents);
        admitted.path = dir.join("other.txt").to_str().unwrap().to_owned();
        let temp = dir.join(format!(".musecutor-upload-{}.part", admitted.transfer_id));
        std::os::unix::fs::symlink(&landed, &temp).unwrap();
        assert!(matches!(
            UploadReceiver::open(&admitted).await,
            Err(UploadError::Malformed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
