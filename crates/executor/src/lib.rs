//! Per-host executor verification, local policy, and audit.
//!
//! The executor independently verifies the capability token and proof
//! of possession; it never trusts scope asserted by the coordinator server.

use std::collections::HashSet;
use std::path::Path;

pub mod backoff;
pub mod dial_out;
pub mod helper_client;
pub mod helper_loop;
pub mod helper_stream;
pub mod network_watch;
pub mod result_buffer;
pub mod shutdown;
pub mod stream_exec;
pub mod transfer_dispatch;
pub mod transfer_policy;
pub mod transfer_receiver;
pub mod transfer_sender;
pub mod user_lookup;

use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{
    ExpectedProof, MAX_PROOF_AGE_SECS, NonceStore, ProofOfPossession, SessionVerifyingKey,
    verify_pop,
};
use musecutor_protocol::types::Claims;
use serde::{Deserialize, Serialize};

/// Maximum proof-of-possession age accepted by the executor and
/// root helper; the protocol-wide freshness window.
pub const POP_MAX_AGE_SECS: i64 = MAX_PROOF_AGE_SECS;

/// Build the hybrid issuer verifying key from raw public-key bytes
/// (Ed25519 32 bytes, ML-DSA-65 1952 bytes). Executors hold only
/// public material; forging requires the server-side seeds.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on wrong lengths or an
/// invalid Ed25519 point.
pub fn issuer_verifying_key(
    kid: &str,
    ed25519_public_key: &[u8],
    ml_dsa_65_public_key: &[u8],
) -> Result<IssuerVerifyingKey, ExecutorError> {
    IssuerVerifyingKey::from_public_bytes(kid, ed25519_public_key, ml_dsa_65_public_key)
        .ok_or(ExecutorError::Unauthorized)
}

/// Load the current issuer verifying key from its public key
/// files, plus the previous issuer key when all three
/// previous-key settings are set for planned rotation overlap.
/// Shared by the executor and root helper startup paths.
///
/// # Errors
///
/// Returns a startup message naming the unreadable or invalid
/// key files, or the incomplete previous-key configuration.
pub fn load_issuer_verifying_key(
    kid: &str,
    ed25519_public_key_file: &Path,
    ml_dsa_65_public_key_file: &Path,
    previous_kid: Option<&str>,
    previous_ed25519_public_key_file: Option<&Path>,
    previous_ml_dsa_65_public_key_file: Option<&Path>,
) -> Result<IssuerVerifyingKey, &'static str> {
    let (Ok(ed_key), Ok(ml_key)) = (
        read_public_key_file(ed25519_public_key_file, 32),
        read_public_key_file(ml_dsa_65_public_key_file, 1952),
    ) else {
        return Err("cannot read issuer public key files");
    };
    let mut issuer =
        issuer_verifying_key(kid, &ed_key, &ml_key).map_err(|_| "invalid issuer public keys")?;
    match (
        previous_kid,
        previous_ed25519_public_key_file,
        previous_ml_dsa_65_public_key_file,
    ) {
        (None, None, None) => Ok(issuer),
        (Some(kid), Some(ed_path), Some(ml_path)) => {
            let (Ok(ed_key), Ok(ml_key)) = (
                read_public_key_file(ed_path, 32),
                read_public_key_file(ml_path, 1952),
            ) else {
                return Err("cannot read previous issuer public key files");
            };
            issuer = issuer_verifying_key(kid, &ed_key, &ml_key)
                .ok()
                .and_then(|previous| issuer.with_previous(previous))
                .ok_or("invalid previous issuer public keys")?;
            Ok(issuer)
        }
        _ => Err("previous issuer kid and both previous public key files must be set together"),
    }
}

/// Read one issuer public-key file with the trust checks its
/// role demands (#555): the file decides whose tokens this
/// process trusts, so a user-writable key file shared with
/// the root helper would let the local user mint sudo
/// tokens. The open is `O_NOFOLLOW | O_NONBLOCK`, so a
/// symlink is refused and a FIFO cannot hang startup; the
/// opened handle must be a regular file of exactly the
/// expected size, owned by root or this process's euid, and
/// not group- or other-writable.
fn read_public_key_file(path: &Path, expected_len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    let euid = nix::unistd::geteuid().as_raw();
    if !metadata.is_file()
        || metadata.len() != u64::try_from(expected_len).unwrap_or(u64::MAX)
        || (metadata.uid() != 0 && metadata.uid() != euid)
        || metadata.mode() & 0o022 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "issuer public key file fails ownership, mode, type, or size check",
        ));
    }
    let mut bytes = vec![0_u8; expected_len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Local policy for one executor instance or the root helper.
///
/// An executor runs as the user it executes as: `user` is that
/// process user and `claims.user` must equal it. The helper has no
/// instance user; instead it requires elevation and checks
/// `claims.user` against its root-owned sudo allowlist.
#[derive(Clone, Debug)]
pub struct Policy {
    /// This host's machine name; token `aud`/`machine` must equal it.
    pub machine: String,
    /// Executor instance user; `None` only for the root helper.
    pub user: Option<String>,
    /// Users permitted to elevate; enforced by the root helper.
    pub sudo_allowed_users: HashSet<String>,
    /// Whether `sudo: true` sessions are accepted at all. For an
    /// executor this means a helper socket is configured; hosts
    /// without a helper refuse sudo sessions.
    pub allow_sudo: bool,
    /// Whether every command must be elevate-flagged (helper only).
    pub require_elevate: bool,
}

/// Why a command was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutorError {
    /// Token, proof, or binding verification failed.
    Unauthorized,
    /// Verified claims violate local policy.
    Policy,
    /// Transfer refused for an enumerated reason the client
    /// prints verbatim (#560).
    TransferRefused(musecutor_protocol::transfer::TransferAbortReason),
    /// The audit log could not be appended, so the command
    /// was refused before execution; carries the OS error.
    Audit(Box<str>),
}

/// One audit-log entry: who, what scope, which session, stated purpose.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented, for the audit log: a lossy
    /// space-joined rendering kept for the coordinator report.
    pub command: String,
    /// Exact argv array as presented (#429); empty for a
    /// transfer start entry, which runs no command.
    pub argv: Vec<String>,
    /// Exact working directory as presented, `None` for the
    /// executor default or a transfer.
    pub cwd: Option<String>,
    /// Exact extra environment pairs as presented, in order
    /// and unredacted (#429); empty for a transfer. Values can
    /// carry secrets, like recorded output content, and stay
    /// in this owner-only local log.
    pub env: Vec<(String, String)>,
    /// Time, Unix seconds.
    pub at: i64,
}

impl AuditEntry {
    /// Render as one JSON line for append-only audit logs.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Unauthorized`] if serialization fails.
    pub fn to_json_line(&self) -> Result<String, ExecutorError> {
        serde_json::to_string(self).map_err(|_| ExecutorError::Unauthorized)
    }
}

/// Cap on output content recorded per stream in one audit
/// completion record (#297). Recorded content is the stream
/// prefix up to this many bytes; the record's full byte counts
/// and SHA-384 still cover the complete output, so truncation
/// is detectable. The cap bounds audit-log growth from one
/// flooding command.
pub const AUDIT_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Completion record for one command, appended to the same audit
/// log after execution (#68, output content #297). The start
/// entry is written before execution and remains the record
/// that blocks execution on audit failure; this second line
/// records how the command ended, the per-stream byte counts
/// and SHA-384 of its complete output, and the output content
/// itself as a capped prefix. The identifying fields repeat
/// the start entry so each line stands alone.
#[derive(Clone, Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)] // distinct record flags, serialized by name
pub struct AuditCompletion {
    /// Record kind, always `completion`.
    pub event: &'static str,
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented, for the audit log: a lossy
    /// space-joined rendering kept for the coordinator report.
    pub command: String,
    /// Exact argv array as presented (#429); empty for a
    /// transfer start entry, which runs no command.
    pub argv: Vec<String>,
    /// Exact working directory as presented, `None` for the
    /// executor default or a transfer.
    pub cwd: Option<String>,
    /// Exact extra environment pairs as presented, in order
    /// and unredacted (#429); empty for a transfer. Values can
    /// carry secrets, like recorded output content, and stay
    /// in this owner-only local log.
    pub env: Vec<(String, String)>,
    /// Completion time, Unix seconds.
    pub at: i64,
    /// Process exit code, if it exited normally.
    pub exit_code: Option<i32>,
    /// Whether the timeout killed the command.
    pub timed_out: bool,
    /// Whether cancellation killed the command.
    pub cancelled: bool,
    /// Total stdout bytes read from the pipe.
    pub stdout_bytes: u64,
    /// Total stderr bytes read from the pipe.
    pub stderr_bytes: u64,
    /// SHA-384 hex of all stdout bytes, in offset order.
    pub stdout_sha384_hex: String,
    /// SHA-384 hex of all stderr bytes, in offset order.
    pub stderr_sha384_hex: String,
    /// Recorded stdout content prefix, unpadded base64url
    /// (binary-safe), at most [`AUDIT_OUTPUT_CAP_BYTES`] bytes
    /// once decoded.
    pub stdout_base64url: String,
    /// Recorded stderr content prefix, unpadded base64url
    /// (binary-safe), at most [`AUDIT_OUTPUT_CAP_BYTES`] bytes
    /// once decoded.
    pub stderr_base64url: String,
    /// Whether stdout content was cut at the cap (or a stream
    /// gap ended the recorded prefix): recorded bytes are fewer
    /// than `stdout_bytes`.
    pub stdout_truncated: bool,
    /// Whether stderr content was cut at the cap (or a stream
    /// gap ended the recorded prefix): recorded bytes are fewer
    /// than `stderr_bytes`.
    pub stderr_truncated: bool,
}

/// Encode the recorded prefix of one output stream for the
/// audit completion record: at most [`AUDIT_OUTPUT_CAP_BYTES`]
/// bytes, unpadded base64url, plus whether content was cut.
fn recorded_output(bytes: &[u8]) -> (String, bool) {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let recorded = &bytes[..bytes.len().min(AUDIT_OUTPUT_CAP_BYTES)];
    (
        Base64UrlUnpadded::encode_string(recorded),
        recorded.len() < bytes.len(),
    )
}

/// SHA-384 hex of `bytes`, matching the stream final frame.
/// Test helper: production hashing is incremental in the
/// streaming cores.
#[cfg(test)]
pub(crate) fn sha384_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha384};
    use std::fmt::Write as _;
    let mut hex = String::new();
    for byte in Sha384::digest(bytes) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

impl AuditCompletion {
    /// Render as one JSON line for append-only audit logs.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Unauthorized`] if serialization fails.
    pub fn to_json_line(&self) -> Result<String, ExecutorError> {
        serde_json::to_string(self).map_err(|_| ExecutorError::Unauthorized)
    }
}

/// Append one audit entry as a JSON line, creating the file if
/// needed, and fsync before returning so the record survives a crash
/// after execution.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on any I/O or
/// serialization failure; callers must not execute when this fails.
pub fn append_audit(path: &std::path::Path, entry: &AuditEntry) -> Result<(), ExecutorError> {
    append_audit_line(path, &entry.to_json_line()?)
}

/// Append one completion record as a JSON line with fsync, like
/// [`append_audit`]. The command has already run when this is
/// called, so callers report failure without discarding the
/// command's final frame.
///
/// # Errors
///
/// Returns [`ExecutorError::Audit`] on any I/O or
/// serialization failure.
pub fn append_audit_completion(
    path: &std::path::Path,
    entry: &AuditCompletion,
) -> Result<(), ExecutorError> {
    append_audit_line(path, &entry.to_json_line()?)
}

/// Outcome record for one file transfer, appended to the same
/// audit log after the transfer ends (#58). The start entry is
/// written before any file opens and blocks the transfer on
/// audit failure; this second line records whether the transfer
/// completed (with the trailer size and whole-file SHA-384) or
/// aborted (with the reason and bytes moved before the abort).
/// The identifying fields repeat the start entry so each line
/// stands alone. File content is never recorded.
#[derive(Clone, Debug, Serialize)]
pub struct AuditTransferOutcome {
    /// Record kind: `transfer_completion` or `transfer_abort`.
    pub event: &'static str,
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved (always refused for
    /// transfers in v1, recorded for shape parity).
    pub sudo: bool,
    /// One-sentence purpose from the verified start.
    pub purpose: String,
    /// Direction/path/size text from the start entry.
    pub command: String,
    /// Outcome time, Unix seconds.
    pub at: i64,
    /// Transfer identifier from the verified start.
    pub transfer_id: String,
    /// Upload or download, relative to the executor.
    pub direction: musecutor_protocol::transfer::TransferDirection,
    /// Absolute path of the single regular file.
    pub path: String,
    /// Bytes moved: the trailer size on completion, the count
    /// reached before an abort otherwise.
    pub bytes_transferred: u64,
    /// Whole-file SHA-384, unpadded base64url, on completion;
    /// absent on abort, where no whole file was verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    /// Why the transfer aborted; absent on completion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<musecutor_protocol::transfer::TransferAbortReason>,
}

impl AuditTransferOutcome {
    /// Render as one JSON line for append-only audit logs.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Unauthorized`] if serialization fails.
    pub fn to_json_line(&self) -> Result<String, ExecutorError> {
        serde_json::to_string(self).map_err(|_| ExecutorError::Unauthorized)
    }
}

/// Append one transfer outcome record as a JSON line with
/// fsync, like [`append_audit`]. The transfer has already ended
/// when this is called, so callers report failure without
/// undoing the landed file or the abort.
///
/// # Errors
///
/// Returns [`ExecutorError::Audit`] on any I/O or
/// serialization failure.
pub fn append_audit_transfer_outcome(
    path: &std::path::Path,
    entry: &AuditTransferOutcome,
) -> Result<(), ExecutorError> {
    append_audit_line(path, &entry.to_json_line()?)
}

fn append_audit_line(path: &std::path::Path, line: &str) -> Result<(), ExecutorError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    // The audit log records command text and purposes, so it is
    // owner-only regardless of umask or the mode an existing file
    // was created with. O_NOFOLLOW refuses a symlink at the audit
    // path instead of appending through it; O_NONBLOCK keeps a
    // FIFO at the path from blocking the open before the
    // regular-file check below refuses it.
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| ExecutorError::Audit(err.to_string().into_boxed_str()))?;
    let metadata = file
        .metadata()
        .map_err(|err| ExecutorError::Audit(err.to_string().into_boxed_str()))?;
    if !metadata.is_file() {
        return Err(ExecutorError::Audit("audit log is a symlink".into()));
    }
    // The audit log is authoritative evidence (#555): a
    // pre-planted file owned by another user (the helper
    // audit path is the dangerous case) would let that user
    // read, truncate, or forge the record, and a hard link
    // would alias it into a directory they control. Refuse
    // unless this process's euid owns the single link.
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.nlink() != 1 {
            return Err(ExecutorError::Audit(
                "audit log is not owned by this process user or has multiple links".into(),
            ));
        }
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|err| ExecutorError::Audit(err.to_string().into_boxed_str()))?;
    writeln!(file, "{line}")
        .map_err(|err| ExecutorError::Audit(err.to_string().into_boxed_str()))?;
    file.sync_all()
        .map_err(|err| ExecutorError::Audit(err.to_string().into_boxed_str()))
}

/// A command that passed verification and local policy, with its
/// audit entry built but not yet appended. Shared by the tokio
/// and synchronous streaming handlers so both enforce identical
/// checks.
struct PreparedCommand {
    spec: CommandSpec,
    entry: AuditEntry,
}

impl PreparedCommand {
    fn audit_report(&self) -> musecutor_protocol::channel::AuditReport {
        musecutor_protocol::channel::AuditReport {
            jti: self.entry.jti.clone(),
            machine: self.entry.machine.clone(),
            user: self.entry.user.clone(),
            sudo: self.entry.sudo,
            purpose: self.entry.purpose.clone(),
            command: self.entry.command.clone(),
            at: self.entry.at,
            rejection_reason: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn completion_entry(
        &self,
        at: i64,
        exit_code: Option<i32>,
        timed_out: bool,
        cancelled: bool,
        stdout_bytes: u64,
        stderr_bytes: u64,
        stdout_sha384_hex: String,
        stderr_sha384_hex: String,
        recorded_stdout: &[u8],
        recorded_stderr: &[u8],
    ) -> AuditCompletion {
        let (stdout_base64url, stdout_cut) = recorded_output(recorded_stdout);
        let (stderr_base64url, stderr_cut) = recorded_output(recorded_stderr);
        AuditCompletion {
            event: "completion",
            jti: self.entry.jti.clone(),
            machine: self.entry.machine.clone(),
            user: self.entry.user.clone(),
            sudo: self.entry.sudo,
            purpose: self.entry.purpose.clone(),
            command: self.entry.command.clone(),
            argv: self.entry.argv.clone(),
            cwd: self.entry.cwd.clone(),
            env: self.entry.env.clone(),
            at,
            exit_code,
            timed_out,
            cancelled,
            stdout_bytes,
            stderr_bytes,
            stdout_sha384_hex,
            stderr_sha384_hex,
            stdout_base64url,
            stderr_base64url,
            // Truncated also when a stream gap ended the
            // recorded prefix short of the complete output.
            stdout_truncated: stdout_cut
                || u64::try_from(recorded_stdout.len()).unwrap_or(u64::MAX) < stdout_bytes,
            stderr_truncated: stderr_cut
                || u64::try_from(recorded_stderr.len()).unwrap_or(u64::MAX) < stderr_bytes,
        }
    }
}

/// Bound one command's runtime by the approved session's
/// remaining lifetime (#424): a command verified one second
/// before expiry must not keep running (as root, for an
/// elevated command in a 30-minute sudo session) for up to
/// [`MAX_TIMEOUT_SECS`] past the approved window. A requested
/// timeout above the hard cap is still refused, not clamped
/// into acceptance; a timeout inside the cap is clamped to
/// the seconds left before `exp`, which `verify_command` has
/// already established is in the future. Clamping rather than
/// refusing keeps the client's fixed 120-second timeout usable
/// in a session's final minutes.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] when `requested` exceeds
/// [`MAX_TIMEOUT_SECS`].
fn clamp_timeout_to_session(requested: u64, now: i64, exp: i64) -> Result<u64, ExecutorError> {
    if requested > MAX_TIMEOUT_SECS {
        return Err(ExecutorError::Policy);
    }
    let remaining = u64::try_from(exp - now).unwrap_or(0);
    Ok(requested.min(remaining))
}

/// Verify one forwarded command and build its audit entry.
/// Nothing executes and nothing is audit-logged here; callers
/// append the audit entry before executing, and audit failure
/// blocks execution.
#[allow(clippy::too_many_arguments)]
fn prepare_command(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<PreparedCommand, ExecutorError> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let ed_key = Base64UrlUnpadded::decode_vec(&request.session_ed25519_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_key = Base64UrlUnpadded::decode_vec(&request.session_ml_dsa_65_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?;
    let body = serde_json::to_vec(&request.command).map_err(|_| ExecutorError::Unauthorized)?;
    let claims = verify_command(
        policy,
        issuer,
        &request.token,
        &ed_key,
        &ml_key,
        &request.proof,
        &body,
        now,
        nonces,
    )?;
    let mut spec: CommandSpec =
        serde_json::from_value(request.command.clone()).map_err(|_| ExecutorError::Policy)?;
    spec.timeout_secs = clamp_timeout_to_session(spec.timeout_secs, now, claims.exp)?;
    let entry = AuditEntry {
        jti: claims.jti.clone(),
        machine: claims.scope.machine.clone(),
        user: claims.scope.user.clone(),
        sudo: claims.scope.sudo,
        purpose: request.proof.payload.purpose.clone(),
        command: spec.argv.join(" "),
        argv: spec.argv.clone(),
        cwd: spec.cwd.clone(),
        env: spec.env.clone(),
        at: now,
    };
    validate_execution_identity(
        request.proof.payload.elevate,
        &claims.scope.user,
        current_ids(),
    )?;
    Ok(PreparedCommand { spec, entry })
}

/// Stage durations for one executor-handled command, for the
/// timing log line (#484). Durations only: never token, proof,
/// purpose, command, or output material.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CommandTiming {
    /// Token and proof re-verification, local policy, and
    /// execution-identity checks, including any wait for the
    /// shared nonce store lock.
    verify: std::time::Duration,
    /// Audit appends with fsync: the start entry before
    /// execution plus the completion record after it.
    audit: std::time::Duration,
    /// Spawn through exit in the streaming core, including
    /// output draining; for a no-op command this is process
    /// spawn and teardown.
    spawn_to_exit: std::time::Duration,
}

/// One timing log line for an executor-handled command,
/// mirroring the coordinator's command timing line: stage
/// durations and outcome only, never token, proof, purpose,
/// command, or output material. Stages never reached report
/// zero. The stage sum approximates the coordinator's
/// `dispatch_wait_ms` minus channel relay time.
fn command_timing_line(outcome: &str, timing: CommandTiming, total: std::time::Duration) -> String {
    format!(
        "executor command timing outcome={outcome} verify_ms={:.3} audit_ms={:.3} \
         spawn_to_exit_ms={:.3} total_ms={:.3}",
        timing.verify.as_secs_f64() * 1000.0,
        timing.audit.as_secs_f64() * 1000.0,
        timing.spawn_to_exit.as_secs_f64() * 1000.0,
        total.as_secs_f64() * 1000.0,
    )
}

fn log_command_timing(outcome: &str, timing: CommandTiming, started: std::time::Instant) {
    eprintln!(
        "{}",
        command_timing_line(outcome, timing, started.elapsed())
    );
}

/// Spawn the audit-recording tee for one streamed command:
/// returns the inner chunk sender to hand to the streaming core
/// and a handle yielding the recorded (stdout, stderr) capped
/// prefixes once the inner queue closes. Chunks pass to the
/// caller's queue unchanged; dropping the caller's receiver
/// ends the forwarder, dropping the inner receiver and thereby
/// cancelling execution.
type ChunkSender = tokio::sync::mpsc::Sender<musecutor_protocol::stream::StreamChunk>;
/// Inner sender plus handle yielding recorded (stdout, stderr).
type RecordingForwarder = (ChunkSender, tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>);

fn spawn_recording_forwarder(chunks: ChunkSender) -> RecordingForwarder {
    let (inner_tx, mut inner_rx) = tokio::sync::mpsc::channel::<
        musecutor_protocol::stream::StreamChunk,
    >(stream_exec::STREAM_CHUNK_QUEUE_CAPACITY);
    let forwarder = tokio::spawn(async move {
        use musecutor_protocol::stream::OutputStream;
        let mut recorded_stdout: Vec<u8> = Vec::new();
        let mut recorded_stderr: Vec<u8> = Vec::new();
        while let Some(chunk) = inner_rx.recv().await {
            if let Ok(data) = chunk.data_bytes() {
                let recorded = match chunk.stream {
                    OutputStream::Stdout => &mut recorded_stdout,
                    OutputStream::Stderr => &mut recorded_stderr,
                };
                // Only a contiguous prefix is recorded: a chunk
                // past a gap (abandoned at timeout/grace) does
                // not extend it, and the record's truncated flag
                // then reports the shortfall against the totals.
                if chunk.offset == u64::try_from(recorded.len()).unwrap_or(u64::MAX)
                    && recorded.len() < AUDIT_OUTPUT_CAP_BYTES
                {
                    let take = data.len().min(AUDIT_OUTPUT_CAP_BYTES - recorded.len());
                    recorded.extend_from_slice(&data[..take]);
                }
            }
            if chunks.send(chunk).await.is_err() {
                break;
            }
        }
        (recorded_stdout, recorded_stderr)
    });
    (inner_tx, forwarder)
}

/// Handle one forwarded command with streaming output (#68):
/// verification, local policy, execution-identity, and
/// audit-before-execution, then the
/// tokio streaming core emits offset-tagged chunks into the
/// caller's bounded queue and this returns the final frame plus
/// audit report. After execution a completion record with the
/// final frame's byte counts and output hashes plus the
/// recorded output content prefix (#297) is appended to the
/// same audit log; its failure is logged but
/// does not discard the final frame, since the command already
/// ran under the start entry. The dial-out loop calls this for
/// unflagged commands (#68/#223); stream-ack resume after a
/// channel drop remains. The nonce store is locked only for
/// verification, never across execution, so concurrent
/// commands verify independently.
///
/// # Errors
///
/// Returns [`ExecutorError`] on verification, policy, audit, or
/// command-spec failure. Nothing executes and no chunk is queued
/// on error.
#[allow(clippy::too_many_arguments)]
pub async fn handle_command_streaming(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_path: &std::path::Path,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: &std::sync::Mutex<Box<dyn NonceStore + Send>>,
    chunks: tokio::sync::mpsc::Sender<musecutor_protocol::stream::StreamChunk>,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> Result<
    (
        musecutor_protocol::stream::StreamFinal,
        musecutor_protocol::channel::AuditReport,
    ),
    ExecutorError,
> {
    let started = std::time::Instant::now();
    let mut timing = CommandTiming::default();
    let stage = std::time::Instant::now();
    let prepared = {
        let mut nonces = nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prepare_command(policy, issuer, request, now, &mut **nonces)
    };
    timing.verify = stage.elapsed();
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            log_command_timing("rejected", timing, started);
            return Err(err);
        }
    };
    let stage = std::time::Instant::now();
    let audit_result = append_audit(audit_path, &prepared.entry);
    timing.audit += stage.elapsed();
    if let Err(err) = audit_result {
        log_command_timing("rejected", timing, started);
        return Err(err);
    }
    // Tee the chunk queue: a forwarder records each stream's
    // capped prefix for the audit completion record while
    // passing chunks to the caller unchanged, preserving
    // backpressure. Dropping the caller's receiver ends the
    // forwarder, which drops the inner receiver and cancels
    // execution, as a direct queue drop did before.
    let (inner_tx, forwarder) = spawn_recording_forwarder(chunks);
    let stage = std::time::Instant::now();
    let stream_result = stream_exec::execute_streaming(&prepared.spec, inner_tx, cancel).await;
    timing.spawn_to_exit = stage.elapsed();
    let stream_final = match stream_result {
        Ok(stream_final) => stream_final,
        Err(err) => {
            log_command_timing("error", timing, started);
            return Err(err);
        }
    };
    let (recorded_stdout, recorded_stderr) = forwarder.await.unwrap_or_default();
    let completed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(prepared.entry.at, |d| {
            i64::try_from(d.as_secs()).unwrap_or(prepared.entry.at)
        });
    let stage = std::time::Instant::now();
    let completion_result = append_audit_completion(
        audit_path,
        &prepared.completion_entry(
            completed_at,
            stream_final.exit_code,
            stream_final.timed_out,
            stream_final.cancelled,
            stream_final.stdout_bytes,
            stream_final.stderr_bytes,
            stream_final.stdout_sha384_hex.clone(),
            stream_final.stderr_sha384_hex.clone(),
            &recorded_stdout,
            &recorded_stderr,
        ),
    );
    timing.audit += stage.elapsed();
    if completion_result.is_err() {
        eprintln!("audit completion append failed; start entry remains the record");
    }
    let outcome = if stream_final.timed_out {
        "timed_out"
    } else if stream_final.cancelled {
        "cancelled"
    } else {
        "completed"
    };
    log_command_timing(outcome, timing, started);
    Ok((stream_final, prepared.audit_report()))
}

/// Handle one forwarded command with synchronous streaming
/// output to the executor connection (#68): the root helper's
/// counterpart of [`handle_command_streaming`], sharing the
/// same verification, local policy, execution-identity, and
/// audit-before-execution preparation, then running the
/// runtime-free `poll(2)` streaming core, which writes
/// offset-tagged chunk reply frames to `peer` as output is
/// produced and cancels the command when the connection
/// closes. After execution a completion record with the
/// final frame's byte counts and output hashes plus the
/// recorded output content prefix (#297) is appended to the
/// same audit log, including for a cancelled command whose
/// connection is gone; its failure is logged but does not
/// discard the outcome, since the command already ran under
/// the start entry. The caller sends the `stream_final`
/// reply unless the outcome reports the peer gone.
///
/// # Errors
///
/// Returns [`ExecutorError`] on verification, policy, audit,
/// or command-spec failure. Nothing executes and no chunk is
/// written on error.
#[allow(clippy::too_many_arguments)]
pub fn handle_command_streaming_sync(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_path: &std::path::Path,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: &mut dyn NonceStore,
    peer: &std::os::unix::net::UnixStream,
    stall_timeout: std::time::Duration,
) -> Result<
    (
        helper_stream::StreamedExecution,
        musecutor_protocol::channel::AuditReport,
    ),
    ExecutorError,
> {
    let started = std::time::Instant::now();
    let mut timing = CommandTiming::default();
    // Helper only (#555): bind the connection to the sudo
    // allowlist before any signature verification or nonce
    // recording, so a socket-group member outside the
    // allowlist cannot burn a legitimate dispatch's nonce or
    // force sequential ML-DSA verifications. The exact
    // peer-uid-to-claims.user binding is re-checked after
    // verification below.
    if policy.require_elevate && !peer_uid_in_sudo_allowlist(peer, policy) {
        log_command_timing("rejected", timing, started);
        return Err(ExecutorError::Policy);
    }
    let stage = std::time::Instant::now();
    let prepared = prepare_command(policy, issuer, request, now, nonces);
    timing.verify = stage.elapsed();
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            log_command_timing("rejected", timing, started);
            return Err(err);
        }
    };
    // Bind the connection to the executor identity (#436):
    // the peer uid (SO_PEERCRED) must resolve to claims.user,
    // so socket-group membership alone cannot present a
    // sudo token for another user. Fail closed when peer
    // credentials or the user lookup are unavailable.
    if !peer_uid_matches_user(peer, &prepared.entry.user) {
        log_command_timing("rejected", timing, started);
        return Err(ExecutorError::Policy);
    }
    let stage = std::time::Instant::now();
    let audit_result = append_audit(audit_path, &prepared.entry);
    timing.audit += stage.elapsed();
    if let Err(err) = audit_result {
        log_command_timing("rejected", timing, started);
        return Err(err);
    }
    let stage = std::time::Instant::now();
    let outcome_result = helper_stream::execute_streaming_sync(&prepared.spec, peer, stall_timeout);
    timing.spawn_to_exit = stage.elapsed();
    let outcome = match outcome_result {
        Ok(outcome) => outcome,
        Err(err) => {
            log_command_timing("error", timing, started);
            return Err(err);
        }
    };
    let completed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(prepared.entry.at, |d| {
            i64::try_from(d.as_secs()).unwrap_or(prepared.entry.at)
        });
    let stage = std::time::Instant::now();
    let completion_result = append_audit_completion(
        audit_path,
        &prepared.completion_entry(
            completed_at,
            outcome.stream_final.exit_code,
            outcome.stream_final.timed_out,
            outcome.stream_final.cancelled,
            outcome.stream_final.stdout_bytes,
            outcome.stream_final.stderr_bytes,
            outcome.stream_final.stdout_sha384_hex.clone(),
            outcome.stream_final.stderr_sha384_hex.clone(),
            &outcome.recorded_stdout,
            &outcome.recorded_stderr,
        ),
    );
    timing.audit += stage.elapsed();
    if completion_result.is_err() {
        eprintln!("audit completion append failed; start entry remains the record");
    }
    let outcome_name = if outcome.stream_final.timed_out {
        "timed_out"
    } else if outcome.stream_final.cancelled {
        "cancelled"
    } else {
        "completed"
    };
    log_command_timing(outcome_name, timing, started);
    Ok((outcome, prepared.audit_report()))
}

/// Whether the Unix-socket peer's uid (`SO_PEERCRED`)
/// resolves to `user`. False when peer credentials are
/// unavailable or the user does not resolve: fail closed.
/// Whether the Unix-socket peer's uid (`SO_PEERCRED`)
/// resolves to a user in the helper's sudo allowlist.
/// False when peer credentials are unavailable or no
/// allowlisted user resolves to the peer uid: fail closed.
fn peer_uid_in_sudo_allowlist(peer: &std::os::unix::net::UnixStream, policy: &Policy) -> bool {
    let Ok(credentials) =
        nix::sys::socket::getsockopt(peer, nix::sys::socket::sockopt::PeerCredentials)
    else {
        return false;
    };
    policy
        .sudo_allowed_users
        .iter()
        .any(|user| user_lookup::lookup(user).is_some_and(|ids| ids.uid == credentials.uid()))
}

fn peer_uid_matches_user(peer: &std::os::unix::net::UnixStream, user: &str) -> bool {
    let Ok(credentials) =
        nix::sys::socket::getsockopt(peer, nix::sys::socket::sockopt::PeerCredentials)
    else {
        return false;
    };
    user_lookup::lookup(user).is_some_and(|ids| ids.uid == credentials.uid())
}

/// Internal admitted-state record for one verified transfer
/// start, synthesized from the verified claims, start body,
/// and proof purpose. Never signed or sent; it is what the
/// executor stores and compares on resume (#549, #550).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedTransfer {
    /// Client-generated transfer identifier.
    pub transfer_id: String,
    /// Upload or download, relative to the executor.
    pub direction: musecutor_protocol::transfer::TransferDirection,
    /// Absolute path of the single regular file.
    pub path: String,
    /// Total file size in bytes; upload only.
    pub size: Option<u64>,
    /// Unpadded base64url SHA-384 of the whole file; upload
    /// only.
    pub sha384: Option<String>,
    /// Permission bits for the landed file; upload only.
    pub mode: Option<u32>,
    /// Whether an upload may replace an existing file.
    pub overwrite: bool,
    /// One-sentence purpose from the verified proof.
    pub purpose: String,
}

/// A transfer that passed verification and local policy, with
/// its audit entry built but not yet appended. The caller
/// appends the audit entry before opening any file, mirroring
/// the command handlers: audit failure blocks the transfer.
#[derive(Debug)]
pub struct PreparedTransfer {
    /// Verified session claims.
    pub claims: Claims,
    /// Admitted-state record from the verified start.
    pub admitted: AdmittedTransfer,
    /// Audit start entry for this transfer.
    pub entry: AuditEntry,
}

impl PreparedTransfer {
    /// Audit report for the coordinator-side table.
    #[must_use]
    pub fn audit_report(&self) -> musecutor_protocol::channel::AuditReport {
        musecutor_protocol::channel::AuditReport {
            jti: self.entry.jti.clone(),
            machine: self.entry.machine.clone(),
            user: self.entry.user.clone(),
            sudo: self.entry.sudo,
            purpose: self.entry.purpose.clone(),
            command: self.entry.command.clone(),
            at: self.entry.at,
            rejection_reason: None,
        }
    }
}

impl PreparedTransfer {
    fn outcome(
        &self,
        event: &'static str,
        at: i64,
        bytes_transferred: u64,
        sha384: Option<String>,
        abort_reason: Option<musecutor_protocol::transfer::TransferAbortReason>,
    ) -> AuditTransferOutcome {
        AuditTransferOutcome {
            event,
            jti: self.entry.jti.clone(),
            machine: self.entry.machine.clone(),
            user: self.entry.user.clone(),
            sudo: self.entry.sudo,
            purpose: self.entry.purpose.clone(),
            command: self.entry.command.clone(),
            at,
            transfer_id: self.admitted.transfer_id.clone(),
            direction: self.admitted.direction,
            path: self.admitted.path.clone(),
            bytes_transferred,
            sha384,
            abort_reason,
        }
    }

    /// Completion record from the verified end-of-transfer
    /// trailer. The trailer must name this transfer and carry a
    /// well-formed whole-file SHA-384, so a completion line can
    /// never be recorded for a different or unverified file.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Policy`] on a trailer for another
    /// transfer or a malformed hash.
    pub fn completion_entry(
        &self,
        at: i64,
        trailer: &musecutor_protocol::transfer::TransferTrailer,
    ) -> Result<AuditTransferOutcome, ExecutorError> {
        if trailer.transfer_id != self.admitted.transfer_id || !trailer.sha384_well_formed() {
            return Err(ExecutorError::Policy);
        }
        Ok(self.outcome(
            "transfer_completion",
            at,
            trailer.size,
            Some(trailer.sha384.clone()),
            None,
        ))
    }

    /// Abort record: the reason and the bytes moved before the
    /// abort. No hash is recorded; no whole file was verified.
    #[must_use]
    pub fn abort_entry(
        &self,
        at: i64,
        reason: musecutor_protocol::transfer::TransferAbortReason,
        bytes_transferred: u64,
    ) -> AuditTransferOutcome {
        self.outcome("transfer_abort", at, bytes_transferred, None, Some(reason))
    }
}

/// Why opening a verified transfer failed.
#[derive(Debug)]
pub enum TransferOpenError {
    /// Token, proof, binding, or local-policy refusal;
    /// nothing was audit-logged and no file was opened.
    Executor(ExecutorError),
    /// Upload receiver refused or failed after the audit
    /// start entry was appended.
    Upload(transfer_receiver::UploadError),
    /// Download sender refused or failed after the audit
    /// start entry was appended.
    Download(transfer_sender::DownloadError),
}

/// Shared verification for one forwarded transfer start
/// (#549, #550): both issuer signatures, expiry,
/// audience/machine, local policy (instance user,
/// sudo-session acceptance, helper refusal — transfers never
/// reach the root helper), session-key `cnf` binding, the
/// root refusal from the claims, and the dual-signed proof
/// of possession over the canonical start body — bound to
/// the claims `jti`, `POST`, and the transfer start route,
/// elevation refused, freshness and nonce replay checked
/// exactly as for a command. Nothing is audit-logged and no
/// file is opened here.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on token, binding,
/// or proof failure and [`ExecutorError::Policy`] or an
/// enumerated [`ExecutorError::TransferRefused`] on
/// local-policy or root refusal.
#[allow(clippy::too_many_arguments)]
fn verify_transfer_start(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &str,
    session_ml_dsa_65_public_key: &str,
    proof: &ProofOfPossession,
    canonical_body: &[u8],
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<Claims, ExecutorError> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let claims = verify_claims(issuer, token).map_err(|_| ExecutorError::Unauthorized)?;
    if claims.validate_at(now).is_err()
        || claims.aud != policy.machine
        || claims.scope.machine != policy.machine
        || proof.payload.jti != claims.jti
        || proof.payload.method != "POST"
        || proof.payload.path != musecutor_protocol::transfer::TRANSFER_START_PATH
    {
        return Err(ExecutorError::Unauthorized);
    }
    if policy.require_elevate
        || policy
            .user
            .as_deref()
            .is_some_and(|user| user != claims.scope.user)
        || (claims.scope.sudo && !policy.allow_sudo)
        || proof.payload.elevate
    {
        return Err(ExecutorError::Policy);
    }
    if claims.scope.user == "root" {
        return Err(ExecutorError::TransferRefused(
            musecutor_protocol::transfer::TransferAbortReason::RootRefused,
        ));
    }
    let ed_bytes: [u8; 32] = Base64UrlUnpadded::decode_vec(session_ed25519_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_bytes: [u8; 1952] = Base64UrlUnpadded::decode_vec(session_ml_dsa_65_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    let session_key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ExecutorError::Unauthorized)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        return Err(ExecutorError::Unauthorized);
    }
    verify_pop(
        &session_key,
        proof,
        &ExpectedProof {
            jti: &claims.jti,
            method: "POST",
            path: musecutor_protocol::transfer::TRANSFER_START_PATH,
        },
        canonical_body,
        now,
        POP_MAX_AGE_SECS,
        nonces,
    )
    .map_err(|_| ExecutorError::Unauthorized)?;
    validate_execution_identity(false, &claims.scope.user, current_ids())?;
    Ok(claims)
}

fn prepared_transfer(
    claims: Claims,
    admitted: AdmittedTransfer,
    command: String,
    now: i64,
) -> PreparedTransfer {
    let entry = AuditEntry {
        jti: claims.jti.clone(),
        machine: claims.scope.machine.clone(),
        user: claims.scope.user.clone(),
        sudo: claims.scope.sudo,
        purpose: admitted.purpose.clone(),
        command,
        argv: Vec::new(),
        cwd: None,
        env: Vec::new(),
        at: now,
    };
    PreparedTransfer {
        claims,
        admitted,
        entry,
    }
}

/// Verify one forwarded upload end to end at the executor
/// (#550): [`verify_transfer_start`] over the
/// `{transfer_id, path, size, sha384, mode, overwrite}` body,
/// with body shape refusals carrying their enumerated
/// reasons. The returned admitted record is synthesized
/// from the verified body and proof purpose.
///
/// # Errors
///
/// As [`verify_transfer_start`], plus enumerated
/// path/mode refusals for a malformed body.
#[allow(clippy::too_many_arguments)]
pub fn prepare_upload(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &str,
    session_ml_dsa_65_public_key: &str,
    proof: &ProofOfPossession,
    body: &musecutor_protocol::transfer::UploadStart,
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<PreparedTransfer, ExecutorError> {
    use musecutor_protocol::transfer::{TransferAbortReason, TransferStartError};
    musecutor_protocol::transfer::validate_upload_start(body).map_err(|err| match err {
        TransferStartError::PathInvalid => {
            ExecutorError::TransferRefused(TransferAbortReason::PathInvalid)
        }
        TransferStartError::ModeInvalid => {
            ExecutorError::TransferRefused(TransferAbortReason::ModeInvalid)
        }
        TransferStartError::Malformed => ExecutorError::Policy,
    })?;
    let canonical = body.canonical_bytes().map_err(|_| ExecutorError::Policy)?;
    let claims = verify_transfer_start(
        policy,
        issuer,
        token,
        session_ed25519_public_key,
        session_ml_dsa_65_public_key,
        proof,
        &canonical,
        now,
        nonces,
    )?;
    let command = format!("upload {} ({} bytes)", body.path, body.size);
    let admitted = AdmittedTransfer {
        transfer_id: body.transfer_id.clone(),
        direction: musecutor_protocol::transfer::TransferDirection::Upload,
        path: body.path.clone(),
        size: Some(body.size),
        sha384: Some(body.sha384.clone()),
        mode: body.mode,
        overwrite: body.overwrite,
        purpose: proof.payload.purpose.clone(),
    };
    Ok(prepared_transfer(claims, admitted, command, now))
}

/// Verify one forwarded download end to end at the executor
/// (#549): [`verify_transfer_start`] over the
/// `{transfer_id, path, offset}` body. The returned admitted
/// record is synthesized from the verified body and proof
/// purpose.
///
/// # Errors
///
/// As [`verify_transfer_start`], plus
/// [`ExecutorError::Policy`] for a malformed body.
#[allow(clippy::too_many_arguments)]
pub fn prepare_download(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &str,
    session_ml_dsa_65_public_key: &str,
    proof: &ProofOfPossession,
    body: &musecutor_protocol::transfer::DownloadStart,
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<PreparedTransfer, ExecutorError> {
    musecutor_protocol::transfer::validate_download_start(body)
        .map_err(|_| ExecutorError::Policy)?;
    let canonical = body.canonical_bytes().map_err(|_| ExecutorError::Policy)?;
    let claims = verify_transfer_start(
        policy,
        issuer,
        token,
        session_ed25519_public_key,
        session_ml_dsa_65_public_key,
        proof,
        &canonical,
        now,
        nonces,
    )?;
    let command = format!("download {}", body.path);
    let admitted = AdmittedTransfer {
        transfer_id: body.transfer_id.clone(),
        direction: musecutor_protocol::transfer::TransferDirection::Download,
        path: body.path.clone(),
        size: None,
        sha384: None,
        mode: None,
        overwrite: false,
        purpose: proof.payload.purpose.clone(),
    };
    Ok(prepared_transfer(claims, admitted, command, now))
}

/// Verify one upload start, append its audit start entry
/// (failure blocks the transfer), and open the upload
/// receiver. The prepared transfer is returned with the
/// opened receiver so the caller can append the completion
/// or abort audit record when the transfer ends.
///
/// # Errors
///
/// Returns [`TransferOpenError`] naming which stage refused.
#[allow(clippy::too_many_arguments)]
pub async fn open_upload(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_path: &std::path::Path,
    token: &str,
    session_ed25519_public_key: &str,
    session_ml_dsa_65_public_key: &str,
    proof: &ProofOfPossession,
    body: &musecutor_protocol::transfer::UploadStart,
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<(transfer_receiver::UploadReceiver, PreparedTransfer), TransferOpenError> {
    let prepared = prepare_upload(
        policy,
        issuer,
        token,
        session_ed25519_public_key,
        session_ml_dsa_65_public_key,
        proof,
        body,
        now,
        nonces,
    )
    .map_err(TransferOpenError::Executor)?;
    append_audit(audit_path, &prepared.entry).map_err(TransferOpenError::Executor)?;
    let receiver = transfer_receiver::UploadReceiver::open(&prepared.admitted)
        .await
        .map_err(TransferOpenError::Upload)?;
    Ok((receiver, prepared))
}

/// Verify one command at the executor, independently of the proxy.
///
/// Checks both issuer signatures, expiry, `aud`/`machine` equals this
/// host, local policy (instance user or helper sudo allowlist,
/// sudo/elevate flags), session-key
/// binding against token `cnf`, and dual-signed proof of possession
/// pinned to the token `jti` and the `POST /v1/commands` context,
/// with mandatory purpose and replay-checked nonce.
///
/// # Errors
///
/// Returns [`ExecutorError`] on any failed check.
#[allow(clippy::too_many_arguments)]
pub fn verify_command(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &[u8],
    session_ml_dsa_65_public_key: &[u8],
    proof: &ProofOfPossession,
    body: &[u8],
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<Claims, ExecutorError> {
    let claims = verify_claims(issuer, token).map_err(|_| ExecutorError::Unauthorized)?;
    if claims.validate_at(now).is_err()
        || claims.aud != policy.machine
        || claims.scope.machine != policy.machine
    {
        return Err(ExecutorError::Unauthorized);
    }
    if policy
        .user
        .as_deref()
        .is_some_and(|user| user != claims.scope.user)
        || (claims.scope.sudo && !policy.allow_sudo)
        || (proof.payload.elevate && !claims.scope.sudo)
        || (policy.require_elevate && !proof.payload.elevate)
        || (policy.require_elevate && !policy.sudo_allowed_users.contains(&claims.scope.user))
    {
        return Err(ExecutorError::Policy);
    }
    let ed_bytes: [u8; 32] = session_ed25519_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_bytes: [u8; 1952] = session_ml_dsa_65_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    let session_key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ExecutorError::Unauthorized)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        return Err(ExecutorError::Unauthorized);
    }
    // The proof must be bound to this token and to the command
    // route: a proof minted for session create, poll, or an
    // upload batch is refused here even if its body parses as a
    // command. The root helper inherits this through the same
    // verification.
    verify_pop(
        &session_key,
        proof,
        &ExpectedProof {
            jti: &claims.jti,
            method: "POST",
            path: "/v1/commands",
        },
        body,
        now,
        POP_MAX_AGE_SECS,
        nonces,
    )
    .map_err(|_| ExecutorError::Unauthorized)?;
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::{
        MemoryNonceStore, SessionSigningKey, sign_pop, sign_pop_elevated,
    };
    use musecutor_protocol::types::{Cnf, Scope};

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([5; 32])),
        }
    }

    fn other_session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[13; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([14; 32])),
        }
    }

    fn token(sudo: bool, machine: &str) -> String {
        token_at(sudo, machine, NOW, NOW + 900)
    }

    fn token_at(sudo: bool, machine: &str, iat: i64, exp: i64) -> String {
        let claims = Claims {
            iss: "musecutor".to_owned(),
            aud: machine.to_owned(),
            scope: Scope {
                machine: machine.to_owned(),
                user: "carol".to_owned(),
                sudo,
            },
            iat,
            exp,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        sign_claims(&issuer(), &claims).unwrap()
    }

    fn policy(allow_sudo: bool) -> Policy {
        Policy {
            machine: "host-b".to_owned(),
            user: Some("carol".to_owned()),
            sudo_allowed_users: HashSet::new(),
            allow_sudo,
            require_elevate: false,
        }
    }

    fn helper_policy(allowed: &[&str]) -> Policy {
        Policy {
            machine: "host-b".to_owned(),
            user: None,
            sudo_allowed_users: allowed.iter().map(|user| (*user).to_owned()).collect(),
            allow_sudo: true,
            require_elevate: true,
        }
    }

    #[test]
    fn command_timing_line_carries_stages_and_no_material() {
        let line = command_timing_line(
            "completed",
            CommandTiming {
                verify: std::time::Duration::from_micros(1500),
                audit: std::time::Duration::from_micros(250),
                spawn_to_exit: std::time::Duration::from_millis(23),
            },
            std::time::Duration::from_micros(24_750),
        );
        assert_eq!(
            line,
            "executor command timing outcome=completed verify_ms=1.500 audit_ms=0.250 \
             spawn_to_exit_ms=23.000 total_ms=24.750"
        );
    }

    #[test]
    fn verifies_and_enforces_local_policy() {
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[1; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        let mut nonces = MemoryNonceStore::default();
        let claims = verify_command(
            &policy(false),
            &issuer().verifying_key(),
            &token(false, "host-b"),
            &public.ed25519,
            &*public.ml_dsa_65,
            &proof,
            body,
            NOW,
            &mut nonces,
        )
        .unwrap();
        assert_eq!(claims.scope.user, "carol");

        // Wrong machine is refused even with a valid token.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(false, "host-a"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Unauthorized)
        );

        // Sudo token refused where local policy disallows sudo.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(true, "host-b"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Policy)
        );
    }

    #[test]
    fn proof_minted_for_another_route_is_refused_as_command() {
        // Cross-context replay (#541): a validly signed proof for
        // session create or an upload batch, over the exact
        // command body and token jti, is not a command proof.
        // The signed path binding refuses it; body shape is not
        // the defence.
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        for path in ["/v1/session-requests", "/v1/transfers/t-1/chunks"] {
            let foreign = sign_pop(
                &session(),
                "jti-1",
                "POST",
                path,
                body,
                NOW,
                &[8; 16],
                "Check the host is alive.",
            )
            .unwrap();
            assert_eq!(
                verify_command(
                    &policy(false),
                    &issuer().verifying_key(),
                    &token(false, "host-b"),
                    &public.ed25519,
                    &*public.ml_dsa_65,
                    &foreign,
                    body,
                    NOW,
                    &mut MemoryNonceStore::default(),
                ),
                Err(ExecutorError::Unauthorized),
                "path={path}"
            );
        }
    }

    #[test]
    fn future_dated_token_refused_at_executor() {
        // A token minted outside the approval flow cannot be
        // future-dated to stretch its usable window past the
        // lifetime cap: one skew allowance ahead verifies, one
        // second further is refused even though `exp` is ahead.
        use musecutor_protocol::types::MAX_CLOCK_SKEW_SECS;
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[4; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        let verify = |iat: i64| {
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token_at(false, "host-b", iat, iat + 900),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            )
            .map(|claims| claims.scope.user)
        };
        assert!(verify(NOW + MAX_CLOCK_SKEW_SECS).is_ok());
        assert_eq!(
            verify(NOW + MAX_CLOCK_SKEW_SECS + 1),
            Err(ExecutorError::Unauthorized)
        );
    }

    #[test]
    fn instance_user_and_helper_allowlist_enforced() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let plain = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[2; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let elevated = sign_pop_elevated(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[3; 16],
            "Restart the service.",
            true,
        )
        .unwrap();
        let verify = |policy: &Policy, sudo: bool, proof: &ProofOfPossession| {
            verify_command(
                policy,
                &issuer().verifying_key(),
                &token(sudo, "host-b"),
                &public.ed25519,
                &*public.ml_dsa_65,
                proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            )
            .map(|claims| claims.scope.user)
        };
        // Executor instance for another user refuses fail-fast.
        let mut other = policy(true);
        other.user = Some("shana".to_owned());
        assert_eq!(verify(&other, false, &plain), Err(ExecutorError::Policy));
        // Helper accepts only elevate-flagged, allowlisted users.
        assert!(verify(&helper_policy(&["carol"]), true, &elevated).is_ok());
        assert_eq!(
            verify(&helper_policy(&["shana"]), true, &elevated),
            Err(ExecutorError::Policy)
        );
        assert_eq!(
            verify(&helper_policy(&["carol"]), true, &plain),
            Err(ExecutorError::Policy)
        );
        // Elevation without sudo scope is refused everywhere.
        assert_eq!(
            verify(&helper_policy(&["carol"]), false, &elevated),
            Err(ExecutorError::Policy)
        );
    }
    fn transfer_fixture(
        dir: &std::path::Path,
    ) -> (
        String,
        String,
        musecutor_protocol::transfer::UploadStart,
        Policy,
    ) {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use sha2::{Digest, Sha384};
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
            iat: NOW,
            exp: NOW + 900,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        let contents = b"transfer bytes\n";
        let body = musecutor_protocol::transfer::UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            size: u64::try_from(contents.len()).unwrap(),
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(contents)),
            mode: None,
            overwrite: false,
        };
        let public = session().verifying_key().public_key();
        let mut instance = policy(false);
        instance.user = Some(me);
        (
            sign_claims(&issuer(), &claims).unwrap(),
            format!(
                "{} {}",
                Base64UrlUnpadded::encode_string(&public.ed25519),
                Base64UrlUnpadded::encode_string(&*public.ml_dsa_65)
            ),
            body,
            instance,
        )
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn transfer_open_verifies_audits_and_opens_both_directions() {
        use base64ct::{Base64UrlUnpadded, Encoding};
        // File transfer as root is refused in v1, so this
        // handler test needs a non-root process user.
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("musecutor-transfer-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        // Upload: command-shaped proof start (#550), verified,
        // audit start appended, receiver lands bytes; replaying
        // the same start proof refuses.
        let (token, keys, body, instance) = transfer_fixture(&dir);
        let (ed, ml) = keys.split_once(' ').unwrap();
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            musecutor_protocol::transfer::TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[22; 16],
            "Move the report for review.",
        )
        .unwrap();
        let mut nonces = MemoryNonceStore::default();
        let (mut receiver, prepared) = open_upload(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &token,
            ed,
            ml,
            &proof,
            &body,
            NOW,
            &mut nonces,
        )
        .await
        .unwrap();
        assert_eq!(
            prepare_upload(
                &instance,
                &issuer().verifying_key(),
                &token,
                ed,
                ml,
                &proof,
                &body,
                NOW,
                &mut nonces,
            )
            .err(),
            Some(ExecutorError::Unauthorized)
        );
        assert_eq!(prepared.entry.purpose, "Move the report for review.");
        assert!(
            prepared.entry.command.starts_with("upload "),
            "{}",
            prepared.entry.command
        );
        receiver.write_chunk(0, b"transfer bytes\n").await.unwrap();
        receiver.finish().await.unwrap();
        assert_eq!(
            std::fs::read(dir.join("report.txt")).unwrap(),
            b"transfer bytes\n"
        );
        // A trailer for another transfer records no completion.
        let wrong = musecutor_protocol::transfer::TransferTrailer {
            transfer_id: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            size: 15,
            sha384: body.sha384.clone(),
        };
        assert_eq!(
            prepared.completion_entry(NOW, &wrong).err(),
            Some(ExecutorError::Policy)
        );
        let trailer = musecutor_protocol::transfer::TransferTrailer {
            transfer_id: body.transfer_id.clone(),
            size: 15,
            sha384: body.sha384.clone(),
        };
        append_audit_transfer_outcome(
            &audit_path,
            &prepared.completion_entry(NOW, &trailer).unwrap(),
        )
        .unwrap();
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        assert_eq!(logged.lines().count(), 2, "{logged}");
        assert!(logged.contains("Move the report for review."), "{logged}");
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        assert!(logged.contains(&trailer.sha384), "{logged}");
        assert!(!logged.contains("abort_reason"), "{logged}");

        // Download of the landed file: command-shaped proof
        // start (#549), audit start appended, sender streams
        // and trailers; replaying the same start proof refuses.
        let (token, keys, _body, instance) = transfer_fixture(&dir);
        let (ed, ml) = keys.split_once(' ').unwrap();
        let body = musecutor_protocol::transfer::DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[8; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            offset: 0,
        };
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            musecutor_protocol::transfer::TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[21; 16],
            "Move the report for review.",
        )
        .unwrap();
        let mut nonces = MemoryNonceStore::default();
        let prepared = prepare_download(
            &instance,
            &issuer().verifying_key(),
            &token,
            ed,
            ml,
            &proof,
            &body,
            NOW,
            &mut nonces,
        )
        .unwrap();
        assert!(
            prepared.entry.command.starts_with("download "),
            "{}",
            prepared.entry.command
        );
        assert_eq!(prepared.entry.purpose, "Move the report for review.");
        append_audit(&audit_path, &prepared.entry).unwrap();
        // Replayed start body+proof: nonce already burned.
        assert_eq!(
            prepare_download(
                &instance,
                &issuer().verifying_key(),
                &token,
                ed,
                ml,
                &proof,
                &body,
                NOW,
                &mut nonces,
            )
            .err(),
            Some(ExecutorError::Unauthorized)
        );
        // A proof over another path does not authorize this one.
        let other_body = musecutor_protocol::transfer::DownloadStart {
            path: dir.join("other.txt").to_str().unwrap().to_owned(),
            ..body.clone()
        };
        assert_eq!(
            prepare_download(
                &instance,
                &issuer().verifying_key(),
                &token,
                ed,
                ml,
                &proof,
                &other_body,
                NOW,
                &mut MemoryNonceStore::default(),
            )
            .err(),
            Some(ExecutorError::Unauthorized)
        );
        let mut sender = transfer_sender::DownloadSender::open(std::path::Path::new(&body.path), 0)
            .await
            .unwrap();
        let chunk = sender.next_chunk().await.unwrap().unwrap();
        assert_eq!(chunk.data, b"transfer bytes\n");
        let trailer = sender.finish().await.unwrap();
        assert_eq!(trailer.size, 15);
        // An abort record carries the reason and bytes moved,
        // and no whole-file hash.
        append_audit_transfer_outcome(
            &audit_path,
            &prepared.abort_entry(
                NOW,
                musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                chunk.data.len() as u64,
            ),
        )
        .unwrap();
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        let abort_line = logged.lines().last().unwrap();
        assert!(
            abort_line.contains("\"event\":\"transfer_abort\""),
            "{abort_line}"
        );
        assert!(
            abort_line.contains("\"abort_reason\":\"cancelled\""),
            "{abort_line}"
        );
        assert!(
            abort_line.contains("\"bytes_transferred\":15"),
            "{abort_line}"
        );
        assert!(!abort_line.contains("sha384"), "{abort_line}");

        // Another session's keys fail the cnf binding.
        let other = other_session().verifying_key().public_key();
        let refused = prepare_download(
            &instance,
            &issuer().verifying_key(),
            &token,
            &Base64UrlUnpadded::encode_string(&other.ed25519),
            &Base64UrlUnpadded::encode_string(&*other.ml_dsa_65),
            &proof,
            &body,
            NOW,
            &mut MemoryNonceStore::default(),
        );
        assert_eq!(refused.err(), Some(ExecutorError::Unauthorized));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfer_outcome_entries_record_completion_and_abort() {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use musecutor_protocol::transfer::{
            TransferAbortReason, TransferDirection, TransferTrailer,
        };
        let prepared = PreparedTransfer {
            claims: Claims {
                iss: "musecutor".to_owned(),
                aud: "host-b".to_owned(),
                scope: Scope {
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                    sudo: false,
                },
                iat: NOW,
                exp: NOW + 900,
                jti: "jti-1".to_owned(),
                cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
            },
            admitted: AdmittedTransfer {
                transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
                direction: TransferDirection::Upload,
                path: "/srv/report.txt".to_owned(),
                size: Some(15),
                sha384: Some(Base64UrlUnpadded::encode_string(&[9; 48])),
                mode: None,
                overwrite: false,
                purpose: "Move the report for review.".to_owned(),
            },
            entry: AuditEntry {
                jti: "jti-1".to_owned(),
                machine: "host-b".to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Move the report for review.".to_owned(),
                command: "upload /srv/report.txt (15 bytes)".to_owned(),
                argv: Vec::new(),
                cwd: None,
                env: Vec::new(),
                at: NOW,
            },
        };
        let trailer = TransferTrailer {
            transfer_id: prepared.admitted.transfer_id.clone(),
            size: 15,
            sha384: Base64UrlUnpadded::encode_string(&[9; 48]),
        };
        let done = prepared.completion_entry(NOW + 5, &trailer).unwrap();
        assert_eq!(done.event, "transfer_completion");
        assert_eq!(done.bytes_transferred, 15);
        assert_eq!(done.sha384.as_deref(), Some(trailer.sha384.as_str()));
        assert!(done.abort_reason.is_none());
        let malformed = TransferTrailer {
            sha384: "not-a-hash".to_owned(),
            ..trailer.clone()
        };
        assert_eq!(
            prepared.completion_entry(NOW, &malformed).err(),
            Some(ExecutorError::Policy)
        );
        let aborted = prepared.abort_entry(NOW + 6, TransferAbortReason::HashMismatch, 15);
        let line = aborted.to_json_line().unwrap();
        assert!(line.contains("\"event\":\"transfer_abort\""), "{line}");
        assert!(
            line.contains("\"abort_reason\":\"hash_mismatch\""),
            "{line}"
        );
        assert!(!line.contains("sha384"), "{line}");
    }

    fn streaming_request() -> (String, musecutor_protocol::channel::CommandRequest) {
        use base64ct::{Base64UrlUnpadded, Encoding};

        // Execution identity must be this process user.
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
            iat: NOW,
            exp: NOW + 900,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        let command = serde_json::json!({
            "argv": ["sh", "-c", "printf out; printf err >&2"],
            "cwd": null,
            "env": [],
            "timeout_secs": 10
        });
        let body = serde_json::to_vec(&command).unwrap();
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            &body,
            NOW,
            &[42; 16],
            "Stream a greeting.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        let request = musecutor_protocol::channel::CommandRequest {
            token: sign_claims(&issuer(), &claims).unwrap(),
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
            proof,
            command,
        };
        (me, request)
    }

    #[test]
    fn command_timeout_is_clamped_to_remaining_session_lifetime() {
        // The fixture session expires at NOW + 900.
        assert_eq!(
            clamp_timeout_to_session(MAX_TIMEOUT_SECS, NOW, NOW + 900),
            Ok(MAX_TIMEOUT_SECS)
        );
        assert_eq!(clamp_timeout_to_session(10, NOW, NOW + 900), Ok(10));
        assert_eq!(
            clamp_timeout_to_session(MAX_TIMEOUT_SECS, NOW + 899, NOW + 900),
            Ok(1)
        );
        // Above the hard cap is refused, never clamped into
        // acceptance, even when the session outlives the cap.
        assert_eq!(
            clamp_timeout_to_session(MAX_TIMEOUT_SECS + 1, NOW, NOW + 7200),
            Err(ExecutorError::Policy)
        );

        // End to end through prepare_command, which both the
        // executor and root-helper handlers share: a request
        // asking for the 120-second cap in a 900-second
        // session is prepared with a 120-second timeout, and
        // one second over the cap is refused (#545).
        let (me, mut request) = streaming_request();
        request.command["timeout_secs"] = serde_json::json!(MAX_TIMEOUT_SECS);
        let body = serde_json::to_vec(&request.command).unwrap();
        request.proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            &body,
            NOW,
            &[43; 16],
            "Stream a greeting.",
        )
        .unwrap();
        let mut instance = policy(false);
        instance.user = Some(me);
        let prepared = prepare_command(
            &instance,
            &issuer().verifying_key(),
            &request,
            NOW,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();
        assert_eq!(prepared.spec.timeout_secs, MAX_TIMEOUT_SECS);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn streaming_handler_verifies_audits_and_streams() {
        use base64ct::Encoding as _;
        use musecutor_protocol::stream::OutputStream;

        // Non-elevated execution as root is refused (#422), so
        // this handler test needs a non-root process user.
        if nix::unistd::getuid().is_root() {
            return;
        }
        let (me, request) = streaming_request();
        let mut instance = policy(false);
        instance.user = Some(me);
        let audit_path = std::env::temp_dir().join(format!(
            "musecutor-streaming-handler-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel(8);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let (stream_final, audit) = handle_command_streaming(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &std::sync::Mutex::new(
                Box::new(MemoryNonceStore::default()) as Box<dyn NonceStore + Send>
            ),
            chunk_tx,
            cancel_rx,
        )
        .await
        .unwrap();
        assert_eq!(stream_final.exit_code, Some(0));
        assert_eq!(stream_final.stdout_bytes, 3);
        assert_eq!(stream_final.stderr_bytes, 3);
        assert_eq!(audit.purpose, "Stream a greeting.");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Ok(chunk) = chunk_rx.try_recv() {
            match chunk.stream {
                OutputStream::Stdout => stdout.extend(chunk.data_bytes().unwrap()),
                OutputStream::Stderr => stderr.extend(chunk.data_bytes().unwrap()),
            }
        }
        assert_eq!(stdout, b"out");
        assert_eq!(stderr, b"err");
        // Start entry was appended before execution, and a
        // completion record after it carries byte counts,
        // output hashes, and the output content itself.
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(lines[0].contains("Stream a greeting."), "{logged}");
        let completion: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(completion["event"], "completion");
        assert_eq!(completion["jti"], "jti-1");
        assert_eq!(completion["purpose"], "Stream a greeting.");
        assert_eq!(completion["exit_code"], 0);
        assert_eq!(completion["timed_out"], false);
        assert_eq!(completion["cancelled"], false);
        assert_eq!(completion["stdout_bytes"], 3);
        assert_eq!(completion["stderr_bytes"], 3);
        assert_eq!(
            completion["stdout_sha384_hex"],
            stream_final.stdout_sha384_hex
        );
        assert_eq!(
            completion["stderr_sha384_hex"],
            stream_final.stderr_sha384_hex
        );
        assert_eq!(
            base64ct::Base64UrlUnpadded::decode_vec(
                completion["stdout_base64url"].as_str().unwrap()
            )
            .unwrap(),
            b"out"
        );
        assert_eq!(
            base64ct::Base64UrlUnpadded::decode_vec(
                completion["stderr_base64url"].as_str().unwrap()
            )
            .unwrap(),
            b"err"
        );
        assert_eq!(completion["stdout_truncated"], false);
        assert_eq!(completion["stderr_truncated"], false);
        let _ = std::fs::remove_file(&audit_path);

        // A replayed proof is refused and queues nothing.
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel(8);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let nonces = std::sync::Mutex::new(
            Box::new(MemoryNonceStore::default()) as Box<dyn NonceStore + Send>
        );
        let first = handle_command_streaming(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &nonces,
            chunk_tx.clone(),
            cancel_rx.clone(),
        )
        .await;
        assert!(first.is_ok());
        let replay = handle_command_streaming(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &nonces,
            chunk_tx,
            cancel_rx,
        )
        .await;
        assert_eq!(replay.unwrap_err(), ExecutorError::Unauthorized);
        while chunk_rx.try_recv().is_ok() {}
        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn sync_streaming_handler_verifies_audits_and_streams() {
        use std::io::{BufRead, BufReader};

        use musecutor_protocol::helper::HelperReply;
        use musecutor_protocol::stream::OutputStream;

        // Non-elevated execution as root is refused (#422), so
        // this handler test needs a non-root process user.
        if nix::unistd::getuid().is_root() {
            return;
        }
        // The root helper's synchronous handler: same
        // verification and audit rules as the tokio handler,
        // chunk replies written to the executor connection.
        let (me, request) = streaming_request();
        let mut instance = policy(false);
        instance.user = Some(me);
        let audit_path = std::env::temp_dir().join(format!(
            "musecutor-sync-streaming-handler-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        let (helper_end, executor_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            for line in BufReader::new(executor_end).lines() {
                let HelperReply::StreamChunk { chunk } =
                    serde_json::from_str(&line.unwrap()).unwrap()
                else {
                    panic!("expected stream_chunk reply");
                };
                match chunk.stream {
                    OutputStream::Stdout => stdout.extend(chunk.data_bytes().unwrap()),
                    OutputStream::Stderr => stderr.extend(chunk.data_bytes().unwrap()),
                }
            }
            (stdout, stderr)
        });
        let mut nonces = MemoryNonceStore::default();
        let (outcome, audit) = handle_command_streaming_sync(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &mut nonces,
            &helper_end,
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        drop(helper_end);
        let (stdout, stderr) = reader.join().unwrap();
        assert_eq!(stdout, b"out");
        assert_eq!(stderr, b"err");
        assert!(!outcome.peer_gone);
        assert_eq!(outcome.stream_final.exit_code, Some(0));
        assert_eq!(outcome.stream_final.stdout_bytes, 3);
        assert_eq!(outcome.stream_final.stderr_bytes, 3);
        assert_eq!(audit.purpose, "Stream a greeting.");
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(lines[0].contains("Stream a greeting."), "{logged}");
        let completion: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(completion["event"], "completion");
        assert_eq!(completion["exit_code"], 0);
        assert_eq!(completion["cancelled"], false);
        assert_eq!(completion["stdout_bytes"], 3);
        assert_eq!(completion["stderr_bytes"], 3);

        // A replayed proof is refused and writes no chunk.
        let (helper_end, executor_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let replay = handle_command_streaming_sync(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &mut nonces,
            &helper_end,
            std::time::Duration::from_secs(10),
        );
        assert_eq!(replay.unwrap_err(), ExecutorError::Unauthorized);
        drop(helper_end);
        let mut lines = BufReader::new(executor_end).lines();
        assert!(lines.next().is_none());
        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn peer_uid_must_match_claims_user() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let me = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap()
            .name;
        let (helper_end, _executor_end) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(peer_uid_matches_user(&helper_end, &me));
        assert!(!peer_uid_matches_user(&helper_end, "root"));
        assert!(!peer_uid_matches_user(
            &helper_end,
            "musecutor-no-such-user"
        ));
    }

    #[test]
    fn helper_peer_outside_allowlist_burns_no_nonce() {
        // #555: the allowlist peer check runs before
        // signature verification and nonce recording, so a
        // refused peer leaves the proof usable by the
        // legitimate executor connection.
        if nix::unistd::getuid().is_root() {
            return;
        }
        let (me, request) = streaming_request();
        let audit_path =
            std::env::temp_dir().join(format!("musecutor-peer-allowlist-{}", std::process::id()));
        let _ = std::fs::remove_file(&audit_path);
        let mut nonces = MemoryNonceStore::default();

        // Helper policy whose allowlist does not contain
        // this process user: refused as policy, no nonce
        // recorded, nothing audited.
        let helper = helper_policy(&["root"]);
        let (helper_end, _executor_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let refused = handle_command_streaming_sync(
            &helper,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &mut nonces,
            &helper_end,
            std::time::Duration::from_secs(10),
        );
        assert_eq!(refused.unwrap_err(), ExecutorError::Policy);
        assert!(!audit_path.exists());

        // The same proof still verifies and executes under
        // an instance policy: the nonce was not burned.
        let mut instance = policy(false);
        instance.user = Some(me);
        let (helper_end, executor_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            use std::io::Read as _;
            let mut sink = Vec::new();
            let mut stream = executor_end;
            let _ = stream.read_to_end(&mut sink);
            sink
        });
        let (outcome, _audit) = handle_command_streaming_sync(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &mut nonces,
            &helper_end,
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(outcome.stream_final.exit_code, Some(0));
        drop(helper_end);
        let _ = reader.join();
        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn recorded_output_is_binary_safe_and_capped() {
        use base64ct::{Base64UrlUnpadded, Encoding};
        let (encoded, truncated) = recorded_output(&[0xff, 0xfe, 0x00, b'a']);
        assert!(!truncated);
        assert_eq!(
            Base64UrlUnpadded::decode_vec(&encoded).unwrap(),
            [0xff, 0xfe, 0x00, b'a']
        );
        let big = vec![b'x'; AUDIT_OUTPUT_CAP_BYTES + 1];
        let (encoded, truncated) = recorded_output(&big);
        assert!(truncated);
        assert_eq!(
            Base64UrlUnpadded::decode_vec(&encoded).unwrap().len(),
            AUDIT_OUTPUT_CAP_BYTES
        );
    }

    #[tokio::test]
    async fn streaming_handler_records_binary_output_in_audit() {
        use base64ct::Encoding as _;

        // Non-elevated execution as root is refused (#422), so
        // this handler test needs a non-root process user.
        if nix::unistd::getuid().is_root() {
            return;
        }
        // Binary stdout/stderr through the streaming handler:
        // the completion record holds the exact bytes.
        let (me, mut request) = streaming_request();
        let command = serde_json::json!({
            "argv": ["sh", "-c", "printf '\\377\\376out'; printf '\\001err' >&2"],
            "cwd": null,
            "env": [],
            "timeout_secs": 10
        });
        let body = serde_json::to_vec(&command).unwrap();
        request.proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            &body,
            NOW,
            &[43; 16],
            "Stream binary output.",
        )
        .unwrap();
        request.command = command;
        let mut instance = policy(false);
        instance.user = Some(me);
        let audit_path = std::env::temp_dir().join(format!(
            "musecutor-streaming-binary-handler-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        let (chunk_tx, _chunk_rx) = tokio::sync::mpsc::channel(8);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let (stream_final, _audit) = handle_command_streaming(
            &instance,
            &issuer().verifying_key(),
            &audit_path,
            &request,
            NOW,
            &std::sync::Mutex::new(
                Box::new(MemoryNonceStore::default()) as Box<dyn NonceStore + Send>
            ),
            chunk_tx,
            cancel_rx,
        )
        .await
        .unwrap();
        assert_eq!(stream_final.exit_code, Some(0));
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "{logged}");
        let completion: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(completion["event"], "completion");
        assert_eq!(completion["stdout_bytes"], 5);
        assert_eq!(completion["stderr_bytes"], 4);
        assert_eq!(
            base64ct::Base64UrlUnpadded::decode_vec(
                completion["stdout_base64url"].as_str().unwrap()
            )
            .unwrap(),
            [0xff, 0xfe, b'o', b'u', b't']
        );
        assert_eq!(
            base64ct::Base64UrlUnpadded::decode_vec(
                completion["stderr_base64url"].as_str().unwrap()
            )
            .unwrap(),
            [0x01, b'e', b'r', b'r']
        );
        assert_eq!(completion["stdout_truncated"], false);
        assert_eq!(
            completion["stdout_sha384_hex"],
            sha384_hex(&[0xff, 0xfe, b'o', b'u', b't'])
        );
        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn pop_negative_cases_do_not_burn_the_nonce() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let plain = |jti: &str, iat: i64, nonce: &[u8]| {
            sign_pop(
                &session(),
                jti,
                "POST",
                "/v1/commands",
                body,
                iat,
                nonce,
                "Check the host is alive.",
            )
            .unwrap()
        };
        let mut nonces = MemoryNonceStore::default();
        let mut verify = |sudo: bool, proof: &ProofOfPossession, presented: &[u8], now: i64| {
            verify_command(
                &policy(true),
                &issuer().verifying_key(),
                &token(sudo, "host-b"),
                &public.ed25519,
                &*public.ml_dsa_65,
                proof,
                presented,
                now,
                &mut nonces,
            )
            .map(|claims| claims.scope.user)
        };

        // A validly signed proof for another session's jti is refused
        // against this token; the correct proof may reuse the nonce.
        assert_eq!(
            verify(false, &plain("jti-2", NOW, &[10; 16]), body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        let correct = plain("jti-1", NOW, &[10; 16]);
        assert!(verify(false, &correct, body, NOW).is_ok());
        // Replaying that accepted proof is refused.
        assert_eq!(
            verify(false, &correct, body, NOW),
            Err(ExecutorError::Unauthorized)
        );

        // Elevate without sudo scope is refused by a plain executor
        // instance too, not only by the helper.
        let elevated = sign_pop_elevated(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[11; 16],
            "Restart the service.",
            true,
        )
        .unwrap();
        assert_eq!(
            verify(false, &elevated, body, NOW),
            Err(ExecutorError::Policy)
        );
        assert!(verify(false, &plain("jti-1", NOW, &[11; 16]), body, NOW).is_ok());

        // Body-hash binding: the proof does not authorize another body.
        let bound = plain("jti-1", NOW, &[12; 16]);
        assert_eq!(
            verify(false, &bound, br#"{"argv":["false"]}"#, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &bound, body, NOW).is_ok());

        // Mandatory purpose is enforced at the executor, not only by
        // the signing client.
        let mut purposeless = plain("jti-1", NOW, &[13; 16]);
        let original = purposeless.clone();
        purposeless.payload.purpose = String::new();
        assert_eq!(
            verify(false, &purposeless, body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &original, body, NOW).is_ok());

        // Freshness edges use the executor's maximum proof age:
        // exactly that old passes, one second older does not.
        let aging = plain("jti-1", NOW, &[14; 16]);
        assert_eq!(
            verify(false, &aging, body, NOW + POP_MAX_AGE_SECS + 1),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &aging, body, NOW + POP_MAX_AGE_SECS).is_ok());
        // Exactly the clock-skew allowance ahead passes; more does not,
        // and the refused proof passes once its time arrives.
        assert!(verify(false, &plain("jti-1", NOW + 60, &[15; 16]), body, NOW).is_ok());
        let future = plain("jti-1", NOW + 61, &[16; 16]);
        assert_eq!(
            verify(false, &future, body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &future, body, NOW + 61).is_ok());
    }

    #[test]
    fn wrong_session_key_is_rejected() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let other_public = other_session().verifying_key().public_key();
        let signed_by = |key: &SessionSigningKey, nonce: &[u8]| {
            sign_pop(
                key,
                "jti-1",
                "POST",
                "/v1/commands",
                body,
                NOW,
                nonce,
                "Check the host is alive.",
            )
            .unwrap()
        };
        let mut nonces = MemoryNonceStore::default();
        let mut verify = |ed: &[u8], ml: &[u8], proof: &ProofOfPossession| {
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(false, "host-b"),
                ed,
                ml,
                proof,
                body,
                NOW,
                &mut nonces,
            )
            .map(|claims| claims.scope.user)
        };

        // Proof signed by another session key, presented with the
        // bound public keys: signatures do not verify.
        let forged = signed_by(&other_session(), &[17; 16]);
        assert_eq!(
            verify(&public.ed25519, &*public.ml_dsa_65, &forged),
            Err(ExecutorError::Unauthorized)
        );
        // The forged attempt did not burn the nonce.
        assert!(
            verify(
                &public.ed25519,
                &*public.ml_dsa_65,
                &signed_by(&session(), &[17; 16]),
            )
            .is_ok()
        );

        // Presenting the other keypair wholesale fails the token
        // cnf thumbprint binding, even though its proof verifies
        // under its own keys.
        assert_eq!(
            verify(
                &other_public.ed25519,
                &*other_public.ml_dsa_65,
                &signed_by(&other_session(), &[18; 16]),
            ),
            Err(ExecutorError::Unauthorized)
        );
        // Swapping either half alone also breaks the binding.
        let correct = signed_by(&session(), &[19; 16]);
        assert_eq!(
            verify(&other_public.ed25519, &*public.ml_dsa_65, &correct),
            Err(ExecutorError::Unauthorized)
        );
        assert_eq!(
            verify(&public.ed25519, &*other_public.ml_dsa_65, &correct),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(&public.ed25519, &*public.ml_dsa_65, &correct).is_ok());
    }
}

/// What to run: argv form only, never a shell string. Callers that
/// want a shell pass `["sh", "-c", ...]` explicitly, so the audit log
/// shows exactly what executed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// Program and arguments; first element is the program.
    pub argv: Vec<String>,
    /// Working directory; executor default when `None`.
    pub cwd: Option<String>,
    /// Extra environment variables, added to a minimal base.
    pub env: Vec<(String, String)>,
    /// Kill the command after this many seconds.
    pub timeout_secs: u64,
}

/// Default command timeout when the caller does not specify one.
pub const DEFAULT_TIMEOUT_SECS: u64 = musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS;
/// Hard cap on command timeout, shared with client and
/// coordinator intake so no layer advertises a timeout
/// another layer cannot honour (#545).
pub const MAX_TIMEOUT_SECS: u64 = musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS;

/// Current process uid/gid via `getuid`/`getgid`.
#[must_use]
pub fn current_ids() -> user_lookup::UserIds {
    user_lookup::UserIds {
        uid: nix::unistd::getuid().as_raw(),
        gid: nix::unistd::getgid().as_raw(),
    }
}

/// Refuse unless this process already is the execution identity:
/// root for elevate-flagged commands (the helper), `claims.user`
/// otherwise (the executor instance). No privilege switching and
/// no helper-drops-for-all: a mismatch is a routing/config error.
/// A non-elevated identity resolving to uid 0 is refused even
/// when this process is uid 0: root execution is reachable only
/// through the helper's elevate path (`sudo: true`, fresh-factor
/// approval, root-owned allowlist), never by configuring a plain
/// executor instance as root, which would bypass all three.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] on mismatch, unknown user,
/// or a non-elevated uid-0 identity.
pub fn validate_execution_identity(
    elevate: bool,
    claims_user: &str,
    current: user_lookup::UserIds,
) -> Result<(), ExecutorError> {
    let wanted = if elevate {
        user_lookup::UserIds { uid: 0, gid: 0 }
    } else {
        let ids = user_lookup::lookup(claims_user).ok_or(ExecutorError::Policy)?;
        if ids.uid == 0 || current.uid == 0 {
            return Err(ExecutorError::Policy);
        }
        ids
    };
    if current == wanted {
        Ok(())
    } else {
        Err(ExecutorError::Policy)
    }
}

/// Kill the child's whole process group on timeout, so
/// grandchildren do not survive the command. Children are
/// spawned as process-group leaders (`process_group(0)`).
pub(crate) fn kill_process_group(child: &mut std::process::Child) {
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));
    let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
    let _ = child.kill();
}

/// Validate `spec` and spawn it as a process-group leader with
/// piped stdout/stderr, cleared environment, and null stdin.
pub(crate) fn spawn_command(spec: &CommandSpec) -> Result<std::process::Child, ExecutorError> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    let (program, args) = spec.argv.split_first().ok_or(ExecutorError::Policy)?;
    if spec.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(ExecutorError::Policy);
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    command.spawn().map_err(|_| ExecutorError::Unauthorized)
}

#[cfg(test)]
mod identity_and_audit_tests {
    use super::*;

    #[test]
    fn execution_identity_must_already_match() {
        let root = user_lookup::UserIds { uid: 0, gid: 0 };
        let other = user_lookup::UserIds {
            uid: 1000,
            gid: 1000,
        };
        assert!(validate_execution_identity(true, "carol", root).is_ok());
        assert_eq!(
            validate_execution_identity(true, "carol", other),
            Err(ExecutorError::Policy)
        );
        // A plain executor configured as root must not become a
        // sudo-flag bypass: non-elevated root is refused even
        // when the process already is root.
        assert_eq!(
            validate_execution_identity(false, "root", root),
            Err(ExecutorError::Policy)
        );
        assert_eq!(
            validate_execution_identity(false, "root", other),
            Err(ExecutorError::Policy)
        );
        assert_eq!(
            validate_execution_identity(false, "musecutor-no-such-user", root),
            Err(ExecutorError::Policy)
        );
    }

    #[test]
    fn audit_append_is_owner_only_and_refuses_symlink() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = std::env::temp_dir().join(format!("musecutor-audit-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let entry = AuditEntry {
            jti: "jti-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Check audit permissions.".to_owned(),
            command: "a b c".to_owned(),
            argv: vec!["a b".to_owned(), "c".to_owned()],
            cwd: Some("/srv/work dir".to_owned()),
            env: vec![("MODE".to_owned(), "x y".to_owned())],
            at: 1_800_000_000,
        };

        // A newly created audit log is exactly 0600.
        let created = dir.join("created.jsonl");
        append_audit(&created, &entry).unwrap();
        // Exact argv/cwd/env survive spaces (#429): the lossy
        // command rendering alone could not distinguish
        // ["a b", "c"] from ["a", "b c"].
        let logged: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&created).unwrap()).unwrap();
        assert_eq!(logged["argv"], serde_json::json!(["a b", "c"]));
        assert_eq!(logged["cwd"], "/srv/work dir");
        assert_eq!(logged["env"], serde_json::json!([["MODE", "x y"]]));
        assert_eq!(
            std::fs::metadata(&created).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // An existing loose audit log is tightened before append.
        let loose = dir.join("loose.jsonl");
        std::fs::write(&loose, "existing\n").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o664)).unwrap();
        append_audit(&loose, &entry).unwrap();
        assert_eq!(
            std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            std::fs::read_to_string(&loose)
                .unwrap()
                .starts_with("existing\n")
        );

        // A symlink at the audit path is refused and its target is
        // not appended through.
        let target = dir.join("target.jsonl");
        std::fs::write(&target, "target\n").unwrap();
        let link = dir.join("link.jsonl");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            append_audit(&link, &entry).unwrap_err(),
            ExecutorError::Audit(_)
        ));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "target\n");

        // A directory at the audit path is refused as non-regular.
        assert!(matches!(
            append_audit(&dir, &entry).unwrap_err(),
            ExecutorError::Audit(_)
        ));

        // A hard-linked audit log is refused (#555): the
        // second link aliases the record into a name this
        // process does not control.
        let linked = dir.join("linked.jsonl");
        std::fs::write(&linked, "linked\n").unwrap();
        std::fs::hard_link(&linked, dir.join("alias.jsonl")).unwrap();
        assert!(matches!(
            append_audit(&linked, &entry).unwrap_err(),
            ExecutorError::Audit(_)
        ));
        assert_eq!(std::fs::read_to_string(&linked).unwrap(), "linked\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn issuer_public_key_files_are_trust_checked() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = std::env::temp_dir().join(format!("musecutor-pubkey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("issuer.pub");
        std::fs::write(&key, [7_u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_public_key_file(&key, 32).unwrap(), [7_u8; 32]);

        // Group-writable: a local user who can rewrite the
        // key the helper trusts can mint sudo tokens.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_public_key_file(&key, 32).is_err());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Wrong size and symlink are refused.
        assert!(read_public_key_file(&key, 1952).is_err());
        let link = dir.join("link.pub");
        symlink(&key, &link).unwrap();
        assert!(read_public_key_file(&link, 32).is_err());

        // A FIFO is refused without hanging startup.
        let fifo = dir.join("fifo.pub");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o644)).unwrap();
        assert!(read_public_key_file(&fifo, 32).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
