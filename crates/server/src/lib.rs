//! Server core: configuration, session-request store, and policy.
//!
//! HTTP routing, approval, minting, and command proxying live in later
//! layers. Nothing in this crate can mint a token or assert approval.

use std::collections::HashSet;
use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
use musecutor_protocol::pop::{
    ExpectedProof, MAX_PROOF_AGE_SECS, MemoryNonceStore, ProofOfPossession, SessionVerifyingKey,
    validate_purpose, verify_pop,
};
use musecutor_protocol::types::{
    Claims, Cnf, HybridPublicKey, MAX_SESSION_LIFETIME_SECS, MAX_SUDO_SESSION_LIFETIME_SECS, Scope,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;

/// Default session TTL in seconds.
pub const DEFAULT_TTL_SECS: i64 = 30 * 60;
/// Maximum session TTL in seconds. Aliases the protocol lifetime
/// cap so intake and verifier enforcement cannot drift apart.
pub const MAX_TTL_SECS: i64 = MAX_SESSION_LIFETIME_SECS;
/// Maximum sudo session TTL in seconds.
pub const SUDO_MAX_TTL_SECS: i64 = MAX_SUDO_SESSION_LIFETIME_SECS;
/// Pending session-request lifetime in seconds.
pub const PENDING_EXPIRY_SECS: i64 = 5 * 60;
/// Minimum interval between accepted create attempts.
pub const CREATE_RATE_LIMIT_SECS: i64 = 10;
/// Retention for terminal (expired or denied) session-request
/// rows. Pending rows expire in minutes and approved rows back
/// the sessions UI, but expired/denied rows otherwise accumulate
/// forever under a leaked master token creating requests at the
/// rate limit (#468); a week keeps recent approval history
/// inspectable while bounding the table.
pub const TERMINAL_REQUEST_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// Retention for approved-session registry rows and their
/// session-request rows, counted past the session's expiry
/// (#556). A registry row must outlive its token: revocation
/// is only meaningful while the token could still verify, so
/// nothing is pruned before expiry, and the month after keeps
/// recent session history inspectable in the UI. Past that,
/// each row's ~2 KiB of session keys is dead weight that
/// otherwise accumulates forever, one row per approved
/// session.
pub const APPROVED_SESSION_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// Maximum pending requests `list_pending` returns, newest
/// first (#556). Legitimate pending rows are already bounded
/// by the 10-second create rate limit inside the 5-minute
/// pending window (about 30); the cap keeps a planted or
/// spammed table from turning the approval page into an
/// unbounded read.
pub const MAX_PENDING_LISTED: i64 = 100;
/// Maximum session-request identifier length in characters. The
/// client generates 22 characters (16 random bytes, unpadded
/// base64url); the cap leaves headroom without letting a
/// master-token holder store an arbitrarily long identifier.
pub const MAX_REQUEST_ID_LEN: usize = 64;
/// Maximum session-request machine name length in characters.
/// Machine names are operator-chosen identifiers (hostnames or
/// short labels); the cap leaves headroom for a fully qualified
/// name without letting a master-token holder store or render
/// an arbitrarily long identity string.
pub const MAX_MACHINE_LEN: usize = 128;
/// Maximum session-request user name length in characters.
/// Unix login names are short (32 characters on common
/// systems); the cap leaves headroom without letting a
/// master-token holder store or render an arbitrarily long
/// identity string.
pub const MAX_USER_LEN: usize = 64;
/// Maximum proof-of-possession age for session requests; the
/// protocol-wide freshness window, same at every verifier.
pub const POP_MAX_AGE_SECS: i64 = MAX_PROOF_AGE_SECS;

/// Server configuration. The master token itself is never stored; only
/// its SHA-384 hash.
#[derive(Clone, Debug)]
pub struct Config {
    /// SHA-384 of the master token.
    pub master_token_sha384: [u8; 48],
    /// Machines a session may target.
    pub allowed_machines: HashSet<String>,
    /// Unix users a session may target.
    pub allowed_users: HashSet<String>,
}

impl Config {
    /// Build a config from a plaintext master token, hashing it
    /// immediately. Callers should drop the plaintext afterwards.
    #[must_use]
    pub fn new(
        master_token: &str,
        allowed_machines: HashSet<String>,
        allowed_users: HashSet<String>,
    ) -> Self {
        Self {
            master_token_sha384: Sha384::digest(master_token.as_bytes()).into(),
            allowed_machines,
            allowed_users,
        }
    }

    /// Constant-time master-token check against the stored hash.
    ///
    /// The presented token is hashed first, so the comparison always
    /// covers two fixed-length 48-byte digests; `subtle` provides the
    /// optimization barrier a hand-rolled XOR fold lacks, so the
    /// compiler cannot turn the compare back into an early exit.
    #[must_use]
    pub fn master_token_ok(&self, presented: &str) -> bool {
        let digest: [u8; 48] = Sha384::digest(presented.as_bytes()).into();
        bool::from(digest.as_slice().ct_eq(self.master_token_sha384.as_slice()))
    }
}

/// A client session request. The proof of possession is dual-signed by
/// the session keys over the canonical JSON of [`SessionRequestBody`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    /// Request fields covered by the proof.
    pub body: SessionRequestBody,
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

/// Session-request fields.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequestBody {
    /// Client-chosen unique request identifier; also the proof `jti`.
    pub request_id: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution is requested.
    pub sudo: bool,
    /// Requested TTL in seconds; `None` means the default.
    pub ttl_secs: Option<i64>,
    /// One-sentence purpose, shown to the approver.
    pub purpose: String,
    /// Unpadded base64url Ed25519 session public key.
    pub ed25519_public_key: String,
    /// Unpadded base64url ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: String,
}

/// Lifecycle status of a stored session request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    /// Awaiting approval.
    Pending,
    /// Denied by the approver.
    Denied,
    /// Pending lifetime elapsed.
    Expired,
    /// Approved and minted.
    Approved,
}

impl RequestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Approved => "approved",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "approved" => Some(Self::Approved),
            _ => None,
        }
    }
}

/// A stored session request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StoredRequest {
    /// Client-chosen request identifier.
    pub request_id: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was requested.
    pub sudo: bool,
    /// Effective TTL after policy.
    pub ttl_secs: i64,
    /// One-sentence purpose.
    pub purpose: String,
    /// Raw Ed25519 session public key.
    pub ed25519_public_key: Vec<u8>,
    /// Raw ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: Vec<u8>,
    /// Current status.
    pub status: RequestStatus,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Pending expiry time, Unix seconds.
    pub expires_at: i64,
    /// Resolved client IP (see [`client_ip`]), if known.
    pub requestor_ip: Option<String>,
    /// Immediate TCP peer IP, kept where it differs from the
    /// resolved client IP (a trusted proxy hop).
    pub peer_ip: Option<String>,
    /// Discord message identifier for status edits, if notified.
    pub discord_message_id: Option<String>,
}

/// Why a session request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerError {
    /// Master token missing or wrong.
    Unauthorized,
    /// Request fields or proof are malformed.
    Malformed,
    /// Machine or user is not allowed.
    Policy,
    /// TTL exceeds policy caps.
    Ttl,
    /// Create rate limit hit.
    RateLimited,
    /// Request identifier already exists.
    Duplicate,
    /// Storage failure.
    Store,
    /// Enumerated refusal code the client prints verbatim
    /// (`purpose_invalid`, `path_invalid`, `mode_invalid`,
    /// `root_refused`); the HTTP status is derived from it.
    Coded(&'static str),
    /// The database schema is newer than this binary supports:
    /// it was migrated by a newer release, and opening it here
    /// would be a silent downgrade (#562).
    DatabaseTooNew {
        /// Schema version recorded in the database.
        found: usize,
        /// Highest schema version this binary can open.
        supported: usize,
    },
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "unauthorized"),
            Self::Malformed => write!(f, "malformed"),
            Self::Policy => write!(f, "policy"),
            Self::Ttl => write!(f, "ttl"),
            Self::RateLimited => write!(f, "rate_limited"),
            Self::Duplicate => write!(f, "duplicate"),
            Self::Store => write!(f, "store"),
            Self::Coded(code) => write!(f, "{code}"),
            Self::DatabaseTooNew { found, supported } => write!(
                f,
                "database schema version {found} is newer than this binary supports \
                 (maximum {supported}); restore the pre-upgrade database backup to \
                 roll back, or run a binary at least as new as the one that migrated it"
            ),
        }
    }
}

/// Poll result: the request, plus the minted token once approved.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PollOutcome {
    /// Stored request.
    pub request: StoredRequest,
    /// Dual-signed capability token, present only after approval.
    pub token: Option<String>,
}

/// Approved-session registry record, keyed by `jti`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryRecord {
    /// Token identifier generated at approval.
    pub jti: String,
    /// Approved request identifier.
    pub request_id: String,
    /// SHA-384 of the approved request fields.
    pub request_hash: Vec<u8>,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the approved request.
    pub purpose: String,
    /// Hybrid session-key thumbprint from the token `cnf` claim.
    pub cnf_thumbprint: String,
    /// Raw Ed25519 session public key.
    pub ed25519_public_key: Vec<u8>,
    /// Raw ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: Vec<u8>,
    /// Stored status: `active` or `revoked`. Expiry is not stored;
    /// see [`RegistryRecord::effective_status`].
    pub status: String,
    /// Mint time, Unix seconds.
    pub issued_at: i64,
    /// Expiry time, Unix seconds.
    pub expires_at: i64,
    /// Approver OIDC subject (#431); `None` for rows approved
    /// before attribution was recorded.
    pub approver_subject: Option<String>,
    /// Approver `auth_time`, Unix seconds (#431).
    pub approver_auth_time: Option<i64>,
    /// Approver `amr` values, comma-joined sorted (#431).
    pub approver_amr: Option<String>,
    /// Approver `acr`, when asserted (#431).
    pub approver_acr: Option<String>,
}

impl RegistryRecord {
    /// Status as it stands at `now` (Unix seconds): `revoked` when
    /// revoked, `expired` when an unrevoked session is at or past
    /// `expires_at` (the same boundary the command proxy enforces),
    /// otherwise `active`. The stored status never flips on expiry,
    /// so display surfaces must derive it here rather than showing
    /// the stored value.
    #[must_use]
    pub fn effective_status(&self, now: i64) -> &str {
        if self.status == "revoked" {
            "revoked"
        } else if now >= self.expires_at {
            "expired"
        } else {
            "active"
        }
    }
}

/// Completion metadata for one server-side audit entry, taken
/// from the streamed final frame (#367): how the command ended
/// and how much it produced, with per-stream SHA-384 identity
/// and capped recorded output content accumulated from
/// relayed chunks (#405).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AuditCompletion {
    /// Process exit code, or `None` when killed by a signal,
    /// timeout, or cancellation.
    pub exit_code: Option<i32>,
    /// Whether the timeout killed the command.
    pub timed_out: bool,
    /// Whether cancellation killed the command.
    pub cancelled: bool,
    /// Total stdout bytes the executor read from the pipe.
    pub stdout_bytes: u64,
    /// Total stderr bytes the executor read from the pipe.
    pub stderr_bytes: u64,
    /// SHA-384 hex of all stdout bytes, when the executor
    /// reported a well-formed hash.
    pub stdout_sha384_hex: Option<String>,
    /// SHA-384 hex of all stderr bytes, when the executor
    /// reported a well-formed hash.
    pub stderr_sha384_hex: Option<String>,
    /// Recorded stdout prefix, unpadded base64url capped at
    /// 64 KiB decoded, accumulated from relayed chunks.
    pub stdout_base64url: Option<String>,
    /// Recorded stderr prefix, as stdout.
    pub stderr_base64url: Option<String>,
    /// Whether recorded stdout is shorter than the total.
    pub stdout_truncated: bool,
    /// Whether recorded stderr is shorter than the total.
    pub stderr_truncated: bool,
}

impl From<&musecutor_protocol::stream::StreamFinal> for AuditCompletion {
    fn from(stream_final: &musecutor_protocol::stream::StreamFinal) -> Self {
        Self {
            exit_code: stream_final.exit_code,
            timed_out: stream_final.timed_out,
            cancelled: stream_final.cancelled,
            stdout_bytes: stream_final.stdout_bytes,
            stderr_bytes: stream_final.stderr_bytes,
            stdout_sha384_hex: well_formed_sha384_hex(&stream_final.stdout_sha384_hex),
            stderr_sha384_hex: well_formed_sha384_hex(&stream_final.stderr_sha384_hex),
            stdout_base64url: None,
            stderr_base64url: None,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }
}

impl AuditCompletion {
    /// Attach recorded output prefixes the coordinator
    /// accumulated from relayed chunks (#405), capped at
    /// 64 KiB per stream by the relay. Content rides the
    /// chunks the coordinator already receives, never the
    /// final frame, whose 32 KiB channel cap cannot carry
    /// 64 KiB prefixes. Empty prefixes store as absent;
    /// truncated marks recorded shorter than the total.
    pub fn attach_recorded_output(&mut self, stdout: &[u8], stderr: &[u8]) {
        let encode =
            |bytes: &[u8]| (!bytes.is_empty()).then(|| Base64UrlUnpadded::encode_string(bytes));
        self.stdout_truncated = u64::try_from(stdout.len()).unwrap_or(u64::MAX) < self.stdout_bytes;
        self.stderr_truncated = u64::try_from(stderr.len()).unwrap_or(u64::MAX) < self.stderr_bytes;
        self.stdout_base64url = encode(stdout);
        self.stderr_base64url = encode(stderr);
    }
}

/// Keep an executor-reported hash only when it is exactly one
/// SHA-384 in hex (96 hex digits). The report is executor
/// input: a malformed or oversized value is dropped instead of
/// persisted and rendered in the audit UI.
fn well_formed_sha384_hex(hash: &str) -> Option<String> {
    (hash.len() == 96 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| hash.to_owned())
}

/// One server-side audit entry, as reported by an executor.
#[derive(Clone, Debug, Serialize)]
pub struct AuditRecord {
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
    /// Command as presented.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
    /// Stream-final completion metadata, when the entry came
    /// from a streamed command (#367). `None` for
    /// channel-reconnect notices, pre-migration rows, and the
    /// captured-result path pending deletion.
    pub completion: Option<AuditCompletion>,
    /// Why the executor rejected the command without running
    /// it; `None` when it ran or the row predates reporting.
    pub rejection_reason: Option<String>,
}

/// SQLite-backed session-request store.
pub struct Store {
    conn: Connection,
    last_create_attempt: Option<i64>,
    /// A token-clearing write landed but its WAL checkpoint
    /// has not completed yet (#552): the cleared token's
    /// pre-clear page images may still sit in WAL frames, so
    /// the checkpoint is retried on the next expiry or
    /// revocation touch instead of being forgotten.
    checkpoint_pending: bool,
    /// Requests newly expired by lazy expiry whose Discord
    /// status edit has not been sent yet (#288). Drained by the
    /// HTTP layer after each request; expiry itself stays lazy,
    /// so a request nobody touches sends no edit, exactly as it
    /// flips no status.
    expired_unnotified: Vec<StoredRequest>,
}

/// Lock a coordinator mutex, recovering from poisoning
/// (#552): a panic while holding the store or registry lock
/// must not wedge every later request until restart. The
/// guarded state is plain data whose invariants each
/// operation re-checks, so the recovered guard is safe to
/// use; the panic itself still propagates to its task.
pub(crate) fn lock_unpoisoned<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Versioned schema migrations, applied in order. The database
/// `user_version` pragma records the applied version; each migration
/// runs in its own transaction. Never edit a shipped migration;
/// append a new one.
const MIGRATIONS: &[&str] = &[
    // v1: session requests, approved-session registry, seen nonces.
    "CREATE TABLE IF NOT EXISTS session_requests (
        request_id TEXT PRIMARY KEY,
        machine TEXT NOT NULL,
        user TEXT NOT NULL,
        sudo INTEGER NOT NULL,
        ttl_secs INTEGER NOT NULL,
        purpose TEXT NOT NULL,
        ed25519_public_key BLOB NOT NULL,
        ml_dsa_65_public_key BLOB NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        denied_at INTEGER,
        requestor_ip TEXT
    );
    CREATE TABLE IF NOT EXISTS approved_sessions (
        jti TEXT PRIMARY KEY,
        request_id TEXT NOT NULL UNIQUE,
        request_hash BLOB NOT NULL,
        machine TEXT NOT NULL,
        user TEXT NOT NULL,
        sudo INTEGER NOT NULL,
        cnf_thumbprint TEXT NOT NULL,
        ed25519_public_key BLOB NOT NULL,
        ml_dsa_65_public_key BLOB NOT NULL,
        token TEXT NOT NULL,
        status TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS seen_nonces (
        jti TEXT NOT NULL,
        nonce BLOB NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (jti, nonce)
    );",
    // v2: Discord message identifier for status edits.
    "ALTER TABLE session_requests ADD COLUMN discord_message_id TEXT;",
    // v3: server-side audit entries reported by executors.
    "CREATE TABLE IF NOT EXISTS audit_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        jti TEXT NOT NULL,
        machine TEXT NOT NULL,
        user TEXT NOT NULL,
        sudo INTEGER NOT NULL,
        purpose TEXT NOT NULL,
        command TEXT NOT NULL,
        at INTEGER NOT NULL
    );",
    // v4: application-key dedup for resent results (#181). The
    // command_id is the dedup key; entries without one (channel
    // reconnect notices) are never deduplicated.
    "ALTER TABLE audit_entries ADD COLUMN command_id TEXT;
     CREATE UNIQUE INDEX IF NOT EXISTS audit_entries_command_id
         ON audit_entries (command_id)
         WHERE command_id IS NOT NULL AND command_id <> '';",
    // v5: immediate peer IP beside the resolved requestor IP
    // (#224 trusted forwarded-IP resolution).
    "ALTER TABLE session_requests ADD COLUMN peer_ip TEXT;",
    // v6: stream-final completion metadata on coordinator
    // audit entries (#367): exit state, per-stream byte counts,
    // and per-stream SHA-384 hex, never output content. Every
    // column is nullable; entries without a stream final keep
    // null completion metadata.
    "ALTER TABLE audit_entries ADD COLUMN exit_code INTEGER;
     ALTER TABLE audit_entries ADD COLUMN timed_out INTEGER;
     ALTER TABLE audit_entries ADD COLUMN cancelled INTEGER;
     ALTER TABLE audit_entries ADD COLUMN stdout_bytes INTEGER;
     ALTER TABLE audit_entries ADD COLUMN stderr_bytes INTEGER;
     ALTER TABLE audit_entries ADD COLUMN stdout_sha384_hex TEXT;
     ALTER TABLE audit_entries ADD COLUMN stderr_sha384_hex TEXT;",
    // v7: index for nonce pruning by age (#397); both nonce
    // recording paths delete rows past the freshness window.
    "CREATE INDEX IF NOT EXISTS seen_nonces_seen_at
         ON seen_nonces (seen_at);",
    // v8: executor rejection reason on coordinator audit
    // entries (#455): a rejected command is recorded as
    // rejected with its reason, never as if it ran.
    "ALTER TABLE audit_entries ADD COLUMN rejection_reason TEXT;",
    // v9: approver attribution on the registry record (#431):
    // subject and the authentication claims relied on, stored
    // atomically with approval; pre-existing rows keep nulls.
    "ALTER TABLE approved_sessions ADD COLUMN approver_subject TEXT;
     ALTER TABLE approved_sessions ADD COLUMN approver_auth_time INTEGER;
     ALTER TABLE approved_sessions ADD COLUMN approver_amr TEXT;
     ALTER TABLE approved_sessions ADD COLUMN approver_acr TEXT;",
    // v10: recorded command output content on coordinator
    // audit entries (#405): capped base64url prefixes plus
    // truncated flags, nullable like the v6 metadata.
    "ALTER TABLE audit_entries ADD COLUMN stdout_base64url TEXT;
     ALTER TABLE audit_entries ADD COLUMN stderr_base64url TEXT;
     ALTER TABLE audit_entries ADD COLUMN stdout_truncated INTEGER;
     ALTER TABLE audit_entries ADD COLUMN stderr_truncated INTEGER;",
];

fn migrate(conn: &mut Connection) -> Result<(), ServerError> {
    let current: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| ServerError::Store)?;
    let current = usize::try_from(current).map_err(|_| ServerError::Store)?;
    if current > MIGRATIONS.len() {
        return Err(ServerError::DatabaseTooNew {
            found: current,
            supported: MIGRATIONS.len(),
        });
    }
    for (index, migration) in MIGRATIONS.iter().enumerate().skip(current) {
        let tx = conn.transaction().map_err(|_| ServerError::Store)?;
        tx.execute_batch(migration)
            .map_err(|_| ServerError::Store)?;
        tx.pragma_update(
            None,
            "user_version",
            i64::try_from(index + 1).unwrap_or(i64::MAX),
        )
        .map_err(|_| ServerError::Store)?;
        tx.commit().map_err(|_| ServerError::Store)?;
    }
    Ok(())
}

/// The database holds session requests, the approved-session
/// registry, seen nonces, and coordinator audit entries, so the
/// file is owner-only regardless of umask or the mode an existing
/// file was created with: created mode `0600`, an existing loose
/// regular file tightened to `0600` before SQLite opens it, and a
/// symlink or non-regular file at the path refused instead of
/// opened through. `O_NOFOLLOW` refuses the symlink at open time;
/// `O_NONBLOCK` keeps a FIFO at the path from blocking the open
/// before the regular-file check refuses it. SQLite creates its
/// journal sidecar with the database file's permissions, so the
/// sidecar inherits owner-only. The in-memory path SQLite treats
/// specially is left alone.
fn ensure_owner_only_db_file(path: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if path.as_os_str() == ":memory:" {
        return Ok(());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ServerError::Store)?;
    if !file.metadata().map_err(|_| ServerError::Store)?.is_file() {
        return Err(ServerError::Store);
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| ServerError::Store)
}

impl Store {
    /// Open or create the store at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::DatabaseTooNew`] if the database schema
    /// is newer than this binary supports, and [`ServerError::Store`]
    /// if the database cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, ServerError> {
        ensure_owner_only_db_file(path)?;
        let conn = Connection::open(path).map_err(|_| ServerError::Store)?;
        Self::init(conn)
    }

    /// In-memory store for tests.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] if initialization fails.
    pub fn in_memory() -> Result<Self, ServerError> {
        let conn = Connection::open_in_memory().map_err(|_| ServerError::Store)?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self, ServerError> {
        // A database read must not recover deleted or overwritten
        // content from free pages (#419): secure_delete zeroes it
        // instead of leaving pruned nonces and cleared session
        // tokens readable in the raw file. The pragma is
        // per-connection, so it is set on every open, before any
        // migration or write runs under it.
        conn.pragma_update(None, "secure_delete", true)
            .map_err(|_| ServerError::Store)?;
        // WAL with `synchronous = FULL` (#483): nonce recording
        // was two autocommit rollback-journal transactions per
        // command (prune, then insert), each fsync-bound, and
        // measured as most of coordinator-side command latency.
        // WAL turns the single prune+insert transaction into one
        // sequential WAL append plus one commit fsync, and FULL
        // keeps every commit durable across process and OS
        // crash, so a recorded nonce survives a coordinator
        // restart inside the proof freshness window exactly as
        // before. `synchronous = NORMAL` would drop the commit
        // fsync and is rejected for that reason. The resulting
        // mode is checked, not assumed: a file database that
        // does not enter WAL fails startup instead of silently
        // keeping the slow path. The in-memory test store
        // reports `memory` and is the only accepted non-WAL
        // mode.
        let journal_mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(|_| ServerError::Store)?;
        if journal_mode != "wal" && journal_mode != "memory" {
            return Err(ServerError::Store);
        }
        conn.pragma_update(None, "synchronous", 2)
            .map_err(|_| ServerError::Store)?;
        migrate(&mut conn)?;
        Ok(Self {
            conn,
            last_create_attempt: None,
            checkpoint_pending: false,
            expired_unnotified: Vec::new(),
        })
    }

    /// Verify the store answers and still carries its schema:
    /// the `/healthz` readiness check (#554). A plain `SELECT 1`
    /// would pass against a database whose tables were dropped
    /// or never migrated, so the expected tables are counted in
    /// `sqlite_master` instead.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] if the query fails or any
    /// expected table is missing.
    pub fn health_check(&self) -> Result<(), ServerError> {
        let tables: i64 = self
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' \
                 AND name IN ('session_requests', 'approved_sessions', \
                 'seen_nonces', 'audit_entries')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| ServerError::Store)?;
        if tables == 4 {
            Ok(())
        } else {
            Err(ServerError::Store)
        }
    }

    /// Delete nonce rows older than the proof freshness window,
    /// inside the caller's transaction so prune and insert
    /// commit (and fsync) once (#483). A proof carrying such a
    /// nonce is stale and refused before the nonce check, so
    /// the row no longer guards anything.
    fn prune_nonces(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<(), ServerError> {
        tx.execute(
            "DELETE FROM seen_nonces WHERE seen_at < ?1",
            params![now - POP_MAX_AGE_SECS - musecutor_protocol::pop::MAX_CLOCK_SKEW_SECS],
        )
        .map_err(|_| ServerError::Store)?;
        Ok(())
    }

    pub(crate) fn check_and_record_nonce(&mut self, jti: &str, nonce: &[u8]) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.check_and_record_nonce_at(jti, nonce, now)
    }

    fn check_and_record_nonce_at(&mut self, jti: &str, nonce: &[u8], now: i64) -> bool {
        // Prune and insert in one transaction (#483): without
        // the prune every executed command left a permanent row
        // and the table grew without bound (#397), and as two
        // autocommit transactions the pair paid two fsyncs per
        // command. Any failure fails closed: the transaction
        // rolls back, the nonce is not recorded, and the proof
        // is refused rather than executed unrecorded.
        let Ok(tx) = self.conn.transaction() else {
            return false;
        };
        if Self::prune_nonces(&tx, now).is_err() {
            return false;
        }
        let inserted = tx.execute(
            "INSERT INTO seen_nonces (jti, nonce, seen_at) VALUES (?1, ?2, ?3)",
            params![jti, nonce, now],
        );
        matches!(inserted, Ok(1)) && tx.commit().is_ok()
    }

    fn record_nonce(&mut self, proof: &ProofOfPossession, now: i64) -> Result<(), ServerError> {
        let nonce = Base64UrlUnpadded::decode_vec(&proof.payload.nonce)
            .map_err(|_| ServerError::Malformed)?;
        // One transaction, like the proxy path (#483): prune
        // and insert commit and fsync once, and a failure
        // rolls both back.
        let tx = self.conn.transaction().map_err(|_| ServerError::Store)?;
        Self::prune_nonces(&tx, now)?;
        let inserted = tx.execute(
            "INSERT INTO seen_nonces (jti, nonce, seen_at) VALUES (?1, ?2, ?3)",
            params![proof.payload.jti, nonce, now],
        );
        match inserted {
            Ok(_) => tx.commit().map_err(|_| ServerError::Store),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ServerError::Malformed)
            }
            Err(_) => Err(ServerError::Store),
        }
    }

    fn expire_pending(&mut self, now: i64) -> Result<(), ServerError> {
        // Collect the newly expiring rows first so the HTTP layer
        // can edit their Discord messages to the expired status
        // (#288), mirroring the approval and denial edits.
        let expiring: Vec<StoredRequest> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT request_id, machine, user, sudo, ttl_secs, purpose,
                            ed25519_public_key, ml_dsa_65_public_key, status,
                            created_at, expires_at, requestor_ip, peer_ip, discord_message_id
                     FROM session_requests
                     WHERE status = 'pending' AND expires_at <= ?1
                       AND discord_message_id IS NOT NULL",
                )
                .map_err(|_| ServerError::Store)?;
            let rows = stmt
                .query_map(params![now], |row| {
                    let status: String = row.get(8)?;
                    Ok(StoredRequest {
                        request_id: row.get(0)?,
                        machine: row.get(1)?,
                        user: row.get(2)?,
                        sudo: row.get(3)?,
                        ttl_secs: row.get(4)?,
                        purpose: row.get(5)?,
                        ed25519_public_key: row.get(6)?,
                        ml_dsa_65_public_key: row.get(7)?,
                        status: RequestStatus::parse(&status).unwrap_or(RequestStatus::Expired),
                        created_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        requestor_ip: row.get(11)?,
                        peer_ip: row.get(12)?,
                        discord_message_id: row.get(13)?,
                    })
                })
                .map_err(|_| ServerError::Store)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|_| ServerError::Store)?
        };
        self.conn
            .execute(
                "UPDATE session_requests SET status = 'expired'
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![now],
            )
            .map_err(|_| ServerError::Store)?;
        // The stored minted token exists only so poll can return
        // it during the session's life; past expiry it is dead
        // weight a database read would still disclose (#419).
        // Clear it on the same lazy-expiry touch that flips
        // pending requests, so no background sweeper is needed:
        // every create, list, get, poll, and approval passes
        // through here first.
        let cleared = self
            .conn
            .execute(
                "UPDATE approved_sessions SET token = ''
                 WHERE token <> '' AND expires_at <= ?1",
                params![now],
            )
            .map_err(|_| ServerError::Store)?;
        // Bound terminal-row retention on the same lazy touch
        // (#468): expired and denied requests older than the
        // retention window are deleted, so approval spam cannot
        // grow the table without bound. secure_delete zeroes
        // the freed pages.
        self.conn
            .execute(
                "DELETE FROM session_requests
                 WHERE status IN ('expired', 'denied')
                   AND created_at <= ?1",
                params![now - TERMINAL_REQUEST_RETENTION_SECS],
            )
            .map_err(|_| ServerError::Store)?;
        // Approved rows are bounded too (#556): registry rows
        // are deleted once the session has been expired for
        // the retention window — never before expiry, so a
        // revoked session's record outlives its token — and
        // the approved request row follows once no registry
        // row references it. Audit rows are deliberately not
        // pruned; their retention is document-and-monitor.
        self.conn
            .execute(
                "DELETE FROM approved_sessions
                 WHERE expires_at <= ?1",
                params![now - APPROVED_SESSION_RETENTION_SECS],
            )
            .map_err(|_| ServerError::Store)?;
        self.conn
            .execute(
                "DELETE FROM session_requests
                 WHERE status = 'approved'
                   AND created_at <= ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM approved_sessions
                       WHERE approved_sessions.request_id
                           = session_requests.request_id
                   )",
                params![now - APPROVED_SESSION_RETENTION_SECS],
            )
            .map_err(|_| ServerError::Store)?;
        if cleared > 0 {
            self.checkpoint_pending = true;
        }
        if self.checkpoint_pending {
            // Retry until the WAL actually truncates (#552):
            // a busy checkpoint leaves the cleared token's
            // pre-clear page images in WAL frames. Failure is
            // reported and remembered, not propagated: expiry
            // itself already landed, and failing the touching
            // request would not clear anything sooner.
            match self.checkpoint_truncate() {
                Ok(()) => self.checkpoint_pending = false,
                Err(err) => {
                    eprintln!("wal checkpoint after token clear failed: {err:?}; will retry");
                }
            }
        }
        self.expired_unnotified.extend(expiring);
        Ok(())
    }

    /// Drain requests newly expired since the last drain, for
    /// Discord status edits (#288). Each expired request is
    /// returned exactly once; requests without a Discord message
    /// identifier are never queued.
    pub fn take_expired_unnotified(&mut self) -> Vec<StoredRequest> {
        std::mem::take(&mut self.expired_unnotified)
    }

    /// Validate and store a new pending session request.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] describing the first failed check:
    /// master token, rate limit, policy, TTL, purpose, proof of
    /// possession, pending/cooldown state, or duplicate identifier.
    pub fn create_request(
        &mut self,
        config: &Config,
        master_token: &str,
        request: &SessionRequest,
        requestor_ip: Option<&str>,
        peer_ip: Option<&str>,
        now: i64,
    ) -> Result<StoredRequest, ServerError> {
        let prepared = self.prepare_create(config, master_token, request, now)?;
        verify_prepared_create(&prepared, request, now)?;
        self.finish_create(&prepared, request, requestor_ip, peer_ip, now)
    }

    /// First half of [`Store::create_request`], for callers
    /// holding the store mutex (#552): master token, rate
    /// limit, lazy expiry, and every field/policy check, so
    /// the dual-signature proof verification can run after
    /// the lock is released instead of stalling every other
    /// request behind unauthenticated-input cryptography.
    /// The rate-limit attempt is recorded here, before proof
    /// verification, exactly as the unsplit path did.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for the first failed check.
    pub(crate) fn prepare_create(
        &mut self,
        config: &Config,
        master_token: &str,
        request: &SessionRequest,
        now: i64,
    ) -> Result<PreparedCreate, ServerError> {
        if !config.master_token_ok(master_token) {
            return Err(ServerError::Unauthorized);
        }
        if let Some(last) = self.last_create_attempt
            && now - last < CREATE_RATE_LIMIT_SECS
        {
            return Err(ServerError::RateLimited);
        }
        self.last_create_attempt = Some(now);
        self.expire_pending(now)?;

        let body = &request.body;
        if !valid_request_id(&body.request_id)
            || !valid_machine_name(&body.machine)
            || !valid_user_name(&body.user)
        {
            return Err(ServerError::Malformed);
        }
        if !config.allowed_machines.contains(&body.machine)
            || !config.allowed_users.contains(&body.user)
        {
            return Err(ServerError::Policy);
        }
        let ttl = body.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
        let cap = if body.sudo {
            SUDO_MAX_TTL_SECS
        } else {
            MAX_TTL_SECS
        };
        if ttl <= 0 || ttl > cap {
            return Err(ServerError::Ttl);
        }
        validate_purpose(&body.purpose).map_err(|_| ServerError::Malformed)?;

        Ok(PreparedCreate {
            ed_bytes: decode_key(&body.ed25519_public_key)?,
            ml_bytes: decode_key(&body.ml_dsa_65_public_key)?,
            ttl_secs: ttl,
        })
    }

    /// Second half of [`Store::create_request`]: record the
    /// proof nonce and insert the pending row. Runs under
    /// the store mutex after lock-free proof verification
    /// (#552); the nonce records before the insert, so a
    /// duplicate request identifier still burns the nonce,
    /// as the unsplit path did.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on nonce replay, duplicate
    /// identifier, or storage failure.
    pub(crate) fn finish_create(
        &mut self,
        prepared: &PreparedCreate,
        request: &SessionRequest,
        requestor_ip: Option<&str>,
        peer_ip: Option<&str>,
        now: i64,
    ) -> Result<StoredRequest, ServerError> {
        self.record_nonce(&request.proof, now)?;

        let body = &request.body;
        let stored = StoredRequest {
            request_id: body.request_id.clone(),
            machine: body.machine.clone(),
            user: body.user.clone(),
            sudo: body.sudo,
            ttl_secs: prepared.ttl_secs,
            purpose: body.purpose.clone(),
            ed25519_public_key: prepared.ed_bytes.to_vec(),
            ml_dsa_65_public_key: prepared.ml_bytes.to_vec(),
            status: RequestStatus::Pending,
            created_at: now,
            expires_at: now + PENDING_EXPIRY_SECS,
            requestor_ip: requestor_ip.map(str::to_owned),
            peer_ip: peer_ip.map(str::to_owned),
            discord_message_id: None,
        };
        let inserted = self.conn.execute(
            "INSERT INTO session_requests
             (request_id, machine, user, sudo, ttl_secs, purpose,
              ed25519_public_key, ml_dsa_65_public_key, status,
              created_at, expires_at, requestor_ip, peer_ip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                stored.request_id,
                stored.machine,
                stored.user,
                stored.sudo,
                stored.ttl_secs,
                stored.purpose,
                stored.ed25519_public_key,
                stored.ml_dsa_65_public_key,
                stored.status.as_str(),
                stored.created_at,
                stored.expires_at,
                stored.requestor_ip,
                stored.peer_ip,
            ],
        );
        match inserted {
            Ok(_) => Ok(stored),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ServerError::Duplicate)
            }
            Err(_) => Err(ServerError::Store),
        }
    }

    /// List pending requests, newest first, applying expiry first.
    /// At most [`MAX_PENDING_LISTED`] rows are returned (#556).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn list_pending(&mut self, now: i64) -> Result<Vec<StoredRequest>, ServerError> {
        self.expire_pending(now)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT request_id, machine, user, sudo, ttl_secs, purpose,
                        ed25519_public_key, ml_dsa_65_public_key, status,
                        created_at, expires_at, requestor_ip, peer_ip, discord_message_id
                 FROM session_requests WHERE status = 'pending'
                 ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(|_| ServerError::Store)?;
        let rows = stmt
            .query_map(params![MAX_PENDING_LISTED], |row| {
                let status: String = row.get(8)?;
                Ok(StoredRequest {
                    request_id: row.get(0)?,
                    machine: row.get(1)?,
                    user: row.get(2)?,
                    sudo: row.get(3)?,
                    ttl_secs: row.get(4)?,
                    purpose: row.get(5)?,
                    ed25519_public_key: row.get(6)?,
                    ml_dsa_65_public_key: row.get(7)?,
                    status: RequestStatus::parse(&status).unwrap_or(RequestStatus::Expired),
                    created_at: row.get(9)?,
                    expires_at: row.get(10)?,
                    requestor_ip: row.get(11)?,
                    peer_ip: row.get(12)?,
                    discord_message_id: row.get(13)?,
                })
            })
            .map_err(|_| ServerError::Store)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| ServerError::Store)
    }

    /// Fetch a request by identifier, applying pending expiry first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn get_request(
        &mut self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<StoredRequest>, ServerError> {
        self.expire_pending(now)?;
        self.conn
            .query_row(
                "SELECT request_id, machine, user, sudo, ttl_secs, purpose,
                        ed25519_public_key, ml_dsa_65_public_key, status,
                        created_at, expires_at, requestor_ip, peer_ip, discord_message_id
                 FROM session_requests WHERE request_id = ?1",
                params![request_id],
                |row| {
                    let status: String = row.get(8)?;
                    Ok(StoredRequest {
                        request_id: row.get(0)?,
                        machine: row.get(1)?,
                        user: row.get(2)?,
                        sudo: row.get(3)?,
                        ttl_secs: row.get(4)?,
                        purpose: row.get(5)?,
                        ed25519_public_key: row.get(6)?,
                        ml_dsa_65_public_key: row.get(7)?,
                        status: RequestStatus::parse(&status).unwrap_or(RequestStatus::Expired),
                        created_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        requestor_ip: row.get(11)?,
                        peer_ip: row.get(12)?,
                        discord_message_id: row.get(13)?,
                    })
                },
            )
            .optional()
            .map_err(|_| ServerError::Store)
    }

    /// Poll a request: master token plus dual-signed proof against the
    /// stored session keys.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for a wrong master token, unknown
    /// request, bad proof, or storage failure.
    pub fn poll_request(
        &mut self,
        config: &Config,
        master_token: &str,
        request_id: &str,
        proof: &ProofOfPossession,
        now: i64,
    ) -> Result<PollOutcome, ServerError> {
        let prepared = self.prepare_poll(config, master_token, request_id, proof, now)?;
        verify_prepared_poll(&prepared, request_id, proof, now)?;
        self.finish_poll(request_id, proof, now)
    }

    /// First half of [`Store::poll_request`], for callers
    /// holding the store mutex (#552): master token, request
    /// lookup, proof field binding, and session-key
    /// construction, so the dual-signature verification can
    /// run after the lock is released.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for a wrong master token,
    /// unknown request, or mismatched proof fields.
    pub(crate) fn prepare_poll(
        &mut self,
        config: &Config,
        master_token: &str,
        request_id: &str,
        proof: &ProofOfPossession,
        now: i64,
    ) -> Result<PreparedPoll, ServerError> {
        if !config.master_token_ok(master_token) {
            return Err(ServerError::Unauthorized);
        }
        let stored = self
            .get_request(request_id, now)?
            .ok_or(ServerError::Malformed)?;
        let ed_bytes: [u8; 32] = stored
            .ed25519_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let ml_bytes: [u8; 1952] = stored
            .ml_dsa_65_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        // Poll is not an elevating operation and its purpose is
        // the stored request purpose, exactly as at create.
        if proof.payload.elevate || proof.payload.purpose != stored.purpose {
            return Err(ServerError::Malformed);
        }
        let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
        let key = SessionVerifyingKey {
            ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ServerError::Malformed)?,
            ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
        };
        Ok(PreparedPoll { key })
    }

    /// Second half of [`Store::poll_request`]: record the
    /// proof nonce and read the current outcome. The request
    /// row is re-read here (#552), so an approval or
    /// revocation that landed during lock-free proof
    /// verification is reflected instead of the stale
    /// snapshot from preparation.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on nonce replay or storage
    /// failure.
    pub(crate) fn finish_poll(
        &mut self,
        request_id: &str,
        proof: &ProofOfPossession,
        now: i64,
    ) -> Result<PollOutcome, ServerError> {
        self.record_nonce(proof, now)?;
        let stored = self
            .get_request(request_id, now)?
            .ok_or(ServerError::Malformed)?;
        let token = if stored.status == RequestStatus::Approved {
            // Only a live session's token is returned: revoked
            // sessions have it cleared at revocation and expired
            // ones at lazy expiry (#419), and the expiry bound
            // here keeps poll from handing back a dead token even
            // if a row somehow still carries one.
            self.conn
                .query_row(
                    "SELECT token FROM approved_sessions
                     WHERE request_id = ?1 AND status = 'active'
                       AND expires_at > ?2 AND token <> ''",
                    params![request_id, now],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ServerError::Store)?
        } else {
            None
        };
        Ok(PollOutcome {
            request: stored,
            token,
        })
    }

    /// The current pending request, if any, applying expiry first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn pending_request(&mut self, now: i64) -> Result<Option<StoredRequest>, ServerError> {
        self.expire_pending(now)?;
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT request_id FROM session_requests
                 WHERE status = 'pending' ORDER BY created_at LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ServerError::Store)?;
        match id {
            Some(id) => self.get_request(&id, now),
            None => Ok(None),
        }
    }

    /// Approve a pending request and mint its capability token:
    /// `jti` generation, registry insertion, request status flip, and
    /// signing happen together, so there is no approved record without
    /// a token and no token without a record.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if the request is not pending, the
    /// intent widens the request, signing fails, or storage fails.
    pub fn approve_and_mint(
        &mut self,
        config: &Config,
        intent: &crate::ui::ApprovalIntent,
        issuer: &IssuerSigningKey,
        iss: &str,
        now: i64,
        notifier: Option<&dyn crate::notify::Notifier>,
    ) -> Result<(String, String), ServerError> {
        let prepared = self.prepare_approve(config, intent, iss, now)?;
        let token = prepared.sign(issuer)?;
        let (jti, token) = self.finish_approve(intent, &prepared, token, now)?;
        if let Some(notifier) = notifier {
            if let Ok(Some(record)) = self.registry_record(&jti) {
                let _ = notifier.send(&crate::notify::mint_message(&record));
            }
            if let Some(message_id) = &prepared.request.discord_message_id {
                let _ = notifier.edit(
                    message_id,
                    &crate::notify::status_message(&prepared.request, "approved"),
                );
            }
        }
        Ok((jti, token))
    }

    /// First half of [`Store::approve_and_mint`], for
    /// callers holding the store mutex (#552): request
    /// lookup, policy revalidation, `jti` generation, and
    /// claims construction, so the dual-signature signing
    /// can run after the lock is released.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if the request is unknown or
    /// the intent widens it.
    pub(crate) fn prepare_approve(
        &mut self,
        config: &Config,
        intent: &crate::ui::ApprovalIntent,
        iss: &str,
        now: i64,
    ) -> Result<PreparedApprove, ServerError> {
        let request = self
            .get_request(&intent.request_id, now)?
            .ok_or(ServerError::Malformed)?;
        if !approval_within_policy(config, &request, intent, now) {
            return Err(ServerError::Policy);
        }
        let mut jti_bytes = [0_u8; 16];
        getrandom::fill(&mut jti_bytes).map_err(|_| ServerError::Store)?;
        let jti = Base64UrlUnpadded::encode_string(&jti_bytes);
        let ed: [u8; 32] = request
            .ed25519_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let ml: [u8; 1952] = request
            .ml_dsa_65_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let hybrid = HybridPublicKey {
            ed25519: ed,
            ml_dsa_65: Box::new(ml),
        };
        let cnf = Cnf::from(hybrid.thumbprint());
        let claims = Claims {
            iss: iss.to_owned(),
            aud: request.machine.clone(),
            scope: Scope {
                machine: request.machine.clone(),
                user: request.user.clone(),
                sudo: intent.sudo,
            },
            iat: now,
            exp: now + intent.ttl_secs,
            jti: jti.clone(),
            cnf: cnf.clone(),
        };
        Ok(PreparedApprove {
            request,
            claims,
            cnf,
            jti,
        })
    }

    /// Second half of [`Store::approve_and_mint`]: registry
    /// insertion and the pending-to-approved flip in one
    /// transaction. The flip still requires the request to
    /// be pending (#552), so a denial or expiry that landed
    /// during lock-free signing rolls the insertion back and
    /// no token is handed out; notifications are the
    /// caller's job, outside the lock.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if the request is no longer
    /// pending or storage fails.
    pub(crate) fn finish_approve(
        &mut self,
        intent: &crate::ui::ApprovalIntent,
        prepared: &PreparedApprove,
        token: String,
        now: i64,
    ) -> Result<(String, String), ServerError> {
        let request = &prepared.request;
        let request_hash =
            Sha384::digest(serde_json::to_vec(request).map_err(|_| ServerError::Store)?).to_vec();
        let tx = self.conn.transaction().map_err(|_| ServerError::Store)?;
        tx.execute(
            "INSERT INTO approved_sessions
             (jti, request_id, request_hash, machine, user, sudo,
              cnf_thumbprint, ed25519_public_key, ml_dsa_65_public_key,
              token, status, issued_at, expires_at, approver_subject,
              approver_auth_time, approver_amr, approver_acr)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active',
                     ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                prepared.jti,
                request.request_id,
                request_hash,
                request.machine,
                request.user,
                intent.sudo,
                prepared.cnf.hybrid_thumbprint,
                request.ed25519_public_key,
                request.ml_dsa_65_public_key,
                token,
                now,
                now + intent.ttl_secs,
                &intent.approver_subject,
                intent.approver_auth_time,
                intent.approver_amr.join(","),
                &intent.approver_acr,
            ],
        )
        .map_err(|_| ServerError::Store)?;
        let changed = tx
            .execute(
                "UPDATE session_requests SET status = 'approved'
                 WHERE request_id = ?1 AND status = 'pending'",
                params![request.request_id],
            )
            .map_err(|_| ServerError::Store)?;
        if changed != 1 {
            return Err(ServerError::Policy);
        }
        tx.commit().map_err(|_| ServerError::Store)?;
        Ok((prepared.jti.clone(), token))
    }

    /// Fetch a registry record by `jti`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn registry_record(&self, jti: &str) -> Result<Option<RegistryRecord>, ServerError> {
        self.conn
            .query_row(
                "SELECT a.jti, a.request_id, a.request_hash, a.machine,
                        a.user, a.sudo, COALESCE(r.purpose, ''),
                        a.cnf_thumbprint, a.ed25519_public_key,
                        a.ml_dsa_65_public_key, a.status, a.issued_at,
                        a.expires_at, a.approver_subject,
                        a.approver_auth_time, a.approver_amr,
                        a.approver_acr
                 FROM approved_sessions a
                 LEFT JOIN session_requests r
                   ON r.request_id = a.request_id
                 WHERE a.jti = ?1",
                params![jti],
                |row| {
                    Ok(RegistryRecord {
                        jti: row.get(0)?,
                        request_id: row.get(1)?,
                        request_hash: row.get(2)?,
                        machine: row.get(3)?,
                        user: row.get(4)?,
                        sudo: row.get(5)?,
                        purpose: row.get(6)?,
                        cnf_thumbprint: row.get(7)?,
                        ed25519_public_key: row.get(8)?,
                        ml_dsa_65_public_key: row.get(9)?,
                        status: row.get(10)?,
                        issued_at: row.get(11)?,
                        expires_at: row.get(12)?,
                        approver_subject: row.get(13)?,
                        approver_auth_time: row.get(14)?,
                        approver_amr: row.get(15)?,
                        approver_acr: row.get(16)?,
                    })
                },
            )
            .optional()
            .map_err(|_| ServerError::Store)
    }

    /// List approved sessions, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn list_sessions(&self, limit: i64) -> Result<Vec<RegistryRecord>, ServerError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT a.jti, a.request_id, a.request_hash, a.machine,
                        a.user, a.sudo, COALESCE(r.purpose, ''),
                        a.cnf_thumbprint, a.ed25519_public_key,
                        a.ml_dsa_65_public_key, a.status, a.issued_at,
                        a.expires_at, a.approver_subject,
                        a.approver_auth_time, a.approver_amr,
                        a.approver_acr
                 FROM approved_sessions a
                 LEFT JOIN session_requests r
                   ON r.request_id = a.request_id
                 ORDER BY a.issued_at DESC LIMIT ?1",
            )
            .map_err(|_| ServerError::Store)?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(RegistryRecord {
                    jti: row.get(0)?,
                    request_id: row.get(1)?,
                    request_hash: row.get(2)?,
                    machine: row.get(3)?,
                    user: row.get(4)?,
                    sudo: row.get::<_, i64>(5)? != 0,
                    purpose: row.get(6)?,
                    cnf_thumbprint: row.get(7)?,
                    ed25519_public_key: row.get(8)?,
                    ml_dsa_65_public_key: row.get(9)?,
                    status: row.get(10)?,
                    issued_at: row.get(11)?,
                    expires_at: row.get(12)?,
                    approver_subject: row.get(13)?,
                    approver_auth_time: row.get(14)?,
                    approver_amr: row.get(15)?,
                    approver_acr: row.get(16)?,
                })
            })
            .map_err(|_| ServerError::Store)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| ServerError::Store)
    }

    /// Checkpoint and truncate the WAL after a token-clearing
    /// write (#483). `secure_delete` zeroes the cleared token
    /// in the new page images, but under WAL the pre-clear
    /// page images still sit in earlier WAL frames until a
    /// checkpoint folds them into the database file and the
    /// WAL is truncated; without this, a raw read of the
    /// database plus its `-wal` sidecar would recover a
    /// revoked or expired session's token, undoing #419.
    /// Runs only when a clear actually changed a row, never
    /// on the per-command path.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    fn checkpoint_truncate(&self) -> Result<(), ServerError> {
        // The pragma reports `(busy, log_frames,
        // checkpointed_frames)`; `execute_batch` discarded it,
        // so a checkpoint blocked by a concurrent reader
        // looked like success while the WAL kept the cleared
        // token's page images (#552). Busy is a failure the
        // caller records and retries.
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .map_err(|_| ServerError::Store)?;
        if busy != 0 {
            return Err(ServerError::Store);
        }
        Ok(())
    }

    /// Revoke an approved session by `jti`, effective immediately.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn revoke(&mut self, jti: &str) -> Result<bool, ServerError> {
        // Clearing the stored token in the same update (#419):
        // poll already refuses a revoked session's token, so
        // keeping the minted JWT in the row afterwards only
        // leaves it for a database read to disclose.
        let changed = self
            .conn
            .execute(
                "UPDATE approved_sessions
                 SET status = 'revoked', token = ''
                 WHERE jti = ?1 AND status = 'active'",
                params![jti],
            )
            .map_err(|_| ServerError::Store)?;
        if changed > 0 {
            self.checkpoint_pending = true;
        }
        if self.checkpoint_pending {
            // The status flip already landed, so revocation
            // has taken effect whatever the checkpoint does
            // (#552): reporting failure here made the HTTP
            // layer skip cancelling in-flight work under a
            // session that was in fact revoked. A busy or
            // failed checkpoint is logged and retried on the
            // next expiry or revocation touch.
            match self.checkpoint_truncate() {
                Ok(()) => self.checkpoint_pending = false,
                Err(err) => {
                    eprintln!("wal checkpoint after revocation failed: {err:?}; will retry");
                }
            }
        }
        Ok(changed > 0)
    }

    /// Store one audit entry reported by an executor.
    ///
    /// `command_id` is the application dedup key (#181): a
    /// resent result for an already-recorded command is ignored
    /// and returns `false`. An empty `command_id` never dedups.
    /// `completion` carries the stream-final metadata (#367)
    /// when the entry ends a streamed command; entries without
    /// a stream final pass `None` and store null metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on database failure.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &mut self,
        command_id: &str,
        jti: &str,
        machine: &str,
        user: &str,
        sudo: bool,
        purpose: &str,
        command: &str,
        at: i64,
        completion: Option<&AuditCompletion>,
        rejection_reason: Option<&str>,
    ) -> Result<bool, ServerError> {
        // Byte counts clamp to the SQLite integer range rather
        // than wrapping; a count that large is already a lie,
        // and the clamped value stays visibly enormous.
        let bytes = |count: u64| i64::try_from(count).unwrap_or(i64::MAX);
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO audit_entries
                 (command_id, jti, machine, user, sudo, purpose, command, at,
                  exit_code, timed_out, cancelled, stdout_bytes, stderr_bytes,
                  stdout_sha384_hex, stderr_sha384_hex, rejection_reason,
                  stdout_base64url, stderr_base64url,
                  stdout_truncated, stderr_truncated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                         ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                         ?17, ?18, ?19, ?20)",
                params![
                    command_id,
                    jti,
                    machine,
                    user,
                    i64::from(sudo),
                    purpose,
                    command,
                    at,
                    completion.and_then(|completion| completion.exit_code),
                    completion.map(|completion| i64::from(completion.timed_out)),
                    completion.map(|completion| i64::from(completion.cancelled)),
                    completion.map(|completion| bytes(completion.stdout_bytes)),
                    completion.map(|completion| bytes(completion.stderr_bytes)),
                    completion.and_then(|completion| completion.stdout_sha384_hex.as_deref()),
                    completion.and_then(|completion| completion.stderr_sha384_hex.as_deref()),
                    // Executor input: cap the stored reason so
                    // a hostile or broken executor cannot bloat
                    // the audit table through this column.
                    rejection_reason.map(|reason| { reason.chars().take(512).collect::<String>() }),
                    completion.and_then(|completion| completion.stdout_base64url.as_deref()),
                    completion.and_then(|completion| completion.stderr_base64url.as_deref()),
                    completion.map(|completion| i64::from(completion.stdout_truncated)),
                    completion.map(|completion| i64::from(completion.stderr_truncated)),
                ],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(changed > 0)
    }

    /// List recent audit entries, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on database failure.
    pub fn recent_audit(&self, limit: i64) -> Result<Vec<AuditRecord>, ServerError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT jti, machine, user, sudo, purpose, command, at,
                        exit_code, timed_out, cancelled, stdout_bytes,
                        stderr_bytes, stdout_sha384_hex, stderr_sha384_hex,
                        rejection_reason, stdout_base64url, stderr_base64url,
                        stdout_truncated, stderr_truncated
                 FROM audit_entries ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|_| ServerError::Store)?;
        let rows = stmt
            .query_map(params![limit], |row| {
                // Completion metadata is present exactly when
                // the byte counts are: they are written together
                // from one stream final, or not at all.
                let stdout_bytes: Option<i64> = row.get(10)?;
                let stderr_bytes: Option<i64> = row.get(11)?;
                let completion = match (stdout_bytes, stderr_bytes) {
                    (Some(stdout_bytes), Some(stderr_bytes)) => Some(AuditCompletion {
                        exit_code: row.get(7)?,
                        timed_out: row.get::<_, Option<i64>>(8)?.is_some_and(|flag| flag != 0),
                        cancelled: row.get::<_, Option<i64>>(9)?.is_some_and(|flag| flag != 0),
                        stdout_bytes: u64::try_from(stdout_bytes).unwrap_or(0),
                        stderr_bytes: u64::try_from(stderr_bytes).unwrap_or(0),
                        stdout_sha384_hex: row.get(12)?,
                        stderr_sha384_hex: row.get(13)?,
                        stdout_base64url: row.get(15)?,
                        stderr_base64url: row.get(16)?,
                        stdout_truncated: row
                            .get::<_, Option<i64>>(17)?
                            .is_some_and(|flag| flag != 0),
                        stderr_truncated: row
                            .get::<_, Option<i64>>(18)?
                            .is_some_and(|flag| flag != 0),
                    }),
                    _ => None,
                };
                Ok(AuditRecord {
                    jti: row.get(0)?,
                    machine: row.get(1)?,
                    user: row.get(2)?,
                    sudo: row.get::<_, i64>(3)? != 0,
                    purpose: row.get(4)?,
                    command: row.get(5)?,
                    at: row.get(6)?,
                    completion,
                    rejection_reason: row.get(14)?,
                })
            })
            .map_err(|_| ServerError::Store)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| ServerError::Store)
    }

    /// Record the Discord message identifier for status edits.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn set_discord_message_id(
        &mut self,
        request_id: &str,
        message_id: &str,
    ) -> Result<(), ServerError> {
        self.conn
            .execute(
                "UPDATE session_requests SET discord_message_id = ?2
                 WHERE request_id = ?1",
                params![request_id, message_id],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(())
    }

    /// Mark a pending request denied. Approval is not implemented in
    /// this layer.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn deny_request(&mut self, request_id: &str, now: i64) -> Result<bool, ServerError> {
        let changed = self
            .conn
            .execute(
                "UPDATE session_requests SET status = 'denied', denied_at = ?2
                 WHERE request_id = ?1 AND status = 'pending'",
                params![request_id, now],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(changed > 0)
    }
}

/// A session-request identifier is one URL path segment: it
/// appears in the poll route, the approval link sent to the
/// approver, and the approval UI form actions. Only the
/// unpadded-base64url alphabet the client generates is
/// accepted, bounded by [`MAX_REQUEST_ID_LEN`], so a
/// master-token holder cannot store a pending request whose
/// approval link path is forged (`../`, `?`, `#`) or which
/// the UI cannot address to approve or deny (`/`, whitespace,
/// control characters). The same alphabet is enforced for
/// transfer identifiers, which name retained temp files.
fn valid_request_id(request_id: &str) -> bool {
    !request_id.is_empty()
        && request_id.len() <= MAX_REQUEST_ID_LEN
        && request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// A session-request machine name is an operator-chosen
/// identifier rendered in the approval UI and approver
/// notification and stored in the request and registry rows.
/// Only hostname/label characters are accepted, bounded by
/// [`MAX_MACHINE_LEN`], so a master-token holder cannot store
/// a pending request whose machine string is arbitrarily long
/// or carries whitespace, control, or path characters into
/// those surfaces. The allowlist check still decides which
/// well-formed names may be targeted.
fn valid_machine_name(machine: &str) -> bool {
    !machine.is_empty()
        && machine.len() <= MAX_MACHINE_LEN
        && machine.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
        })
}

/// A session-request user name is a Unix login name rendered
/// and stored like the machine name, so it gets the same
/// treatment bounded by [`MAX_USER_LEN`]: login-name
/// characters only, no whitespace, control, or path
/// characters. The allowlist check still decides which
/// well-formed names may be targeted.
fn valid_user_name(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USER_LEN
        && user.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
        })
}

/// Whether approval may mint this stored request: pending, and
/// the stored row still inside the policy intake enforces.
///
/// Re-validated at mint time (#420): intake checks ran when the
/// request was created, but the row is database state, and
/// database write alone must not be able to plant or widen a
/// pending request (unknown machine or user, TTL past the caps,
/// sudo past its cap, malformed purpose, or a pending window
/// longer than intake ever grants) that approval then mints as
/// stored. The approver still decides; what they approve can
/// never exceed intake policy, and the intent cannot widen it.
fn approval_within_policy(
    config: &Config,
    request: &StoredRequest,
    intent: &crate::ui::ApprovalIntent,
    now: i64,
) -> bool {
    let ttl_cap = if request.sudo {
        SUDO_MAX_TTL_SECS
    } else {
        MAX_TTL_SECS
    };
    let pending_window = request.expires_at.checked_sub(request.created_at);
    request.status == RequestStatus::Pending
        && valid_machine_name(&request.machine)
        && valid_user_name(&request.user)
        && config.allowed_machines.contains(&request.machine)
        && config.allowed_users.contains(&request.user)
        && request.ttl_secs > 0
        && request.ttl_secs <= ttl_cap
        && validate_purpose(&request.purpose).is_ok()
        && request.created_at <= now
        && pending_window.is_some_and(|window| window > 0 && window <= PENDING_EXPIRY_SECS)
        && intent.ttl_secs > 0
        && intent.ttl_secs <= request.ttl_secs
        && (!intent.sudo || (request.sudo && intent.ttl_secs <= SUDO_MAX_TTL_SECS))
}

fn decode_key<const N: usize>(text: &str) -> Result<[u8; N], ServerError> {
    Base64UrlUnpadded::decode_vec(text)
        .map_err(|_| ServerError::Malformed)?
        .try_into()
        .map_err(|_| ServerError::Malformed)
}

/// A session-request create that passed every store-side
/// check (#552); only proof verification and insertion
/// remain, and verification needs no store access.
pub(crate) struct PreparedCreate {
    ed_bytes: [u8; 32],
    ml_bytes: [u8; 1952],
    ttl_secs: i64,
}

/// Verify a prepared create's dual-signed proof, lock-free
/// (#552).
///
/// # Errors
///
/// Returns [`ServerError::Malformed`] on any proof failure.
pub(crate) fn verify_prepared_create(
    prepared: &PreparedCreate,
    request: &SessionRequest,
    now: i64,
) -> Result<(), ServerError> {
    verify_request_proof(request, &prepared.ed_bytes, &prepared.ml_bytes, now)
}

/// A poll that passed every store-side check (#552); only
/// proof verification and the outcome read remain.
pub(crate) struct PreparedPoll {
    key: SessionVerifyingKey,
}

/// Verify a prepared poll's dual-signed proof, lock-free
/// (#552).
///
/// # Errors
///
/// Returns [`ServerError::Malformed`] on any proof failure.
pub(crate) fn verify_prepared_poll(
    prepared: &PreparedPoll,
    request_id: &str,
    proof: &ProofOfPossession,
    now: i64,
) -> Result<(), ServerError> {
    let path = format!("/v1/session-requests/{request_id}/poll");
    let mut nonces = MemoryNonceStore::default();
    verify_pop(
        &prepared.key,
        proof,
        &ExpectedProof {
            jti: request_id,
            method: "POST",
            path: &path,
        },
        request_id.as_bytes(),
        now,
        POP_MAX_AGE_SECS,
        &mut nonces,
    )
    .map_err(|_| ServerError::Malformed)
}

/// An approval that passed policy revalidation (#552);
/// only signing and the registry transaction remain, and
/// signing needs no store access.
pub(crate) struct PreparedApprove {
    /// The pending request being approved.
    pub request: StoredRequest,
    claims: Claims,
    cnf: Cnf,
    jti: String,
}

impl PreparedApprove {
    /// Dual-sign the prepared claims, lock-free (#552).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] if signing fails.
    pub(crate) fn sign(&self, issuer: &IssuerSigningKey) -> Result<String, ServerError> {
        sign_claims(issuer, &self.claims).map_err(|_| ServerError::Store)
    }
}

fn verify_request_proof(
    request: &SessionRequest,
    ed_bytes: &[u8; 32],
    ml_bytes: &[u8; 1952],
    now: i64,
) -> Result<(), ServerError> {
    let body_json = serde_json::to_vec(&request.body).map_err(|_| ServerError::Malformed)?;
    // Create is not an elevating operation; elevation exists
    // only on command proofs inside an approved sudo session.
    if request.proof.payload.elevate || request.proof.payload.purpose != request.body.purpose {
        return Err(ServerError::Malformed);
    }
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = (*ml_bytes).into();
    let key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(ed_bytes).map_err(|_| ServerError::Malformed)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    let mut nonces = MemoryNonceStore::default();
    verify_pop(
        &key,
        &request.proof,
        &ExpectedProof {
            jti: &request.body.request_id,
            method: "POST",
            path: "/v1/session-requests",
        },
        &body_json,
        now,
        POP_MAX_AGE_SECS,
        &mut nonces,
    )
    .map_err(|_| ServerError::Malformed)
}

#[cfg(test)]
pub(crate) mod tests {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::pop::{SessionSigningKey, sign_pop, sign_pop_elevated};

    use super::*;

    pub(crate) const NOW: i64 = 1_700_000_000;
    pub(crate) const TOKEN: &str = "master-token-for-tests";

    pub(crate) fn config() -> Config {
        Config::new(
            TOKEN,
            HashSet::from(["host-b".to_owned()]),
            HashSet::from(["carol".to_owned()]),
        )
    }

    #[test]
    fn issuer_signing_key_refuses_all_zero_seeds() {
        assert!(issuer_signing_key("kid", &[0_u8; 32], &[7_u8; 32]).is_err());
        assert!(issuer_signing_key("kid", &[7_u8; 32], &[0_u8; 32]).is_err());
        assert!(issuer_signing_key("kid", &[7_u8; 32], &[8_u8; 32]).is_ok());
    }

    #[test]
    fn health_check_requires_schema_tables() {
        let store = Store::in_memory().unwrap();
        store.health_check().unwrap();
        store
            .conn
            .execute_batch("DROP TABLE audit_entries")
            .unwrap();
        assert!(store.health_check().is_err());
    }

    #[test]
    fn master_token_ok_accepts_only_the_correct_token() {
        let config = config();
        assert!(config.master_token_ok(TOKEN));
        // Wrong token, near-miss differing in the last character,
        // empty token, and a token with trailing whitespace all fail.
        assert!(!config.master_token_ok("wrong"));
        assert!(!config.master_token_ok("master-token-for-testx"));
        assert!(!config.master_token_ok(""));
        assert!(!config.master_token_ok("master-token-for-tests "));
        // The stored value is the SHA-384 hash, never the token itself.
        let expected: [u8; 48] = Sha384::digest(TOKEN.as_bytes()).into();
        assert_eq!(config.master_token_sha384, expected);
    }

    #[test]
    fn database_file_is_owner_only_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir =
            std::env::temp_dir().join(format!("musecutor-server-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        // A created database is exactly 0600.
        let path = dir.join("created.sqlite3");
        drop(Store::open(&path).unwrap());
        assert_eq!(mode(&path), 0o600);

        // An existing loose database is tightened, contents kept:
        // reopening sees the schema the first open migrated.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(Store::open(&path).unwrap());
        assert_eq!(mode(&path), 0o600);

        // A symlink at the path is refused, target untouched.
        let target = dir.join("target.sqlite3");
        std::fs::write(&target, b"not a database").unwrap();
        let link = dir.join("link.sqlite3");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Store::open(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"not a database");

        // A directory at the path is refused.
        assert!(Store::open(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_nonce_path_prunes_expired_rows_and_refuses_replay() {
        let mut store = Store::in_memory().unwrap();
        let nonce = [7_u8; 16];
        assert!(store.check_and_record_nonce_at("jti-1", &nonce, NOW));
        // Replay inside the freshness window is refused.
        assert!(!store.check_and_record_nonce_at("jti-1", &nonce, NOW + 1));
        // A different nonce under the same jti still records, and
        // the same nonce under a different jti is independent.
        assert!(store.check_and_record_nonce_at("jti-1", &[8_u8; 16], NOW + 1));
        assert!(store.check_and_record_nonce_at("jti-2", &nonce, NOW + 1));
        // Past the freshness window the old rows are pruned, so
        // the table does not grow without bound; reuse then
        // records again (its proof would be stale anyway).
        let later = NOW + POP_MAX_AGE_SECS + musecutor_protocol::pop::MAX_CLOCK_SKEW_SECS + 2;
        assert!(store.check_and_record_nonce_at("jti-1", &nonce, later));
        let rows: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM seen_nonces", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn revoke_succeeds_when_wal_checkpoint_is_busy_and_retries_later() {
        // #552: a concurrent reader blocks wal_checkpoint(TRUNCATE);
        // revocation must still take effect and report success
        // (so the HTTP layer cancels in-flight work), with the
        // checkpoint remembered and retried on the next touch.
        let dir = std::env::temp_dir().join(format!(
            "musecutor-server-checkpoint-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite3");
        let mut store = Store::open(&path).unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let intent = crate::ui::ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: NOW,
            approver_amr: vec!["pwd".to_owned()],
            approver_acr: None,
        };
        let issuer = IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(&Seed::from(
                [9; 32],
            )),
        };
        let (jti, _token) = store
            .approve_and_mint(&config(), &intent, &issuer, "musecutor", NOW, None)
            .unwrap();

        // Hold a read transaction on a second connection so the
        // checkpoint cannot truncate the WAL.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM approved_sessions", [], |row| {
                row.get(0)
            })
            .unwrap();

        assert!(store.revoke(&jti).unwrap(), "revocation takes effect");
        assert_eq!(
            store.registry_record(&jti).unwrap().unwrap().status,
            "revoked"
        );
        assert!(
            store.checkpoint_pending,
            "busy checkpoint is remembered, not discarded"
        );

        // Reader gone: the next expiry touch retries and the
        // WAL truncates.
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        store.list_pending(NOW).unwrap();
        assert!(!store.checkpoint_pending, "checkpoint retried to success");
        let wal = path.with_extension("sqlite3-wal");
        assert!(
            !wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0,
            "WAL truncated after retry"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recorded_nonce_survives_store_reopen_in_wal_mode() {
        // #483: WAL + synchronous=FULL must keep a recorded
        // nonce durable across a coordinator restart inside
        // the proof freshness window, so replay after reopen
        // is still refused.
        let dir = std::env::temp_dir().join(format!(
            "musecutor-server-nonce-wal-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite3");
        let nonce = [9_u8; 16];
        {
            let mut store = Store::open(&path).unwrap();
            let journal_mode: String = store
                .conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!(journal_mode, "wal");
            let synchronous: i64 = store
                .conn
                .pragma_query_value(None, "synchronous", |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, 2, "synchronous must stay FULL");
            assert!(store.check_and_record_nonce_at("jti-1", &nonce, NOW));
        }
        {
            let mut store = Store::open(&path).unwrap();
            assert!(
                !store.check_and_record_nonce_at("jti-1", &nonce, NOW + 1),
                "replay after reopen must be refused"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_dedups_by_command_id() {
        let mut store = Store::in_memory().unwrap();
        let record = |store: &mut Store, command_id: &str| {
            store
                .record_audit(
                    command_id,
                    "jti-1",
                    "host-a",
                    "alice",
                    false,
                    "Check uptime.",
                    "uptime",
                    NOW,
                    None,
                    None,
                )
                .unwrap()
        };
        assert!(record(&mut store, "cmd-1"));
        // Resent result for the same command: ignored.
        assert!(!record(&mut store, "cmd-1"));
        // Same session, different command: recorded.
        assert!(record(&mut store, "cmd-2"));
        // Entries without a command_id never dedup.
        assert!(record(&mut store, ""));
        assert!(record(&mut store, ""));
        assert_eq!(store.recent_audit(10).unwrap().len(), 4);
        // Entries recorded without a stream final carry no
        // completion metadata.
        assert!(
            store
                .recent_audit(10)
                .unwrap()
                .iter()
                .all(|entry| entry.completion.is_none())
        );
    }

    #[test]
    fn audit_completion_metadata_round_trips() {
        use musecutor_protocol::stream::StreamFinal;

        let mut store = Store::in_memory().unwrap();
        let stdout_hash = "ab".repeat(48);
        let completion = AuditCompletion::from(&StreamFinal {
            exit_code: Some(3),
            timed_out: false,
            cancelled: true,
            signal: None,
            stdout_bytes: 5,
            stderr_bytes: 0,
            stdout_sha384_hex: stdout_hash.clone(),
            // Not 96 hex digits: executor-reported garbage is
            // dropped, never persisted for the UI to render.
            stderr_sha384_hex: "<script>alert(1)</script>".to_owned(),
        });
        let mut completion = completion;
        completion.attach_recorded_output(b"hello", b"");
        assert_eq!(completion.stdout_base64url.as_deref(), Some("aGVsbG8"));
        assert_eq!(completion.stderr_base64url, None);
        assert!(!completion.stdout_truncated);
        assert_eq!(
            completion.stdout_sha384_hex.as_deref(),
            Some(stdout_hash.as_str())
        );
        assert_eq!(completion.stderr_sha384_hex, None);
        let record = |store: &mut Store| {
            store
                .record_audit(
                    "cmd-1",
                    "jti-1",
                    "host-a",
                    "alice",
                    false,
                    "Check uptime.",
                    "uptime",
                    NOW,
                    Some(&completion),
                    Some("audit log write failed: No space left on device"),
                )
                .unwrap()
        };
        assert!(record(&mut store));
        // A resent final dedups by command_id, metadata included.
        assert!(!record(&mut store));
        let entries = store.recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].completion.as_ref(), Some(&completion));
        assert_eq!(
            entries[0].rejection_reason.as_deref(),
            Some("audit log write failed: No space left on device")
        );
    }

    pub(crate) fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([4; 32])),
        }
    }

    pub(crate) fn request(sudo: bool, ttl_secs: Option<i64>) -> SessionRequest {
        let key = session();
        let verifying = key.verifying_key();
        let body = SessionRequestBody {
            request_id: "req-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo,
            ttl_secs,
            purpose: "Check host-b uptime before deciding on a reboot.".to_owned(),
            ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
            ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
                verifying.ml_dsa_65.encode().as_slice(),
            ),
        };
        let body_json = serde_json::to_vec(&body).unwrap();
        let proof = sign_pop(
            &key,
            &body.request_id,
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW,
            &[5; 16],
            &body.purpose,
        )
        .unwrap();
        SessionRequest { body, proof }
    }

    #[test]
    fn creates_pending_request_and_expires_it() {
        let mut store = Store::in_memory().unwrap();
        let stored = store
            .create_request(
                &config(),
                TOKEN,
                &request(false, None),
                Some("203.0.113.9"),
                Some("10.0.0.1"),
                NOW,
            )
            .unwrap();
        assert_eq!(stored.ttl_secs, DEFAULT_TTL_SECS);
        assert_eq!(stored.status, RequestStatus::Pending);
        // Resolved client IP and immediate peer IP both persist.
        assert_eq!(stored.requestor_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(stored.peer_ip.as_deref(), Some("10.0.0.1"));
        let fetched = store
            .get_request("req-1", NOW + PENDING_EXPIRY_SECS + 1)
            .unwrap()
            .unwrap();
        assert_eq!(fetched.status, RequestStatus::Expired);
        assert_eq!(fetched.requestor_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(fetched.peer_ip.as_deref(), Some("10.0.0.1"));
        // No Discord message was recorded, so expiry queues no
        // status edit (#288).
        assert_eq!(store.take_expired_unnotified().len(), 0);
    }

    #[test]
    fn terminal_requests_are_pruned_past_retention() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        // Recently expired: still inspectable.
        let recent = NOW + PENDING_EXPIRY_SECS + 1;
        assert_eq!(
            store.get_request("req-1", recent).unwrap().unwrap().status,
            RequestStatus::Expired
        );
        // Past the retention window the terminal row is pruned
        // on the lazy-expiry touch (#468).
        let later = NOW + TERMINAL_REQUEST_RETENTION_SECS + 1;
        assert!(store.get_request("req-1", later).unwrap().is_none());
    }

    /// Plant an approved request + registry row directly, the
    /// way a long-lived database accumulates them.
    fn plant_approved(
        store: &Store,
        request_id: &str,
        status: &str,
        created_at: i64,
        expires_at: i64,
    ) {
        store
            .conn
            .execute(
                "INSERT INTO session_requests
                 (request_id, machine, user, sudo, ttl_secs, purpose,
                  ed25519_public_key, ml_dsa_65_public_key, status,
                  created_at, expires_at)
                 VALUES (?1, 'host-b', 'carol', 0, 1800, 'planted',
                         zeroblob(32), zeroblob(1952), 'approved',
                         ?2, ?3)",
                params![request_id, created_at, created_at + PENDING_EXPIRY_SECS],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO approved_sessions
                 (jti, request_id, request_hash, machine, user, sudo,
                  cnf_thumbprint, ed25519_public_key,
                  ml_dsa_65_public_key, token, status, issued_at,
                  expires_at)
                 VALUES (?1, ?2, zeroblob(48), 'host-b', 'carol', 0,
                         'thumb', zeroblob(32), zeroblob(1952), '',
                         ?3, ?4, ?5)",
                params![
                    format!("jti-{request_id}"),
                    request_id,
                    status,
                    created_at,
                    expires_at
                ],
            )
            .unwrap();
    }

    #[test]
    fn approved_rows_are_pruned_only_past_retention() {
        let mut store = Store::in_memory().unwrap();
        let old = NOW - APPROVED_SESSION_RETENTION_SECS - 86_400;
        // Expired past retention: pruned, request row included.
        plant_approved(&store, "req-old", "active", old, old + 1800);
        // Expired inside retention: kept for session history.
        plant_approved(&store, "req-recent", "active", NOW - 86_400, NOW - 3600);
        // Revoked but token unexpired, however old the request:
        // the registry record must outlive the token.
        plant_approved(&store, "req-revoked", "revoked", old, NOW + 3600);
        // Live session: untouched.
        plant_approved(&store, "req-live", "active", NOW - 60, NOW + 1740);

        store.list_pending(NOW).unwrap();

        assert!(store.registry_record("jti-req-old").unwrap().is_none());
        assert!(store.get_request("req-old", NOW).unwrap().is_none());
        for kept in ["req-recent", "req-revoked", "req-live"] {
            assert!(
                store
                    .registry_record(&format!("jti-{kept}"))
                    .unwrap()
                    .is_some(),
                "{kept} registry row must survive pruning"
            );
            assert!(store.get_request(kept, NOW).unwrap().is_some());
        }
    }

    #[test]
    fn list_pending_is_capped_newest_first() {
        let mut store = Store::in_memory().unwrap();
        let planted = MAX_PENDING_LISTED + 5;
        for i in 0..planted {
            store
                .conn
                .execute(
                    "INSERT INTO session_requests
                     (request_id, machine, user, sudo, ttl_secs, purpose,
                      ed25519_public_key, ml_dsa_65_public_key, status,
                      created_at, expires_at)
                     VALUES (?1, 'host-b', 'carol', 0, 1800, 'planted',
                             zeroblob(32), zeroblob(1952), 'pending',
                             ?2, ?3)",
                    params![format!("req-{i}"), NOW - planted + i, NOW + 300],
                )
                .unwrap();
        }
        let listed = store.list_pending(NOW).unwrap();
        assert_eq!(listed.len(), usize::try_from(MAX_PENDING_LISTED).unwrap());
        assert_eq!(listed[0].request_id, format!("req-{}", planted - 1));
    }

    #[test]
    fn expiry_queues_discord_status_edit_once() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        store.set_discord_message_id("req-1", "msg-1").unwrap();
        // Not yet expired: nothing queued.
        store.get_request("req-1", NOW + 60).unwrap();
        assert_eq!(store.take_expired_unnotified().len(), 0);
        // Lazy expiry queues the request exactly once, carrying
        // the Discord message identifier for the status edit.
        let fetched = store
            .get_request("req-1", NOW + PENDING_EXPIRY_SECS + 1)
            .unwrap()
            .unwrap();
        assert_eq!(fetched.status, RequestStatus::Expired);
        let queued = store.take_expired_unnotified();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].request_id, "req-1");
        assert_eq!(queued[0].discord_message_id.as_deref(), Some("msg-1"));
        // Drained: a later touch queues nothing again.
        store
            .get_request("req-1", NOW + PENDING_EXPIRY_SECS + 120)
            .unwrap();
        assert_eq!(store.take_expired_unnotified().len(), 0);
    }

    #[test]
    fn rejects_wrong_master_token_and_policy_violations() {
        let mut store = Store::in_memory().unwrap();
        assert_eq!(
            store.create_request(&config(), "wrong", &request(false, None), None, None, NOW),
            Err(ServerError::Unauthorized)
        );
        assert_eq!(
            store.create_request(
                &config(),
                TOKEN,
                &request(true, Some(3600)),
                None,
                None,
                NOW
            ),
            Err(ServerError::Ttl)
        );
        let mut bad = request(false, None);
        bad.body.machine = "unknown".to_owned();
        assert_eq!(
            store.create_request(&config(), TOKEN, &bad, Some("192.0.2.1"), None, NOW + 60),
            Err(ServerError::Policy)
        );
    }

    #[test]
    fn create_and_poll_proofs_refuse_elevation_and_poll_purpose_is_pinned() {
        // Elevation exists only on command proofs inside an
        // approved sudo session (#541): an elevate=true create or
        // poll proof is refused, and the poll purpose must equal
        // the stored request purpose exactly as at create.
        // Separate store: a refused create still counts as a
        // create attempt for the rate limit.
        let mut refused = Store::in_memory().unwrap();
        let mut elevated_create = request(false, None);
        let body_json = serde_json::to_vec(&elevated_create.body).unwrap();
        elevated_create.proof = sign_pop_elevated(
            &session(),
            "req-1",
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW,
            &[11; 16],
            &elevated_create.body.purpose,
            true,
        )
        .unwrap();
        assert_eq!(
            refused.create_request(&config(), TOKEN, &elevated_create, None, None, NOW),
            Err(ServerError::Malformed)
        );
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let purpose = "Check host-b uptime before deciding on a reboot.";
        let poll_path = "/v1/session-requests/req-1/poll";
        let elevated_poll = sign_pop_elevated(
            &session(),
            "req-1",
            "POST",
            poll_path,
            b"req-1",
            NOW,
            &[12; 16],
            purpose,
            true,
        )
        .unwrap();
        assert_eq!(
            store.poll_request(&config(), TOKEN, "req-1", &elevated_poll, NOW),
            Err(ServerError::Malformed)
        );
        let wrong_purpose_poll = sign_pop(
            &session(),
            "req-1",
            "POST",
            poll_path,
            b"req-1",
            NOW,
            &[13; 16],
            "Poll for approval.",
        )
        .unwrap();
        assert_eq!(
            store.poll_request(&config(), TOKEN, "req-1", &wrong_purpose_poll, NOW),
            Err(ServerError::Malformed)
        );
        // The genuine poll proof still verifies.
        let poll = sign_pop(
            &session(),
            "req-1",
            "POST",
            poll_path,
            b"req-1",
            NOW,
            &[14; 16],
            purpose,
        )
        .unwrap();
        assert!(
            store
                .poll_request(&config(), TOKEN, "req-1", &poll, NOW)
                .is_ok()
        );
    }

    #[test]
    fn multiple_pending_and_no_denial_cooldown() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let mut second = request(false, None);
        second.body.request_id = "req-2".to_owned();
        // Re-sign for the new identifier.
        let body_json = serde_json::to_vec(&second.body).unwrap();
        second.proof = sign_pop(
            &session(),
            "req-2",
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW + 60,
            &[6; 16],
            &second.body.purpose,
        )
        .unwrap();
        // A second pending request is allowed.
        assert!(
            store
                .create_request(&config(), TOKEN, &second, Some("192.0.2.2"), None, NOW + 60)
                .is_ok()
        );
        assert!(store.deny_request("req-1", NOW + 120).unwrap());
    }

    fn request_with_id(request_id: &str) -> SessionRequest {
        let mut req = request(false, None);
        req.body.request_id = request_id.to_owned();
        let body_json = serde_json::to_vec(&req.body).unwrap();
        req.proof = sign_pop(
            &session(),
            request_id,
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW,
            &[7; 16],
            &req.body.purpose,
        )
        .unwrap();
        req
    }

    #[test]
    fn path_like_request_ids_are_rejected_before_storage() {
        // The identifier is a URL path segment in the poll
        // route, the approver's approval link, and the UI form
        // actions. A master-token holder must not be able to
        // store a pending request with a forged approval-link
        // path or one the UI cannot address to deny.
        let overlong = "a".repeat(MAX_REQUEST_ID_LEN + 1);
        for request_id in [
            "a/b",
            "../sessions",
            "a?b",
            "a#b",
            "a b",
            "a\nb",
            "a.b",
            "a%2fb",
            "\u{e9}",
            overlong.as_str(),
        ] {
            let mut store = Store::in_memory().unwrap();
            assert_eq!(
                store.create_request(
                    &config(),
                    TOKEN,
                    &request_with_id(request_id),
                    None,
                    None,
                    NOW
                ),
                Err(ServerError::Malformed),
                "request_id {request_id:?} must be refused"
            );
            assert!(
                store.list_pending(NOW).unwrap().is_empty(),
                "request_id {request_id:?} must not be stored"
            );
        }
        // Empty identifier: refused at intake before the proof
        // is even checked (signing an empty-jti proof is itself
        // refused, so mutate a signed request).
        let mut store = Store::in_memory().unwrap();
        let mut req = request(false, None);
        req.body.request_id = String::new();
        assert_eq!(
            store.create_request(&config(), TOKEN, &req, None, None, NOW),
            Err(ServerError::Malformed)
        );
        assert!(
            store.list_pending(NOW).unwrap().is_empty(),
            "empty request_id must not be stored"
        );
        // The client shape (22-char unpadded base64url) and the
        // length cap boundary still create.
        for request_id in [
            "Ab3-_xY9kLmNoPqRsTuVw",
            "a".repeat(MAX_REQUEST_ID_LEN).as_str(),
        ] {
            let mut store = Store::in_memory().unwrap();
            assert!(
                store
                    .create_request(
                        &config(),
                        TOKEN,
                        &request_with_id(request_id),
                        None,
                        None,
                        NOW
                    )
                    .is_ok(),
                "request_id {request_id:?} must be accepted"
            );
        }
    }

    fn request_with_identity(machine: &str, user: &str) -> SessionRequest {
        let mut req = request(false, None);
        req.body.machine = machine.to_owned();
        req.body.user = user.to_owned();
        let body_json = serde_json::to_vec(&req.body).unwrap();
        req.proof = sign_pop(
            &session(),
            &req.body.request_id,
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW,
            &[8; 16],
            &req.body.purpose,
        )
        .unwrap();
        req
    }

    #[test]
    fn overlong_or_malformed_identity_names_are_rejected_before_storage() {
        // Machine and user strings are stored and rendered to
        // the approver; explicit caps refuse them at intake,
        // before storage or notification, even though the
        // allowlist would also refuse non-listed values.
        let overlong_machine = "a".repeat(MAX_MACHINE_LEN + 1);
        let overlong_user = "a".repeat(MAX_USER_LEN + 1);
        for (machine, user) in [
            (overlong_machine.as_str(), "carol"),
            ("host-b", overlong_user.as_str()),
            ("", "carol"),
            ("host-b", ""),
            ("host b", "carol"),
            ("host-b", "carol\n"),
            ("host/b", "carol"),
            ("host-b", "carol/root"),
            ("h\u{e9}st", "carol"),
            ("host-b", "car\u{f6}l"),
        ] {
            let mut store = Store::in_memory().unwrap();
            assert_eq!(
                store.create_request(
                    &config(),
                    TOKEN,
                    &request_with_identity(machine, user),
                    None,
                    None,
                    NOW
                ),
                Err(ServerError::Malformed),
                "machine {machine:?} user {user:?} must be refused"
            );
            assert!(
                store.list_pending(NOW).unwrap().is_empty(),
                "machine {machine:?} user {user:?} must not be stored"
            );
        }
        // Boundary lengths and normal label/login shapes still
        // create when allowlisted.
        let boundary_machine = "a".repeat(MAX_MACHINE_LEN);
        let boundary_user = "b".repeat(MAX_USER_LEN);
        let config = Config::new(
            TOKEN,
            HashSet::from([boundary_machine.clone(), "host-1.example".to_owned()]),
            HashSet::from([boundary_user.clone(), "carol.smith_2".to_owned()]),
        );
        for (machine, user) in [
            (boundary_machine.as_str(), boundary_user.as_str()),
            ("host-1.example", "carol.smith_2"),
        ] {
            let mut store = Store::in_memory().unwrap();
            assert!(
                store
                    .create_request(
                        &config,
                        TOKEN,
                        &request_with_identity(machine, user),
                        None,
                        None,
                        NOW
                    )
                    .is_ok(),
                "machine {machine:?} user {user:?} must be accepted"
            );
        }
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let mut store = Store::in_memory().unwrap();
        let mut req = request(false, None);
        req.body.sudo = true;
        assert_eq!(
            store.create_request(&config(), TOKEN, &req, None, None, NOW),
            Err(ServerError::Malformed)
        );
    }
}

/// Load the hybrid issuer signing key from 32-byte seeds. Seed files
/// are read by the binary from paths in the environment; production
/// generation, backup, and rotation are issue #20.
///
/// # Errors
///
/// Returns [`ServerError::Store`] when a seed has the wrong length
/// or is all-zero: an all-zero seed is a known signing key (for
/// example a keygen crash before the file reached disk), never a
/// generated one (#544).
pub fn issuer_signing_key(
    kid: &str,
    ed25519_seed: &[u8],
    ml_dsa_65_seed: &[u8],
) -> Result<musecutor_protocol::jws::IssuerSigningKey, ServerError> {
    use ml_dsa::{KeyInit, Seed};
    let ed_seed: [u8; 32] = ed25519_seed.try_into().map_err(|_| ServerError::Store)?;
    let ml_seed: [u8; 32] = ml_dsa_65_seed.try_into().map_err(|_| ServerError::Store)?;
    if ed_seed == [0_u8; 32] || ml_seed == [0_u8; 32] {
        return Err(ServerError::Store);
    }
    Ok(musecutor_protocol::jws::IssuerSigningKey {
        kid: kid.to_owned(),
        ed25519: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
        ml_dsa_65: ml_dsa::SigningKey::new(&Seed::from(ml_seed)),
    })
}

/// Trusted forwarded-IP resolution for client-IP logging.
pub mod client_ip;

/// Live executor channel registry.
pub mod channel_registry;

/// Pending streamed-command relay queues.
pub mod pending_streams;

/// Pending file-transfer relay queues.
pub mod pending_transfers;

/// HTTP routing for the public session-request API.
pub mod http;

/// Approval UI core: principal checks, sessions, CSRF, and actions.
///
/// OIDC transport (#9) produces [`ui::Principal`] values; minting and
/// the registry (#10) consume [`ui::ApprovalIntent`].
pub mod ui;

#[cfg(test)]
mod registry_tests;

/// Discord notifications for session requests and mints.
///
/// Messages carry no token and no approval capability; approval only
/// ever happens in the authenticated UI.
pub mod notify;

pub(crate) fn session_verifying_key(ed: &[u8], ml: &[u8]) -> Option<SessionVerifyingKey> {
    let ed_bytes: [u8; 32] = ed.try_into().ok()?;
    let ml_bytes: [u8; 1952] = ml.try_into().ok()?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    Some(SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).ok()?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    })
}

/// Command-proxy verification: the coordinator server checks the capability
/// token, the approved-session registry, and proof of possession
/// before anything reaches an executor.
pub mod proxy;

/// OIDC flow core for the approval UI.
///
/// Authorization-code flow with PKCE, `state`, and `nonce`. ID-token
/// signature verification against provider JWKS and HTTP route wiring
/// remain in issue #9; claims mapping to [`crate::ui::Principal`] is
/// here so it is testable without a live provider.
pub mod oidc;

#[cfg(test)]
mod migration_tests;
