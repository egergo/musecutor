//! Agent-VM client core: ephemeral session keys, session-request and
//! poll proof construction.
//!
//! Credential acquisition is the caller's problem; this crate sends
//! the bearer value it is given and never learns where it came from.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::SigningKey as EdSigningKey;
use ml_dsa::{MlDsa65, Seed, SigningKey as MlSigningKey};
use musecutor_protocol::pop::{
    MAX_PURPOSE_CHARS, PopError, ProofOfPossession, SessionSigningKey, sign_pop, sign_pop_elevated,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead as _, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

pub mod transfer;

/// Linux `O_NOFOLLOW`: refuse a symlink at open time
/// instead of following it (#555). This client is
/// Unix-only by design and has no libc dependency.
const O_NOFOLLOW: i32 = 0o400_000;
/// Linux `O_NONBLOCK`: a FIFO at the path cannot block
/// the open before the regular-file check refuses it.
const O_NONBLOCK: i32 = 0o4_000;

/// Why client construction failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientError {
    /// Random generation failed.
    Random,
    /// Purpose or field validation failed.
    Invalid,
    /// Enumerated refusal the operator can act on: stable
    /// code, cause, and remedy in one message (#560).
    Refused(String),
    /// Serialization failed.
    Serialize,
    /// Session-file I/O failed, or its permissions are too open.
    Io,
    /// Transport or HTTP failure, with the underlying cause
    /// (HTTP status, TLS, or I/O) preserved for the operator.
    /// Never contains bearer or token material.
    Transport(String),
    /// The coordinator answered with a non-success HTTP status.
    /// The status is structured so callers can tell a transient
    /// failure (429, 5xx) from a terminal refusal (other 4xx)
    /// without parsing the message. The body is the server's
    /// error object and never carries credential material.
    Http {
        /// HTTP status code.
        status: u16,
        /// Server error body, possibly empty.
        body: String,
    },
    /// The session-file path already exists and holds content;
    /// refusing to overwrite it.
    AlreadyExists,
    /// The session-file path exists as an empty regular file: a
    /// stale reservation left by an interrupted `start-session`,
    /// safe for the operator to remove and retry.
    StaleReservation,
    /// The session was revoked while a command was running:
    /// the coordinator cancelled the work, distinct from a
    /// transport failure. Carries the relay error name.
    Cancelled(String),
}

impl ClientError {
    /// Whether retrying the same request later could succeed:
    /// transport failures (network, TLS, decode) and HTTP 429 or
    /// 5xx are transient; other HTTP statuses are terminal
    /// refusals and every local error is terminal.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Http { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => write!(f, "random generation failed"),
            Self::Invalid => write!(f, "invalid input"),
            Self::Serialize => write!(f, "serialization failed"),
            Self::Io => write!(f, "session-file I/O failed"),
            Self::Http { status, body } if body.is_empty() => {
                write!(f, "http status {status}")
            }
            Self::Http { status, body } => write!(f, "http status {status}: {body}"),
            Self::AlreadyExists => {
                write!(f, "session file already exists; refusing to overwrite")
            }
            Self::StaleReservation => write!(
                f,
                "session file is a stale empty reservation from an interrupted \
                 start-session; remove it and retry"
            ),
            Self::Transport(cause) | Self::Refused(cause) | Self::Cancelled(cause) => {
                write!(f, "{cause}")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Enumerated purpose refusal (#560): names the cap and the
/// actual length so the operator shortens instead of
/// guessing which validation failed.
pub(crate) fn purpose_refused(purpose: &str) -> ClientError {
    ClientError::Refused(format!(
        "purpose_invalid: purpose must be one non-empty line of at most {MAX_PURPOSE_CHARS} characters (got {}); shorten it and retry",
        purpose.chars().count()
    ))
}

/// Map a proof-signing failure: purpose gets its enumerated
/// refusal, everything else stays generic invalid input.
pub(crate) fn proof_error(purpose: &str) -> impl Fn(PopError) -> ClientError + '_ {
    move |error| match error {
        PopError::Purpose => purpose_refused(purpose),
        _ => ClientError::Invalid,
    }
}

/// One ephemeral session: hybrid keypair plus request identifier.
/// The seeds live in this process and, after approval, in the
/// `0600` session file `start-session` writes; they are never
/// printed.
pub struct Session {
    /// Client-chosen unique request identifier; also the proof `jti`
    /// for create and poll.
    pub request_id: String,
    /// Ephemeral hybrid signing key.
    pub signing_key: SessionSigningKey,
    ed_seed: [u8; 32],
    ml_seed: [u8; 32],
}

impl Session {
    /// Generate a fresh ephemeral hybrid session keypair.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Random`] if the OS RNG fails.
    pub fn generate() -> Result<Self, ClientError> {
        let mut ed_seed = [0_u8; 32];
        let mut ml_seed = [0_u8; 32];
        let mut request_id = [0_u8; 16];
        getrandom::fill(&mut ed_seed).map_err(|_| ClientError::Random)?;
        getrandom::fill(&mut ml_seed).map_err(|_| ClientError::Random)?;
        getrandom::fill(&mut request_id).map_err(|_| ClientError::Random)?;
        Ok(Self {
            request_id: Base64UrlUnpadded::encode_string(&request_id),
            signing_key: SessionSigningKey {
                ed25519: EdSigningKey::from_bytes(&ed_seed),
                ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from(ml_seed)),
            },
            ed_seed,
            ml_seed,
        })
    }
}

impl Session {
    /// Rebuild a session from exported seeds, e.g. to run commands
    /// in a later process than `start-session`.
    #[must_use]
    pub fn from_seeds(request_id: String, ed_seed: [u8; 32], ml_seed: [u8; 32]) -> Self {
        Self {
            request_id,
            signing_key: SessionSigningKey {
                ed25519: EdSigningKey::from_bytes(&ed_seed),
                ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from(ml_seed)),
            },
            ed_seed,
            ml_seed,
        }
    }

    /// Export the session seeds, base64url. Whoever holds these can
    /// sign proofs for this session until it expires; store like a
    /// credential and delete with the session.
    #[must_use]
    pub fn export_seeds(&self) -> (String, String) {
        (
            Base64UrlUnpadded::encode_string(&self.ed_seed),
            Base64UrlUnpadded::encode_string(&self.ml_seed),
        )
    }
}

/// Contents of the on-disk session file written by `start-session`
/// and read by `run-command`. This is credential material: whoever
/// holds the token plus both seeds can sign proofs for the session
/// until it expires. It is deliberately not `Debug`, so the seeds
/// cannot leak through a formatted log line.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFile {
    /// Session-file format version; see [`SESSION_FILE_VERSION`].
    /// Files without it (pre-v1.0) or with any other value are
    /// refused rather than guessed at.
    pub version: u32,
    /// Client-chosen unique request identifier.
    pub request_id: String,
    /// Minted capability token.
    pub token: String,
    /// Unpadded base64url Ed25519 session seed.
    pub ed25519_seed: String,
    /// Unpadded base64url ML-DSA-65 session seed.
    pub ml_dsa_65_seed: String,
}

/// The only session-file format version this client writes and
/// reads. Bump on any incompatible change to [`SessionFile`].
pub const SESSION_FILE_VERSION: u32 = 1;

impl SessionFile {
    /// Rebuild the signing session from the stored seeds.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] if either seed is not
    /// unpadded base64url for exactly 32 bytes.
    pub fn session(&self) -> Result<Session, ClientError> {
        Ok(Session::from_seeds(
            self.request_id.clone(),
            decode_seed(&self.ed25519_seed).ok_or(ClientError::Invalid)?,
            decode_seed(&self.ml_dsa_65_seed).ok_or(ClientError::Invalid)?,
        ))
    }
}

fn decode_seed(text: &str) -> Option<[u8; 32]> {
    let seed: [u8; 32] = Base64UrlUnpadded::decode_vec(text).ok()?.try_into().ok()?;
    // An all-zero seed is a known signing key, never a generated
    // session seed (#544); a session file carrying one is corrupt
    // or planted, not usable.
    (seed != [0_u8; 32]).then_some(seed)
}

/// Non-secret session metadata, the only thing `start-session`
/// prints. Carries no token and no seed material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionMetadata {
    /// Target machine from the token claims.
    pub machine: String,
    /// Target Unix user from the token claims.
    pub user: String,
    /// Expiry time from the token claims, seconds since the Unix epoch.
    pub expiry: i64,
    /// Seconds of session lifetime remaining when this metadata
    /// was read; zero or negative once expired.
    pub remaining_secs: i64,
    /// Whether the session may use sudo, from the token claims.
    pub sudo: bool,
    /// Unique token identifier from the token claims.
    pub jti: String,
}

/// Read display metadata from a token's claims payload. This does
/// not verify the token; verification is the server's and
/// executor's job, and nothing here grants authority.
///
/// # Errors
///
/// Returns [`ClientError::Invalid`] if the token or its claims do
/// not have the expected shape.
pub fn token_metadata(token: &str) -> Result<SessionMetadata, ClientError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    token_metadata_at(token, now)
}

/// [`token_metadata`] with the reading time supplied, so the
/// remaining lifetime is exact and testable.
///
/// # Errors
///
/// Returns [`ClientError::Invalid`] if the token or its claims do
/// not have the expected shape.
pub fn token_metadata_at(token: &str, now: i64) -> Result<SessionMetadata, ClientError> {
    let value: serde_json::Value = serde_json::from_str(token).map_err(|_| ClientError::Invalid)?;
    let payload = value
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .ok_or(ClientError::Invalid)?;
    let claims: serde_json::Value = serde_json::from_slice(
        &Base64UrlUnpadded::decode_vec(payload).map_err(|_| ClientError::Invalid)?,
    )
    .map_err(|_| ClientError::Invalid)?;
    let text = |field: &str| {
        claims
            .get(field)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or(ClientError::Invalid)
    };
    let expiry = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or(ClientError::Invalid)?;
    Ok(SessionMetadata {
        machine: text("machine")?,
        user: text("user")?,
        expiry,
        remaining_secs: expiry.saturating_sub(now),
        sudo: claims
            .get("sudo")
            .and_then(serde_json::Value::as_bool)
            .ok_or(ClientError::Invalid)?,
        jti: text("jti")?,
    })
}

/// Create a new, empty session file with mode exactly `0600`,
/// refusing to overwrite anything that already exists (including a
/// symlink). Creating it before the session request is sent means
/// an unwritable or already-taken path fails before approval is
/// spent on a session whose seeds could not be stored.
///
/// # Errors
///
/// Returns [`ClientError::AlreadyExists`] if the path is taken,
/// [`ClientError::StaleReservation`] if it is taken by an empty
/// regular file (an interrupted `start-session` reservation the
/// operator may remove), and [`ClientError::Io`] if the file
/// cannot be created with owner-only permissions.
pub fn create_session_file(path: &Path) -> Result<std::fs::File, ClientError> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                // An empty regular file is the reservation a
                // killed start-session leaves behind; anything
                // else (content, symlink, directory) is a real
                // file the operator must not be told to delete.
                let stale = std::fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_file() && meta.len() == 0);
                if stale {
                    ClientError::StaleReservation
                } else {
                    ClientError::AlreadyExists
                }
            } else {
                ClientError::Io
            }
        })?;
    // The creation mode is masked by umask; set it exactly so the
    // file is 0600 regardless of the caller's umask.
    if file
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .is_err()
    {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(ClientError::Io);
    }
    Ok(file)
}

/// Write the token and both session seeds as JSON into a file from
/// [`create_session_file`], returning the metadata that may be
/// printed. The seeds go to the file and nowhere else.
///
/// # Errors
///
/// Returns [`ClientError::Invalid`] if the token's claims cannot be
/// read for metadata (nothing is written in that case), or
/// [`ClientError::Io`] / [`ClientError::Serialize`] on write failure.
pub fn write_session_file(
    file: &mut std::fs::File,
    session: &Session,
    token: &str,
) -> Result<SessionMetadata, ClientError> {
    let metadata = token_metadata(token)?;
    let (ed25519_seed, ml_dsa_65_seed) = session.export_seeds();
    let contents = SessionFile {
        version: SESSION_FILE_VERSION,
        request_id: session.request_id.clone(),
        token: token.to_owned(),
        ed25519_seed,
        ml_dsa_65_seed,
    };
    let json = serde_json::to_vec(&contents).map_err(|_| ClientError::Serialize)?;
    file.write_all(&json).map_err(|_| ClientError::Io)?;
    file.write_all(b"\n").map_err(|_| ClientError::Io)?;
    file.sync_all().map_err(|_| ClientError::Io)?;
    Ok(metadata)
}

/// Create a new `0600` session file at `path` and write the token
/// and seeds into it; see [`create_session_file`] and
/// [`write_session_file`]. A failed write removes the partial file.
///
/// # Errors
///
/// Returns the error from creating or writing the file.
pub fn write_new_session_file(
    path: &Path,
    session: &Session,
    token: &str,
) -> Result<SessionMetadata, ClientError> {
    let mut file = create_session_file(path)?;
    match write_session_file(&mut file, session, token) {
        Ok(metadata) => Ok(metadata),
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            Err(error)
        }
    }
}

/// Read a session file written by `start-session`. Refuses files
/// with any group or other permission bits, so a session file that
/// was copied or chmodded into wider readability is not silently
/// used.
///
/// # Errors
///
/// Returns [`ClientError::Io`] if the file cannot be read or its
/// permissions are too open, and [`ClientError::Invalid`] if its
/// contents are not a well-formed session file.
pub fn read_session_file(path: &Path) -> Result<SessionFile, ClientError> {
    // A well-formed session file is a few kilobytes; cap the
    // read so a huge file at this path cannot make the client
    // buffer unboundedly before JSON validation. Reading one
    // byte past the cap distinguishes over-cap from at-cap.
    const MAX_SESSION_FILE_BYTES: usize = 64 * 1024;
    // `symlink_metadata` does not follow links, so a symlink (whose
    // file type is not a regular file) is refused outright.
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ClientError::Io)?;
    if !metadata.is_file() {
        return Err(ClientError::Io);
    }
    // O_NOFOLLOW | O_NONBLOCK (#555): a symlink swapped in
    // after the check above is refused by the open itself,
    // and a FIFO cannot block it. Linux flag values; this
    // client is Unix-only by design.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| ClientError::Io)?;
    // Check identity and mode on the opened handle, not the
    // path, so the file checked is the file read: same
    // device/inode as the pre-check, one link, owner-only.
    let opened = file.metadata().map_err(|_| ClientError::Io)?;
    if !opened.is_file()
        || opened.dev() != metadata.dev()
        || opened.ino() != metadata.ino()
        || opened.nlink() != 1
        || opened.permissions().mode() & 0o077 != 0
    {
        return Err(ClientError::Io);
    }
    let mut text = String::new();
    file.take(u64::try_from(MAX_SESSION_FILE_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_string(&mut text)
        .map_err(|_| ClientError::Io)?;
    if text.len() > MAX_SESSION_FILE_BYTES {
        return Err(ClientError::Invalid);
    }
    let contents: SessionFile = serde_json::from_str(&text).map_err(|_| ClientError::Invalid)?;
    if contents.version != SESSION_FILE_VERSION
        || contents.request_id.is_empty()
        || contents.token.is_empty()
    {
        return Err(ClientError::Invalid);
    }
    // Validate the seeds and token shape now, not mid-command.
    contents.session()?;
    token_metadata(&contents.token)?;
    Ok(contents)
}

/// Session-request fields, matching the server's canonical shape.
#[derive(Clone, Debug, Serialize)]
pub struct SessionRequestBody {
    /// Client-chosen unique request identifier.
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

/// Signed session request ready to POST.
#[derive(Clone, Debug, Serialize)]
pub struct SessionRequest {
    /// Request fields covered by the proof.
    pub body: SessionRequestBody,
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

fn nonce() -> Result<[u8; 16], ClientError> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClientError::Random)?;
    Ok(nonce)
}

/// Build a dual-signed session request for `POST /v1/session-requests`.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG, validation, or serialization failure.
pub fn build_session_request(
    session: &Session,
    machine: &str,
    user: &str,
    sudo: bool,
    ttl_secs: Option<i64>,
    purpose: &str,
    now: i64,
) -> Result<SessionRequest, ClientError> {
    let public = session.signing_key.verifying_key().public_key();
    let body = SessionRequestBody {
        request_id: session.request_id.clone(),
        machine: machine.to_owned(),
        user: user.to_owned(),
        sudo,
        ttl_secs,
        purpose: purpose.to_owned(),
        ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
        ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
    };
    let body_json = serde_json::to_vec(&body).map_err(|_| ClientError::Serialize)?;
    let proof = sign_pop(
        &session.signing_key,
        &session.request_id,
        "POST",
        "/v1/session-requests",
        &body_json,
        now,
        &nonce()?,
        purpose,
    )
    .map_err(proof_error(purpose))?;
    Ok(SessionRequest { body, proof })
}

/// Build a dual-signed poll proof for
/// `POST /v1/session-requests/{request_id}/poll`.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG or validation failure.
pub fn build_poll_proof(
    session: &Session,
    purpose: &str,
    now: i64,
) -> Result<ProofOfPossession, ClientError> {
    sign_pop(
        &session.signing_key,
        &session.request_id,
        "POST",
        &format!("/v1/session-requests/{}/poll", session.request_id),
        session.request_id.as_bytes(),
        now,
        &nonce()?,
        purpose,
    )
    .map_err(proof_error(purpose))
}

/// Build a dual-signed command proof bound to the approved `jti`.
/// `elevate` is inside both signatures: only a flagged command in
/// a `sudo: true` session may run as root, through the helper.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG or validation failure.
pub fn build_command_proof(
    session: &Session,
    jti: &str,
    body: &[u8],
    purpose: &str,
    now: i64,
    elevate: bool,
) -> Result<ProofOfPossession, ClientError> {
    sign_pop_elevated(
        &session.signing_key,
        jti,
        "POST",
        "/v1/commands",
        body,
        now,
        &nonce()?,
        purpose,
        elevate,
    )
    .map_err(proof_error(purpose))
}

/// Build a dual-signed proof of possession for one POST
/// route and exact body, bound to the approved `jti`.
/// The transfer chunk-batch transport signs each batch
/// this way; the manifest purpose travels inside it.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG or validation failure.
pub(crate) fn build_proof(
    session: &Session,
    jti: &str,
    path: &str,
    body: &[u8],
    purpose: &str,
    now: i64,
) -> Result<ProofOfPossession, ClientError> {
    sign_pop(
        &session.signing_key,
        jti,
        "POST",
        path,
        body,
        now,
        &nonce()?,
        purpose,
    )
    .map_err(proof_error(purpose))
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::pop::{
        ExpectedProof, MAX_PROOF_AGE_SECS, MemoryNonceStore, verify_pop,
    };

    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn all_zero_session_seed_is_refused() {
        let zero = Base64UrlUnpadded::encode_string(&[0_u8; 32]);
        assert_eq!(decode_seed(&zero), None);
        let real = Base64UrlUnpadded::encode_string(&[7_u8; 32]);
        assert_eq!(decode_seed(&real), Some([7_u8; 32]));
    }

    #[test]
    fn base_url_requires_https_except_loopback_http() {
        for ok in [
            "https://coordinator.example",
            "https://coordinator.example:8443/prefix",
            "HTTPS://coordinator.example",
            "http://localhost:8125",
            "http://LOCALHOST./",
            "http://127.0.0.1:8125",
            "http://127.1.2.3",
            "http://[::1]:8125",
        ] {
            assert!(validate_base_url(ok).is_ok(), "{ok} should pass");
        }
        for bad in [
            "http://coordinator.example",
            "http://192.168.1.10:8125",
            "http://localhost.evil.example",
            "ftp://coordinator.example",
            "coordinator.example",
            "https://",
            "https://user:pass@coordinator.example",
            "https://coordinator.example/?x=1",
            "https://coordinator.example/#frag",
            "https://coordinator.example:notaport",
            "https://coordinator.example:",
            "https://exa mple.example",
            "http://[::2]:8125",
            "http://[::1",
        ] {
            let error = validate_base_url(bad).expect_err("refused");
            // The refusal never echoes the URL, which may carry
            // credentials in userinfo.
            assert!(!error.to_string().contains("pass"), "{bad}");
            assert!(!error.to_string().contains(bad), "{bad}");
        }
    }

    #[test]
    fn silent_coordinator_times_out_with_phase_and_call_named() {
        // #547: a coordinator that accepts the connection
        // then never answers must fail at the read bound
        // with the call and timeout phase named, not hang
        // the agent. A short profile keeps the test fast;
        // the shipped profiles carry the same shape.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        let transport = Transport {
            base_url: format!("http://{addr}"),
            bearer_token: "test".to_owned(),
        };
        let short = HttpTimeouts {
            global: Some(std::time::Duration::from_millis(300)),
            per_read: std::time::Duration::from_millis(100),
        };
        let started = std::time::Instant::now();
        let error = transport
            .post_ndjson::<()>(
                "download transfer t-test",
                short,
                "/v1/transfers",
                b"{}",
                |_| Ok(()),
            )
            .unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let message = error.to_string();
        assert!(message.contains("download transfer t-test"), "{message}");
        assert!(message.contains("timeout"), "{message}");
        drop(server);
    }

    #[test]
    fn curl_command_refuses_plaintext_remote_base_url() {
        let session = Session::from_seeds("request-4".to_owned(), [7_u8; 32], [8_u8; 32]);
        let command = serde_json::json!({"argv": ["true"]});
        let error = curl_command(
            "http://coordinator.example",
            &session,
            &fixture_token(),
            "test-jti",
            &command,
            "Check.",
            NOW,
            false,
        )
        .expect_err("plaintext remote refused");
        assert!(error.to_string().contains("loopback"), "{error}");
    }

    #[test]
    fn curl_command_quotes_body_and_omits_seeds() {
        let session = Session::from_seeds("request-3".to_owned(), [5_u8; 32], [6_u8; 32]);
        let token = fixture_token();
        let command = serde_json::json!({
            "argv": ["echo", "it's $HOME `whoami`"],
            "cwd": null,
            "env": [],
            "timeout_secs": 120,
        });
        let rendered = curl_command(
            "https://coordinator.example/",
            &session,
            &token,
            "test-jti",
            &command,
            "Say it's fine.",
            NOW,
            false,
        )
        .unwrap();
        assert!(rendered.starts_with(
            "curl -sS -X POST 'https://coordinator.example/v1/commands' \
             -H 'Content-Type: application/json' --data-raw '"
        ));
        // Embedded single quotes are shell-escaped, never bare.
        assert!(rendered.contains("it'\\''s"));
        // Neither seed is present; token equality is checked on
        // the unquoted body below.
        let (ed_seed, ml_seed) = session.export_seeds();
        assert!(!rendered.contains(&ed_seed));
        assert!(!rendered.contains(&ml_seed));
        // Unquoting the body yields the exact request JSON and a
        // proof that verifies against the command bytes.
        let quoted = rendered
            .split_once("--data-raw ")
            .unwrap()
            .1
            .strip_prefix('\'')
            .unwrap()
            .strip_suffix('\'')
            .unwrap();
        let body_json = quoted.replace("'\\''", "'");
        let body: serde_json::Value = serde_json::from_str(&body_json).unwrap();
        assert_eq!(body["token"], token);
        assert_eq!(body["command"], command);
        let proof: ProofOfPossession = serde_json::from_value(body["proof"].clone()).unwrap();
        verify_pop(
            &session.signing_key.verifying_key(),
            &proof,
            &ExpectedProof {
                jti: "test-jti",
                method: "POST",
                path: "/v1/commands",
            },
            &serde_json::to_vec(&command).unwrap(),
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote("plain"), "'plain'");
    }

    #[test]
    fn assemble_command_lines_streams_chunks_to_final() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let audit = serde_json::json!({"jti": "j", "machine": "host-a"});
        let chunk_line = |stream, offset, data: &[u8]| {
            serde_json::json!({"type": "chunk", "chunk": StreamChunk::new(stream, offset, data)})
                .to_string()
        };
        let final_line = |complete: bool| {
            serde_json::json!({
                "type": "final",
                "stream_final": StreamFinal {
                    exit_code: Some(3),
                    timed_out: false,
                    cancelled: false,
                    signal: None,
                    stdout_bytes: 5,
                    stderr_bytes: 3,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                "audit": audit,
                "complete": complete,
            })
            .to_string()
        };
        let body = [
            chunk_line(OutputStream::Stdout, 0, b"hel"),
            chunk_line(OutputStream::Stderr, 0, b"err"),
            chunk_line(OutputStream::Stdout, 3, b"lo"),
            final_line(true),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        assert_eq!(value["response"]["stdout"], "hello");
        assert_eq!(value["response"]["stderr"], "err");
        assert_eq!(value["response"]["exit_code"], 3);
        assert_eq!(value["response"]["cancelled"], false);
        assert_eq!(value["response"]["complete"], true);
        assert_eq!(value["response"]["stdout_bytes"], 5);
        assert_eq!(value["response"]["stderr_bytes"], 3);
        assert_eq!(value["response"]["received_stdout_bytes"], 5);
        assert_eq!(value["response"]["stdout_sha384_hex"], "ab");
        assert_eq!(response_exit_code(&value), 3);
        assert_eq!(value["audit"]["jti"], "j");
        // Incomplete final marks partial output with counts.
        let body = [
            chunk_line(OutputStream::Stdout, 0, b"hel"),
            final_line(false),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        assert_eq!(value["response"]["stdout"], "hel");
        assert!(
            value["response"]["stderr"]
                .as_str()
                .unwrap()
                .contains("3 of 5 stdout bytes")
        );
        assert_eq!(value["response"]["complete"], false);
        // Incomplete output never exits with the command code.
        assert_eq!(response_exit_code(&value), EXIT_INCOMPLETE);
        // A whole-output result record is not part of the
        // streaming-only relay and is refused as unknown.
        let body = serde_json::json!({
            "type": "result",
            "response": {"jti": "j", "exit_code": 0, "stdout": "ok", "stderr": "", "timed_out": false},
            "audit": audit,
        })
        .to_string();
        assert!(assemble_command_lines(std::io::Cursor::new(body)).is_err());
        // Gap offset fails; an error record after chunks
        // preserves the partial output with a structured
        // error instead of discarding it.
        let body = chunk_line(OutputStream::Stdout, 5, b"world");
        assert!(assemble_command_lines(std::io::Cursor::new(body)).is_err());
        let body = [
            chunk_line(OutputStream::Stdout, 0, b"partial"),
            chunk_line(OutputStream::Stderr, 0, b"warn"),
            serde_json::json!({"type": "error", "error": "accepted_no_result"}).to_string(),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        assert_eq!(value["response"]["stdout"], "partial");
        assert_eq!(value["response"]["stderr"], "warn");
        assert_eq!(value["response"]["error"], "accepted_no_result");
        assert_eq!(value["response"]["complete"], false);
        assert_eq!(response_exit_code(&value), EXIT_TRANSPORT);
        // Revocation mid-command is cancellation, not transport.
        let body = [
            chunk_line(OutputStream::Stdout, 0, b"partial"),
            serde_json::json!({"type": "error", "error": "session_revoked"}).to_string(),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        assert_eq!(value["response"]["error"], "session_revoked");
        assert_eq!(value["response"]["cancelled"], true);
        assert_eq!(value["response"]["stdout"], "partial");
        assert_eq!(response_exit_code(&value), EXIT_CANCELLED);
        assert!(assemble_command_lines(std::io::Cursor::new("")).is_err());
    }

    #[test]
    fn assemble_command_lines_caps_json_output_and_flags_binary() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let chunk_line = |stream, offset, data: &[u8]| {
            serde_json::json!({"type": "chunk", "chunk": StreamChunk::new(stream, offset, data)})
                .to_string()
        };
        let final_line = |stdout_bytes: u64, stderr_bytes: u64| {
            serde_json::json!({
                "type": "final",
                "stream_final": StreamFinal {
                    exit_code: Some(0),
                    signal: None,
                    timed_out: false,
                    cancelled: false,
                    stdout_bytes,
                    stderr_bytes,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                "audit": {"jti": "j"},
                "complete": true,
            })
            .to_string()
        };
        // Large output: 20 chunks of 16 KiB = 320 KiB, past
        // the 256 KiB retained cap. Text is capped with an
        // explicit marker, totals and flags are exact, and
        // valid text is not flagged binary.
        let chunk = vec![b'a'; 16 * 1024];
        let mut lines: Vec<String> = (0..20_u64)
            .map(|i| chunk_line(OutputStream::Stdout, i * 16 * 1024, &chunk))
            .collect();
        lines.push(final_line(20 * 16 * 1024, 0));
        let value = assemble_command_lines(std::io::Cursor::new(lines.join("\n"))).unwrap();
        let response = &value["response"];
        assert_eq!(response["stdout_bytes_received"], 20 * 16 * 1024);
        assert_eq!(response["stdout_truncated"], true);
        assert_eq!(response["stdout_binary"], false);
        assert_eq!(response["stderr_truncated"], false);
        let stdout = response["stdout"].as_str().unwrap();
        assert!(
            stdout.len() < MAX_JSON_OUTPUT_BYTES + 200,
            "{}",
            stdout.len()
        );
        assert!(
            stdout.contains(&format!(
                "retained first {MAX_JSON_OUTPUT_BYTES} of {} bytes",
                20 * 16 * 1024
            )),
            "truncation marker names retained and total counts"
        );
        // Binary output: NUL plus invalid UTF-8 on stdout,
        // an invalid sequence split across chunks on stderr.
        // Both are flagged, neither truncated.
        let body = [
            chunk_line(OutputStream::Stdout, 0, b"a\x00\xffb"),
            chunk_line(OutputStream::Stderr, 0, &[0xc3]),
            chunk_line(OutputStream::Stderr, 1, b"("),
            final_line(4, 2),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        let response = &value["response"];
        assert_eq!(response["stdout_binary"], true);
        assert_eq!(response["stderr_binary"], true);
        assert_eq!(response["stdout_truncated"], false);
        assert_eq!(response["stdout_bytes_received"], 4);
        // A multi-byte character split across chunks is
        // text, not binary, and reassembles exactly.
        let body = [
            chunk_line(OutputStream::Stdout, 0, &[0xc3]),
            chunk_line(OutputStream::Stdout, 1, &[0xa9]),
            final_line(2, 0),
        ]
        .join("\n");
        let value = assemble_command_lines(std::io::Cursor::new(body)).unwrap();
        assert_eq!(value["response"]["stdout_binary"], false);
        assert_eq!(value["response"]["stdout"], "\u{e9}");
    }

    #[test]
    fn relay_line_cap_refuses_oversized_lines() {
        // One byte past the cap, with no newline: both command
        // consumers refuse it as a transport error instead of
        // buffering it whole, and plain mode writes nothing.
        let oversized = "x".repeat(MAX_RELAY_LINE_BYTES + 1);
        let err = assemble_command_lines(std::io::Cursor::new(oversized.clone())).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        let (mut out, mut err_writer) = (Vec::new(), Vec::new());
        let err =
            stream_command_lines_plain(std::io::Cursor::new(oversized), &mut out, &mut err_writer)
                .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        assert!(out.is_empty() && err_writer.is_empty());
        // A line exactly at the cap still parses: a final
        // record padded with trailing JSON whitespace.
        let mut at_cap = serde_json::json!({
            "type": "final",
            "stream_final": {
                "exit_code": 0, "timed_out": false, "cancelled": false, "signal": null,
                "stdout_bytes": 0, "stderr_bytes": 0,
                "stdout_sha384_hex": "", "stderr_sha384_hex": "",
            },
            "audit": {},
            "complete": true,
        })
        .to_string();
        at_cap.push_str(&" ".repeat(MAX_RELAY_LINE_BYTES - at_cap.len()));
        assert_eq!(at_cap.len(), MAX_RELAY_LINE_BYTES);
        let value = assemble_command_lines(std::io::Cursor::new(at_cap)).unwrap();
        assert_eq!(value["response"]["exit_code"], 0);
    }

    #[test]
    fn capped_response_reads_refuse_over_cap_bodies() {
        // Exactly at the cap passes; one byte past it is a
        // transport error naming the cap, for both caps.
        for cap in [MAX_JSON_RESPONSE_BYTES, MAX_ERROR_BODY_BYTES] {
            let at_cap = vec![b'x'; cap];
            assert_eq!(
                read_capped(std::io::Cursor::new(at_cap), cap)
                    .unwrap()
                    .len(),
                cap
            );
            let over_cap = vec![b'x'; cap + 1];
            let err = read_capped(std::io::Cursor::new(over_cap), cap).unwrap_err();
            assert!(
                err.to_string().contains(&cap.to_string()),
                "error names the cap: {err}"
            );
        }
        // Error-body text trims and survives lossy UTF-8, and an
        // over-cap error body degrades to empty so the HTTP
        // status remains the primary error.
        assert_eq!(error_body_text(std::io::Cursor::new(b"  nope\n")), "nope");
        let over_cap = vec![b'x'; MAX_ERROR_BODY_BYTES + 1];
        assert_eq!(error_body_text(std::io::Cursor::new(over_cap)), "");
    }

    #[test]
    fn plain_relay_writes_chunks_incrementally_and_maps_exit() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};
        use std::cell::RefCell;
        use std::rc::Rc;

        // A reader that snapshots the stdout writer each time a
        // new relay line is pulled: chunk bytes must already be
        // written and flushed before the next line is read,
        // which is what makes count-to-5 print once a second
        // instead of all at the end.
        // Shared writer so the reader can observe it mid-stream.
        struct SharedWriter(Rc<RefCell<Vec<u8>>>);
        impl std::io::Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct SnapshottingReader {
            lines: std::collections::VecDeque<String>,
            current: std::io::Cursor<Vec<u8>>,
            stdout: Rc<RefCell<Vec<u8>>>,
            snapshots: Rc<RefCell<Vec<String>>>,
        }
        impl std::io::Read for SnapshottingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if usize::try_from(self.current.position()).unwrap_or(usize::MAX)
                    >= self.current.get_ref().len()
                {
                    self.snapshots
                        .borrow_mut()
                        .push(String::from_utf8_lossy(&self.stdout.borrow()).into_owned());
                    match self.lines.pop_front() {
                        Some(line) => self.current = std::io::Cursor::new(line.into_bytes()),
                        None => return Ok(0),
                    }
                }
                self.current.read(buf)
            }
        }
        impl std::io::BufRead for SnapshottingReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if usize::try_from(self.current.position()).unwrap_or(usize::MAX)
                    >= self.current.get_ref().len()
                {
                    self.snapshots
                        .borrow_mut()
                        .push(String::from_utf8_lossy(&self.stdout.borrow()).into_owned());
                    match self.lines.pop_front() {
                        Some(line) => self.current = std::io::Cursor::new(line.into_bytes()),
                        None => return Ok(&[]),
                    }
                }
                self.current.fill_buf()
            }
            fn consume(&mut self, amt: usize) {
                self.current.consume(amt);
            }
        }

        let chunk_line = |stream, offset, data: &[u8]| {
            serde_json::json!({"type": "chunk", "chunk": StreamChunk::new(stream, offset, data)})
                .to_string()
                + "\n"
        };
        let final_line = serde_json::json!({
            "type": "final",
            "stream_final": StreamFinal {
                exit_code: Some(3),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 4,
                stderr_bytes: 3,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            "audit": {},
            "complete": true,
        })
        .to_string()
            + "\n";
        let stdout = Rc::new(RefCell::new(Vec::new()));
        let snapshots = Rc::new(RefCell::new(Vec::new()));
        let reader = SnapshottingReader {
            lines: [
                chunk_line(OutputStream::Stdout, 0, b"1\n"),
                chunk_line(OutputStream::Stderr, 0, b"err"),
                chunk_line(OutputStream::Stdout, 2, b"2\n"),
                final_line,
            ]
            .into(),
            current: std::io::Cursor::new(Vec::new()),
            stdout: Rc::clone(&stdout),
            snapshots: Rc::clone(&snapshots),
        };
        let mut out_writer = SharedWriter(Rc::clone(&stdout));
        let mut stderr: Vec<u8> = Vec::new();
        let outcome = stream_command_lines_plain(reader, &mut out_writer, &mut stderr).unwrap();
        assert_eq!(outcome.exit_code, Some(3));
        assert_eq!(stdout.borrow().as_slice(), b"1\n2\n");
        assert_eq!(stderr, b"err");
        // "1\n" was visible before the final line was pulled.
        assert!(snapshots.borrow().iter().any(|s| s == "1\n"));
        assert_eq!(outcome_exit_code(&outcome), 3);
    }

    #[test]
    fn plain_relay_rejection_final_and_exit_mapping() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let chunk_line = |stream, offset, data: &[u8]| {
            serde_json::json!({"type": "chunk", "chunk": StreamChunk::new(stream, offset, data)})
                .to_string()
                + "
"
        };
        // A rejection streams its marker as a stderr chunk and
        // ends with a final carrying no exit code, signal,
        // timeout, or cancellation; that maps to the reserved
        // refusal code, never success or a command code.
        let marker = b"[musecutor: executor policy refused the command; not executed]";
        let body = [
            chunk_line(OutputStream::Stderr, 0, marker),
            serde_json::json!({
                "type": "final",
                "stream_final": StreamFinal {
                    exit_code: None,
                    timed_out: false,
                    cancelled: false,
                    signal: None,
                    stdout_bytes: 0,
                    stderr_bytes: u64::try_from(marker.len()).unwrap(),
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                "audit": {},
                "complete": true,
            })
            .to_string(),
        ]
        .join(
            "
",
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let outcome =
            stream_command_lines_plain(std::io::Cursor::new(body), &mut out, &mut err).unwrap();
        assert_eq!(out, [] as [u8; 0]);
        assert_eq!(err, marker);
        assert_eq!(outcome.exit_code, None);
        assert!(!outcome.timed_out);
        assert_eq!(outcome_exit_code(&outcome), EXIT_REJECTED);

        // Gap offset and error records still fail, after
        // writing nothing for the bad chunk.
        let body = chunk_line(OutputStream::Stdout, 5, b"world");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert!(
            stream_command_lines_plain(std::io::Cursor::new(body), &mut out, &mut err).is_err()
        );
        assert_eq!(out, [] as [u8; 0]);
    }

    #[test]
    fn exit_code_scheme_distinguishes_every_ending() {
        let base = PlainOutcome {
            exit_code: Some(0),
            timed_out: false,
            cancelled: false,
            signal: None,
            complete: true,
        };
        // Command codes pass through, including failure.
        assert_eq!(outcome_exit_code(&base), 0);
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: Some(1),
                ..base
            }),
            1
        );
        // Every other ending has its own reserved code.
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: None,
                timed_out: true,
                ..base
            }),
            EXIT_TIMED_OUT
        );
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: None,
                cancelled: true,
                ..base
            }),
            EXIT_CANCELLED
        );
        // Signal death follows the shell convention and is
        // distinct from cancellation and refusal.
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: None,
                signal: Some(9),
                ..base
            }),
            137
        );
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: None,
                ..base
            }),
            EXIT_REJECTED
        );
        // Incomplete output outranks even a clean exit 0 and
        // a timeout, so lost bytes are never silent.
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                complete: false,
                ..base
            }),
            EXIT_INCOMPLETE
        );
        assert_eq!(
            outcome_exit_code(&PlainOutcome {
                exit_code: None,
                timed_out: true,
                complete: false,
                ..base
            }),
            EXIT_INCOMPLETE
        );
        // Coordinator refusal vs transport failure.
        assert_eq!(
            error_exit_code(&ClientError::Refused("http status 403".to_owned())),
            EXIT_REFUSED
        );
        assert_eq!(
            error_exit_code(&ClientError::Transport("connection reset".to_owned())),
            EXIT_TRANSPORT
        );
    }

    #[test]
    fn plain_mode_markers_for_timeout_cancel_and_signal() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        // Plain mode honours timed_out/cancelled/signal with
        // markers and the reserved codes.
        let final_body = |stream_final: StreamFinal| {
            [
                serde_json::json!({
                    "type": "chunk",
                    "chunk": StreamChunk::new(OutputStream::Stdout, 0, b"out"),
                })
                .to_string(),
                serde_json::json!({
                    "type": "final",
                    "stream_final": stream_final,
                    "audit": {},
                    "complete": true,
                })
                .to_string(),
            ]
            .join("\n")
        };
        let mk_final = |timed_out, cancelled, signal| StreamFinal {
            exit_code: None,
            timed_out,
            cancelled,
            signal,
            stdout_bytes: 3,
            stderr_bytes: 0,
            stdout_sha384_hex: "ab".to_owned(),
            stderr_sha384_hex: "cd".to_owned(),
        };
        for (stream_final, marker, code) in [
            (mk_final(true, false, None), "timed out", EXIT_TIMED_OUT),
            (mk_final(false, true, None), "cancelled", EXIT_CANCELLED),
            (mk_final(false, false, Some(15)), "signal 15", 143),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let outcome = stream_command_lines_plain(
                std::io::Cursor::new(final_body(stream_final)),
                &mut out,
                &mut err,
            )
            .unwrap();
            assert_eq!(out, b"out");
            assert!(
                String::from_utf8_lossy(&err).contains(marker),
                "marker {marker} in {err:?}"
            );
            assert_eq!(outcome_exit_code(&outcome), code);
        }
        // A session_revoked error record is cancellation in
        // plain mode too, with partial output already written.
        let body = [
            serde_json::json!({
                "type": "chunk",
                "chunk": StreamChunk::new(OutputStream::Stdout, 0, b"out"),
            })
            .to_string(),
            serde_json::json!({"type": "error", "error": "session_revoked"}).to_string(),
        ]
        .join("\n");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let error =
            stream_command_lines_plain(std::io::Cursor::new(body), &mut out, &mut err).unwrap_err();
        assert_eq!(out, b"out");
        assert!(error.to_string().contains("session_revoked"), "{error}");
        assert_eq!(error_exit_code(&error), EXIT_CANCELLED);
    }

    fn fixture_token() -> String {
        let claims = serde_json::json!({
            "iss": "musecutor",
            "aud": "host-b",
            "machine": "host-b",
            "user": "carol",
            "sudo": false,
            "iat": NOW,
            "exp": NOW + 1800,
            "jti": "test-jti",
            "cnf": { "hybrid_thumbprint": "x" },
        });
        serde_json::json!({
            "payload": Base64UrlUnpadded::encode_string(
                serde_json::to_vec(&claims).unwrap().as_slice(),
            ),
            "signatures": [],
        })
        .to_string()
    }

    fn temp_session_path(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "musecutor-client-{name}-{}-{}.json",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
        ))
    }

    #[test]
    fn session_file_is_0600_and_round_trips() {
        let session = Session::from_seeds("request-1".to_owned(), [7_u8; 32], [9_u8; 32]);
        let token = fixture_token();
        let path = temp_session_path("round-trip");
        let metadata = write_new_session_file(&path, &session, &token).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = read_session_file(&path).unwrap();
        assert_eq!(loaded.request_id, "request-1");
        assert_eq!(loaded.token, token);
        let (ed_seed, ml_seed) = session.export_seeds();
        assert_eq!(loaded.ed25519_seed, ed_seed);
        assert_eq!(loaded.ml_dsa_65_seed, ml_seed);
        assert_eq!(loaded.session().unwrap().export_seeds(), (ed_seed, ml_seed));

        assert_eq!(metadata.machine, "host-b");
        assert_eq!(metadata.user, "carol");
        assert_eq!(metadata.expiry, NOW + 1800);
        assert!(!metadata.sudo);
        assert_eq!(metadata.jti, "test-jti");
        assert_eq!(loaded.version, SESSION_FILE_VERSION);
        // Remaining lifetime is exact at a supplied reading time.
        let at = token_metadata_at(&token, NOW + 60).unwrap();
        assert_eq!(at.remaining_secs, 1740);
        assert!(!at.sudo);
        // The printed metadata must carry no credential material.
        let printed = serde_json::to_string(&metadata).unwrap();
        let (ed_seed, ml_seed) = session.export_seeds();
        assert!(!printed.contains(&ed_seed));
        assert!(!printed.contains(&ml_seed));
        assert!(!printed.contains(&token));
        assert!(!printed.contains("seed"));

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn session_file_refuses_overwrite_and_open_permissions() {
        let session = Session::from_seeds("request-2".to_owned(), [3_u8; 32], [4_u8; 32]);
        let token = fixture_token();
        let path = temp_session_path("refusals");
        write_new_session_file(&path, &session, &token).unwrap();
        let before = std::fs::read(&path).unwrap();

        assert_eq!(
            write_new_session_file(&path, &session, &token),
            Err(ClientError::AlreadyExists)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_session_file(&path).err(), Some(ClientError::Io));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let link = temp_session_path("refusals-link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read_session_file(&link).err(), Some(ClientError::Io));
        std::fs::remove_file(&link).unwrap();

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn session_file_refuses_oversized_contents() {
        let path = temp_session_path("oversized");
        std::fs::write(&path, vec![b'x'; 64 * 1024 + 1]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_session_file(&path).err(), Some(ClientError::Invalid));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn stale_empty_reservation_is_named() {
        let path = temp_session_path("stale-reservation");
        // What a killed start-session leaves: empty, 0600.
        let file = create_session_file(&path).unwrap();
        drop(file);
        assert_eq!(
            create_session_file(&path).err(),
            Some(ClientError::StaleReservation)
        );
        assert!(
            ClientError::StaleReservation
                .to_string()
                .contains("stale empty reservation")
        );
        std::fs::remove_file(&path).unwrap();

        // A symlink to an empty file is not a reservation the
        // operator is told to delete.
        let target = temp_session_path("stale-target");
        std::fs::write(&target, b"").unwrap();
        let link = temp_session_path("stale-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            create_session_file(&link).err(),
            Some(ClientError::AlreadyExists)
        );
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_file(&target).unwrap();
    }

    #[test]
    fn session_file_version_is_required_and_checked() {
        let session = Session::from_seeds("request-3".to_owned(), [5_u8; 32], [6_u8; 32]);
        let token = fixture_token();
        let path = temp_session_path("versioned");
        write_new_session_file(&path, &session, &token).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&format!("\"version\":{SESSION_FILE_VERSION}")));

        // A future version is refused, not guessed at.
        let future = text.replace(
            &format!("\"version\":{SESSION_FILE_VERSION}"),
            "\"version\":99",
        );
        std::fs::write(&path, future).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_session_file(&path).err(), Some(ClientError::Invalid));

        // A pre-v1.0 file without the field is refused too.
        let unversioned = text.replace(&format!("\"version\":{SESSION_FILE_VERSION},"), "");
        std::fs::write(&path, unversioned).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_session_file(&path).err(), Some(ClientError::Invalid));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn transient_poll_failure_then_approval_succeeds() {
        let mut calls = 0_u32;
        let mut transient_seen = Vec::new();
        let outcome = poll_with_retry(
            || {
                calls += 1;
                match calls {
                    1 => Err(ClientError::Transport("connection reset".to_owned())),
                    2 => Err(ClientError::Http {
                        status: 503,
                        body: String::new(),
                    }),
                    3 => Err(ClientError::Http {
                        status: 429,
                        body: String::new(),
                    }),
                    4 => Ok(PollOutcome {
                        request: serde_json::json!({ "status": "pending" }),
                        token: None,
                    }),
                    _ => Ok(PollOutcome {
                        request: serde_json::json!({ "status": "approved" }),
                        token: Some("minted".to_owned()),
                    }),
                }
            },
            60,
            std::time::Duration::ZERO,
            |_| {},
            |error| transient_seen.push(error.to_string()),
        )
        .unwrap();
        assert_eq!(outcome.token.as_deref(), Some("minted"));
        assert_eq!(calls, 5);
        assert_eq!(transient_seen.len(), 3);
    }

    #[test]
    fn terminal_poll_outcomes_do_not_retry() {
        // Terminal HTTP refusal: one attempt, no retry.
        let mut calls = 0_u32;
        let failure = poll_with_retry(
            || {
                calls += 1;
                Err(ClientError::Http {
                    status: 401,
                    body: "unauthorized".to_owned(),
                })
            },
            60,
            std::time::Duration::ZERO,
            |_| {},
            |_| {},
        )
        .err();
        assert_eq!(calls, 1);
        assert!(matches!(failure, Some(PollFailure::Error(_))));

        // Denied status: terminal, named.
        let failure = poll_with_retry(
            || {
                Ok(PollOutcome {
                    request: serde_json::json!({ "status": "denied" }),
                    token: None,
                })
            },
            60,
            std::time::Duration::ZERO,
            |_| {},
            |_| {},
        )
        .err();
        assert_eq!(failure, Some(PollFailure::Terminal("denied".to_owned())));

        // Transient errors until the budget runs out: timed out,
        // carrying the last transient error.
        let failure = poll_with_retry(
            || Err(ClientError::Transport("down".to_owned())),
            3,
            std::time::Duration::ZERO,
            |_| {},
            |_| {},
        )
        .err();
        assert_eq!(
            failure,
            Some(PollFailure::TimedOut(Some(ClientError::Transport(
                "down".to_owned()
            ))))
        );
    }

    #[test]
    fn token_metadata_rejects_malformed_tokens() {
        assert_eq!(token_metadata("not json"), Err(ClientError::Invalid));
        assert_eq!(token_metadata("{}"), Err(ClientError::Invalid));
        assert_eq!(
            token_metadata(&serde_json::json!({ "payload": "!!!" }).to_string()),
            Err(ClientError::Invalid)
        );
    }

    #[test]
    fn request_and_poll_proofs_verify() {
        let session = Session::generate().unwrap();
        let request = build_session_request(
            &session,
            "host-b",
            "carol",
            false,
            None,
            "Check the host is alive.",
            NOW,
        )
        .unwrap();
        let body_json = serde_json::to_vec(&request.body).unwrap();
        verify_pop(
            &session.signing_key.verifying_key(),
            &request.proof,
            &ExpectedProof {
                jti: &request.body.request_id,
                method: "POST",
                path: "/v1/session-requests",
            },
            &body_json,
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();

        let elevated = build_command_proof(
            &session,
            "test-jti",
            b"{\"argv\":[\"id\"]}",
            "Check root identity.",
            NOW,
            true,
        )
        .unwrap();
        assert!(elevated.payload.elevate);
        verify_pop(
            &session.signing_key.verifying_key(),
            &elevated,
            &ExpectedProof {
                jti: "test-jti",
                method: "POST",
                path: "/v1/commands",
            },
            b"{\"argv\":[\"id\"]}",
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();
        let plain = build_command_proof(
            &session,
            "test-jti",
            b"{\"argv\":[\"id\"]}",
            "Check identity.",
            NOW,
            false,
        )
        .unwrap();
        assert!(!plain.payload.elevate);

        let poll = build_poll_proof(&session, "Poll for approval.", NOW).unwrap();
        verify_pop(
            &session.signing_key.verifying_key(),
            &poll,
            &ExpectedProof {
                jti: &session.request_id,
                method: "POST",
                path: &format!("/v1/session-requests/{}/poll", session.request_id),
            },
            session.request_id.as_bytes(),
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();
    }
    #[test]
    fn overlong_purpose_names_the_cap_and_length() {
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let purpose = "x".repeat(MAX_PURPOSE_CHARS + 1);
        let error = build_command_proof(&session, "jti", b"{}", &purpose, NOW, false)
            .expect_err("overlong purpose refused");
        let message = error.to_string();
        assert!(message.starts_with("purpose_invalid:"), "{message}");
        assert!(
            message.contains(&MAX_PURPOSE_CHARS.to_string()),
            "{message}"
        );
        assert!(
            message.contains(&(MAX_PURPOSE_CHARS + 1).to_string()),
            "{message}"
        );
    }

    #[test]
    fn root_certificates_add_ssl_cert_file_to_webpki() {
        use base64ct::{Base64, Encoding as _};
        let webpki = Transport::root_certificates(None).unwrap();
        assert_eq!(webpki.len(), webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());

        // Re-encode one webpki root as PEM, standing in for an
        // egress-proxy CA bundle named by SSL_CERT_FILE.
        let der = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let encoded = Base64::encode_string(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let path = temp_session_path("ssl-cert-file");
        std::fs::write(&path, &pem).unwrap();
        let combined = Transport::root_certificates(Some(&path)).unwrap();
        assert_eq!(combined.len(), webpki.len() + 1);
        std::fs::remove_file(&path).unwrap();

        // A certificate-free file is a loud error, not a fallback.
        std::fs::write(&path, "not a pem file\n").unwrap();
        assert!(matches!(
            Transport::root_certificates(Some(&path)),
            Err(ClientError::Transport(_))
        ));
        std::fs::remove_file(&path).unwrap();
    }
}

/// Validate a coordinator base URL before any credential or
/// proof travels to it (#390). The master bearer credential, the
/// capability credential and proofs, and transferred file
/// contents all ride this URL, so plaintext `http://` is refused
/// except to a loopback host (local development and the e2e
/// harness). Userinfo, a query, and a fragment are refused too:
/// userinfo would be a credential embedded in configuration, and
/// a query or fragment would be mangled into every request URL
/// built by appending a route path. The error never echoes the
/// URL, which may itself carry credentials.
///
/// # Errors
///
/// Returns [`ClientError::Transport`] naming the refusal reason
/// without echoing the URL.
pub fn validate_base_url(base_url: &str) -> Result<(), ClientError> {
    let refuse = |reason: &str| {
        Err(ClientError::Transport(format!(
            "coordinator base URL refused: {reason}"
        )))
    };
    if base_url.chars().any(|c| c.is_control() || c == ' ') {
        return refuse("contains whitespace or control characters");
    }
    let Some((scheme, rest)) = base_url.split_once("://") else {
        return refuse("missing scheme");
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return refuse("scheme must be https");
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return refuse("missing host");
    }
    if authority.contains('@') {
        return refuse("userinfo is not allowed");
    }
    if rest.contains('?') || rest.contains('#') {
        return refuse("query and fragment are not allowed");
    }
    // Split host and port, honouring bracketed IPv6 literals.
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return refuse("malformed IPv6 host");
        };
        if !tail.is_empty() && !valid_port(tail) {
            return refuse("malformed port");
        }
        host
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return refuse("malformed port");
                }
                host
            }
            None => authority,
        }
    };
    if host.is_empty() {
        return refuse("missing host");
    }
    if scheme == "http" && !is_loopback_host(host) {
        return refuse("http is only allowed to a loopback host; use https");
    }
    Ok(())
}

/// A `:port` tail after a bracketed IPv6 host is valid only as
/// a colon followed by digits.
fn valid_port(tail: &str) -> bool {
    tail.strip_prefix(':')
        .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// Loopback for the plaintext-HTTP exception: `localhost` (any
/// case, optional trailing dot) or a loopback IP literal. A
/// hostname that merely resolves to loopback does not qualify;
/// resolution is not consulted.
fn is_loopback_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// HTTP transport to the coordinator server. The bearer credential is
/// attached only to session-request create/poll calls, never to
/// command calls, and redirects are never followed on authenticated
/// requests.
/// Every request first passes [`validate_base_url`], so no
/// credential or proof travels over plaintext HTTP to a
/// non-loopback host (#390).
pub struct Transport {
    /// Base URL of the public server, no trailing slash.
    pub base_url: String,
    /// Bearer credential for create and poll, sent as-is in the
    /// `Authorization` header.
    pub bearer_token: String,
}

/// Poll outcome as returned by the server.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct PollOutcome {
    /// Stored request state.
    pub request: serde_json::Value,
    /// Minted capability token once approved.
    pub token: Option<String>,
}

/// Why polling for approval ended without a token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PollFailure {
    /// The request reached a terminal non-pending status
    /// (denied, expired, revoked); retrying cannot help.
    Terminal(String),
    /// A terminal poll error (HTTP 4xx other than 429, or a
    /// local error); retrying cannot help.
    Error(ClientError),
    /// The attempt budget ran out while still pending, possibly
    /// after transient errors; carries the last transient error
    /// when there was one. The session file reservation is the
    /// caller's to discard: the pending request has expired or
    /// is about to, so the token can no longer be recovered.
    TimedOut(Option<ClientError>),
}

/// Poll until approval, a terminal status or error, or the
/// attempt budget runs out. Transient poll errors (network
/// blip, HTTP 429, 5xx) are reported through `on_transient` and
/// retried: approval may land seconds later, and abandoning
/// the poll would burn the human's approval because the minted
/// token is only recoverable through this poll. `sleep` runs
/// before every attempt, including the first, matching the
/// coordinator's pending-request lifetime budget of
/// `max_attempts * interval`.
///
/// # Errors
///
/// Returns [`PollFailure`] naming why polling ended.
pub fn poll_with_retry<F, S, R>(
    mut poll: F,
    max_attempts: u32,
    interval: std::time::Duration,
    mut sleep: S,
    mut on_transient: R,
) -> Result<PollOutcome, PollFailure>
where
    F: FnMut() -> Result<PollOutcome, ClientError>,
    S: FnMut(std::time::Duration),
    R: FnMut(&ClientError),
{
    let mut last_transient = None;
    for _ in 0..max_attempts {
        sleep(interval);
        match poll() {
            Ok(outcome) => {
                if outcome.token.is_some() {
                    return Ok(outcome);
                }
                let status = outcome
                    .request
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("pending");
                if status != "pending" {
                    return Err(PollFailure::Terminal(status.to_owned()));
                }
            }
            Err(error) if error.is_transient() => {
                on_transient(&error);
                last_transient = Some(error);
            }
            Err(error) => return Err(PollFailure::Error(error)),
        }
    }
    Err(PollFailure::TimedOut(last_transient))
}

/// Maximum bytes in one coordinator NDJSON relay line the
/// client will buffer (#366). The largest legitimate record
/// is a chunk carrying 18 KiB raw (24 KiB base64url) plus JSON
/// overhead, and final/result/ack/trailer records are bounded
/// by the 32 KiB channel frame shape, so 128 KiB leaves ample
/// headroom while keeping a compromised or malfunctioning
/// coordinator from making the client allocate an unbounded
/// single line before any parsing or offset check runs.
pub(crate) const MAX_RELAY_LINE_BYTES: usize = 128 * 1024;

/// Maximum bytes in one coordinator JSON response body the
/// client will buffer (#478). The largest legitimate body is
/// a poll response carrying the minted dual-signed token
/// (about 5 KiB) plus metadata, so 128 KiB leaves ample
/// headroom; ureq's own default would allow 10 MB.
pub(crate) const MAX_JSON_RESPONSE_BYTES: usize = 128 * 1024;

/// Maximum bytes of each output stream the client retains
/// when assembling a command result in JSON mode (#558).
/// Bytes past the cap are counted and discarded, never
/// buffered: a flooding command cannot grow client memory
/// without bound, and the result carries an explicit
/// truncation marker plus total byte counts. Plain mode
/// streams exact bytes and is not capped.
pub(crate) const MAX_JSON_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum bytes of a non-success coordinator response body
/// the client will buffer for its error message (#478).
/// Server error objects are a few hundred bytes.
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Read at most `cap + 1` bytes from `reader`; a body longer
/// than `cap` is a transport error naming the cap, and
/// allocation stays bounded by the cap however much the peer
/// sends.
fn read_capped(reader: impl std::io::Read, cap: usize) -> Result<Vec<u8>, ClientError> {
    let limit = u64::try_from(cap + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    if bytes.len() > cap {
        return Err(ClientError::Transport(format!(
            "coordinator response body exceeds {cap} bytes"
        )));
    }
    Ok(bytes)
}

/// Read a non-success response body for the error message,
/// capped at [`MAX_ERROR_BODY_BYTES`]; an over-cap or
/// unreadable body degrades to empty rather than masking the
/// HTTP status, which is the primary error.
fn error_body_text(reader: impl std::io::Read) -> String {
    match read_capped(reader, MAX_ERROR_BODY_BYTES) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(_) => String::new(),
    }
}

/// Iterator over NDJSON relay lines, each at most
/// [`MAX_RELAY_LINE_BYTES`] bytes excluding the newline. An
/// over-cap line yields one transport error and ends the
/// iteration; allocation stays bounded by the cap however
/// much the peer sends without a newline, unlike
/// [`std::io::BufRead::lines`].
pub(crate) struct BoundedLines<R> {
    reader: R,
    done: bool,
}

/// Wrap `reader` in a [`BoundedLines`] iterator.
pub(crate) fn bounded_lines<R: std::io::BufRead>(reader: R) -> BoundedLines<R> {
    BoundedLines {
        reader,
        done: false,
    }
}

impl<R: std::io::BufRead> Iterator for BoundedLines<R> {
    type Item = Result<String, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        // Read at most cap + 2 bytes: a cap-sized line plus its
        // newline is legitimate, anything longer is refused
        // without buffering the rest.
        let limit = u64::try_from(MAX_RELAY_LINE_BYTES + 2).unwrap_or(u64::MAX);
        let mut bytes: Vec<u8> = Vec::new();
        let read = self
            .reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut bytes);
        match read {
            Err(e) => {
                self.done = true;
                Some(Err(ClientError::Transport(e.to_string())))
            }
            Ok(0) => {
                self.done = true;
                None
            }
            Ok(_) => {
                let has_newline = bytes.last() == Some(&b'\n');
                if has_newline {
                    bytes.pop();
                    if bytes.last() == Some(&b'\r') {
                        bytes.pop();
                    }
                }
                if bytes.len() > MAX_RELAY_LINE_BYTES {
                    self.done = true;
                    return Some(Err(ClientError::Transport(format!(
                        "relay line exceeds {MAX_RELAY_LINE_BYTES} bytes"
                    ))));
                }
                if let Ok(line) = String::from_utf8(bytes) {
                    Some(Ok(line))
                } else {
                    self.done = true;
                    Some(Err(ClientError::Transport(
                        "relay line is not valid UTF-8".to_owned(),
                    )))
                }
            }
        }
    }
}

/// One output stream accumulated for JSON mode (#558):
/// retains at most [`MAX_JSON_OUTPUT_BYTES`] prefix bytes,
/// counts every byte received, and detects binary content
/// (NUL bytes or invalid UTF-8) incrementally over the
/// whole stream, including bytes past the cap and
/// multi-byte sequences split across chunks, so binary
/// output is flagged instead of silently presented as
/// exact text. There is no base64 mode; plain mode streams
/// exact bytes.
#[derive(Default)]
struct CappedOutput {
    retained: Vec<u8>,
    total: u64,
    binary: bool,
    /// Incomplete UTF-8 tail (at most 3 bytes) awaiting the
    /// next chunk.
    pending: Vec<u8>,
}

impl CappedOutput {
    fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        let room = MAX_JSON_OUTPUT_BYTES.saturating_sub(self.retained.len());
        self.retained
            .extend_from_slice(&bytes[..room.min(bytes.len())]);
        if self.binary {
            return;
        }
        if bytes.contains(&0) {
            self.binary = true;
            self.pending.clear();
            return;
        }
        let mut combined = std::mem::take(&mut self.pending);
        combined.extend_from_slice(bytes);
        match std::str::from_utf8(&combined) {
            Ok(_) => {}
            Err(e) if e.error_len().is_some() => {
                self.binary = true;
            }
            Err(e) => {
                self.pending = combined[e.valid_up_to()..].to_vec();
            }
        }
    }

    fn truncated(&self) -> bool {
        self.total > self.retained.len() as u64
    }

    fn is_binary(&self) -> bool {
        // A dangling incomplete UTF-8 sequence at end of
        // stream is invalid UTF-8.
        self.binary || !self.pending.is_empty()
    }

    /// Retained prefix as text: exact when the stream is
    /// valid UTF-8 (a multi-byte sequence split by the cap
    /// is trimmed, not replaced), lossy only when the
    /// stream is flagged binary.
    fn text(&self) -> String {
        if self.is_binary() {
            return String::from_utf8_lossy(&self.retained).into_owned();
        }
        match std::str::from_utf8(&self.retained) {
            Ok(text) => text.to_owned(),
            Err(e) => String::from_utf8_lossy(&self.retained[..e.valid_up_to()]).into_owned(),
        }
    }
}

/// Build the `{response, audit}` JSON object for a finished
/// command (#558): capped stream text with truncation and
/// incomplete markers, total byte counts, truncation and
/// binary flags.
fn json_command_result(
    stdout: &CappedOutput,
    stderr: &CappedOutput,
    stream_final: &musecutor_protocol::stream::StreamFinal,
    audit: &serde_json::Value,
    complete: bool,
) -> serde_json::Value {
    use std::fmt::Write as _;

    let mut stdout_text = stdout.text();
    if stdout.truncated() {
        let _ = write!(
            stdout_text,
            "\n[musecutor: stdout truncated in JSON mode: retained first {} of {} bytes; use --plain for exact output]",
            stdout.retained.len(),
            stdout.total,
        );
    }
    let mut stderr_text = stderr.text();
    if stderr.truncated() {
        let _ = write!(
            stderr_text,
            "\n[musecutor: stderr truncated in JSON mode: retained first {} of {} bytes; use --plain for exact output]",
            stderr.retained.len(),
            stderr.total,
        );
    }
    if !complete {
        let _ = write!(
            stderr_text,
            "[musecutor: streamed output incomplete: received {} of {} stdout bytes and {} of {} stderr bytes]",
            stdout.total, stream_final.stdout_bytes, stderr.total, stream_final.stderr_bytes,
        );
    }
    serde_json::json!({
        "response": {
            "jti": audit.get("jti").cloned().unwrap_or_default(),
            "exit_code": stream_final.exit_code,
            "signal": stream_final.signal,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "stdout_bytes_received": stdout.total,
            "stderr_bytes_received": stderr.total,
            "stdout_truncated": stdout.truncated(),
            "stderr_truncated": stderr.truncated(),
            "stdout_binary": stdout.is_binary(),
            "stderr_binary": stderr.is_binary(),
            "timed_out": stream_final.timed_out,
            "cancelled": stream_final.cancelled,
            "complete": complete,
            "stdout_bytes": stream_final.stdout_bytes,
            "stderr_bytes": stream_final.stderr_bytes,
            "received_stdout_bytes": stdout.total,
            "received_stderr_bytes": stderr.total,
            "stdout_sha384_hex": stream_final.stdout_sha384_hex,
            "stderr_sha384_hex": stream_final.stderr_sha384_hex,
        },
        "audit": audit.clone(),
    })
}

/// Assemble one command's NDJSON relay lines incrementally
/// (#68): chunk records append per stream at their byte
/// offset as they arrive, and the final record completes
/// with exit state and audit. Streaming is the only output
/// mode; a rejection arrives as a stderr marker chunk and a
/// final with no exit code. The returned shape is the same
/// `{response, audit}` object the route returned before
/// incremental relay. Each stream retains at most
/// [`MAX_JSON_OUTPUT_BYTES`] bytes (#558): past the cap the
/// text carries an explicit truncation marker and the
/// response carries `stdout_truncated`/`stderr_truncated`,
/// `stdout_bytes_received`/`stderr_bytes_received` total
/// counts, and `stdout_binary`/`stderr_binary` flags when
/// the stream is not valid UTF-8 text, so capped or binary
/// output is never presented as exact. An incomplete final
/// appends an explicit marker naming received and total
/// byte counts instead of presenting partial output as
/// whole; an error record, a gap or duplicate offset, or
/// end of body without a final record is a transport error.
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on malformed or
/// over-cap lines, offset gaps, error records, or truncated
/// bodies.
pub fn assemble_command_lines(
    reader: impl std::io::BufRead,
) -> Result<serde_json::Value, ClientError> {
    use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

    let mut stdout = CappedOutput::default();
    let mut stderr = CappedOutput::default();
    for line in bounded_lines(reader) {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&line)
            .map_err(|e| ClientError::Transport(format!("malformed relay line: {e}")))?;
        match value.get("type").and_then(serde_json::Value::as_str) {
            Some("chunk") => {
                let chunk: StreamChunk =
                    serde_json::from_value(value.get("chunk").cloned().unwrap_or_default())
                        .map_err(|e| ClientError::Transport(format!("malformed chunk: {e}")))?;
                let bytes = chunk
                    .data_bytes()
                    .map_err(|_| ClientError::Transport("malformed chunk data".to_owned()))?;
                let target = match chunk.stream {
                    OutputStream::Stdout => &mut stdout,
                    OutputStream::Stderr => &mut stderr,
                };
                if chunk.offset != target.total {
                    return Err(ClientError::Transport(format!(
                        "stream offset gap: expected {}, got {}",
                        target.total, chunk.offset
                    )));
                }
                target.push(&bytes);
            }
            Some("final") => {
                let stream_final: StreamFinal =
                    serde_json::from_value(value.get("stream_final").cloned().unwrap_or_default())
                        .map_err(|e| ClientError::Transport(format!("malformed final: {e}")))?;
                let audit = value.get("audit").cloned().unwrap_or_default();
                let complete = value
                    .get("complete")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                return Ok(json_command_result(
                    &stdout,
                    &stderr,
                    &stream_final,
                    &audit,
                    complete,
                ));
            }
            Some("error") => {
                // Preserve whatever output already arrived: the
                // partial streams plus a structured error field
                // tell the operator exactly what ran and what
                // was lost, instead of discarding the output.
                let error = value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                return Ok(partial_error_response(&stdout, &stderr, error));
            }
            _ => {
                return Err(ClientError::Transport("unknown relay line type".to_owned()));
            }
        }
    }
    if stdout.total == 0 && stderr.total == 0 {
        Err(ClientError::Transport(
            "command relay ended without a final record".to_owned(),
        ))
    } else {
        Ok(partial_error_response(
            &stdout,
            &stderr,
            "relay_ended_without_final",
        ))
    }
}

/// JSON response for a relay that ended in an error record (or
/// truncation) after some output: partial streams preserved,
/// `complete` false, no exit state, and the relay error named
/// in the structured `error` field.
fn partial_error_response(
    stdout: &CappedOutput,
    stderr: &CappedOutput,
    error: &str,
) -> serde_json::Value {
    serde_json::json!({
        "response": {
            "jti": serde_json::Value::Null,
            "exit_code": serde_json::Value::Null,
            "signal": serde_json::Value::Null,
            "stdout": stdout.text(),
            "stderr": stderr.text(),
            "stdout_bytes_received": stdout.total,
            "stderr_bytes_received": stderr.total,
            "stdout_truncated": stdout.truncated(),
            "stderr_truncated": stderr.truncated(),
            "stdout_binary": stdout.is_binary(),
            "stderr_binary": stderr.is_binary(),
            "timed_out": false,
            "cancelled": error == "session_revoked",
            "complete": false,
            "error": error,
            "received_stdout_bytes": stdout.total,
            "received_stderr_bytes": stderr.total,
        },
        "audit": serde_json::Value::Null,
    })
}

/// Build the exact JSON body `POST /v1/commands` expects:
/// capability token, dual-signed proof of possession, and the
/// command. The proof covers the serialized command, the
/// purpose, and the elevate flag. No session seed material is
/// in the body; the token and proof are credential material
/// until the proof goes stale.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG, validation, or serialization
/// failure.
#[allow(clippy::too_many_arguments)]
pub fn command_request_body(
    session: &Session,
    token: &str,
    jti: &str,
    command: &serde_json::Value,
    purpose: &str,
    now: i64,
    elevate: bool,
) -> Result<serde_json::Value, ClientError> {
    let body = serde_json::to_vec(command).map_err(|_| ClientError::Serialize)?;
    let proof = build_command_proof(session, jti, &body, purpose, now, elevate)?;
    Ok(serde_json::json!({
        "token": token,
        "proof": proof,
        "command": command,
    }))
}

/// Quote one argument for a POSIX shell: wrap in single quotes
/// and escape embedded single quotes as `'\''`, so no byte of
/// the argument is interpreted by the shell.
#[must_use]
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Render the `run-command` request as one shell-quoted `curl`
/// command line, for operators who want to send it themselves.
/// The body is exactly what [`Transport::command`] posts, token
/// and proof included; session seeds never appear. The proof
/// carries a fresh nonce and timestamp, so the printed command
/// must be run promptly and cannot be replayed once used or
/// stale. Treat the output as a credential until then.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG, validation, or serialization
/// failure.
#[allow(clippy::too_many_arguments)]
pub fn curl_command(
    base_url: &str,
    session: &Session,
    token: &str,
    jti: &str,
    command: &serde_json::Value,
    purpose: &str,
    now: i64,
    elevate: bool,
) -> Result<String, ClientError> {
    validate_base_url(base_url)?;
    let body = command_request_body(session, token, jti, command, purpose, now, elevate)?;
    let body = serde_json::to_string(&body).map_err(|_| ClientError::Serialize)?;
    let url = format!("{}/v1/commands", base_url.trim_end_matches('/'));
    Ok(format!(
        "curl -sS -X POST {} -H {} --data-raw {}",
        shell_quote(&url),
        shell_quote("Content-Type: application/json"),
        shell_quote(&body),
    ))
}

/// Outcome of a plain (local-style) command relay: the exit
/// state the client process itself should exit with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlainOutcome {
    /// Command exit code when it exited normally; `None` on
    /// timeout, cancellation, signal death, or rejection.
    pub exit_code: Option<i32>,
    /// Whether the command hit its timeout.
    pub timed_out: bool,
    /// Whether cancellation killed the command.
    pub cancelled: bool,
    /// Signal that killed the command, if it died by signal.
    pub signal: Option<i32>,
    /// Whether every output byte the executor produced
    /// reached this client.
    pub complete: bool,
}

/// Client process exit code: the relay failed in transport
/// (no usable answer: connection, TLS, malformed or truncated
/// relay, relay error record).
pub const EXIT_TRANSPORT: u8 = 120;
/// Client process exit code: the coordinator refused the
/// request with a non-success HTTP status.
pub const EXIT_REFUSED: u8 = 121;
/// Client process exit code: the command ran but output was
/// lost in relay (`complete` false); the partial output is
/// preserved and marked, never presented as whole.
pub const EXIT_INCOMPLETE: u8 = 122;
/// Client process exit code: the command hit its timeout
/// (the GNU `timeout` convention).
pub const EXIT_TIMED_OUT: u8 = 124;
/// Client process exit code: cancellation killed the command.
pub const EXIT_CANCELLED: u8 = 125;
/// Client process exit code: the executor refused the command
/// and nothing ran (final with no exit code, signal, timeout,
/// or cancellation).
pub const EXIT_REJECTED: u8 = 126;

/// Map a finished command outcome to this process's exit code
/// (#557), the same mapping in plain and JSON mode. A command
/// that exited passes its code through unchanged (including
/// 0); every other ending gets a distinct reserved code so
/// scripts and agents can branch without parsing output:
/// incomplete output [`EXIT_INCOMPLETE`] (it outranks the
/// ending, because lost bytes are what the operator must not
/// miss; the structured fields still name the ending),
/// timeout [`EXIT_TIMED_OUT`], cancellation
/// [`EXIT_CANCELLED`], signal death `128 + signal` (the shell
/// convention), executor refusal [`EXIT_REJECTED`]. A command
/// may itself exit with a reserved value; the JSON fields and
/// plain-mode markers disambiguate that case.
#[must_use]
pub fn outcome_exit_code(outcome: &PlainOutcome) -> u8 {
    if !outcome.complete {
        return EXIT_INCOMPLETE;
    }
    if outcome.timed_out {
        return EXIT_TIMED_OUT;
    }
    if outcome.cancelled {
        return EXIT_CANCELLED;
    }
    if let Some(signal) = outcome.signal {
        return u8::try_from(128_i32.saturating_add(signal)).unwrap_or(128);
    }
    match outcome.exit_code {
        Some(code) => u8::try_from(code).unwrap_or(1),
        None => EXIT_REJECTED,
    }
}

/// Map an assembled JSON command response (the
/// `{response, audit}` shape from [`assemble_command_lines`])
/// to this process's exit code, by the same scheme as
/// [`outcome_exit_code`]. A structured relay `error` field
/// (error record or truncation after partial output) is
/// [`EXIT_TRANSPORT`], except `session_revoked`, which is
/// [`EXIT_CANCELLED`]: the coordinator cancelled the work.
#[must_use]
pub fn response_exit_code(response: &serde_json::Value) -> u8 {
    let Some(inner) = response.get("response") else {
        return EXIT_TRANSPORT;
    };
    if let Some(error) = inner.get("error") {
        return if error.as_str() == Some("session_revoked") {
            EXIT_CANCELLED
        } else {
            EXIT_TRANSPORT
        };
    }
    let flag = |name: &str| {
        inner
            .get(name)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    outcome_exit_code(&PlainOutcome {
        exit_code: inner
            .get("exit_code")
            .and_then(serde_json::Value::as_i64)
            .and_then(|code| i32::try_from(code).ok()),
        timed_out: flag("timed_out"),
        cancelled: flag("cancelled"),
        signal: inner
            .get("signal")
            .and_then(serde_json::Value::as_i64)
            .and_then(|signal| i32::try_from(signal).ok()),
        complete: flag("complete"),
    })
}

/// Map a client error from a command run to this process's
/// exit code: coordinator refusal [`EXIT_REFUSED`], everything
/// else (transport, local input/session failures)
/// [`EXIT_TRANSPORT`] for transport and 1 for local failures
/// that never reached the coordinator.
#[must_use]
pub fn error_exit_code(error: &ClientError) -> u8 {
    match error {
        ClientError::Refused(_) | ClientError::Http { .. } => EXIT_REFUSED,
        ClientError::Cancelled(_) => EXIT_CANCELLED,
        ClientError::Transport(_) => EXIT_TRANSPORT,
        _ => 1,
    }
}

/// Relay one command's NDJSON lines to plain stdout/stderr
/// writers incrementally (#325): each chunk record's bytes are
/// written to the matching writer and flushed as the record
/// arrives, so output appears as the command produces it,
/// exactly as if it ran locally; no JSON wrapper is printed.
/// Offsets are checked per stream like
/// [`assemble_command_lines`]. An incomplete final appends
/// the same explicit marker to stderr. The returned outcome
/// carries the exit state for [`outcome_exit_code`].
///
/// # Errors
///
/// Returns [`ClientError::Transport`] on malformed lines,
/// offset gaps, error records, truncated bodies, or writer
/// I/O failure.
pub fn stream_command_lines_plain(
    reader: impl std::io::BufRead,
    stdout: &mut dyn std::io::Write,
    stderr: &mut dyn std::io::Write,
) -> Result<PlainOutcome, ClientError> {
    use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

    let write = |writer: &mut dyn std::io::Write, bytes: &[u8]| {
        writer
            .write_all(bytes)
            .and_then(|()| writer.flush())
            .map_err(|e| ClientError::Transport(e.to_string()))
    };
    let mut stdout_len: u64 = 0;
    let mut stderr_len: u64 = 0;
    for line in bounded_lines(reader) {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&line)
            .map_err(|e| ClientError::Transport(format!("malformed relay line: {e}")))?;
        match value.get("type").and_then(serde_json::Value::as_str) {
            Some("chunk") => {
                let chunk: StreamChunk =
                    serde_json::from_value(value.get("chunk").cloned().unwrap_or_default())
                        .map_err(|e| ClientError::Transport(format!("malformed chunk: {e}")))?;
                let bytes = chunk
                    .data_bytes()
                    .map_err(|_| ClientError::Transport("malformed chunk data".to_owned()))?;
                let (seen, writer): (&mut u64, &mut dyn std::io::Write) = match chunk.stream {
                    OutputStream::Stdout => (&mut stdout_len, stdout),
                    OutputStream::Stderr => (&mut stderr_len, stderr),
                };
                if chunk.offset != *seen {
                    return Err(ClientError::Transport(format!(
                        "stream offset gap: expected {seen}, got {}",
                        chunk.offset
                    )));
                }
                *seen += bytes.len() as u64;
                write(writer, &bytes)?;
            }
            Some("final") => {
                let stream_final: StreamFinal =
                    serde_json::from_value(value.get("stream_final").cloned().unwrap_or_default())
                        .map_err(|e| ClientError::Transport(format!("malformed final: {e}")))?;
                let complete = value
                    .get("complete")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if !complete {
                    write(
                        stderr,
                        format!(
                            "[musecutor: streamed output incomplete: received {stdout_len} of {} stdout bytes and {stderr_len} of {} stderr bytes]",
                            stream_final.stdout_bytes, stream_final.stderr_bytes,
                        )
                        .as_bytes(),
                    )?;
                }
                if stream_final.timed_out {
                    write(stderr, b"[musecutor: command timed out]")?;
                } else if stream_final.cancelled {
                    write(stderr, b"[musecutor: command cancelled]")?;
                } else if let Some(signal) = stream_final.signal {
                    write(
                        stderr,
                        format!("[musecutor: command killed by signal {signal}]").as_bytes(),
                    )?;
                }
                return Ok(PlainOutcome {
                    exit_code: stream_final.exit_code,
                    timed_out: stream_final.timed_out,
                    cancelled: stream_final.cancelled,
                    signal: stream_final.signal,
                    complete,
                });
            }
            Some("error") => {
                // Chunks already written stay written; the
                // error names why no final followed.
                let error = value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let message = format!("command relay error: {error}");
                return Err(if error == "session_revoked" {
                    ClientError::Cancelled(message)
                } else {
                    ClientError::Transport(message)
                });
            }
            _ => {
                return Err(ClientError::Transport("unknown relay line type".to_owned()));
            }
        }
    }
    Err(ClientError::Transport(
        "command relay ended without a final record".to_owned(),
    ))
}

/// HTTP timeout profile for one coordinator call (#547).
/// Every call bounds connection setup and each transport
/// read, so a wedged or silent coordinator fails with a
/// phase-named error instead of hanging the agent with
/// ambiguous state; calls with a bounded legitimate
/// duration also bound the total. A download's total is
/// deliberately unbounded (its size is unknown at start),
/// with the per-read idle bound as the operative limit.
#[derive(Clone, Copy)]
struct HttpTimeouts {
    /// End-to-end cap, when the call has one.
    global: Option<std::time::Duration>,
    /// Cap on each transport read (idle bound while
    /// streaming).
    per_read: std::time::Duration,
}

/// Session-request create/poll: small JSON both ways.
const JSON_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    global: Some(std::time::Duration::from_secs(45)),
    per_read: std::time::Duration::from_secs(30),
};

/// Command relay: the coordinator deadline is 130 seconds
/// and a silent command may legitimately produce nothing
/// for its whole 120-second timeout, so the idle bound
/// sits above that and the total above the relay deadline
/// plus connection setup.
const COMMAND_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    global: Some(std::time::Duration::from_secs(200)),
    per_read: std::time::Duration::from_secs(150),
};

/// Upload start: one acknowledgement record, itself
/// bounded server-side at 30 seconds.
const UPLOAD_START_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    global: Some(std::time::Duration::from_secs(90)),
    per_read: std::time::Duration::from_secs(60),
};

/// One upload chunk batch: at most 32 acknowledgements,
/// each bounded server-side at 30 seconds.
const UPLOAD_BATCH_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    global: Some(std::time::Duration::from_mins(20)),
    per_read: std::time::Duration::from_secs(90),
};

/// Download stream: size unknown at start, so no total
/// cap; chunks flow steadily and a 60-second idle gap is
/// a wedged peer, not a slow file.
const DOWNLOAD_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    global: None,
    per_read: std::time::Duration::from_secs(60),
};

/// Name the call and the timeout phase in a transport
/// error (#547), so the operator can tell a connect stall
/// from a silent response body and knows which transfer
/// was in flight.
fn transport_error(what: &str, error: &ureq::Error) -> ClientError {
    match error {
        ureq::Error::Timeout(phase) => {
            ClientError::Transport(format!("{what}: coordinator timeout during {phase}"))
        }
        other => ClientError::Transport(format!("{what}: {other}")),
    }
}

impl Transport {
    /// Root certificates for TLS: the webpki (Mozilla) roots,
    /// plus every PEM certificate in the file named by
    /// `SSL_CERT_FILE` when that variable is set and non-empty.
    /// A TLS-intercepting egress proxy presents certificates
    /// signed by its own CA, distributed exactly through
    /// `SSL_CERT_FILE`; trusting it in addition to (never
    /// instead of) the webpki roots keeps both the proxied and
    /// the direct route working. An unreadable or
    /// certificate-free `SSL_CERT_FILE` is a loud error, not a
    /// silent fallback.
    fn root_certs() -> Result<ureq::tls::RootCerts, ClientError> {
        let extra = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty());
        let certs = Self::root_certificates(extra.as_deref().map(std::path::Path::new))?;
        Ok(ureq::tls::RootCerts::new_with_certs(&certs))
    }

    fn root_certificates(
        ssl_cert_file: Option<&std::path::Path>,
    ) -> Result<Vec<ureq::tls::Certificate<'static>>, ClientError> {
        use ureq::tls::{Certificate, PemItem};
        let mut certs: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| Certificate::from_der(der.as_ref()).to_owned())
            .collect();
        if let Some(path) = ssl_cert_file {
            let pem = std::fs::read(path).map_err(|e| {
                ClientError::Transport(format!("SSL_CERT_FILE {}: {e}", path.display()))
            })?;
            let mut added = 0_usize;
            for item in ureq::tls::parse_pem(&pem) {
                match item {
                    Ok(PemItem::Certificate(cert)) => {
                        certs.push(cert);
                        added += 1;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return Err(ClientError::Transport(format!(
                            "SSL_CERT_FILE {}: {e}",
                            path.display()
                        )));
                    }
                }
            }
            if added == 0 {
                return Err(ClientError::Transport(format!(
                    "SSL_CERT_FILE {}: no PEM certificates",
                    path.display()
                )));
            }
        }
        Ok(certs)
    }

    fn agent(timeouts: HttpTimeouts) -> Result<ureq::Agent, ClientError> {
        Ok(ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            // Bounded phases on every call (#547): DNS,
            // connect (proxy and TLS included), request
            // send, response headers, and each transport
            // read, plus the profile's total where bounded.
            .timeout_resolve(Some(std::time::Duration::from_secs(10)))
            .timeout_connect(Some(std::time::Duration::from_secs(15)))
            .timeout_send_request(Some(std::time::Duration::from_secs(15)))
            .timeout_recv_response(Some(std::time::Duration::from_secs(30)))
            .timeout_per_read(Some(timeouts.per_read))
            .timeout_global(timeouts.global)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(Self::root_certs()?)
                    .build(),
            )
            .build()
            .new_agent())
    }

    /// POST JSON and decode the JSON response. Non-success
    /// status is an error carrying the status and the response
    /// body (the server's error object), so a 401/403/429 is
    /// distinguishable from a TLS or connection failure.
    fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        what: &str,
        path: &str,
        bearer: bool,
        body: &serde_json::Value,
    ) -> Result<T, ClientError> {
        validate_base_url(&self.base_url)?;
        let url = format!("{}{path}", self.base_url.trim_end_matches('/'));
        let mut request = Self::agent(JSON_TIMEOUTS)?.post(&url);
        if bearer {
            request = request.header("Authorization", &format!("Bearer {}", self.bearer_token));
        }
        let mut response = request
            .send_json(body)
            .map_err(|e| transport_error(what, &e))?;
        let status = response.status();
        if !status.is_success() {
            let text = error_body_text(response.body_mut().as_reader());
            return Err(ClientError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        let bytes = read_capped(response.body_mut().as_reader(), MAX_JSON_RESPONSE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// Create a session request.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP status
    /// or transport cause on failure.
    pub fn create_request(
        &self,
        request: &SessionRequest,
    ) -> Result<serde_json::Value, ClientError> {
        let body = serde_json::to_value(request).map_err(|_| ClientError::Serialize)?;
        self.post_json(
            "session request create",
            "/v1/session-requests",
            true,
            &body,
        )
    }

    /// Poll a session request for approval and the minted token.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP status
    /// or transport cause on failure.
    pub fn poll(
        &self,
        session: &Session,
        purpose: &str,
        now: i64,
    ) -> Result<PollOutcome, ClientError> {
        let proof = build_poll_proof(session, purpose, now)?;
        self.post_json(
            "session request poll",
            &format!("/v1/session-requests/{}/poll", session.request_id),
            true,
            &serde_json::json!({ "proof": proof }),
        )
    }

    /// Send a verified command and receive its output
    /// incrementally over the chunked NDJSON relay (#68),
    /// assembling the same `{response, audit}` shape. No
    /// bearer value on this route; the capability token and
    /// proof are the authority. `elevate` flags this one
    /// command for root execution.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP status
    /// or transport cause on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn command(
        &self,
        session: &Session,
        token: &str,
        jti: &str,
        command: &serde_json::Value,
        purpose: &str,
        now: i64,
        elevate: bool,
    ) -> Result<serde_json::Value, ClientError> {
        self.command_relay(
            session,
            token,
            jti,
            command,
            purpose,
            now,
            elevate,
            |reader| assemble_command_lines(reader),
        )
    }

    /// Send a verified command like [`Transport::command`],
    /// but relay its output plainly and incrementally to the
    /// given stdout/stderr writers (#325): chunk bytes are
    /// written and flushed as they arrive, with no JSON
    /// wrapper, and the outcome carries the exit state.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP status
    /// or transport cause on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn command_plain(
        &self,
        session: &Session,
        token: &str,
        jti: &str,
        command: &serde_json::Value,
        purpose: &str,
        now: i64,
        elevate: bool,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> Result<PlainOutcome, ClientError> {
        self.command_relay(
            session,
            token,
            jti,
            command,
            purpose,
            now,
            elevate,
            |reader| stream_command_lines_plain(reader, stdout, stderr),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn command_relay<T>(
        &self,
        session: &Session,
        token: &str,
        jti: &str,
        command: &serde_json::Value,
        purpose: &str,
        now: i64,
        elevate: bool,
        consume: impl FnOnce(&mut dyn std::io::BufRead) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        let body = command_request_body(session, token, jti, command, purpose, now, elevate)?;
        let body = serde_json::to_vec(&body).map_err(|_| ClientError::Serialize)?;
        self.post_ndjson("command", COMMAND_TIMEOUTS, "/v1/commands", &body, consume)
    }

    /// POST a JSON body and stream the NDJSON response
    /// into `consume` line by line as it arrives, never
    /// buffering the whole body. No bearer token travels
    /// on these routes; the capability token and proofs
    /// inside the body are the authority. Non-success
    /// status is an error carrying the status and the
    /// response body, as in `post_json`.
    fn post_ndjson<T>(
        &self,
        what: &str,
        timeouts: HttpTimeouts,
        path: &str,
        body: &[u8],
        consume: impl FnOnce(&mut dyn std::io::BufRead) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        validate_base_url(&self.base_url)?;
        let url = format!("{}{path}", self.base_url.trim_end_matches('/'));
        let mut response = Self::agent(timeouts)?
            .post(&url)
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| transport_error(what, &e))?;
        let status = response.status();
        if !status.is_success() {
            let text = error_body_text(response.body_mut().as_reader());
            return Err(ClientError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        let mut reader = std::io::BufReader::new(response.body_mut().as_reader());
        // Name the call on streaming failures too (#547): a
        // body-read timeout surfaces through the reader as
        // an I/O error carrying ureq's phase message.
        consume(&mut reader).map_err(|error| match error {
            ClientError::Transport(cause) => ClientError::Transport(format!("{what}: {cause}")),
            other => other,
        })
    }

    /// Download one prepared file over
    /// `POST /v1/transfers` (#58, #549): the command-shaped
    /// proof request goes up, NDJSON chunk
    /// records stream back into the receiver, and only a
    /// verified completion trailer lands the file. On
    /// failure the temp file is retained for resume
    /// except on abort or hash mismatch, which delete it;
    /// see [`transfer::receive_download`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP
    /// status, abort reason, or offset state on failure.
    pub fn transfer_download(
        &self,
        prepared: &mut transfer::PreparedDownload,
    ) -> Result<
        (
            std::path::PathBuf,
            musecutor_protocol::transfer::TransferTrailer,
        ),
        ClientError,
    > {
        let body = transfer::download_start_body(prepared.request());
        let body = serde_json::to_vec(&body).map_err(|_| ClientError::Serialize)?;
        self.post_ndjson(
            &format!("download transfer {}", prepared.transfer_id()),
            DOWNLOAD_TIMEOUTS,
            "/v1/transfers",
            &body,
            |reader| transfer::receive_download(prepared, reader),
        )
    }

    /// Upload one prepared file (#58): start at
    /// `POST /v1/transfers` for the executor's initial
    /// acknowledged offset, then stream windowed
    /// proof-signed chunk batches to
    /// `POST /v1/transfers/{transfer_id}/chunks` following
    /// the acknowledged offset until the executor confirms
    /// the landed size and SHA-384. Each batch proof is
    /// signed fresh from the system clock, bound to `jti`,
    /// so a long upload never presents a stale proof.
    /// Re-running with the same prepared upload resumes
    /// from the executor's retained offset.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] with the HTTP
    /// status, abort reason, or offset state on failure.
    pub fn transfer_upload(
        &self,
        session: &Session,
        jti: &str,
        prepared: &transfer::PreparedUpload,
    ) -> Result<musecutor_protocol::transfer::TransferTrailer, ClientError> {
        let body = transfer::transfer_start_body(prepared.request(), 0);
        let body = serde_json::to_vec(&body).map_err(|_| ClientError::Serialize)?;
        let initial_offset = self.post_ndjson(
            &format!("upload transfer {} start", prepared.transfer_id()),
            UPLOAD_START_TIMEOUTS,
            "/v1/transfers",
            &body,
            |reader| transfer::consume_upload_start(reader, prepared),
        )?;
        let chunks_path = format!("/v1/transfers/{}/chunks", prepared.transfer_id());
        transfer::drive_upload(
            session,
            jti,
            prepared,
            initial_offset,
            system_now_secs,
            |envelope, consume| {
                self.post_ndjson(
                    &format!("upload transfer {} batch", prepared.transfer_id()),
                    UPLOAD_BATCH_TIMEOUTS,
                    &chunks_path,
                    envelope,
                    consume,
                )
            },
        )
    }
}

/// Current Unix time in seconds for fresh batch proofs;
/// a clock before the epoch reads as 0 and the proof
/// freshness check refuses it loudly at the verifier.
fn system_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
