use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{
    ExpectedProof, MemoryNonceStore, ProofOfPossession, SessionVerifyingKey, verify_pop,
};
use musecutor_protocol::transfer::{
    DownloadRequest, TRANSFER_START_PATH, TransferStartError, UploadRequest,
    validate_download_start, validate_upload_start,
};
use musecutor_protocol::types::Claims;

use crate::{POP_MAX_AGE_SECS, RegistryRecord, ServerError, Store, lock_unpoisoned};

/// One command request as presented to the proxy.
pub struct CommandRequest<'a> {
    /// Capability token.
    pub token: &'a str,
    /// Dual-signed proof of possession.
    pub proof: &'a ProofOfPossession,
    /// HTTP method.
    pub method: &'a str,
    /// HTTP path.
    pub path: &'a str,
    /// Exact request body.
    pub body: &'a [u8],
}

/// Stage durations for one command verification, for timing logs.
///
/// Durations only: never token, proof, purpose, or command
/// material. `proof_verify` includes `nonce`, which is also
/// reported separately as its subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommandTiming {
    /// Both issuer signatures over the capability token.
    pub token_verify: Duration,
    /// Registry record lookup and exact claim matching.
    pub registry: Duration,
    /// Proof-of-possession verification, nonce included.
    pub proof_verify: Duration,
    /// Registry re-check and nonce check-and-record under
    /// the store lock, after lock-free signature
    /// verification (#552).
    pub nonce: Duration,
}

/// Verify one command request end to end at the proxy.
///
/// Checks, in order: both issuer signatures, expiry, active
/// registry record matching the claims exactly, session-key
/// binding, and dual-signed proof of possession with mandatory
/// purpose and replay-checked nonce. The executor repeats the
/// signature and binding checks independently.
///
/// Locking (#552): the store mutex is held only for the
/// registry lookup and, after lock-free signature
/// verification, for the still-active re-check plus nonce
/// recording. Unauthenticated input therefore cannot stall
/// approval, revocation, or the UI behind ML-DSA
/// verification, and a revocation landing during
/// verification is observed by the re-check before the
/// nonce is recorded.
///
/// # Errors
///
/// Returns [`ServerError`] on any failed check.
pub fn verify_command(
    store: &Mutex<Store>,
    issuer: &IssuerVerifyingKey,
    request: &CommandRequest<'_>,
    now: i64,
) -> Result<Claims, ServerError> {
    verify_command_timed(store, issuer, request, now).0
}

/// [`verify_command`] plus per-stage durations for timing logs.
///
/// The timing is returned on failure too, with stages that were
/// never reached left at zero.
pub fn verify_command_timed(
    store: &Mutex<Store>,
    issuer: &IssuerVerifyingKey,
    request: &CommandRequest<'_>,
    now: i64,
) -> (Result<Claims, ServerError>, CommandTiming) {
    let mut timing = CommandTiming::default();
    let (claims, _record, session_key) =
        match verify_token_and_registry(store, issuer, request.token, now, &mut timing) {
            Ok(verified) => verified,
            Err(err) => return (Err(err), timing),
        };
    if request.proof.payload.jti != claims.jti
        || request.proof.payload.method != request.method
        || request.proof.payload.path != request.path
    {
        return (Err(ServerError::Unauthorized), timing);
    }
    // Signatures verify lock-free against a throwaway nonce
    // store (#552): `verify_pop` records the nonce only
    // after every signature check passes, so the real
    // recording below is the replay gate, and two concurrent
    // copies of one proof race there, exactly one recording.
    let started = Instant::now();
    let mut throwaway = MemoryNonceStore::default();
    let verified = verify_pop(
        &session_key,
        request.proof,
        &ExpectedProof {
            jti: &claims.jti,
            method: request.method,
            path: request.path,
        },
        request.body,
        now,
        POP_MAX_AGE_SECS,
        &mut throwaway,
    );
    if verified.is_err() {
        timing.proof_verify = started.elapsed();
        return (Err(ServerError::Unauthorized), timing);
    }
    let nonce_started = Instant::now();
    let recorded = record_nonce_if_active(store, &claims, request.proof);
    timing.nonce = nonce_started.elapsed();
    timing.proof_verify = started.elapsed();
    match recorded {
        Ok(()) => (Ok(claims), timing),
        Err(err) => (Err(err), timing),
    }
}

/// Under one brief store lock (#552): re-check the registry
/// record is still active and matches the claims exactly,
/// then record the proof nonce. A revocation that landed
/// during lock-free verification refuses here and does not
/// burn the nonce.
fn record_nonce_if_active(
    store: &Mutex<Store>,
    claims: &Claims,
    proof: &ProofOfPossession,
) -> Result<(), ServerError> {
    let nonce = Base64UrlUnpadded::decode_vec(&proof.payload.nonce)
        .map_err(|_| ServerError::Unauthorized)?;
    let mut store = lock_unpoisoned(store);
    let record = store
        .registry_record(&claims.jti)?
        .ok_or(ServerError::Unauthorized)?;
    if !record_matches_claims(&record, claims) {
        return Err(ServerError::Unauthorized);
    }
    if store.check_and_record_nonce(&claims.jti, &nonce) {
        Ok(())
    } else {
        Err(ServerError::Unauthorized)
    }
}

/// Exact registry-to-claims matching shared by the first
/// lookup and the post-verification re-check (#552).
fn record_matches_claims(record: &RegistryRecord, claims: &Claims) -> bool {
    record.status == "active"
        && record.machine == claims.scope.machine
        && record.user == claims.scope.user
        && record.sudo == claims.scope.sudo
        && record.cnf_thumbprint == claims.cnf.hybrid_thumbprint
        && record.expires_at == claims.exp
}

/// Verify the capability token and its approved-session
/// registry record, shared by the command and transfer
/// routes: both issuer signatures, expiry, an active registry
/// record matching the claims exactly, and the session-key
/// binding. Returns the claims, the registry record (whose
/// session public keys are forwarded to the executor), and
/// the session verifying key. Stage durations accumulate into
/// `timing` for the command timing log; transfer verification
/// passes a throwaway timing.
///
/// Locking (#552): token signatures verify before the lock
/// is taken, the lock covers only the registry lookup, and
/// session-key construction and thumbprinting run after it
/// is released.
fn verify_token_and_registry(
    store: &Mutex<Store>,
    issuer: &IssuerVerifyingKey,
    token: &str,
    now: i64,
    timing: &mut CommandTiming,
) -> Result<(Claims, RegistryRecord, SessionVerifyingKey), ServerError> {
    let started = Instant::now();
    let claims = verify_claims(issuer, token).map_err(|_| {
        timing.token_verify = started.elapsed();
        ServerError::Unauthorized
    })?;
    timing.token_verify = started.elapsed();
    // Lifetime cap and future-`iat` bound are re-checked here, not
    // only at intake: a registry record inserted beside an
    // offline-minted token cannot widen either.
    if claims.validate_at(now).is_err() {
        return Err(ServerError::Unauthorized);
    }
    let started = Instant::now();
    let record = {
        let store = lock_unpoisoned(store);
        match store.registry_record(&claims.jti) {
            Ok(Some(record)) => record,
            Ok(None) => {
                timing.registry = started.elapsed();
                return Err(ServerError::Unauthorized);
            }
            Err(err) => {
                timing.registry = started.elapsed();
                return Err(err);
            }
        }
    };
    if !record_matches_claims(&record, &claims) {
        timing.registry = started.elapsed();
        return Err(ServerError::Unauthorized);
    }
    let Some(session_key) =
        crate::session_verifying_key(&record.ed25519_public_key, &record.ml_dsa_65_public_key)
    else {
        timing.registry = started.elapsed();
        return Err(ServerError::Unauthorized);
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        timing.registry = started.elapsed();
        return Err(ServerError::Unauthorized);
    }
    timing.registry = started.elapsed();
    Ok((claims, record, session_key))
}

/// Verify one upload start at the coordinator (#550).
///
/// Command-shaped, exactly like a download start: both
/// issuer signatures, expiry, an active registry record
/// matching the claims exactly, the session-key binding,
/// the root refusal from the claims, a structurally valid
/// `{transfer_id, path, size, sha384, mode, overwrite}`
/// body, and the dual-signed proof of possession bound to
/// the claims `jti`, `POST`, and the transfer start route,
/// elevation refused, with freshness and replay-checked
/// nonce. The executor repeats every check independently
/// before opening anything; verifying here keeps an
/// unverified upload from occupying a relay registration or
/// reaching an executor. Replaying a captured start body
/// refuses on the nonce; resume re-presents the identical
/// body under a fresh proof, a fresh session included.
/// Signature verification runs outside the store lock
/// (#552); the nonce records under one brief lock with the
/// still-active re-check, exactly like download.
///
/// Error mapping: path and mode refusals carry enumerated
/// codes ([`ServerError::Coded`]) the client prints
/// verbatim, other malformed bodies are
/// [`ServerError::Malformed`], a `root` upload is
/// `root_refused`, and every token, binding, or proof
/// failure is [`ServerError::Unauthorized`].
///
/// # Errors
///
/// Returns [`ServerError`] on any failed check.
pub fn verify_upload(
    store: &Mutex<Store>,
    issuer: &IssuerVerifyingKey,
    request: &UploadRequest,
    now: i64,
) -> Result<(Claims, RegistryRecord), ServerError> {
    let mut timing = CommandTiming::default();
    let (claims, record, session_key) =
        verify_token_and_registry(store, issuer, &request.token, now, &mut timing)?;
    if claims.scope.user == "root" {
        return Err(ServerError::Coded("root_refused"));
    }
    validate_upload_start(&request.body).map_err(|err| match err {
        TransferStartError::PathInvalid => ServerError::Coded("path_invalid"),
        TransferStartError::ModeInvalid => ServerError::Coded("mode_invalid"),
        TransferStartError::Malformed => ServerError::Malformed,
    })?;
    if request.proof.payload.jti != claims.jti
        || request.proof.payload.method != "POST"
        || request.proof.payload.path != TRANSFER_START_PATH
        || request.proof.payload.elevate
    {
        return Err(ServerError::Unauthorized);
    }
    let canonical = request
        .body
        .canonical_bytes()
        .map_err(|_| ServerError::Malformed)?;
    // Signatures verify lock-free against a throwaway nonce
    // store (#552); the real recording below, under one brief
    // lock with the still-active re-check, is the replay gate.
    let mut throwaway = MemoryNonceStore::default();
    verify_pop(
        &session_key,
        &request.proof,
        &ExpectedProof {
            jti: &claims.jti,
            method: "POST",
            path: TRANSFER_START_PATH,
        },
        &canonical,
        now,
        POP_MAX_AGE_SECS,
        &mut throwaway,
    )
    .map_err(|_| ServerError::Unauthorized)?;
    record_nonce_if_active(store, &claims, &request.proof)?;
    Ok((claims, record))
}

/// Verify one download start at the coordinator (#549).
///
/// Command-shaped: both issuer signatures, expiry, an active
/// registry record matching the claims exactly, the
/// session-key binding, the root refusal from the claims, a
/// structurally valid `{transfer_id, path, offset}` body, and
/// the dual-signed proof of possession bound to the claims
/// `jti`, `POST`, and the transfer start route, elevation
/// refused, with freshness and replay-checked nonce. The
/// executor repeats every check independently before opening
/// anything; verifying here keeps an unverified download from
/// occupying a relay registration or reaching an executor.
/// Replaying a captured start body refuses on the nonce.
///
/// Error mapping: a malformed body is
/// [`ServerError::Malformed`], a `root` download is
/// `root_refused`, and every token, binding, or
/// proof failure is [`ServerError::Unauthorized`].
///
/// # Errors
///
/// Returns [`ServerError`] on any failed check.
pub fn verify_download(
    store: &Mutex<Store>,
    issuer: &IssuerVerifyingKey,
    request: &DownloadRequest,
    now: i64,
) -> Result<(Claims, RegistryRecord), ServerError> {
    let mut timing = CommandTiming::default();
    let (claims, record, session_key) =
        verify_token_and_registry(store, issuer, &request.token, now, &mut timing)?;
    if claims.scope.user == "root" {
        return Err(ServerError::Coded("root_refused"));
    }
    validate_download_start(&request.body).map_err(|_| ServerError::Malformed)?;
    if request.proof.payload.jti != claims.jti
        || request.proof.payload.method != "POST"
        || request.proof.payload.path != TRANSFER_START_PATH
        || request.proof.payload.elevate
    {
        return Err(ServerError::Unauthorized);
    }
    let canonical = request
        .body
        .canonical_bytes()
        .map_err(|_| ServerError::Malformed)?;
    // Signatures verify lock-free against a throwaway nonce
    // store (#552); the real recording below, under one brief
    // lock with the still-active re-check, is the replay gate.
    let mut throwaway = MemoryNonceStore::default();
    verify_pop(
        &session_key,
        &request.proof,
        &ExpectedProof {
            jti: &claims.jti,
            method: "POST",
            path: TRANSFER_START_PATH,
        },
        &canonical,
        now,
        POP_MAX_AGE_SECS,
        &mut throwaway,
    )
    .map_err(|_| ServerError::Unauthorized)?;
    record_nonce_if_active(store, &claims, &request.proof)?;
    Ok((claims, record))
}

/// Verify one upload chunk-batch proof (#337).
///
/// The transfer ID in the route is never authority to
/// inject chunks: each batch is dual-signed fresh over the
/// canonical re-serialization of the batch object, bound to
/// the session `jti` the upload was admitted under, the
/// chunks route path, and the start purpose. Checks: an
/// active, unexpired registry record for that `jti`, the
/// proof naming exactly that `jti`, method, path, and
/// purpose, and the dual-signed proof of possession with
/// replay-checked nonce against the registry session keys.
/// Revocation or expiry between batches therefore stops
/// the upload at the next batch.
///
/// Locking (#552): signatures verify outside the store
/// lock; the lock covers the registry lookup and, after
/// verification, the still-active re-check plus nonce
/// recording.
///
/// # Errors
///
/// Returns [`ServerError::Unauthorized`] on any failed
/// check.
pub fn verify_transfer_batch(
    store: &Mutex<Store>,
    jti: &str,
    proof: &ProofOfPossession,
    path: &str,
    batch_bytes: &[u8],
    purpose: &str,
    now: i64,
) -> Result<(), ServerError> {
    let record = {
        let store = lock_unpoisoned(store);
        match store.registry_record(jti) {
            Ok(Some(record)) => record,
            Ok(None) => return Err(ServerError::Unauthorized),
            Err(err) => return Err(err),
        }
    };
    if record.status != "active" || now >= record.expires_at {
        return Err(ServerError::Unauthorized);
    }
    if proof.payload.purpose != purpose || proof.payload.elevate {
        return Err(ServerError::Unauthorized);
    }
    let Some(session_key) =
        crate::session_verifying_key(&record.ed25519_public_key, &record.ml_dsa_65_public_key)
    else {
        return Err(ServerError::Unauthorized);
    };
    if session_key.public_key().thumbprint().to_base64url() != record.cnf_thumbprint {
        return Err(ServerError::Unauthorized);
    }
    let mut throwaway = MemoryNonceStore::default();
    verify_pop(
        &session_key,
        proof,
        &ExpectedProof {
            jti,
            method: "POST",
            path,
        },
        batch_bytes,
        now,
        POP_MAX_AGE_SECS,
        &mut throwaway,
    )
    .map_err(|_| ServerError::Unauthorized)?;
    let nonce = Base64UrlUnpadded::decode_vec(&proof.payload.nonce)
        .map_err(|_| ServerError::Unauthorized)?;
    let mut store = lock_unpoisoned(store);
    let record = store
        .registry_record(jti)?
        .ok_or(ServerError::Unauthorized)?;
    if record.status != "active" || now >= record.expires_at {
        return Err(ServerError::Unauthorized);
    }
    if store.check_and_record_nonce(jti, &nonce) {
        Ok(())
    } else {
        Err(ServerError::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::IssuerSigningKey;
    use musecutor_protocol::pop::sign_pop;

    use super::*;
    use crate::Store;
    use crate::tests::{NOW, TOKEN, config, request, session};
    use crate::ui::ApprovalIntent;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(&Seed::from(
                [9; 32],
            )),
        }
    }

    #[test]
    fn verified_command_and_replay_rejection() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let intent = ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: NOW,
            approver_amr: vec!["pwd".to_owned()],
            approver_acr: None,
        };
        let (jti, token) = store
            .approve_and_mint(&config(), &intent, &issuer(), "musecutor", NOW, None)
            .unwrap();
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[3; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let store = Mutex::new(store);
        let claims = verify_command(
            &store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        )
        .unwrap();
        assert_eq!(claims.scope.machine, "host-b");
        // Replay of the same proof fails.
        assert!(
            verify_command(
                &store,
                &issuer().verifying_key(),
                &CommandRequest {
                    token: &token,
                    proof: &proof,
                    method: "POST",
                    path: "/v1/commands",
                    body,
                },
                NOW,
            )
            .is_err()
        );
        // Revocation blocks further commands.
        store.lock().unwrap().revoke(&jti).unwrap();
        let proof2 = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[4; 16],
            "Check the host is alive again.",
        )
        .unwrap();
        assert!(
            verify_command(
                &store,
                &issuer().verifying_key(),
                &CommandRequest {
                    token: &token,
                    proof: &proof2,
                    method: "POST",
                    path: "/v1/commands",
                    body,
                },
                NOW,
            )
            .is_err()
        );
    }

    fn approved() -> (Mutex<Store>, String, String) {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let intent = ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: NOW,
            approver_amr: vec!["pwd".to_owned()],
            approver_acr: None,
        };
        let (jti, token) = store
            .approve_and_mint(&config(), &intent, &issuer(), "musecutor", NOW, None)
            .unwrap();
        (Mutex::new(store), jti, token)
    }

    fn attempt(
        store: &Mutex<Store>,
        token: &str,
        proof_jti: &str,
        nonce: u8,
        now: i64,
    ) -> Result<Claims, crate::ServerError> {
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            proof_jti,
            "POST",
            "/v1/commands",
            body,
            now,
            &[nonce; 16],
            "Check the host is alive.",
        )
        .unwrap();
        verify_command(
            store,
            &issuer().verifying_key(),
            &CommandRequest {
                token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            now,
        )
    }

    #[test]
    fn exact_claim_matching_rejects_each_mismatch() {
        use musecutor_protocol::jws::{sign_claims, verify_claims};
        use musecutor_protocol::types::Cnf;

        let (store, jti, token) = approved();
        let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
        // Each variant is validly issuer-signed but disagrees with the
        // registry record in exactly one field.
        let mut variants = Vec::new();
        let mut machine = claims.clone();
        machine.scope.machine = "host-c".to_owned();
        machine.aud = "host-c".to_owned();
        variants.push(machine);
        let mut user = claims.clone();
        user.scope.user = "root".to_owned();
        variants.push(user);
        let mut sudo = claims.clone();
        sudo.scope.sudo = true;
        variants.push(sudo);
        let mut expiry = claims.clone();
        expiry.exp += 60;
        variants.push(expiry);
        let mut binding = claims.clone();
        binding.cnf = Cnf::from(musecutor_protocol::types::HybridThumbprint([1; 48]));
        variants.push(binding);
        for (index, variant) in variants.iter().enumerate() {
            let forged = sign_claims(&issuer(), variant).unwrap();
            assert_eq!(
                attempt(
                    &store,
                    &forged,
                    &jti,
                    20 + u8::try_from(index).unwrap(),
                    NOW
                ),
                Err(crate::ServerError::Unauthorized),
                "variant {index} must not verify"
            );
        }
        // A validly signed token whose jti has no registry record is
        // refused: issuer signature alone never executes.
        let mut unknown = claims.clone();
        unknown.jti = "unapproved-jti".to_owned();
        let forged = sign_claims(&issuer(), &unknown).unwrap();
        assert_eq!(
            attempt(&store, &forged, "unapproved-jti", 30, NOW),
            Err(crate::ServerError::Unauthorized)
        );
        // The genuine token still verifies after every rejection.
        assert!(attempt(&store, &token, &jti, 31, NOW).is_ok());
    }

    #[test]
    fn forged_command_flood_does_not_stall_revocation() {
        // #552: token signature verification runs outside the
        // store lock, so a flood of forged commands cannot
        // stall revocation beyond a small bound. The bound is
        // generous (the lock is only ever held for a registry
        // lookup on this path); it catches a regression to
        // verifying under the lock at flood scale.
        let (store, jti, token) = approved();
        let store = std::sync::Arc::new(store);
        let mut forged = token.clone();
        let last = forged.pop().unwrap();
        forged.push(if last == 'A' { 'B' } else { 'A' });
        let body: &'static [u8] = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[90; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = std::sync::Arc::clone(&store);
            let forged = forged.clone();
            let proof = proof.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    assert!(
                        verify_command(
                            &store,
                            &issuer().verifying_key(),
                            &CommandRequest {
                                token: &forged,
                                proof: &proof,
                                method: "POST",
                                path: "/v1/commands",
                                body,
                            },
                            NOW,
                        )
                        .is_err()
                    );
                }
            }));
        }
        let started = Instant::now();
        assert!(store.lock().unwrap().revoke(&jti).unwrap());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "revocation stalled {:?} under forged-command flood",
            started.elapsed()
        );
        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn registry_record_tampering_is_rejected() {
        let (store, jti, token) = approved();
        let record = store
            .lock()
            .unwrap()
            .registry_record(&jti)
            .unwrap()
            .unwrap();
        // Tamper with one stored field at a time, as a database-write
        // attacker could; the genuine token must stop verifying, and
        // restoring the field must make it verify again.
        let tamper: Vec<(&str, rusqlite::types::Value)> = vec![
            ("status", "pending".to_owned().into()),
            ("machine", "host-c".to_owned().into()),
            ("user", "root".to_owned().into()),
            ("sudo", 1_i64.into()),
            ("cnf_thumbprint", "A".repeat(64).into()),
            ("expires_at", (record.expires_at + 60).into()),
            ("ed25519_public_key", vec![9_u8; 32].into()),
            ("ml_dsa_65_public_key", vec![9_u8; 1952].into()),
            ("ed25519_public_key", vec![9_u8; 16].into()),
        ];
        let restore: Vec<(&str, rusqlite::types::Value)> = vec![
            ("status", record.status.clone().into()),
            ("machine", record.machine.clone().into()),
            ("user", record.user.clone().into()),
            ("sudo", i64::from(record.sudo).into()),
            ("cnf_thumbprint", record.cnf_thumbprint.clone().into()),
            ("expires_at", record.expires_at.into()),
            (
                "ed25519_public_key",
                record.ed25519_public_key.clone().into(),
            ),
            (
                "ml_dsa_65_public_key",
                record.ml_dsa_65_public_key.clone().into(),
            ),
            (
                "ed25519_public_key",
                record.ed25519_public_key.clone().into(),
            ),
        ];
        for (index, ((field, value), (_, original))) in tamper.into_iter().zip(restore).enumerate()
        {
            store
                .lock()
                .unwrap()
                .conn
                .execute(
                    &format!("UPDATE approved_sessions SET {field} = ?1 WHERE jti = ?2"),
                    rusqlite::params![value, jti],
                )
                .unwrap();
            let nonce = 40 + u8::try_from(index).unwrap();
            assert_eq!(
                attempt(&store, &token, &jti, nonce, NOW),
                Err(crate::ServerError::Unauthorized),
                "tampered {field} must not verify"
            );
            store
                .lock()
                .unwrap()
                .conn
                .execute(
                    &format!("UPDATE approved_sessions SET {field} = ?1 WHERE jti = ?2"),
                    rusqlite::params![original, jti],
                )
                .unwrap();
        }
        assert!(attempt(&store, &token, &jti, 60, NOW).is_ok());
    }

    #[test]
    fn timed_verification_reports_stage_durations() {
        let (store, jti, token) = approved();
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[80; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let (result, timing) = verify_command_timed(
            &store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        );
        assert!(result.is_ok());
        // Nonce recording is a subset of proof verification, and a
        // replay failure still reports the stages it reached.
        assert!(timing.proof_verify >= timing.nonce);
        let (replay, replay_timing) = verify_command_timed(
            &store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        );
        assert!(replay.is_err());
        assert!(replay_timing.proof_verify >= replay_timing.nonce);
    }

    #[test]
    fn expiry_boundary_is_exact() {
        let (store, jti, token) = approved();
        // One second before expiry the command verifies; at expiry and
        // after, the same genuine token is refused.
        assert!(attempt(&store, &token, &jti, 70, NOW + 899).is_ok());
        assert_eq!(
            attempt(&store, &token, &jti, 71, NOW + 900),
            Err(crate::ServerError::Unauthorized)
        );
        assert_eq!(
            attempt(&store, &token, &jti, 72, NOW + 901),
            Err(crate::ServerError::Unauthorized)
        );
    }

    fn upload_body() -> musecutor_protocol::transfer::UploadStart {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use sha2::{Digest, Sha384};

        musecutor_protocol::transfer::UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            size: 5,
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(b"hello")),
            mode: None,
            overwrite: false,
        }
    }

    fn upload_request(
        jti: &str,
        token: &str,
        nonce: u8,
        body: musecutor_protocol::transfer::UploadStart,
    ) -> UploadRequest {
        use base64ct::{Base64UrlUnpadded, Encoding};

        let public = session().verifying_key().public_key();
        let proof = sign_pop(
            &session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        UploadRequest {
            token: token.to_owned(),
            proof,
            body,
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
        }
    }

    #[test]
    fn verified_upload_and_replay_rejection() {
        let (store, jti, token) = approved();
        let request = upload_request(&jti, &token, 94, upload_body());
        let (claims, record) =
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).unwrap();
        assert_eq!(claims.scope.machine, "host-b");
        assert_eq!(record.user, "carol");
        // Replaying the captured start refuses on the nonce.
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
    }

    #[test]
    fn verified_download_and_replay_rejection() {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use musecutor_protocol::transfer::{DownloadRequest, DownloadStart};

        let (store, jti, token) = approved();
        let public = session().verifying_key().public_key();
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            offset: 5,
        };
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[95; 16],
            "Download the report to compare locally.",
        )
        .unwrap();
        let request = DownloadRequest {
            token: token.clone(),
            proof,
            body: body.clone(),
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
        };
        let (claims, record) =
            verify_download(&store, &issuer().verifying_key(), &request, NOW).unwrap();
        assert_eq!(claims.scope.machine, "host-b");
        assert_eq!(record.user, "carol");
        // Replaying the captured start refuses on the nonce.
        assert_eq!(
            verify_download(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
        // A proof over another offset does not authorize this
        // body, and the failed attempt burns no nonce.
        let mut tampered = request.clone();
        tampered.body.offset = 6;
        assert_eq!(
            verify_download(&store, &issuer().verifying_key(), &tampered, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
        // Revocation blocks downloads like commands.
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[96; 16],
            "Download the report to compare locally.",
        )
        .unwrap();
        store.lock().unwrap().revoke(&jti).unwrap();
        let request = DownloadRequest { proof, ..request };
        assert_eq!(
            verify_download(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
    }

    #[test]
    fn forged_transfer_without_registry_record_is_rejected() {
        use musecutor_protocol::jws::{sign_claims, verify_claims};

        // Leaked issuer keys alone: a validly signed token bound
        // to the attacker's session keys, with a validly signed
        // start proof, still cannot transfer without an approved
        // registry record for its `jti`.
        let (store, _jti, token) = approved();
        let mut forged_claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
        forged_claims.jti = "unapproved-jti".to_owned();
        let forged = sign_claims(&issuer(), &forged_claims).unwrap();
        let request = upload_request("unapproved-jti", &forged, 97, upload_body());
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
    }

    #[test]
    fn verified_transfer_batch_and_replay_rejection() {
        let (store, jti, _token) = approved();
        let path = "/v1/transfers/abc/chunks";
        let batch = br#"{"chunks":[],"trailer":null}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            path,
            batch,
            NOW,
            &[90; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        verify_transfer_batch(
            &store,
            &jti,
            &proof,
            path,
            batch,
            "Transfer the report for review.",
            NOW,
        )
        .unwrap();
        // Replay of the same batch proof fails.
        assert_eq!(
            verify_transfer_batch(
                &store,
                &jti,
                &proof,
                path,
                batch,
                "Transfer the report for review.",
                NOW,
            ),
            Err(crate::ServerError::Unauthorized)
        );
        // A proof bound to another purpose or path fails
        // before the nonce is consumed.
        for (proof_path, purpose, nonce) in [
            (
                "/v1/transfers/other/chunks",
                "Transfer the report for review.",
                91,
            ),
            (path, "Another purpose entirely.", 92),
        ] {
            let proof = sign_pop(
                &session(),
                &jti,
                "POST",
                proof_path,
                batch,
                NOW,
                &[nonce; 16],
                purpose,
            )
            .unwrap();
            assert_eq!(
                verify_transfer_batch(
                    &store,
                    &jti,
                    &proof,
                    path,
                    batch,
                    "Transfer the report for review.",
                    NOW,
                ),
                Err(crate::ServerError::Unauthorized)
            );
        }
        // Revocation stops the next batch.
        store.lock().unwrap().revoke(&jti).unwrap();
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            path,
            batch,
            NOW,
            &[93; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        assert_eq!(
            verify_transfer_batch(
                &store,
                &jti,
                &proof,
                path,
                batch,
                "Transfer the report for review.",
                NOW,
            ),
            Err(crate::ServerError::Unauthorized)
        );
    }

    #[test]
    fn upload_start_failures_map_to_proxy_errors() {
        let (store, jti, token) = approved();
        // Tampered body after signing: proof failure.
        let mut request = upload_request(&jti, &token, 98, upload_body());
        request.body.path = "/home/carol/other.txt".to_owned();
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
        // Enumerated path and mode refusals.
        let mut body = upload_body();
        body.path = "relative.txt".to_owned();
        let request = upload_request(&jti, &token, 99, body);
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Coded("path_invalid"))
        );
        let mut body = upload_body();
        body.mode = Some(0o1000);
        let request = upload_request(&jti, &token, 100, body);
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Coded("mode_invalid"))
        );
        // Revocation blocks uploads like commands.
        let request = upload_request(&jti, &token, 101, upload_body());
        store.lock().unwrap().revoke(&jti).unwrap();
        assert_eq!(
            verify_upload(&store, &issuer().verifying_key(), &request, NOW).map(|_| ()),
            Err(crate::ServerError::Unauthorized)
        );
    }
}
