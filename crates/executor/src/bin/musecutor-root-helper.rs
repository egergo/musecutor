//! Root helper: re-verifies elevated commands over Unix socket.
//!
//! Optional per host; only elevate-flagged commands reach it.
//! No network. Owns nonce store and authoritative audit log, and
//! enforces the root-owned sudo allowlist itself: both issuer
//! signatures, proof of possession, nonce, expiry, `sudo: true`,
//! elevate flag, and `claims.user` in
//! `MUSECUTOR_SUDO_ALLOWED_USERS` are all required.
//! Configuration is one clap derive struct: CLI flag overrides
//! environment variable overrides default. Environment:
//! machine, sudo allowlist, issuer public keys, audit log, plus
//! `MUSECUTOR_HELPER_SOCKET`. No configuration value is a
//! secret: issuer keys are public and only paths are configured.

use std::collections::HashSet;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use musecutor_executor::helper_loop::{HelperConnection, HelperLoop, HelperLoopConfig};
use musecutor_executor::{Policy, handle_command_streaming_sync, load_issuer_verifying_key};
use musecutor_protocol::helper::{HelperReply, HelperRequest};
use musecutor_protocol::jws::IssuerVerifyingKey;
use musecutor_protocol::pop::MemoryNonceStore;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Root helper configuration.
#[derive(Debug, Parser)]
#[command(name = "musecutor-root-helper", version = musecutor_protocol::version::VERSION_STRING, about = "Root helper: re-verifies elevated commands")]
struct Args {
    /// Machine this helper serves.
    #[arg(long, env = "MUSECUTOR_MACHINE")]
    machine: String,
    /// Users permitted to elevate, comma-separated.
    #[arg(long, env = "MUSECUTOR_SUDO_ALLOWED_USERS", value_delimiter = ',')]
    sudo_allowed_users: Vec<String>,
    /// Issuer key identifier.
    #[arg(long, env = "MUSECUTOR_ISSUER_KID")]
    issuer_kid: String,
    /// Issuer Ed25519 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE")]
    issuer_ed25519_public_key_file: PathBuf,
    /// Issuer ML-DSA-65 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE")]
    issuer_ml_dsa_65_public_key_file: PathBuf,
    /// Previous issuer key identifier, trusted only during
    /// planned rotation overlap; set with both previous
    /// public key files, or not at all.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_KID")]
    previous_issuer_kid: Option<String>,
    /// Previous issuer Ed25519 public key file.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE")]
    previous_issuer_ed25519_public_key_file: Option<PathBuf>,
    /// Previous issuer ML-DSA-65 public key file.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE")]
    previous_issuer_ml_dsa_65_public_key_file: Option<PathBuf>,
    /// Audit log path, appended as JSON lines.
    #[arg(
        long,
        env = "MUSECUTOR_AUDIT_LOG",
        default_value = "musecutor-audit.jsonl"
    )]
    audit_log: PathBuf,
    /// Unix socket path to bind.
    #[arg(
        long,
        env = "MUSECUTOR_HELPER_SOCKET",
        default_value = "/run/musecutor/helper.sock"
    )]
    helper_socket: PathBuf,
    /// Group granted connect access to the helper socket;
    /// the socket is mode 0660 with this group, else 0600.
    /// The executor user must be in this group when the
    /// helper runs as root.
    #[arg(long, env = "MUSECUTOR_HELPER_SOCKET_GROUP")]
    helper_socket_group: Option<String>,
}

/// Answer one helper request on its connection: ping, or
/// streaming execution whose chunk replies go out as output
/// is produced (closing the connection cancels the command)
/// followed by one final reply unless the connection is
/// already gone. Rejection reasons stay coarse.
fn handle_request(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_log: &std::path::Path,
    nonces: &mut MemoryNonceStore,
    request: HelperRequest,
    connection: &mut HelperConnection,
) {
    match request {
        HelperRequest::Ping => {
            connection.send(&HelperReply::Pong);
        }
        HelperRequest::ExecuteStreaming { request } => {
            match handle_command_streaming_sync(
                policy,
                issuer,
                audit_log,
                &request,
                now(),
                nonces,
                connection.peer(),
                connection.reply_timeout(),
            ) {
                Ok((outcome, audit)) => {
                    if !outcome.peer_gone {
                        connection.send(&HelperReply::StreamFinal {
                            stream_final: outcome.stream_final,
                            audit: Box::new(audit),
                        });
                    }
                }
                Err(_) => {
                    connection.send(&HelperReply::Rejected {
                        reason: "rejected".to_owned(),
                    });
                }
            }
        }
    }
}

/// Bind the helper socket without hijacking an existing path.
///
/// A missing path binds directly. An existing socket is probed
/// with a connect: a successful connect proves a live helper
/// owns it and startup refuses, while `ConnectionRefused`
/// proves the socket is stale (its listener is gone), so it is
/// unlinked and rebound. Any other existing file -- regular
/// file, directory, symlink, or a socket whose liveness cannot
/// be proven -- is refused and left untouched, never unlinked.
/// Verify the socket's parent directory before binding
/// (#555): whoever can write the directory can unlink the
/// socket and plant a fake helper, or swap the path between
/// check and bind. The directory must be a real directory
/// (not a symlink) owned by root or this process's euid;
/// group- or other-writable is accepted only with the
/// sticky bit, which prevents unlinking files owned by
/// others.
fn verify_socket_parent(socket_path: &std::path::Path) -> std::io::Result<()> {
    let parent = socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let metadata = std::fs::symlink_metadata(parent)?;
    let mode = metadata.mode();
    let euid = nix::unistd::geteuid().as_raw();
    if !metadata.is_dir()
        || (metadata.uid() != 0 && metadata.uid() != euid)
        || (mode & 0o022 != 0 && mode & 0o1000 == 0)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "helper socket parent directory fails ownership or mode check",
        ));
    }
    Ok(())
}

fn bind_helper_socket(socket_path: &std::path::Path) -> std::io::Result<UnixListener> {
    verify_socket_parent(socket_path)?;
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match UnixStream::connect(socket_path) {
                Ok(_live) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "helper socket is already served by a live helper; refusing to replace it",
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(socket_path)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "helper socket path exists and is not a socket; refusing to remove it",
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    UnixListener::bind(socket_path)
}

fn main() -> ExitCode {
    // Shutdown handling first (#546): a supervisor restart
    // must cancel a running elevated command and let its
    // completion audit land, never orphan it.
    if musecutor_executor::shutdown::install_signal_handlers().is_err() {
        eprintln!("cannot install shutdown signal handlers");
        return ExitCode::FAILURE;
    }
    let args = Args::parse();
    let sudo_allowed_users: HashSet<String> = args
        .sudo_allowed_users
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    if sudo_allowed_users.is_empty() {
        eprintln!("MUSECUTOR_SUDO_ALLOWED_USERS must name at least one user");
        return ExitCode::FAILURE;
    }
    let issuer = match load_issuer_verifying_key(
        &args.issuer_kid,
        &args.issuer_ed25519_public_key_file,
        &args.issuer_ml_dsa_65_public_key_file,
        args.previous_issuer_kid.as_deref(),
        args.previous_issuer_ed25519_public_key_file.as_deref(),
        args.previous_issuer_ml_dsa_65_public_key_file.as_deref(),
    ) {
        Ok(issuer) => issuer,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let policy = Policy {
        machine: args.machine,
        user: None,
        sudo_allowed_users,
        allow_sudo: true,
        require_elevate: true,
    };
    let audit_log = args.audit_log;
    let socket_path = args.helper_socket;
    let listener = match bind_helper_socket(&socket_path) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("cannot bind helper socket: {err}");
            return ExitCode::FAILURE;
        }
    };
    // A root-owned socket at the default mode is not
    // connectable by the unprivileged executor (connect
    // needs write permission), so set ownership and mode
    // explicitly: 0660 with the configured group, else
    // owner-only 0600.
    let mode = if let Some(group) = &args.helper_socket_group {
        let Ok(Some(entry)) = nix::unistd::Group::from_name(group) else {
            eprintln!("unknown helper socket group");
            return ExitCode::FAILURE;
        };
        if nix::unistd::chown(&socket_path, None, Some(entry.gid)).is_err() {
            eprintln!("cannot chgrp helper socket");
            return ExitCode::FAILURE;
        }
        0o660
    } else {
        0o600
    };
    if std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(mode)).is_err() {
        eprintln!("cannot chmod helper socket");
        return ExitCode::FAILURE;
    }
    let mut nonces = MemoryNonceStore::default();
    // Synchronous poll(2) loop, no runtime (#223): pending
    // clients are read without blocking each other, completed
    // requests execute sequentially.
    let Ok(mut helper) = HelperLoop::new(
        listener,
        HelperLoopConfig::default(),
        |request, connection| {
            handle_request(
                &policy,
                &issuer,
                &audit_log,
                &mut nonces,
                request,
                connection,
            );
        },
    ) else {
        eprintln!("cannot set helper socket nonblocking");
        return ExitCode::FAILURE;
    };
    loop {
        if musecutor_executor::shutdown::shutdown_requested() {
            eprintln!("shutdown requested; helper exiting");
            return ExitCode::SUCCESS;
        }
        if helper.step(Duration::from_secs(1)).is_err() {
            eprintln!("helper poll loop failed");
            return ExitCode::FAILURE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::bind_helper_socket;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_socket_path(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "musecutor-helper-socket-{}-{unique}-{name}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn binds_when_socket_path_is_missing() {
        let path = temp_socket_path("missing");
        let listener = bind_helper_socket(&path).expect("missing path binds");
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rebinds_stale_socket_left_by_dead_listener() {
        let path = temp_socket_path("stale");
        let first = UnixListener::bind(&path).expect("first bind");
        drop(first);
        assert!(path.exists(), "stale socket file remains after drop");
        let listener = bind_helper_socket(&path).expect("stale socket is rebound");
        UnixStream::connect(&path).expect("rebound socket accepts connects");
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn refuses_live_socket_without_replacing_it() {
        let path = temp_socket_path("live");
        let live = UnixListener::bind(&path).expect("live bind");
        let err = bind_helper_socket(&path).expect_err("live socket must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        UnixStream::connect(&path).expect("live socket still served after refusal");
        drop(live);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn refuses_regular_file_without_removing_it() {
        let path = temp_socket_path("regular");
        std::fs::write(&path, b"not a socket").expect("write regular file");
        let err = bind_helper_socket(&path).expect_err("regular file must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&path).expect("regular file survives"),
            b"not a socket"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn refuses_symlink_without_following_it() {
        let target = temp_socket_path("symlink-target");
        let path = temp_socket_path("symlink");
        std::fs::write(&target, b"target").expect("write target");
        std::os::unix::fs::symlink(&target, &path).expect("create symlink");
        let err = bind_helper_socket(&path).expect_err("symlink must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).expect("target survives"), b"target");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn refuses_group_writable_socket_parent() {
        // #555: whoever can write the socket directory can
        // swap the socket for a fake helper.
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("musecutor-helper-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = bind_helper_socket(&dir.join("helper.sock"))
            .expect_err("group-writable parent must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let listener = bind_helper_socket(&dir.join("helper.sock")).expect("0750 parent binds");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
