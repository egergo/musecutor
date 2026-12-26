//! Agent-VM client binary.
//!
//! `musecutor-client start-session <machine> <user> [--sudo]
//! [--ttl SECS] --session-file <path> <purpose...>` creates a
//! session request, polls until approval, denial, or timeout,
//! writes the minted token and the session seeds to the session
//! file (mode `0600`, never overwritten), and prints only
//! non-secret metadata (machine, user, expiry, `jti`) as JSON.
//! Seed material never reaches stdout, stderr, or any log.
//! `run-command` reads the session file back and refuses
//! group/other-readable files. With `--plain` it writes the
//! command's stdout/stderr to its own stdout/stderr
//! incrementally as streamed chunks arrive, like a local
//! command, and exits with the command's exit code; without
//! it, it prints the assembled `{response, audit}` JSON.
//! `curl-command` takes the same arguments and prints the
//! equivalent shell-quoted `curl` command instead of sending
//! it; the output carries the token and a fresh proof, never
//! the session seeds, and must be run promptly because the
//! proof nonce and freshness window make it single-use.
//! `upload` and `download` move one file each over the
//! transfer transport: the machine and user come from the
//! session token's metadata, the manifest is dual-signed
//! with the session key, and success prints non-secret JSON
//! metadata only (transfer ID, size and hash, or the landed
//! destination). Omitting `upload --transfer-id` starts a
//! fresh transfer; supplying the transfer ID a failed run
//! printed resumes that upload from a new process,
//! re-preparing the same manifest under the same ID so the
//! executor's retained offset is honoured and only the
//! unacknowledged tail is sent. `download` starts a fresh
//! transfer ID each run.
//!
//! Configuration is one clap derive struct: `--base-url` or
//! `MUSECUTOR_BASE_URL` names the coordinator, and the bearer
//! value is environment-only (`MUSECUTOR_BEARER_TOKEN`), never a
//! command-line argument, because argv is world-readable. How
//! the bearer value was obtained is the caller's business; this
//! binary sends it as-is.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use musecutor_client::transfer::{DownloadParams, UploadParams, prepare_download, prepare_upload};
use musecutor_client::{
    PollFailure, Session, SessionMetadata, Transport, build_session_request, create_session_file,
    curl_command, error_exit_code, outcome_exit_code, poll_with_retry, read_session_file,
    response_exit_code, token_metadata, validate_base_url, write_session_file,
};

/// Agent-VM client for requesting sessions and running commands.
///
/// The bearer value is read only from `MUSECUTOR_BEARER_TOKEN`;
/// it has no flag and is rejected on the command line.
#[derive(Parser)]
#[command(version = musecutor_protocol::version::VERSION_STRING)]
struct Args {
    /// Coordinator base URL.
    #[arg(
        long,
        env = "MUSECUTOR_BASE_URL",
        hide_env_values = true,
        global = true
    )]
    base_url: Option<String>,

    /// Bearer value for session-request create and poll.
    /// Environment only, never a command-line argument.
    #[arg(
        long,
        hide = true,
        env = "MUSECUTOR_BEARER_TOKEN",
        hide_env_values = true
    )]
    bearer_token: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Request a session and poll until it is approved or denied.
    StartSession {
        /// Machine the session is scoped to.
        machine: String,
        /// Unix user the session is scoped to.
        user: String,
        /// Request sudo capability for the session.
        #[arg(long)]
        sudo: bool,
        /// Requested session lifetime in seconds.
        #[arg(long = "ttl", value_name = "SECS")]
        ttl_secs: Option<i64>,
        /// Session file to create with mode `0600`; never
        /// overwritten, and there is no default path.
        #[arg(long, value_name = "PATH")]
        session_file: PathBuf,
        /// One-sentence purpose shown to the approver.
        #[arg(required = true, num_args = 1..)]
        purpose: Vec<String>,
    },
    /// Run one command in an approved session.
    #[command(name = "run-command")]
    Run {
        /// Run this command as root through the host helper.
        /// Requires a session approved with sudo capability;
        /// the flag is inside the signed proof.
        #[arg(long)]
        elevate: bool,
        /// Print plain stdout/stderr as the command produces
        /// it, like a local command, instead of the JSON
        /// response; exit with the command's exit code.
        #[arg(long)]
        plain: bool,
        /// Command timeout in seconds, at most the 120-second
        /// protocol cap; longer work runs as a background
        /// process on the executor and is polled. The executor
        /// also clamps it to the session's remaining lifetime.
        #[arg(
            long = "timeout-secs",
            value_name = "SECS",
            default_value_t = 120,
            value_parser = clap::value_parser!(u64).range(1..=musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS)
        )]
        timeout_secs: u64,
        /// Working directory on the executor; without it the
        /// executor default applies. Recorded exactly in the
        /// audit log.
        #[arg(long, value_name = "PATH")]
        cwd: Option<String>,
        /// Environment variable for the command, KEY=VALUE;
        /// repeatable. Recorded exactly in the audit log, so
        /// do not pass secrets you would not write down.
        #[arg(long = "env", value_name = "KEY=VALUE", value_parser = parse_env_pair)]
        env: Vec<(String, String)>,
        /// Session file written by `start-session`.
        session_file: PathBuf,
        /// One-sentence purpose recorded in the audit log.
        #[arg(required = true, num_args = 1..)]
        purpose: Vec<String>,
        /// Command and arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        argv: Vec<String>,
    },
    /// Print the equivalent curl command instead of sending it.
    ///
    /// The output contains the capability token and a fresh
    /// proof of possession, never the session seeds. Run it
    /// promptly: the proof nonce and freshness window make it
    /// single-use, and treat it as a credential until then.
    #[command(name = "curl-command")]
    PrintCurl {
        /// Flag this command for root through the host helper,
        /// exactly as `run-command --elevate`; the flag is
        /// inside the signed proof.
        #[arg(long)]
        elevate: bool,
        /// Command timeout in seconds, exactly as
        /// `run-command --timeout-secs`.
        #[arg(
            long = "timeout-secs",
            value_name = "SECS",
            default_value_t = 120,
            value_parser = clap::value_parser!(u64).range(1..=musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS)
        )]
        timeout_secs: u64,
        /// Working directory on the executor; without it the
        /// executor default applies. Recorded exactly in the
        /// audit log.
        #[arg(long, value_name = "PATH")]
        cwd: Option<String>,
        /// Environment variable for the command, KEY=VALUE;
        /// repeatable. Recorded exactly in the audit log, so
        /// do not pass secrets you would not write down.
        #[arg(long = "env", value_name = "KEY=VALUE", value_parser = parse_env_pair)]
        env: Vec<(String, String)>,
        /// Session file written by `start-session`.
        session_file: PathBuf,
        /// One-sentence purpose recorded in the audit log.
        #[arg(required = true, num_args = 1..)]
        purpose: Vec<String>,
        /// Command and arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        argv: Vec<String>,
    },
    /// Upload one local file to the session's machine.
    ///
    /// The destination path is absolute on the executor and
    /// its parent must already exist. An existing destination
    /// is refused unless `--overwrite` is given. Success
    /// prints the transfer ID, path, size, and SHA-384 as
    /// JSON; a transfer failure names the transfer ID, and
    /// supplying that ID with `--transfer-id` in a new
    /// invocation, with the same session, purpose, source,
    /// destination, mode, and overwrite, resumes the upload
    /// from the executor's retained offset.
    Upload {
        /// Replace an existing destination file.
        #[arg(long)]
        overwrite: bool,
        /// Permission bits for the landed file, octal, at
        /// most `777`; without it the executor umask decides.
        #[arg(long, value_name = "OCTAL", value_parser = parse_octal_mode)]
        mode: Option<u32>,
        /// Existing transfer ID to resume, as printed by the
        /// failed run; without it a fresh transfer ID is
        /// generated. A malformed ID is refused before any
        /// transfer starts.
        #[arg(long = "transfer-id", value_name = "ID")]
        transfer_id: Option<String>,
        /// Session file written by `start-session`.
        session_file: PathBuf,
        /// One-sentence purpose recorded in the audit log.
        #[arg(required = true, num_args = 1..)]
        purpose: Vec<String>,
        /// Local source file, then absolute destination path
        /// on the executor, after `--`.
        #[arg(last = true, required = true, num_args = 2)]
        paths: Vec<String>,
    },
    /// Download one file from the session's machine.
    ///
    /// The source path is absolute on the executor; the local
    /// destination's parent must already exist and an
    /// existing destination is refused unless `--overwrite`
    /// is given. Bytes land only after the trailer size and
    /// SHA-384 verify. Success prints the transfer ID,
    /// destination, size, and SHA-384 as JSON; a transfer
    /// failure names the transfer ID and the retained temp
    /// file, and supplying that ID with `--transfer-id` in a
    /// new invocation, with the same session, purpose,
    /// source, and destination, resumes from the temp
    /// file's length.
    Download {
        /// Replace an existing local destination file.
        #[arg(long)]
        overwrite: bool,
        /// Permission bits for the landed local file, octal,
        /// at most `777`; without it the local umask decides.
        #[arg(long, value_name = "OCTAL", value_parser = parse_octal_mode)]
        mode: Option<u32>,
        /// Largest download accepted, in bytes; a chunk
        /// crossing the cap aborts and deletes the temp file.
        /// Without it any size is accepted: that is the
        /// caller's explicit decision, no default is invented.
        #[arg(long, value_name = "BYTES")]
        max_bytes: Option<u64>,
        /// Existing transfer ID to resume, as printed by the
        /// failed run; without it a fresh transfer ID is
        /// generated. A malformed ID is refused before any
        /// transfer starts.
        #[arg(long = "transfer-id", value_name = "ID")]
        transfer_id: Option<String>,
        /// Session file written by `start-session`.
        session_file: PathBuf,
        /// One-sentence purpose recorded in the audit log.
        #[arg(required = true, num_args = 1..)]
        purpose: Vec<String>,
        /// Absolute source path on the executor, then local
        /// destination file, after `--`.
        #[arg(last = true, required = true, num_args = 2)]
        paths: Vec<String>,
    },
}

/// Parse an octal permission mode for `--mode`: 1-3 octal
/// digits, at most `0o777`. Decimal-looking input such as
/// `644` means exactly the permission bits `0o644`, as with
/// `chmod`; `888`, `1000`, and empty input are refused here
/// instead of reaching the manifest or the local receiver.
/// Parse one `--env KEY=VALUE` pair: key non-empty without
/// `=` or whitespace, value anything (including empty and
/// further `=` signs), exactly as the executor spec carries
/// it into the audit log.
fn parse_env_pair(text: &str) -> Result<(String, String), String> {
    let (key, value) = text
        .split_once('=')
        .ok_or_else(|| "env must be KEY=VALUE".to_owned())?;
    if key.is_empty() || key.chars().any(char::is_whitespace) {
        return Err("env key must be non-empty without whitespace".to_owned());
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn parse_octal_mode(text: &str) -> Result<u32, String> {
    let mode = u32::from_str_radix(text, 8)
        .map_err(|_| "mode must be octal permission bits, at most 777".to_owned())?;
    if text.is_empty() || mode > 0o777 {
        return Err("mode must be octal permission bits, at most 777".to_owned());
    }
    Ok(mode)
}

/// Parse configuration, rejecting the bearer value supplied on
/// the command line.
///
/// Clap has no environment-only argument: a field without a flag
/// becomes a positional argument, which would still accept the
/// secret through argv. The bearer field therefore carries a
/// hidden flag that exists only so the environment can fill it,
/// and a value whose source is the command line is refused here
/// without echoing it.
fn parse_args_from<I, T>(itr: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut command = Args::command();
    let matches = command.try_get_matches_from_mut(itr)?;
    if matches.value_source("bearer_token") == Some(clap::parser::ValueSource::CommandLine) {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "MUSECUTOR_BEARER_TOKEN must be set via the environment, \
             not a command-line argument\n",
        ));
    }
    Args::from_arg_matches(&matches)
}

/// Resolve the configuration `start-session` needs, naming only
/// what is actually missing. `--base-url` satisfies the base URL
/// requirement exactly as `MUSECUTOR_BASE_URL` does, so a caller
/// who passed the flag and lacks only the bearer token is told
/// about the token alone, not sent hunting for an environment
/// variable they already replaced with the flag.
fn require_start_session_config(
    base_url: Option<String>,
    bearer_token: Option<String>,
) -> Result<(String, String), String> {
    match (base_url, bearer_token) {
        (Some(base_url), Some(bearer_token)) => {
            validate_base_url(&base_url).map_err(|error| error.to_string())?;
            Ok((base_url, bearer_token))
        }
        (Some(_), None) => Err("MUSECUTOR_BEARER_TOKEN must be set".to_owned()),
        (None, Some(_)) => Err("--base-url or MUSECUTOR_BASE_URL must be set".to_owned()),
        (None, None) => Err(
            "--base-url or MUSECUTOR_BASE_URL, and MUSECUTOR_BEARER_TOKEN, must be set".to_owned(),
        ),
    }
}

/// Resolve and validate the coordinator base URL for the
/// session-file subcommands, naming the missing configuration
/// or the validation refusal (which never echoes the URL).
fn require_base_url(base_url: Option<String>) -> Result<String, ExitCode> {
    let Some(base_url) = base_url else {
        eprintln!("--base-url or MUSECUTOR_BASE_URL must be set");
        return Err(ExitCode::FAILURE);
    };
    if let Err(error) = validate_base_url(&base_url) {
        eprintln!("{error}");
        return Err(ExitCode::FAILURE);
    }
    Ok(base_url)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Whether a session token expiry has passed at `now`, using
/// the coordinator's boundary: a session is expired at or
/// past its `exp`, not only after it.
fn session_expired(expiry: i64, now: i64) -> bool {
    now >= expiry
}

fn load_session(
    session_file_path: &std::path::Path,
) -> Result<(musecutor_client::Session, String, SessionMetadata), ExitCode> {
    let session_file = match read_session_file(session_file_path) {
        Ok(session_file) => session_file,
        Err(musecutor_client::ClientError::Io) => {
            eprintln!("cannot read session file, or its permissions are too open");
            return Err(ExitCode::FAILURE);
        }
        Err(_) => {
            eprintln!("session file is not a valid session file");
            return Err(ExitCode::FAILURE);
        }
    };
    let Ok(metadata) = token_metadata(&session_file.token) else {
        eprintln!("cannot read token metadata");
        return Err(ExitCode::FAILURE);
    };
    // Fail fast on an expired session instead of sending a
    // proof the coordinator can only answer with an opaque
    // 401, indistinguishable from revocation. The expiry is
    // unverified metadata and the check assumes the
    // synchronized clocks the runtime already requires;
    // coordinator and executor verification stays
    // authoritative for every session this lets through.
    if session_expired(metadata.expiry, now()) {
        eprintln!(
            "session expired at {} (unix seconds); start a new session",
            metadata.expiry
        );
        return Err(ExitCode::FAILURE);
    }
    let token = session_file.token.clone();
    let Ok(session) = session_file.session() else {
        eprintln!("session file seeds are invalid");
        return Err(ExitCode::FAILURE);
    };
    Ok((session, token, metadata))
}

fn command_json(
    argv: &[String],
    cwd: Option<&str>,
    env: &[(String, String)],
    timeout_secs: u64,
) -> serde_json::Value {
    serde_json::json!({
        "argv": argv,
        "cwd": cwd,
        "env": env,
        "timeout_secs": timeout_secs,
    })
}

/// Refuse a command payload over the protocol intake cap
/// locally, naming the cap, instead of signing a proof the
/// coordinator must refuse (#545).
fn command_within_intake_cap(command: &serde_json::Value) -> bool {
    let bytes = serde_json::to_vec(command).unwrap_or_default();
    if bytes.len() > musecutor_protocol::types::MAX_COMMAND_JSON_BYTES {
        eprintln!(
            "command payload is {} bytes, over the {}-byte intake cap; \
             shorten argv/env or pass data by file transfer",
            bytes.len(),
            musecutor_protocol::types::MAX_COMMAND_JSON_BYTES
        );
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn run_command(
    base_url: Option<String>,
    session_file_path: &std::path::Path,
    purpose: &[String],
    argv: &[String],
    elevate: bool,
    plain: bool,
    timeout_secs: u64,
    cwd: Option<&str>,
    env: &[(String, String)],
) -> ExitCode {
    let (session, token, metadata) = match load_session(session_file_path) {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    let jti = &metadata.jti;
    let base_url = match require_base_url(base_url) {
        Ok(base_url) => base_url,
        Err(code) => return code,
    };
    let transport = Transport {
        base_url,
        bearer_token: String::new(),
    };
    let purpose = purpose.join(" ");
    let command = command_json(argv, cwd, env, timeout_secs);
    if !command_within_intake_cap(&command) {
        return ExitCode::FAILURE;
    }
    if plain {
        use std::io::Write as _;
        let stdout = std::io::stdout();
        let stderr = std::io::stderr();
        let mut out = stdout.lock();
        let mut err = stderr.lock();
        return match transport.command_plain(
            &session,
            &token,
            jti,
            &command,
            &purpose,
            now(),
            elevate,
            &mut out,
            &mut err,
        ) {
            Ok(outcome) => {
                let _ = out.flush();
                let _ = err.flush();
                ExitCode::from(outcome_exit_code(&outcome))
            }
            Err(error) => {
                let _ = out.flush();
                eprintln!("command failed: {error}");
                ExitCode::from(error_exit_code(&error))
            }
        };
    }
    match transport.command(&session, &token, jti, &command, &purpose, now(), elevate) {
        Ok(response) => {
            println!("{response}");
            command_exit_code(&response)
        }
        Err(error) => {
            eprintln!("command failed: {error}");
            ExitCode::from(error_exit_code(&error))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn print_curl_command(
    base_url: Option<String>,
    session_file_path: &std::path::Path,
    purpose: &[String],
    argv: &[String],
    elevate: bool,
    timeout_secs: u64,
    cwd: Option<&str>,
    env: &[(String, String)],
) -> ExitCode {
    let (session, token, metadata) = match load_session(session_file_path) {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    let base_url = match require_base_url(base_url) {
        Ok(base_url) => base_url,
        Err(code) => return code,
    };
    let purpose = purpose.join(" ");
    let command = command_json(argv, cwd, env, timeout_secs);
    if !command_within_intake_cap(&command) {
        return ExitCode::FAILURE;
    }
    match curl_command(
        &base_url,
        &session,
        &token,
        &metadata.jti,
        &command,
        &purpose,
        now(),
        elevate,
    ) {
        Ok(rendered) => {
            println!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("curl command failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Shared setup for `upload`/`download`: load the session,
/// require the base URL, and build the transport. The
/// capability token inside the signed request plus the
/// manifest (upload) or proof (download) are the authority,
/// exactly as on the command route.
fn transfer_setup(
    base_url: Option<String>,
    session_file_path: &std::path::Path,
) -> Result<(Session, String, SessionMetadata, Transport), ExitCode> {
    let (session, token, metadata) = load_session(session_file_path)?;
    let base_url = require_base_url(base_url)?;
    Ok((
        session,
        token,
        metadata,
        Transport {
            base_url,
            bearer_token: String::new(),
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn upload_file(
    base_url: Option<String>,
    session_file_path: &std::path::Path,
    purpose: &[String],
    paths: &[String],
    overwrite: bool,
    mode: Option<u32>,
    transfer_id: Option<&str>,
) -> ExitCode {
    let (session, token, metadata, transport) = match transfer_setup(base_url, session_file_path) {
        Ok(setup) => setup,
        Err(code) => return code,
    };
    let purpose = purpose.join(" ");
    let prepared = match prepare_upload(
        &session,
        &token,
        &UploadParams {
            machine: &metadata.machine,
            user: &metadata.user,
            path: &paths[1],
            source: std::path::Path::new(&paths[0]),
            mode,
            overwrite,
            // A supplied transfer ID re-prepares the same
            // manifest under that ID (a malformed ID is
            // refused by preparation before anything is
            // sent), the start acknowledgement then names
            // the executor's retained offset, and the
            // transport sends only the tail from there;
            // that is what makes resume work from a new
            // process with nothing but the printed ID.
            // Omitting it generates a fresh transfer ID.
            transfer_id,
            purpose: &purpose,
        },
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!("upload preparation failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    match transport.transfer_upload(&session, &metadata.jti, &prepared) {
        Ok(trailer) => {
            println!(
                "{}",
                serde_json::json!({
                    "transfer_id": trailer.transfer_id,
                    "path": paths[1],
                    "size": trailer.size,
                    "sha384": trailer.sha384,
                })
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "upload failed (transfer_id {}): {error}",
                prepared.transfer_id()
            );
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn download_file(
    base_url: Option<String>,
    session_file_path: &std::path::Path,
    purpose: &[String],
    paths: &[String],
    overwrite: bool,
    mode: Option<u32>,
    max_bytes: Option<u64>,
    transfer_id: Option<&str>,
) -> ExitCode {
    let (session, token, metadata, transport) = match transfer_setup(base_url, session_file_path) {
        Ok(setup) => setup,
        Err(code) => return code,
    };
    let purpose = purpose.join(" ");
    let mut prepared = match prepare_download(
        &session,
        &token,
        &DownloadParams {
            jti: &metadata.jti,
            iat: now(),
            user: &metadata.user,
            path: &paths[0],
            destination: std::path::Path::new(&paths[1]),
            mode,
            overwrite,
            max_bytes,
            // A supplied transfer ID reopens the retained
            // temp file beside the destination and the start
            // body carries its length as the resume offset
            // under a fresh proof; omitting it generates a
            // fresh transfer ID.
            transfer_id,
            purpose: &purpose,
        },
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!("download preparation failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    match transport.transfer_download(&mut prepared) {
        Ok((destination, trailer)) => {
            println!(
                "{}",
                serde_json::json!({
                    "transfer_id": prepared.transfer_id(),
                    "destination": destination.display().to_string(),
                    "size": trailer.size,
                    "sha384": trailer.sha384,
                })
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "download failed (transfer_id {}, retained temp {}): {error}",
                prepared.transfer_id(),
                prepared.temp_path().display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Process exit status for a completed `run-command`: the
/// scheme in `musecutor_client::outcome_exit_code` — command
/// exit code passthrough, distinct reserved codes for
/// incomplete output, timeout, cancellation, signal death,
/// executor refusal, coordinator refusal, and transport
/// failure, so scripts branch without parsing the JSON.
fn command_exit_code(response: &serde_json::Value) -> ExitCode {
    ExitCode::from(response_exit_code(response))
}

fn main() -> ExitCode {
    // Both aws-lc-rs and ring rustls providers are enabled through
    // dependency feature unification, so rustls cannot pick a
    // process default itself and panics on first TLS use. Install
    // aws-lc-rs explicitly; its default key-exchange groups include
    // X25519MLKEM768.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = parse_args_from(std::env::args_os()).unwrap_or_else(|error| error.exit());
    match args.command {
        Command::Run {
            elevate,
            plain,
            timeout_secs,
            cwd,
            env,
            session_file,
            purpose,
            argv,
        } => run_command(
            args.base_url,
            &session_file,
            &purpose,
            &argv,
            elevate,
            plain,
            timeout_secs,
            cwd.as_deref(),
            &env,
        ),
        Command::PrintCurl {
            elevate,
            timeout_secs,
            cwd,
            env,
            session_file,
            purpose,
            argv,
        } => print_curl_command(
            args.base_url,
            &session_file,
            &purpose,
            &argv,
            elevate,
            timeout_secs,
            cwd.as_deref(),
            &env,
        ),
        Command::Upload {
            overwrite,
            mode,
            transfer_id,
            session_file,
            purpose,
            paths,
        } => upload_file(
            args.base_url,
            &session_file,
            &purpose,
            &paths,
            overwrite,
            mode,
            transfer_id.as_deref(),
        ),
        Command::Download {
            overwrite,
            mode,
            max_bytes,
            transfer_id,
            session_file,
            purpose,
            paths,
        } => download_file(
            args.base_url,
            &session_file,
            &purpose,
            &paths,
            overwrite,
            mode,
            max_bytes,
            transfer_id.as_deref(),
        ),
        Command::StartSession {
            machine,
            user,
            sudo,
            ttl_secs,
            session_file,
            purpose,
        } => start_session(
            args.base_url,
            args.bearer_token,
            &machine,
            &user,
            sudo,
            ttl_secs,
            &session_file,
            &purpose,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn start_session(
    base_url: Option<String>,
    bearer_token: Option<String>,
    machine: &str,
    user: &str,
    sudo: bool,
    ttl_secs: Option<i64>,
    session_file_path: &std::path::Path,
    purpose_parts: &[String],
) -> ExitCode {
    let purpose = purpose_parts.join(" ");
    let (base_url, bearer_token) = match require_start_session_config(base_url, bearer_token) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let transport = Transport {
        base_url,
        bearer_token,
    };
    let Ok(session) = Session::generate() else {
        eprintln!("key generation failed");
        return ExitCode::FAILURE;
    };
    let Ok(request) =
        build_session_request(&session, machine, user, sudo, ttl_secs, &purpose, now())
    else {
        eprintln!("request construction failed");
        return ExitCode::FAILURE;
    };
    // Reserve the 0600 session file before asking for approval, so
    // a taken or unwritable path fails before approval is spent.
    let session_file = match create_session_file(session_file_path) {
        Ok(file) => file,
        Err(error) => {
            // Names a stale empty reservation as such, with the
            // remove-and-retry remedy, instead of a bare refusal.
            eprintln!("cannot create session file: {error}");
            return ExitCode::FAILURE;
        }
    };
    let discard_session_file = |file: std::fs::File| {
        drop(file);
        let _ = std::fs::remove_file(session_file_path);
    };
    if let Err(error) = transport.create_request(&request) {
        discard_session_file(session_file);
        eprintln!("session request failed: {error}");
        return ExitCode::FAILURE;
    }
    poll_for_token(
        &transport,
        &session,
        &purpose,
        session_file,
        session_file_path,
    )
}

fn poll_for_token(
    transport: &Transport,
    session: &Session,
    purpose: &str,
    mut session_file: std::fs::File,
    session_file_path: &std::path::Path,
) -> ExitCode {
    let discard_session_file = |file: std::fs::File| {
        drop(file);
        let _ = std::fs::remove_file(session_file_path);
    };
    eprintln!("request {} pending approval", session.request_id);
    // 60 attempts at 5s matches the coordinator's 5-minute
    // pending-request lifetime. Transient poll errors are
    // retried inside that budget and the reserved session file
    // is kept: approval may land seconds after a network blip,
    // and the minted token is only recoverable through this
    // poll. Only a terminal status, a terminal error, or the
    // budget running out discards the reservation.
    let outcome = poll_with_retry(
        || transport.poll(session, purpose, now()),
        60,
        Duration::from_secs(5),
        std::thread::sleep,
        |error| eprintln!("poll failed transiently, retrying: {error}"),
    );
    match outcome {
        Ok(outcome) => {
            let Some(token) = outcome.token else {
                discard_session_file(session_file);
                eprintln!("poll approved without a token");
                return ExitCode::FAILURE;
            };
            if let Ok(metadata) = write_session_file(&mut session_file, session, &token) {
                // Metadata only: no token, no seeds, ever. It
                // includes sudo and remaining lifetime so the
                // operator knows what the session can do and
                // for how long.
                println!(
                    "{}",
                    serde_json::to_string(&metadata).unwrap_or_else(|_| "{}".to_owned())
                );
                ExitCode::SUCCESS
            } else {
                discard_session_file(session_file);
                eprintln!("cannot write session file");
                ExitCode::FAILURE
            }
        }
        Err(PollFailure::Terminal(status)) => {
            discard_session_file(session_file);
            eprintln!("request {status}");
            ExitCode::FAILURE
        }
        Err(PollFailure::Error(error)) => {
            discard_session_file(session_file);
            eprintln!("poll failed: {error}");
            ExitCode::FAILURE
        }
        Err(PollFailure::TimedOut(last_transient)) => {
            discard_session_file(session_file);
            match last_transient {
                Some(error) => {
                    eprintln!("approval timed out; last poll error: {error}");
                }
                None => eprintln!("approval timed out"),
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::{
        Args, Command, command_exit_code, parse_args_from, parse_octal_mode,
        require_start_session_config, session_expired,
    };

    #[test]
    fn parses_start_session_shape() {
        let args = parse_args_from([
            "musecutor-client",
            "--base-url",
            "https://example.invalid",
            "start-session",
            "host-a",
            "alice",
            "--sudo",
            "--ttl",
            "600",
            "--session-file",
            "session.json",
            "inspect",
            "the",
            "service",
        ])
        .expect("start-session parses");
        assert_eq!(args.base_url.as_deref(), Some("https://example.invalid"));
        let Command::StartSession {
            machine,
            user,
            sudo,
            ttl_secs,
            session_file,
            purpose,
        } = args.command
        else {
            panic!("expected start-session");
        };
        assert_eq!(machine, "host-a");
        assert_eq!(user, "alice");
        assert!(sudo);
        assert_eq!(ttl_secs, Some(600));
        assert_eq!(session_file, std::path::PathBuf::from("session.json"));
        assert_eq!(purpose, ["inspect", "the", "service"]);
    }

    #[test]
    fn base_url_flag_after_subcommand_is_accepted() {
        let args = parse_args_from([
            "musecutor-client",
            "start-session",
            "--base-url",
            "https://example.invalid",
            "host-a",
            "alice",
            "--session-file",
            "session.json",
            "purpose",
        ])
        .expect("base-url after subcommand parses");
        assert_eq!(args.base_url.as_deref(), Some("https://example.invalid"));
    }

    #[test]
    fn base_url_flag_satisfies_config_and_missing_token_is_named_alone() {
        // The reported failure: `--base-url` given, no token in the
        // environment. The error must name only the token.
        let error = require_start_session_config(Some("https://example.invalid".to_owned()), None)
            .expect_err("missing token is an error");
        assert_eq!(error, "MUSECUTOR_BEARER_TOKEN must be set");
        assert!(!error.contains("BASE_URL"));
    }

    #[test]
    fn missing_base_url_names_flag_and_env() {
        let error = require_start_session_config(None, Some("token".to_owned()))
            .expect_err("missing base url is an error");
        assert_eq!(error, "--base-url or MUSECUTOR_BASE_URL must be set");
        assert!(!error.contains("BEARER"));
    }

    #[test]
    fn missing_both_names_both_and_present_both_resolves() {
        let error = require_start_session_config(None, None).expect_err("missing both is an error");
        assert!(error.contains("--base-url"));
        assert!(error.contains("MUSECUTOR_BEARER_TOKEN"));
        let (base_url, bearer_token) = require_start_session_config(
            Some("https://example.invalid".to_owned()),
            Some("token".to_owned()),
        )
        .expect("both present resolves");
        assert_eq!(base_url, "https://example.invalid");
        assert_eq!(bearer_token, "token");
    }

    #[test]
    fn plaintext_remote_base_url_is_refused_before_start_session() {
        let error = require_start_session_config(
            Some("http://coordinator.example".to_owned()),
            Some("token".to_owned()),
        )
        .expect_err("plaintext remote refused");
        assert!(error.contains("loopback"), "{error}");
        assert!(!error.contains("coordinator.example"), "{error}");
        // Loopback http stays available for local development.
        assert!(
            require_start_session_config(
                Some("http://127.0.0.1:8125".to_owned()),
                Some("token".to_owned()),
            )
            .is_ok()
        );
    }

    #[test]
    fn parses_run_command_argv_after_separator() {
        let args = parse_args_from([
            "musecutor-client",
            "run-command",
            "--elevate",
            "--plain",
            "--timeout-secs",
            "2",
            "session.json",
            "check",
            "disk",
            "--",
            "df",
            "-h",
            "/",
        ])
        .expect("run-command parses");
        let Command::Run {
            elevate,
            plain,
            timeout_secs,
            cwd,
            env,
            session_file,
            purpose,
            argv,
        } = args.command
        else {
            panic!("expected run-command");
        };
        assert!(elevate);
        assert!(plain);
        assert_eq!(timeout_secs, 2);
        assert_eq!(session_file, std::path::PathBuf::from("session.json"));
        assert_eq!(purpose, ["check", "disk"]);
        assert_eq!(argv, ["df", "-h", "/"]);
        assert_eq!(cwd, None);
        assert_eq!(env.len(), 0);
    }

    #[test]
    fn cwd_and_env_reach_the_command_spec_exactly() {
        let args = parse_args_from([
            "musecutor-client",
            "run-command",
            "--cwd",
            "/srv/work dir",
            "--env",
            "MODE=x y",
            "--env",
            "EMPTY=",
            "--env",
            "EQ=a=b",
            "session.json",
            "check",
            "disk",
            "--",
            "pwd",
        ])
        .expect("run-command with cwd/env parses");
        let Command::Run {
            cwd,
            env,
            argv,
            timeout_secs,
            ..
        } = args.command
        else {
            panic!("expected run-command");
        };
        // The exact JSON the executor deserializes as its
        // spec (and audits): cwd string, env as key/value
        // pairs in order.
        let spec = super::command_json(&argv, cwd.as_deref(), &env, timeout_secs);
        assert_eq!(spec["cwd"], "/srv/work dir");
        assert_eq!(
            spec["env"],
            serde_json::json!([["MODE", "x y"], ["EMPTY", ""], ["EQ", "a=b"]])
        );
        for bad in ["NOEQUALS", "=value", "BAD KEY=value"] {
            assert!(
                parse_args_from([
                    "musecutor-client",
                    "run-command",
                    "--env",
                    bad,
                    "session.json",
                    "purpose",
                    "--",
                    "true",
                ])
                .is_err(),
                "env {bad} refused"
            );
        }
    }

    #[test]
    fn timeout_secs_is_bounded_by_executor_cap() {
        for bad in ["0", "121", "3600"] {
            assert!(
                parse_args_from([
                    "musecutor-client",
                    "run-command",
                    "--timeout-secs",
                    bad,
                    "session.json",
                    "purpose",
                    "--",
                    "true",
                ])
                .is_err(),
                "timeout {bad} refused"
            );
        }
    }

    #[test]
    fn start_session_requires_session_file_and_purpose() {
        assert!(
            parse_args_from([
                "musecutor-client",
                "start-session",
                "host-a",
                "alice",
                "purpose",
            ])
            .is_err()
        );
        assert!(
            parse_args_from([
                "musecutor-client",
                "start-session",
                "host-a",
                "alice",
                "--session-file",
                "session.json",
            ])
            .is_err()
        );
    }

    #[test]
    fn bearer_on_command_line_is_rejected_without_echo() {
        let Err(error) = parse_args_from([
            "musecutor-client",
            "--bearer-token",
            "secret-value",
            "run-command",
            "session.json",
            "purpose",
            "--",
            "true",
        ]) else {
            panic!("bearer flag must be rejected");
        };
        let rendered = error.to_string();
        assert!(rendered.contains("MUSECUTOR_BEARER_TOKEN"));
        assert!(!rendered.contains("secret-value"));
    }

    #[test]
    fn parses_curl_command_like_run_command() {
        let args = parse_args_from([
            "musecutor-client",
            "curl-command",
            "--base-url",
            "https://example.invalid",
            "session.json",
            "count",
            "to",
            "five",
            "--",
            "sh",
            "-c",
            "for i in 1 2 3 4 5; do echo $i; sleep 1; done",
        ])
        .expect("curl-command parses");
        assert_eq!(args.base_url.as_deref(), Some("https://example.invalid"));
        let Command::PrintCurl {
            elevate,
            timeout_secs,
            cwd: _,
            env: _,
            session_file,
            purpose,
            argv,
        } = args.command
        else {
            panic!("expected curl-command");
        };
        assert!(!elevate);
        assert_eq!(timeout_secs, 120);
        assert_eq!(session_file, std::path::PathBuf::from("session.json"));
        assert_eq!(purpose, ["count", "to", "five"]);
        assert_eq!(argv[0], "sh");
    }

    #[test]
    fn run_command_exit_code_mirrors_command() {
        // ExitCode has no PartialEq; compare through the
        // Termination report's debug form.
        let code = |v: serde_json::Value| format!("{:?}", command_exit_code(&v));
        let expect = |n: u8| format!("{:?}", std::process::ExitCode::from(n));
        assert_eq!(
            code(serde_json::json!({"response": {"exit_code": 0, "complete": true}})),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            code(serde_json::json!({"response": {"exit_code": 7, "complete": true}})),
            expect(7)
        );
        // Reserved codes distinguish every non-exit ending
        // (#557); incomplete outranks a clean exit 0.
        for (v, n) in [
            (
                serde_json::json!({"response": {"exit_code": 0, "complete": false}}),
                musecutor_client::EXIT_INCOMPLETE,
            ),
            (
                serde_json::json!({"response": {"exit_code": null, "timed_out": true, "complete": true}}),
                musecutor_client::EXIT_TIMED_OUT,
            ),
            (
                serde_json::json!({"response": {"exit_code": null, "cancelled": true, "complete": true}}),
                musecutor_client::EXIT_CANCELLED,
            ),
            (
                serde_json::json!({"response": {"exit_code": null, "signal": 9, "complete": true}}),
                137,
            ),
            (
                serde_json::json!({"response": {"exit_code": null, "complete": true}}),
                musecutor_client::EXIT_REJECTED,
            ),
            (
                serde_json::json!({"response": {"error": "accepted_no_result", "complete": false}}),
                musecutor_client::EXIT_TRANSPORT,
            ),
            (serde_json::json!({}), musecutor_client::EXIT_TRANSPORT),
        ] {
            assert_eq!(code(v), expect(n));
        }
    }

    #[test]
    fn parses_upload_and_download_shapes() {
        let args = parse_args_from([
            "musecutor-client",
            "upload",
            "--overwrite",
            "--mode",
            "640",
            "--transfer-id",
            "BwcHBwcHBwcHBwcHBwcHBw",
            "session.json",
            "upload",
            "the",
            "report",
            "--",
            "/tmp/report.bin",
            "/home/carol/report.bin",
        ])
        .expect("upload parses");
        let Command::Upload {
            overwrite,
            mode,
            transfer_id,
            session_file,
            purpose,
            paths,
        } = args.command
        else {
            panic!("expected upload");
        };
        assert!(overwrite);
        assert_eq!(mode, Some(0o640));
        // The supplied ID is carried through exactly as
        // printed by the failed run; preparation validates
        // its shape before sending.
        assert_eq!(transfer_id.as_deref(), Some("BwcHBwcHBwcHBwcHBwcHBw"));
        assert_eq!(session_file, std::path::PathBuf::from("session.json"));
        assert_eq!(purpose, ["upload", "the", "report"]);
        assert_eq!(paths, ["/tmp/report.bin", "/home/carol/report.bin"]);

        let args = parse_args_from([
            "musecutor-client",
            "download",
            "--max-bytes",
            "1048576",
            "--transfer-id",
            "BwcHBwcHBwcHBwcHBwcHBw",
            "session.json",
            "fetch",
            "the",
            "log",
            "--",
            "/var/log/app.log",
            "/tmp/app.log",
        ])
        .expect("download parses");
        let Command::Download {
            overwrite,
            mode,
            max_bytes,
            transfer_id,
            purpose,
            paths,
            ..
        } = args.command
        else {
            panic!("expected download");
        };
        assert!(!overwrite);
        assert_eq!(mode, None);
        assert_eq!(max_bytes, Some(1_048_576));
        assert_eq!(transfer_id.as_deref(), Some("BwcHBwcHBwcHBwcHBwcHBw"));
        assert_eq!(purpose, ["fetch", "the", "log"]);
        assert_eq!(paths, ["/var/log/app.log", "/tmp/app.log"]);

        // Exactly two paths: one or three after `--` refuse.
        for argv in [
            vec![
                "musecutor-client",
                "upload",
                "session.json",
                "p",
                "--",
                "only",
            ],
            vec![
                "musecutor-client",
                "download",
                "session.json",
                "p",
                "--",
                "a",
                "b",
                "c",
            ],
        ] {
            assert!(parse_args_from(argv).is_err());
        }
    }

    #[test]
    fn parses_upload_without_transfer_id() {
        // Omitted ID: a fresh transfer, refuse-overwrite
        // and executor-umask defaults.
        let args = parse_args_from([
            "musecutor-client",
            "upload",
            "session.json",
            "upload",
            "the",
            "report",
            "--",
            "/tmp/report.bin",
            "/home/carol/report.bin",
        ])
        .expect("upload without transfer ID parses");
        let Command::Upload {
            overwrite,
            mode,
            transfer_id,
            ..
        } = args.command
        else {
            panic!("expected upload");
        };
        assert!(!overwrite);
        assert_eq!(mode, None);
        assert_eq!(transfer_id, None);
    }

    #[test]
    fn octal_mode_parser_refuses_non_octal_and_wide_modes() {
        assert_eq!(parse_octal_mode("644"), Ok(0o644));
        assert_eq!(parse_octal_mode("777"), Ok(0o777));
        assert_eq!(parse_octal_mode("0"), Ok(0));
        for bad in ["", "888", "1000", "rwx", "-1", "64a"] {
            assert!(parse_octal_mode(bad).is_err(), "{bad}");
        }
        assert!(
            parse_args_from([
                "musecutor-client",
                "upload",
                "--mode",
                "888",
                "session.json",
                "p",
                "--",
                "a",
                "/b",
            ])
            .is_err()
        );
    }

    #[test]
    fn session_expiry_boundary_matches_coordinator() {
        assert!(!session_expired(1_800_000_000, 1_799_999_999));
        assert!(session_expired(1_800_000_000, 1_800_000_000));
        assert!(session_expired(1_800_000_000, 1_800_000_001));
    }

    #[test]
    fn help_hides_bearer_flag_and_lists_base_url_env() {
        let help = Args::command().render_long_help().to_string();
        assert!(help.contains("MUSECUTOR_BASE_URL"));
        assert!(!help.contains("--bearer-token"));
    }
}
