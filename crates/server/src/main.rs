//! Coordinator server binary: public session-request API.
//!
//! Configuration is the clap derive struct [`Args`]: a command-line
//! flag overrides the environment variable, which overrides the
//! default. Secret fields are environment-only and are rejected when
//! supplied as command-line arguments, because argv is
//! world-readable. Optional `MUSECUTOR_TRUSTED_PROXIES`
//! (comma-separated proxy addresses and CIDR ranges whose
//! `X-Forwarded-For` headers are honoured for requestor-IP
//! recording; unset trusts none) is a normal clap field.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{CommandFactory, FromArgMatches, Parser};
use musecutor_protocol::allowlist::ExecutorAllowlist;
use musecutor_protocol::key_file::read_owner_only;
use musecutor_server::http::{AppState, router};
use musecutor_server::notify::DiscordNotifier;
use musecutor_server::{Config, Store, issuer_signing_key};

/// Coordinator server: session requests, approval UI, registry, and
/// command proxy.
///
/// Every field can be set through its `MUSECUTOR_*` environment
/// variable; a flag overrides the environment. Secret values
/// (`MUSECUTOR_MASTER_TOKEN_SHA384_HEX`,
/// `MUSECUTOR_DISCORD_WEBHOOK_URL`, and
/// `MUSECUTOR_OIDC_CLIENT_SECRET`) are environment-only: they have
/// no flag and are rejected on the command line.
#[derive(Parser)]
#[command(version = musecutor_protocol::version::VERSION_STRING)]
struct Args {
    /// Address to bind the public API listener to.
    #[arg(
        long,
        env = "MUSECUTOR_BIND",
        hide_env_values = true,
        default_value = "127.0.0.1:8125"
    )]
    bind: String,

    /// Path of the SQLite session-request store.
    #[arg(
        long,
        env = "MUSECUTOR_DB",
        hide_env_values = true,
        default_value = "musecutor.sqlite3"
    )]
    db: PathBuf,

    /// SHA-384 hash of the master token, exactly 96 hex digits.
    /// Environment only, never a command-line argument.
    #[arg(long, hide = true, env = "MUSECUTOR_MASTER_TOKEN_SHA384_HEX", hide_env_values = true, value_parser = parse_master_token_hash)]
    master_token_sha384: Option<[u8; 48]>,

    /// Comma-separated machine names session requests may name.
    #[arg(
        long,
        env = "MUSECUTOR_ALLOWED_MACHINES",
        hide_env_values = true,
        value_delimiter = ','
    )]
    allowed_machines: Vec<String>,

    /// Comma-separated user names session requests may name.
    #[arg(
        long,
        env = "MUSECUTOR_ALLOWED_USERS",
        hide_env_values = true,
        value_delimiter = ','
    )]
    allowed_users: Vec<String>,

    /// Discord webhook URL for request and mint pings. Environment
    /// only, never a command-line argument.
    #[arg(
        long,
        hide = true,
        env = "MUSECUTOR_DISCORD_WEBHOOK_URL",
        hide_env_values = true,
        value_parser = parse_https_url
    )]
    discord_webhook_url: Option<String>,

    /// Issuer key identifier. Issuer signing requires this and
    /// both issuer seed files; a partial set refuses startup.
    #[arg(long, env = "MUSECUTOR_ISSUER_KID", hide_env_values = true)]
    issuer_kid: Option<String>,

    /// Path of the raw 32-byte Ed25519 issuer seed file.
    #[arg(
        long,
        env = "MUSECUTOR_ISSUER_ED25519_SEED_FILE",
        hide_env_values = true
    )]
    issuer_ed25519_seed_file: Option<PathBuf>,

    /// Path of the raw 32-byte ML-DSA-65 issuer seed file.
    #[arg(
        long,
        env = "MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE",
        hide_env_values = true
    )]
    issuer_ml_dsa_65_seed_file: Option<PathBuf>,

    /// Previous issuer key identifier, trusted only during
    /// planned rotation overlap; set with both previous
    /// public key files, or not at all. Minting always uses
    /// the current issuer seeds.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_KID", hide_env_values = true)]
    previous_issuer_kid: Option<String>,

    /// Path of the previous issuer Ed25519 public key file.
    #[arg(
        long,
        env = "MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE",
        hide_env_values = true
    )]
    previous_issuer_ed25519_public_key_file: Option<PathBuf>,

    /// Path of the previous issuer ML-DSA-65 public key file.
    #[arg(
        long,
        env = "MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE",
        hide_env_values = true
    )]
    previous_issuer_ml_dsa_65_public_key_file: Option<PathBuf>,

    /// Base URL approval links are built from.
    #[arg(long, env = "MUSECUTOR_APPROVAL_BASE", hide_env_values = true, value_parser = parse_https_url)]
    approval_base: Option<String>,

    /// Issuer identifier (`iss` claim) for minted tokens.
    #[arg(
        long,
        env = "MUSECUTOR_ISS",
        hide_env_values = true,
        default_value = "musecutor"
    )]
    iss: String,

    /// OIDC issuer URL. The approval UI requires this, the
    /// client id, the redirect URI, and the client secret; a
    /// partial set refuses startup.
    #[arg(long, env = "MUSECUTOR_OIDC_ISSUER", hide_env_values = true, value_parser = parse_https_url)]
    oidc_issuer: Option<String>,

    /// OIDC confidential-client identifier.
    #[arg(long, env = "MUSECUTOR_OIDC_CLIENT_ID", hide_env_values = true)]
    oidc_client_id: Option<String>,

    /// OIDC redirect URI registered with the provider.
    #[arg(long, env = "MUSECUTOR_OIDC_REDIRECT_URI", hide_env_values = true, value_parser = parse_https_url)]
    oidc_redirect_uri: Option<String>,

    /// Authentication-context class reference that proves a fresh
    /// second factor for sudo approval.
    #[arg(long, env = "MUSECUTOR_OIDC_TWO_FACTOR_ACR", hide_env_values = true)]
    oidc_two_factor_acr: Option<String>,

    /// OIDC client secret. Environment only, never a command-line
    /// argument.
    #[arg(
        long,
        hide = true,
        env = "MUSECUTOR_OIDC_CLIENT_SECRET",
        hide_env_values = true
    )]
    oidc_client_secret: Option<String>,

    /// Path of the raw 32-byte X25519 channel private key file.
    #[arg(
        long,
        env = "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE",
        hide_env_values = true
    )]
    channel_private_key_file: Option<PathBuf>,

    /// Pinned executor channel keys in
    /// `machine/user=hexkey,hexkey;...` form.
    #[arg(long, env = "MUSECUTOR_EXECUTOR_ALLOWLIST", hide_env_values = true, value_parser = ExecutorAllowlist::parse)]
    executor_allowlist: Option<ExecutorAllowlist>,

    /// Trusted proxy addresses and CIDR ranges, comma-separated,
    /// whose `X-Forwarded-For` headers are honoured for
    /// requestor-IP recording. Unset trusts none.
    #[arg(
        long,
        env = "MUSECUTOR_TRUSTED_PROXIES",
        hide_env_values = true,
        default_value = ""
    )]
    trusted_proxies: String,
}

/// Secret argument ids paired with the environment variable that is
/// their only accepted source.
const SECRET_ARGS: [(&str, &str); 3] = [
    ("master_token_sha384", "MUSECUTOR_MASTER_TOKEN_SHA384_HEX"),
    ("discord_webhook_url", "MUSECUTOR_DISCORD_WEBHOOK_URL"),
    ("oidc_client_secret", "MUSECUTOR_OIDC_CLIENT_SECRET"),
];

fn parse_master_token_hash(text: &str) -> Result<[u8; 48], String> {
    // Exactly 96 hex digits: `u8::from_str_radix` alone would also
    // accept a leading `+` in a byte pair, which is not hex config.
    if text.len() != 96 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("must be exactly 96 hex characters".to_owned());
    }
    let mut out = [0_u8; 48];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2).unwrap_or_default(), 16)
            .map_err(|error| error.to_string())?;
    }
    Ok(out)
}

/// Validate a configured coordinator URL: `https://` is required,
/// plaintext `http://` only to loopback, so a scheme typo cannot
/// silently downgrade the webhook secret, OIDC discovery/token
/// exchange, or approval links. Loopback means the `localhost`
/// name or a loopback IP literal; name resolution is not consulted,
/// so no DNS answer can widen the exception. Userinfo, a fragment,
/// a missing host, and a malformed authority or port are refused.
/// The error never echoes the value: the webhook URL is a secret.
fn parse_https_url(text: &str) -> Result<String, String> {
    const REFUSAL: &str = "must be an https:// URL (http:// only to loopback)";
    if text
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\\')
        || text.contains('#')
    {
        return Err(REFUSAL.to_owned());
    }
    let (scheme, rest) = text.split_once("://").ok_or_else(|| REFUSAL.to_owned())?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(REFUSAL.to_owned());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| REFUSAL.to_owned())?;
        if !tail.is_empty() {
            let port = tail.strip_prefix(':').ok_or_else(|| REFUSAL.to_owned())?;
            parse_port(port).ok_or_else(|| REFUSAL.to_owned())?;
        }
        host
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                parse_port(port).ok_or_else(|| REFUSAL.to_owned())?;
                host
            }
            None => authority,
        }
    };
    if host.is_empty() {
        return Err(REFUSAL.to_owned());
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if scheme.eq_ignore_ascii_case("https") || (scheme.eq_ignore_ascii_case("http") && loopback) {
        Ok(text.to_owned())
    } else {
        Err(REFUSAL.to_owned())
    }
}

fn parse_port(text: &str) -> Option<u16> {
    // Digits only: `u16::from_str` alone would accept a leading `+`.
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

fn list_set(items: &[String]) -> HashSet<String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Replace a value-validation error for a secret-bearing field with
/// one that does not echo the rejected value: clap's default error
/// prints the invalid value, which would put secret configuration
/// into stderr and any log capturing it.
fn sanitize_error(error: clap::Error) -> clap::Error {
    // (flag fragment, environment name, requirement) for every
    // value-validated field whose rejected value must not be echoed:
    // the master-token hash and the webhook URL are secrets, and the
    // other URLs get the same treatment so no configured URL lands
    // in stderr or a log capturing it.
    const NO_ECHO: [(&str, &str, &str); 5] = [
        (
            "master-token-sha384",
            "MUSECUTOR_MASTER_TOKEN_SHA384_HEX",
            "must be exactly 96 hex characters",
        ),
        (
            "discord-webhook-url",
            "MUSECUTOR_DISCORD_WEBHOOK_URL",
            "must be an https:// URL (http:// only to loopback)",
        ),
        (
            "approval-base",
            "MUSECUTOR_APPROVAL_BASE",
            "must be an https:// URL (http:// only to loopback)",
        ),
        (
            "oidc-issuer",
            "MUSECUTOR_OIDC_ISSUER",
            "must be an https:// URL (http:// only to loopback)",
        ),
        (
            "oidc-redirect-uri",
            "MUSECUTOR_OIDC_REDIRECT_URI",
            "must be an https:// URL (http:// only to loopback)",
        ),
    ];
    if error.kind() == ErrorKind::ValueValidation
        && let Some(ContextValue::String(arg)) = error.get(ContextKind::InvalidArg)
        && let Some((_, env_name, requirement)) =
            NO_ECHO.iter().find(|(flag, _, _)| arg.contains(flag))
    {
        return clap::Error::raw(
            ErrorKind::ValueValidation,
            format!(
                "invalid value for {env_name}: {requirement}\n\n\
                 For more information, try '--help'.\n"
            ),
        );
    }
    error
}

/// Parse configuration, rejecting secret fields supplied on the
/// command line.
///
/// Clap has no environment-only argument: a field without a flag
/// becomes a positional argument, which would still accept the
/// secret through argv. Secret fields therefore carry a hidden flag
/// that exists only so the environment can fill them, and a value
/// whose source is the command line is refused here.
fn parse_args_from<I, T>(itr: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut command = Args::command();
    let matches = command
        .try_get_matches_from_mut(itr)
        .map_err(sanitize_error)?;
    for (id, env_name) in SECRET_ARGS {
        if matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine) {
            return Err(clap::Error::raw(
                ErrorKind::ArgumentConflict,
                format!(
                    "{env_name} must be set via the environment, \
                     not a command-line argument\n"
                ),
            ));
        }
    }
    Args::from_arg_matches(&matches).map_err(sanitize_error)
}

/// Which optional subsystems the configuration enables, for the
/// one-line startup log (#554).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Subsystems(u8);

impl Subsystems {
    const ISSUER_SIGNING: u8 = 1;
    const OIDC: u8 = 2;
    const CHANNEL: u8 = 4;
    const NOTIFICATIONS: u8 = 8;

    fn issuer_signing(self) -> bool {
        self.0 & Self::ISSUER_SIGNING != 0
    }

    fn oidc(self) -> bool {
        self.0 & Self::OIDC != 0
    }

    fn channel(self) -> bool {
        self.0 & Self::CHANNEL != 0
    }

    fn notifications(self) -> bool {
        self.0 & Self::NOTIFICATIONS != 0
    }
}

/// One configuration group: all of its variables set, or none.
/// A partial group is refused naming the missing variables
/// (never values), instead of silently disabling the subsystem
/// while the process reports healthy (#554). Returns whether
/// the group is enabled.
fn require_group(name: &str, fields: &[(&str, bool)]) -> Result<bool, String> {
    let missing: Vec<&str> = fields
        .iter()
        .filter(|(_, set)| !set)
        .map(|(var, _)| *var)
        .collect();
    if missing.is_empty() {
        Ok(true)
    } else if missing.len() == fields.len() {
        Ok(false)
    } else {
        Err(format!(
            "partial {name} configuration: missing {} \
             (set all of {} or none)",
            missing.join(", "),
            fields
                .iter()
                .map(|(var, _)| *var)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// OIDC group completeness, including the client secret and the
/// two-factor ACR modifier (#554).
fn validate_oidc(args: &Args) -> Result<bool, String> {
    let oidc = require_group(
        "OIDC",
        &[
            ("MUSECUTOR_OIDC_ISSUER", args.oidc_issuer.is_some()),
            ("MUSECUTOR_OIDC_CLIENT_ID", args.oidc_client_id.is_some()),
            (
                "MUSECUTOR_OIDC_REDIRECT_URI",
                args.oidc_redirect_uri.is_some(),
            ),
            (
                "MUSECUTOR_OIDC_CLIENT_SECRET",
                args.oidc_client_secret.is_some(),
            ),
        ],
    )?;
    if args.oidc_two_factor_acr.is_some() && !oidc {
        return Err("MUSECUTOR_OIDC_TWO_FACTOR_ACR requires the full OIDC \
             configuration (MUSECUTOR_OIDC_ISSUER, \
             MUSECUTOR_OIDC_CLIENT_ID, MUSECUTOR_OIDC_REDIRECT_URI, \
             MUSECUTOR_OIDC_CLIENT_SECRET)"
            .to_owned());
    }
    Ok(oidc)
}

/// Refuse partial or self-defeating configuration before any
/// subsystem starts (#554): every optional group is complete or
/// absent, the machine/user allowlists name at least one entry
/// each, and notification links have a base to be built from.
fn validate_config(
    args: &Args,
    allowed_machines: &HashSet<String>,
    allowed_users: &HashSet<String>,
) -> Result<Subsystems, String> {
    if allowed_machines.is_empty() {
        return Err("MUSECUTOR_ALLOWED_MACHINES must name at least one machine".to_owned());
    }
    if allowed_users.is_empty() {
        return Err("MUSECUTOR_ALLOWED_USERS must name at least one user".to_owned());
    }
    let issuer_signing = require_group(
        "issuer signing",
        &[
            ("MUSECUTOR_ISSUER_KID", args.issuer_kid.is_some()),
            (
                "MUSECUTOR_ISSUER_ED25519_SEED_FILE",
                args.issuer_ed25519_seed_file.is_some(),
            ),
            (
                "MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE",
                args.issuer_ml_dsa_65_seed_file.is_some(),
            ),
        ],
    )?;
    let previous = require_group(
        "previous issuer",
        &[
            (
                "MUSECUTOR_PREVIOUS_ISSUER_KID",
                args.previous_issuer_kid.is_some(),
            ),
            (
                "MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE",
                args.previous_issuer_ed25519_public_key_file.is_some(),
            ),
            (
                "MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE",
                args.previous_issuer_ml_dsa_65_public_key_file.is_some(),
            ),
        ],
    )?;
    if previous && !issuer_signing {
        return Err("previous issuer overlap requires current issuer signing \
             (MUSECUTOR_ISSUER_KID and both issuer seed files)"
            .to_owned());
    }
    let oidc = validate_oidc(args)?;
    if let Some(allowlist) = &args.executor_allowlist
        && allowlist.instances().is_empty()
    {
        return Err("MUSECUTOR_EXECUTOR_ALLOWLIST names no executor instance".to_owned());
    }
    let channel = require_group(
        "executor channel",
        &[
            (
                "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE",
                args.channel_private_key_file.is_some(),
            ),
            (
                "MUSECUTOR_EXECUTOR_ALLOWLIST",
                args.executor_allowlist.is_some(),
            ),
        ],
    )?;
    let notifications = args.discord_webhook_url.is_some();
    if notifications && args.approval_base.is_none() {
        return Err(
            "MUSECUTOR_DISCORD_WEBHOOK_URL requires MUSECUTOR_APPROVAL_BASE \
             for the approval links in notification messages"
                .to_owned(),
        );
    }
    let mut flags = 0;
    if issuer_signing {
        flags |= Subsystems::ISSUER_SIGNING;
    }
    if oidc {
        flags |= Subsystems::OIDC;
    }
    if channel {
        flags |= Subsystems::CHANNEL;
    }
    if notifications {
        flags |= Subsystems::NOTIFICATIONS;
    }
    Ok(Subsystems(flags))
}

/// Load the previous issuer verifying key for planned rotation
/// overlap: all three previous-key settings together, or none.
fn previous_issuer(
    kid: Option<&str>,
    ed25519_public_key_file: Option<&std::path::Path>,
    ml_dsa_65_public_key_file: Option<&std::path::Path>,
) -> Option<musecutor_protocol::jws::IssuerVerifyingKey> {
    match (kid, ed25519_public_key_file, ml_dsa_65_public_key_file) {
        (None, None, None) => None,
        (Some(kid), Some(ed_path), Some(ml_path)) => {
            let ed_key =
                std::fs::read(ed_path).expect("read previous issuer Ed25519 public key file");
            let ml_key =
                std::fs::read(ml_path).expect("read previous issuer ML-DSA-65 public key file");
            Some(
                musecutor_protocol::jws::IssuerVerifyingKey::from_public_bytes(
                    kid, &ed_key, &ml_key,
                )
                .expect("previous issuer public keys are valid"),
            )
        }
        _ => panic!("previous issuer kid and both previous public key files must be set together"),
    }
}

/// Resolve on SIGTERM/SIGINT for graceful shutdown (#546).
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("listen for SIGTERM");
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("listen for SIGINT");
    tokio::select! {
        _ = term.recv() => {}
        _ = interrupt.recv() => {}
    }
    eprintln!("shutdown requested; coordinator draining");
}

/// Load and validate the coordinator channel private key: an
/// owner-only file holding 32 bytes that are not all-zero or
/// low-order (#544).
fn load_channel_key(path: Option<&std::path::Path>) -> Option<Arc<[u8; 32]>> {
    let path = path?;
    let bytes = read_owner_only(path).expect("read channel private key (owner-only file)");
    let key = <[u8; 32]>::try_from(bytes).expect("channel private key is 32 bytes");
    musecutor_protocol::noise_channel::validate_channel_private_key(&key)
        .expect("channel private key is not all-zero or low-order");
    Some(Arc::new(key))
}

/// Open the session-request store, printing the refusal and
/// exiting non-zero instead of panicking: a database migrated
/// by a newer release must tell the operator both schema
/// versions and the restore remedy (#562).
fn open_store(path: &std::path::Path) -> Store {
    Store::open(path).unwrap_or_else(|error| {
        eprintln!("open session-request store: {error}");
        std::process::exit(1);
    })
}

/// Validate configuration or exit before any subsystem starts,
/// naming the missing variables (#554).
fn validated_subsystems(
    args: &Args,
    allowed_machines: &HashSet<String>,
    allowed_users: &HashSet<String>,
) -> Subsystems {
    validate_config(args, allowed_machines, allowed_users).unwrap_or_else(|error| {
        eprintln!("musecutor-server: {error}");
        std::process::exit(2);
    })
}

/// One line naming what actually enabled (#554): a subsystem the
/// operator believes is on but is absent is visible here instead
/// of being discovered through a failing flow. Counts, not
/// names; no configured value is logged.
fn log_startup(bind: &str, subsystems: Subsystems, machines: usize, users: usize) {
    eprintln!(
        "musecutor-server: listening on {bind}; issuer_signing={} oidc={} \
         channel={} notifications={} machines={machines} users={users}",
        on_off(subsystems.issuer_signing()),
        on_off(subsystems.oidc()),
        on_off(subsystems.channel()),
        on_off(subsystems.notifications()),
    );
}

fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() {
    // Both aws-lc-rs and ring rustls providers are enabled through
    // dependency feature unification, so rustls cannot pick a
    // process default itself and panics on first TLS use. Install
    // aws-lc-rs explicitly; its default key-exchange groups include
    // X25519MLKEM768.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = parse_args_from(std::env::args_os()).unwrap_or_else(|error| error.exit());
    let allowed_machines = list_set(&args.allowed_machines);
    let allowed_users = list_set(&args.allowed_users);
    let subsystems = validated_subsystems(&args, &allowed_machines, &allowed_users);
    let (machine_count, user_count) = (allowed_machines.len(), allowed_users.len());
    let config = Config {
        master_token_sha384: args
            .master_token_sha384
            .expect("MUSECUTOR_MASTER_TOKEN_SHA384_HEX must be set"),
        allowed_machines,
        allowed_users,
    };
    let store = open_store(&args.db);
    let notifier = args.discord_webhook_url.map(|webhook_url| {
        Arc::new(DiscordNotifier { webhook_url }) as Arc<dyn musecutor_server::notify::Notifier>
    });
    let issuer_signing = match (
        args.issuer_kid,
        args.issuer_ed25519_seed_file,
        args.issuer_ml_dsa_65_seed_file,
    ) {
        (Some(kid), Some(ed_path), Some(ml_path)) => {
            let ed_seed =
                read_owner_only(&ed_path).expect("read Ed25519 issuer seed (owner-only file)");
            let ml_seed =
                read_owner_only(&ml_path).expect("read ML-DSA-65 issuer seed (owner-only file)");
            Some(Arc::new(
                issuer_signing_key(&kid, &ed_seed, &ml_seed)
                    .expect("issuer seeds are 32 non-zero bytes"),
            ))
        }
        _ => None,
    };
    let previous_issuer = previous_issuer(
        args.previous_issuer_kid.as_deref(),
        args.previous_issuer_ed25519_public_key_file.as_deref(),
        args.previous_issuer_ml_dsa_65_public_key_file.as_deref(),
    );
    assert!(
        previous_issuer.is_none() || issuer_signing.is_some(),
        "previous issuer overlap requires current issuer signing"
    );
    let app = router(AppState {
        config: Arc::new(config),
        store: Arc::new(Mutex::new(store)),
        notifier,
        approval_base: args.approval_base.unwrap_or_default(),
        issuer: issuer_signing.as_ref().map(|key| {
            let verifying = key.verifying_key();
            Arc::new(match previous_issuer {
                Some(previous) => verifying
                    .with_previous(previous)
                    .expect("previous issuer kid differs from current kid"),
                None => verifying,
            })
        }),
        session_store: tower_sessions::MemoryStore::default(),
        issuer_signing,
        iss: args.iss,
        oidc: match (
            args.oidc_issuer,
            args.oidc_client_id,
            args.oidc_redirect_uri,
        ) {
            (Some(issuer), Some(client_id), Some(redirect_uri)) => {
                Some(musecutor_server::oidc::OidcConfig {
                    issuer,
                    client_id,
                    redirect_uri,
                    two_factor_acr: args.oidc_two_factor_acr,
                })
            }
            _ => None,
        },
        oidc_client_secret: args.oidc_client_secret,
        pending_auths: Arc::new(Mutex::new(musecutor_server::oidc::PendingAuths::default())),
        oidc_metadata: Arc::new(musecutor_server::oidc::ProviderMetadataCache::default()),
        login_gate: Arc::new(musecutor_server::http::LoginGate::default()),
        channel_private_key: load_channel_key(args.channel_private_key_file.as_deref()),
        executor_allowlist: Arc::new(args.executor_allowlist.unwrap_or_default()),
        channel_registry: Arc::new(Mutex::new(
            musecutor_server::channel_registry::ChannelRegistry::default(),
        )),
        pending_streams: Arc::new(musecutor_server::pending_streams::PendingStreams::default()),
        pending_transfers: Arc::new(
            musecutor_server::pending_transfers::PendingTransfers::default(),
        ),
        upload_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        trusted_proxies: Arc::new(
            musecutor_server::client_ip::TrustedProxies::parse(&args.trusted_proxies)
                .expect("parse MUSECUTOR_TRUSTED_PROXIES"),
        ),
        channel_handshakes: Arc::new(musecutor_server::http::ChannelHandshakeGate::default()),
    });
    log_startup(&args.bind, subsystems, machine_count, user_count);
    serve(&args.bind, app).await;
}

/// Bind and serve until SIGTERM/SIGINT, draining in-flight
/// requests instead of dropping relays mid-command (#546).
async fn serve(bind: &str, app: axum::Router) {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .expect("bind public API");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("serve public API");
}

#[cfg(test)]
mod tests {
    use super::{
        Args, Subsystems, list_set, parse_args_from, parse_https_url, parse_master_token_hash,
        validate_config,
    };
    use clap::CommandFactory;
    use std::collections::HashSet;

    #[test]
    fn parse_master_token_hash_accepts_96_hex_digits() {
        let hash = parse_master_token_hash(&"ab".repeat(48)).unwrap();
        assert_eq!(hash, [0xab; 48]);
        // Uppercase hex is the same hash.
        assert_eq!(parse_master_token_hash(&"AB".repeat(48)), Ok([0xab; 48]));
    }

    #[test]
    fn parse_master_token_hash_rejects_malformed_config() {
        // Empty, short, and long values.
        assert!(parse_master_token_hash("").is_err());
        assert!(parse_master_token_hash(&"ab".repeat(47)).is_err());
        assert!(parse_master_token_hash(&"ab".repeat(49)).is_err());
        // Non-hex characters, whitespace, and a `+` sign that
        // `u8::from_str_radix` would otherwise accept.
        assert!(parse_master_token_hash(&"zz".repeat(48)).is_err());
        assert!(parse_master_token_hash(&format!("{} ", "a".repeat(95))).is_err());
        assert!(parse_master_token_hash(&format!("+f{}", "ab".repeat(47))).is_err());
        // A plaintext token is not a hash.
        assert!(parse_master_token_hash("master-token-for-tests").is_err());
    }

    #[test]
    fn secret_flags_are_rejected_without_echoing_the_value() {
        for (flag, value, env_name) in [
            (
                "--master-token-sha384",
                "cd".repeat(48),
                "MUSECUTOR_MASTER_TOKEN_SHA384_HEX",
            ),
            (
                "--discord-webhook-url",
                "https://example.invalid/cli-webhook-value".to_owned(),
                "MUSECUTOR_DISCORD_WEBHOOK_URL",
            ),
            (
                "--oidc-client-secret",
                "cli-client-secret-value".to_owned(),
                "MUSECUTOR_OIDC_CLIENT_SECRET",
            ),
        ] {
            let error = parse_args_from(["musecutor-server", flag, &value])
                .err()
                .expect("secret on the command line is rejected");
            let rendered = error.to_string();
            assert!(rendered.contains(env_name), "{rendered}");
            assert!(!rendered.contains(&value), "{rendered}");
        }
    }

    #[test]
    fn malformed_master_token_hash_error_does_not_echo_the_value() {
        let error = parse_args_from([
            "musecutor-server",
            "--master-token-sha384",
            "deadbeefsecret",
        ])
        .err()
        .expect("malformed hash is rejected");
        let rendered = error.to_string();
        assert!(
            rendered.contains("MUSECUTOR_MASTER_TOKEN_SHA384_HEX"),
            "{rendered}"
        );
        assert!(!rendered.contains("deadbeefsecret"), "{rendered}");
    }

    #[test]
    fn https_url_accepts_https_and_loopback_http() {
        for url in [
            "https://coordinator.example.com",
            "https://idp.example.com:8443/realms/main",
            "https://discord.example/api/webhooks/1/secret?wait=true",
            "http://localhost:8125",
            "http://127.0.0.1:8125/ui/callback",
            "http://127.1.2.3",
            "http://[::1]:8125",
        ] {
            assert_eq!(parse_https_url(url).as_deref(), Ok(url), "{url}");
        }
    }

    #[test]
    fn https_url_refuses_plaintext_and_malformed() {
        for url in [
            "http://coordinator.example.com",
            "http://192.168.1.10:8125",
            "http://localhost.example.com",
            "ftp://coordinator.example.com",
            "coordinator.example.com",
            "https://",
            "https:///path",
            "https://user@coordinator.example.com",
            "https://coordinator.example.com/#fragment",
            "https://coordinator.example.com:0",
            "https://coordinator.example.com:99999",
            "https://coordinator.example.com:+443",
            "https://coordinator.example.com:port",
            "https://[::1",
            "https://coordinator example.com",
        ] {
            let error = parse_https_url(url).expect_err(url);
            // The refusal is a fixed string: it cannot echo the value.
            assert_eq!(error, "must be an https:// URL (http:// only to loopback)");
        }
    }

    #[test]
    fn malformed_webhook_url_error_does_not_echo_the_value() {
        let error = parse_args_from([
            "musecutor-server",
            "--discord-webhook-url",
            "http://example.invalid/webhook-secret-value",
        ])
        .err()
        .expect("plaintext webhook URL is rejected");
        let rendered = error.to_string();
        assert!(
            rendered.contains("MUSECUTOR_DISCORD_WEBHOOK_URL"),
            "{rendered}"
        );
        assert!(!rendered.contains("webhook-secret-value"), "{rendered}");
    }

    #[test]
    fn help_hides_secret_flags_and_environment_values() {
        let help = Args::command().render_help().to_string();
        assert!(help.contains("--bind"), "{help}");
        // Environment names are documented, values are not shown.
        assert!(help.contains("[env: MUSECUTOR_BIND]"), "{help}");
        assert!(!help.contains("--master-token-sha384"), "{help}");
        assert!(!help.contains("--discord-webhook-url"), "{help}");
        assert!(!help.contains("--oidc-client-secret"), "{help}");
    }

    #[test]
    fn flags_parse_lists_and_trim_entries() {
        let args = parse_args_from([
            "musecutor-server",
            "--bind",
            "0.0.0.0:9",
            "--allowed-machines",
            "host-a, host-b,,host-c ",
            "--allowed-users",
            "alice",
        ])
        .unwrap_or_else(|error| panic!("flags parse: {error}"));
        assert_eq!(args.bind, "0.0.0.0:9");
        assert_eq!(
            list_set(&args.allowed_machines),
            HashSet::from([
                "host-a".to_owned(),
                "host-b".to_owned(),
                "host-c".to_owned()
            ])
        );
        assert_eq!(
            list_set(&args.allowed_users),
            HashSet::from(["alice".to_owned()])
        );
    }

    fn base_args() -> Args {
        parse_args_from([
            "musecutor-server",
            "--allowed-machines",
            "host-a",
            "--allowed-users",
            "alice",
        ])
        .unwrap_or_else(|error| panic!("base flags parse: {error}"))
    }

    fn validate(args: &Args) -> Result<Subsystems, String> {
        validate_config(
            args,
            &list_set(&args.allowed_machines),
            &list_set(&args.allowed_users),
        )
    }

    #[test]
    fn absent_groups_are_disabled_not_partial() {
        assert_eq!(validate(&base_args()).unwrap(), Subsystems(0));
    }

    #[test]
    fn partial_issuer_group_names_missing_variables() {
        let mut args = base_args();
        args.issuer_kid = Some("kid-value-not-echoed".to_owned());
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("MUSECUTOR_ISSUER_ED25519_SEED_FILE"),
            "{error}"
        );
        assert!(
            error.contains("MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE"),
            "{error}"
        );
        assert!(!error.contains("kid-value-not-echoed"), "{error}");

        args.issuer_ed25519_seed_file = Some("ed.seed".into());
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("missing MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE"),
            "{error}"
        );
    }

    #[test]
    fn partial_previous_issuer_group_names_missing_variables() {
        let mut args = base_args();
        args.previous_issuer_kid = Some("old-kid".to_owned());
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE"),
            "{error}"
        );
        assert!(
            error.contains("MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE"),
            "{error}"
        );
    }

    #[test]
    fn partial_oidc_group_names_missing_variables() {
        let mut args = base_args();
        args.oidc_issuer = Some("https://idp.example.com".to_owned());
        args.oidc_client_id = Some("client".to_owned());
        args.oidc_redirect_uri = Some("https://coordinator.example.com/ui/callback".to_owned());
        // The secret is the fourth member: trio alone is partial.
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("missing MUSECUTOR_OIDC_CLIENT_SECRET"),
            "{error}"
        );

        args.oidc_client_secret = Some("secret-value-not-echoed".to_owned());
        assert!(validate(&args).unwrap().oidc());

        let mut args = base_args();
        args.oidc_two_factor_acr = Some("mfa".to_owned());
        let error = validate(&args).unwrap_err();
        assert!(error.contains("MUSECUTOR_OIDC_TWO_FACTOR_ACR"), "{error}");
    }

    #[test]
    fn partial_channel_group_names_missing_variable() {
        let mut args = base_args();
        args.channel_private_key_file = Some("channel.key".into());
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("missing MUSECUTOR_EXECUTOR_ALLOWLIST"),
            "{error}"
        );

        let mut args = base_args();
        args.executor_allowlist = Some(
            musecutor_protocol::allowlist::ExecutorAllowlist::parse(&format!(
                "host-a/alice={}",
                "ab".repeat(32)
            ))
            .unwrap(),
        );
        let error = validate(&args).unwrap_err();
        assert!(
            error.contains("missing MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE"),
            "{error}"
        );

        // An allowlist naming no instance is refused outright.
        args.channel_private_key_file = Some("channel.key".into());
        args.executor_allowlist =
            Some(musecutor_protocol::allowlist::ExecutorAllowlist::parse("").unwrap());
        let error = validate(&args).unwrap_err();
        assert!(error.contains("names no executor instance"), "{error}");
    }

    #[test]
    fn empty_allowlists_and_linkless_notifications_refuse() {
        let mut args = base_args();
        args.allowed_machines = Vec::new();
        assert!(
            validate(&args)
                .unwrap_err()
                .contains("MUSECUTOR_ALLOWED_MACHINES")
        );
        let mut args = base_args();
        args.allowed_users = vec![" ".to_owned(), String::new()];
        assert!(
            validate(&args)
                .unwrap_err()
                .contains("MUSECUTOR_ALLOWED_USERS")
        );
        let mut args = base_args();
        args.discord_webhook_url = Some("https://example.invalid/hook".to_owned());
        let error = validate(&args).unwrap_err();
        assert!(error.contains("MUSECUTOR_APPROVAL_BASE"), "{error}");
        assert!(!error.contains("example.invalid"), "{error}");
    }

    #[test]
    fn complete_groups_enable_every_subsystem() {
        let mut args = base_args();
        args.issuer_kid = Some("kid".to_owned());
        args.issuer_ed25519_seed_file = Some("ed.seed".into());
        args.issuer_ml_dsa_65_seed_file = Some("ml.seed".into());
        args.oidc_issuer = Some("https://idp.example.com".to_owned());
        args.oidc_client_id = Some("client".to_owned());
        args.oidc_redirect_uri = Some("https://coordinator.example.com/ui/callback".to_owned());
        args.oidc_client_secret = Some("secret".to_owned());
        args.channel_private_key_file = Some("channel.key".into());
        args.executor_allowlist = Some(
            musecutor_protocol::allowlist::ExecutorAllowlist::parse(&format!(
                "host-a/alice={}",
                "ab".repeat(32)
            ))
            .unwrap(),
        );
        args.discord_webhook_url = Some("https://example.invalid/hook".to_owned());
        args.approval_base = Some("https://coordinator.example.com".to_owned());
        assert_eq!(validate(&args).unwrap(), Subsystems(0b1111));
    }

    #[test]
    fn positional_arguments_are_rejected() {
        assert!(parse_args_from(["musecutor-server", "stray"]).is_err());
    }
}
