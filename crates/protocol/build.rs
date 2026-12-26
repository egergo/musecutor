//! Emits the build-time version string every binary reports for
//! `--version`: version label, git hash, and that commit's date.
//!
//! The label comes from `MUSECUTOR_VERSION_LABEL` at build time:
//! the release workflow sets it to the version tag (for example
//! `v1.0.0`) only when building that tagged release, so only the
//! real release prints the bare label. Every other build — local,
//! CI, and the rolling latest-main release — defaults to
//! `v<package version> pre-release`, because an untagged build is
//! not the final version it names.
//!
//! The hash and date come from the `MUSECUTOR_GIT_HASH` and
//! `MUSECUTOR_GIT_COMMIT_DATE` environment variables at build time
//! (release CI sets them from the commit being built). A build
//! without them reports `unknown` for both rather than inventing
//! values or probing a checkout that may not match the source.

fn main() {
    println!("cargo:rerun-if-env-changed=MUSECUTOR_GIT_HASH");
    println!("cargo:rerun-if-env-changed=MUSECUTOR_GIT_COMMIT_DATE");
    println!("cargo:rerun-if-env-changed=MUSECUTOR_VERSION_LABEL");
    let hash = std::env::var("MUSECUTOR_GIT_HASH")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let date = std::env::var("MUSECUTOR_GIT_COMMIT_DATE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=MUSECUTOR_GIT_HASH={}", hash.trim());
    println!("cargo:rustc-env=MUSECUTOR_GIT_COMMIT_DATE={}", date.trim());
    let label = std::env::var("MUSECUTOR_VERSION_LABEL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            format!(
                "v{} pre-release",
                std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "unknown".to_owned())
            )
        });
    println!("cargo:rustc-env=MUSECUTOR_VERSION_LABEL={label}");
    println!(
        "cargo:rustc-env=MUSECUTOR_VERSION_STRING={label} ({} {})",
        hash.trim(),
        date.trim()
    );
}
