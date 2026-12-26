# musecutor

Approval-gated remote command execution for Muse.

A static master token can only *request* a session. Every session
needs human approval in an OIDC-authenticated UI (fresh second
factor for sudo), is scoped to exactly `{machine, user, sudo}`,
and expires within 30 minutes (2 hours max, sudo capped at 30).
Approved sessions are dual-signed hybrid Ed25519 + ML-DSA-65 JWTs
(JWS General JSON, both signatures required), checked against a
server-side registry, and every command carries a dual-signed
proof of possession with a one-sentence purpose. Per-host
executors verify independently, enforce local policy, and audit
locally before executing.

One command runs at most 120 seconds; that cap is enforced by
the client, the coordinator, and the executor alike. Longer
work is started as a background process on the executor
(`nohup ... >log 2>&1 &`) and polled with later commands.

## Status

Built primarily for the author's own use and heading for v1.0.
It is provided as-is, with no guarantees: no support, no
compatibility promise beyond the lockstep upgrade rule below,
and no warranty of any kind (see the license). Read
[`.llms/security.md`](.llms/security.md) before trusting it with
anything.

## Components and binaries

Six binaries ship from four crates:

| Binary | Crate | Role |
| --- | --- | --- |
| `musecutor-server` | `crates/server` | Coordinator: public session API, approval UI, issuer, registry, command proxy, audit store |
| `musecutor-executor` | `crates/executor` | Per-host executor: verification, policy, execution, append-only audit log; dials out to the coordinator, no listening port |
| `musecutor-root-helper` | `crates/executor` | Optional root helper: re-verifies everything itself and runs elevate-flagged commands as root |
| `musecutor-client` | `crates/client` | Agent-side client (subcommands below) |
| `musecutor-keygen` | `crates/server` | Issuer key ceremony (`<output-dir> <kid>`): signing seeds, master token, fingerprints; refuses to overwrite |
| `musecutor-channel-keygen` | `crates/executor` | Noise channel keypair (`<output-dir>`) for a coordinator or executor instance, public key printed for pinning; refuses to overwrite |

`crates/protocol` is the shared library: types, hybrid JWS,
proof of possession, channel messages.

## Build

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.100.1,
edition 2024); `rustup` picks it up automatically.

```sh
cargo build --release --locked --workspace
# binaries land in target/release/
```

Published release binaries target x86_64 Linux with glibc 2.35
or newer. There is no container image and no deployment
automation in this repo: deployment is external, and
[`.llms/runtime.md`](.llms/runtime.md) states the runtime
requirements a deployment must satisfy (configuration, network,
storage, restart and upgrade behaviour). Coordinator, executors,
and client upgrade in lockstep; a protocol-version mismatch is
refused explicitly rather than negotiated.

## Client quickstart

The client reads the coordinator URL from `--base-url` (a
global option, accepted before or after the subcommand) or
`MUSECUTOR_BASE_URL` and the master token only from the
environment (`MUSECUTOR_BEARER_TOKEN`), never from argv.
Every binary accepts `--version`/`-V`; untagged builds report
`v1.0.0 pre-release (<hash> <date>)`.

```sh
export MUSECUTOR_BASE_URL=https://coordinator.example.com
export MUSECUTOR_BEARER_TOKEN=...   # from your secret store

# Request a session and poll until a human approves or denies
# it in the approval UI. On approval it prints the session
# metadata (machine, user, expiry, remaining lifetime, sudo,
# jti) as JSON; the token and session seeds go only into the
# session file.
musecutor-client start-session myhost alice \
  --session-file session.json "inspect the failing service"

# Run one command in the approved session. Every command carries
# its own one-sentence purpose, recorded in the audit log.
musecutor-client run-command session.json \
  "check service status" -- systemctl status myservice
```

Client subcommands:

- `start-session <machine> <user> [--sudo] [--ttl SECS]
  --session-file <path> <purpose...>` — request a session and
  poll until approved or denied; writes the session file (mode
  `0600`, never overwritten).
- `run-command [--elevate] [--plain] [--timeout-secs SECS]
  [--cwd PATH] [--env KEY=VALUE]... <session.json> <purpose...>
  -- <argv...>` — run one command; JSON response by default,
  `--plain` streams stdout/stderr like a local command and
  exits with the command's exit code. `--elevate` runs as root
  through the helper and needs a session approved with sudo.
  `--cwd` sets the working directory on the executor; `--env`
  adds environment variables (repeatable). Both are recorded
  exactly in the audit log, so never pass secrets via `--env`.
- `curl-command [--elevate] [--timeout-secs SECS] [--cwd PATH]
  [--env KEY=VALUE]... <session.json> <purpose...> --
  <argv...>` — print the equivalent single-use curl command
  instead of sending it. The output contains the capability
  token and a fresh proof of possession, never the session
  seeds; run it promptly and treat it as a credential until
  used.
- `upload [--overwrite] [--mode OCTAL] [--transfer-id ID]
  <session.json> <purpose...> -- <local-source>
  <absolute-destination>` — upload one file; the destination's
  parent must already exist and an existing destination is
  refused without `--overwrite`. A failure names the transfer
  ID; re-running with that `--transfer-id` and the same
  session, purpose, source, destination, mode, and overwrite
  resumes from the executor's retained offset.
- `download [--overwrite] [--mode OCTAL] [--max-bytes BYTES]
  [--transfer-id ID] <session.json> <purpose...> --
  <absolute-source> <local-destination>` — download one file;
  bytes land only after the trailer size and SHA-384 verify.
  Without `--max-bytes` any size is accepted. A failure names
  the transfer ID and the retained temp file; re-running with
  that `--transfer-id` and the same session, purpose, source,
  and destination resumes from the temp file's length.

Commands are capped at 120 seconds. Longer work runs as a
background process on the target host and is polled with
further short commands, so approval, audit, and revocation stay
meaningful for the whole job. Command stdin is null; there is
no interactive stdin. File transfer as root is refused.

## Approval UI

Pending requests wait for a human decision; sudo sessions need
a fresh second factor at approval time.

![Pending session requests](docs/screenshots/pending.png)

![Sessions](docs/screenshots/sessions.png)

![Connected executors](docs/screenshots/executors.png)

![Audit log](docs/screenshots/audit.png)

## Design truth

Design and implementation truth lives in [`.llms/`](.llms/)
(unordered dashed lists, updated with every change):
`architecture.md`, `protocol.md`, `flows.md`, `security.md`,
`implementation.md`, `runtime.md`, and the ordered `plan.md`.
This repo is deployment-agnostic: it contains no deployment
files or processes and assumes no reverse proxy, container
runtime, or process supervisor.

## License

Apache-2.0 only. Copyright 2026 Gergo Ertli. See
[`LICENSE`](LICENSE).
