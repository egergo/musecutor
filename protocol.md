# musecutor protocol

This document specifies the wire protocol between all musecutor
components: the client, the coordinator (server), per-host
executors, and the optional root helper, plus the OIDC approver
flow. It describes the protocol as implemented at
`PROTOCOL_VERSION = 1`; field names, reason strings, and numeric
limits are taken from the source (`crates/protocol`,
`crates/server`, `crates/executor`, `crates/client`). Internal
design truth, including rationale and rejected alternatives,
lives in [`.llms/`](.llms/); deployment requirements live in
[`.llms/runtime.md`](.llms/runtime.md). Where this document and
the code disagree, the code is right and this document is a bug.

Conventions used below:

- All JSON objects on the wire reject unknown fields
  (`deny_unknown_fields`) unless stated otherwise. A field typed
  `T | null` may be absent or `null` on input; on output,
  `Option` fields serialize as `null` when absent unless the
  field is documented as skipped when absent.
- Binary values in JSON are unpadded base64url
  (`Base64UrlUnpadded`) unless stated otherwise (hex, or JSON
  arrays of byte numbers in coordinator request records).
- Times are Unix seconds (`i64`) unless stated otherwise.
- "Refused" means the request is rejected before the protected
  action runs; refusals never execute anything and, where a
  nonce is involved, a refused proof never burns its nonce
  (section 5).

## 1. Actors and topology

| Actor | Binary | Role |
| --- | --- | --- |
| Client | `musecutor-client` | Agent-side. Holds the master token (env only) and per-session signing seeds. Requests sessions, runs commands, transfers files. |
| Coordinator | `musecutor-server` | Public endpoint. Session-request API, OIDC approval UI, token issuer, session registry, command/transfer relay, coordinator audit store. Exactly one process per deployment. |
| Executor | `musecutor-executor` | One instance per `(machine, user)`, running as that Unix user, no listening port. Dials out to the coordinator, independently verifies every dispatch, enforces local policy, executes, audits locally before executing. |
| Root helper | `musecutor-root-helper` | Optional, per host, runs as root. Re-verifies elevated commands itself and runs them as root. Unix socket only, no network listener. |
| OIDC issuer | external | Authenticates approvers for the UI; issues ID tokens carrying group membership and authentication context. |
| Approver | human | Member of the `admins` group at the OIDC issuer. Approves or denies session requests in the UI; sudo approval needs a fresh second factor. |

```text
                 HTTPS (JSON / NDJSON)            WSS + Noise XK
  client ───────────────────────────────▶ coordinator ◀─────────────── executor
     │  master token (request only)         │  ▲                        │  │
     │  session token + proof (execute)     │  │ OIDC code flow         │  │ Unix socket
     │                                      ▼  │                        ▼  │ NDJSON
     │                                   approver (browser)          root helper (root)
     └── session file (0600): token + session seeds, never sent
```

Topology facts:

- The executor always dials out; nothing connects to it. The
  coordinator never initiates a TCP connection to a host.
- The coordinator serves plain HTTP and terminates no TLS
  itself; a deployment puts TLS (and per-IP rate limiting,
  section 13) in front of it. The client requires `https://`
  base URLs (`http://` only to loopback) and the executor
  requires `wss://` channel URLs (`ws://` only to loopback).
- Six binaries ship from four crates; `musecutor-keygen`
  (issuer ceremony) and `musecutor-channel-keygen` (Noise
  static keypair) are offline tools, section 11.4.
  `crates/protocol` is the shared library: types, hybrid JWS,
  proof of possession, channel messages.

### 1.1 Trust boundaries

- **Master token.** A static bearer token whose SHA-384 hash
  the coordinator stores. It can only *request* and *poll* a
  session. It cannot approve, and it cannot execute anything.
  It is presented only on session create/poll, never on
  command or transfer routes.
- **Session token.** A dual-signed capability (section 4)
  scoped to exactly `{machine, user, sudo}` with a short
  lifetime. Possession of the token alone is not enough: every
  use needs a proof of possession of the session signing keys
  bound into the token (section 5), and the coordinator checks
  its server-side registry on every use, so revocation is
  immediate at the coordinator.
- **Coordinator.** Trusted to relay faithfully and to enforce
  approval/registry policy, but *not* trusted with execution
  authority: executors and the helper re-verify the issuer
  signatures, claims, session-key binding, and proof
  themselves. A compromised coordinator cannot forge a session
  (no issuer seeds need be online for verification, but the
  coordinator does hold signing seeds to mint; see
  `.llms/security.md` for compromise levels) and cannot alter
  a command, purpose, or transfer body without invalidating
  the proof hash the executor checks. It *can* withhold,
  delay, or drop traffic, and download integrity relies on
  its relay faithfulness for the bytes in flight (section
  10.5).
- **Executor.** Trusted for its `(machine, user)` identity:
  its Noise static key is pinned in the coordinator allowlist
  (section 7.2). Channel identity is never authorization;
  every dispatch is authorized by token + proof, not by which
  channel it arrived on. The executor refuses to run as uid 0
  and refuses if its configured user does not match its
  process uid/gid.
- **Root helper.** The only component that runs commands as
  root. It trusts nothing from the executor: it re-verifies
  token, claims, proof, allowlist, and peer credentials
  itself (section 9). The executor verifies the helper's peer
  uid is 0 before sending it a replayable sudo proof.
- **Approver / OIDC issuer.** Approval authority is group
  membership (`admins`) plus, for sudo, fresh second-factor
  authentication (section 6.3). There is no per-approver
  allowlist beyond the group.
- **Client host.** The session file contains the token and
  both session seeds; whoever reads it can act as the session
  until expiry or revocation. It is mode `0600`, never
  overwritten, and validated on every read (section 12.2).

## 2. Versioning and lockstep

- Coordinator, executors, helper, and client upgrade in
  **lockstep**. There is no mixed-version compatibility
  promise and no negotiation.
- The wire version is `PROTOCOL_VERSION: u32 = 1`
  (`crates/protocol/src/channel.rs`), separate from the
  package version. It is bumped on any wire-incompatible
  frame change. `0` is reserved for pre-field peers: a missing
  `protocol_version` field parses as `0` and is refused by
  name.
- Every binary reports `--version` as
  `<name> <version label> (<git hash> <commit date>)`;
  missing build metadata reports `unknown`. The label is
  `v<package version> pre-release` for untagged builds
  (for example `v1.0.0 pre-release`); only a tagged release
  build, which sets `MUSECUTOR_VERSION_LABEL` to the tag at
  build time, prints the bare tag (for example `v1.0.0`).
  The label is build identity, not wire data: `hello` and
  `welcome` carry the bare package `version` string.
- Executor `hello` and coordinator `welcome` frames carry both
  the package `version` string and the wire
  `protocol_version`. On mismatch the coordinator sends a
  `refused` frame (section 7.4) with
  `reason: "protocol_version_mismatch"` and the expected and
  actual versions, then drops the connection. An executor that
  receives a `welcome` with a different `protocol_version`, or
  a `refused` frame, fails the connection attempt with an
  error naming both versions; lockstep upgrade is required.
- The helper protocol has no version field; the request tag
  `execute_streaming` is the compatibility gate (a
  pre-streaming helper refuses it as an unknown tag).

## 3. Cryptographic building blocks

| Purpose | Algorithm | Notes |
| --- | --- | --- |
| Session token signatures | Ed25519 (`EdDSA`) **and** ML-DSA-65, AND-combined | JWS General JSON, section 4. No OR, no fallback, no negotiation. |
| Proof-of-possession signatures | Ed25519 **and** ML-DSA-65, AND-combined | Section 5. |
| Session-key binding | SHA-384 hybrid thumbprint | Section 4.3. |
| Body / file / output hashing | SHA-384 | Proof body hash, transfer hashes, output hashes. |
| Executor channel | Noise XK, `Noise_XK_25519_ChaChaPoly_BLAKE2s` | X25519 + ChaChaPoly + BLAKE2s, section 7. |
| Master token storage | SHA-384 hash, constant-time compare | Coordinator stores only the 48-byte hash (96 hex chars in config). |

Key sizes: Ed25519 public key 32 bytes, signature 64 bytes;
ML-DSA-65 public key 1952 bytes; session and issuer seeds 32
bytes each; X25519 static keys 32 bytes; SHA-384 outputs 48
bytes. ML-DSA-65 signing is deterministic with an empty
context string everywhere it is used. Ed25519 verification is
`verify_strict` (weak-key and malleability rejection). Both
signature halves are always evaluated, so timing does not
reveal which half failed.

## 4. Session token

### 4.1 Format

The token is a JWT claims object in JWS General JSON
Serialization with exactly two signature entries, one
`alg: "EdDSA"` and one `alg: "ML-DSA-65"`. There is no compact
JWS form and no composite `alg`. The token is roughly 5 KB of
JSON and travels in POST bodies, never in a header or URL.

```json
{
  "payload": "<base64url claims JSON>",
  "signatures": [
    {"protected": "<base64url header JSON>", "signature": "<base64url>"},
    {"protected": "<base64url header JSON>", "signature": "<base64url>"}
  ]
}
```

- The token object has exactly `payload` and `signatures`;
  each entry has exactly `protected` and `signature`; each
  protected header has exactly `alg`, `kid`, `typ`, with
  `typ: "JWT"`. Unknown fields anywhere are rejected, which
  also rejects `jku`, `x5u`, `jwk`, `crit`, `x5c`, `x5t`, and
  unprotected `header` members.
- Both entries must resolve to the same `kid`; mixed-kid
  tokens are refused. One entry must be `EdDSA` and the other
  `ML-DSA-65`; duplicates or any other `alg` are refused.
  Entry order is not significant on verification (the issuer
  emits EdDSA first).
- The signing input per entry is the ASCII string
  `{protected}.{payload}`.
- Claims are decoded and validated **only after both
  signatures verify**. A token that fails either signature
  yields one undifferentiated signature error.

### 4.2 Claims

The claim set is exactly these fields; there are no others.
In particular the purpose is *not* a claim — it lives in the
per-request proof.

| Claim | Type | Meaning |
| --- | --- | --- |
| `iss` | string | Issuer name from coordinator config (default `"musecutor"`). Not an authority check; trust comes from the configured `kid` + keys + registry. |
| `aud` | string | Audience; must equal `machine`. |
| `machine` | string | Target machine (scope). |
| `user` | string | Target Unix user (scope). |
| `sudo` | bool | Session may elevate (scope). |
| `iat` | i64 | Issued-at, Unix seconds. |
| `exp` | i64 | Expiry, Unix seconds. |
| `jti` | string | Session id: 16 random bytes, unpadded base64url (22 chars), minted by the coordinator at approval. The client never chooses it. |
| `cnf.hybrid_thumbprint` | string | Binding to the session signing keys, section 4.3. |

Validation, applied by every verifier (coordinator, executor,
helper): `iss`, `aud`, `machine`, `user`, `jti` non-empty;
`aud == machine`; `exp > iat`; lifetime `exp - iat` at most
7200 s, or 1800 s when `sudo` is true;
`cnf.hybrid_thumbprint` decodes to exactly 48 bytes;
`iat <= now + 60` (future skew); `now < exp`. Unknown or
duplicate claim fields, including inside `cnf`, are rejected.

### 4.3 Session-key binding (`cnf`)

At session-request time the client generates fresh session
signing keys (one Ed25519 seed, one ML-DSA-65 seed, 32 random
bytes each) and sends the public keys with the request. The
approved token binds them via

```text
hybrid_thumbprint = SHA-384(
    "musecutor/hybrid-session-key/v1" || 0x00 ||
    "Ed25519"   || 0x00 || u32be(32)   || ed25519_public_key ||
    "ML-DSA-65" || 0x00 || u32be(1952) || ml_dsa_65_public_key)
```

encoded unpadded base64url (64 chars) in
`cnf.hybrid_thumbprint`. Every command/transfer dispatch
carries the session public keys alongside the token; each
verifier recomputes the thumbprint and requires equality
before checking the proof. The coordinator additionally
requires the presented keys to equal the registry keys and
forwards the registry keys, never the caller's.

### 4.4 Issuer keys and rotation

- The issuer keypair is hybrid: one Ed25519 seed and one
  ML-DSA-65 seed under one `kid`. Verifiers configure the
  current verifying key (`kid` + both public keys) and
  optionally one **previous** verifying key. Overlap is
  exactly two kids, never a chain: a previous key may not
  itself have a previous, and the two kids must differ.
- Minting always uses the current kid. Planned rotation:
  configure the old key as previous everywhere while minting
  with the new kid, remove the previous key after live
  sessions expire; removing it is a hard cutover for tokens
  under that kid. Emergency rotation: new kid and both
  halves, no previous; this invalidates all live sessions.
- Issuer public-key files are raw bytes (32 / 1952), must be
  regular files owned by root or the process euid and not
  group/other-writable. Signing seeds and channel private
  keys are owner-only files (section 11.3); all-zero seeds
  are refused at load.

## 5. Proof of possession

Every session create, poll, command, transfer start, and
upload batch carries a proof of possession (PoP): a
dual-signed statement binding the request to the session keys
and to exactly one route, body, purpose, and moment.

```json
{
  "payload": {
    "jti": "string",
    "method": "POST",
    "path": "/v1/commands",
    "body_sha384": "<base64url SHA-384 of the exact signed body bytes>",
    "iat": 0,
    "nonce": "<base64url, 16..=32 bytes>",
    "purpose": "one sentence",
    "elevate": true
  },
  "ed25519_signature": "<base64url>",
  "ml_dsa_65_signature": "<base64url>"
}
```

- `payload` has exactly the seven fields shown; `elevate` is
  present only when `true` (absent means false). The proof
  object has exactly `payload`, `ed25519_signature`,
  `ml_dsa_65_signature`.
- Signing input is `"musecutor/pop/v1\0" || payload JSON`.
  Both signatures are required (AND), same algorithms and
  strictness as the token.
- `purpose` is one sentence: non-empty after trimming, no
  newline or carriage return, at most 280 characters. It is
  recorded in every audit log the request touches.
- `nonce` decodes to 16..=32 bytes; the client sends 16
  random bytes. Replay scope is the `(jti, nonce)` pair; the
  same nonce under a different `jti` is not a replay.
- Freshness: `iat` must satisfy `now - 60 <= iat <= now + 60`
  at every verifier (60 s maximum age, 60 s future skew;
  edges are accepted).

Verification order at each verifier: payload shape and
purpose validation; exact match of `jti`, `method`, and
`path` against the expected context for the route (table
below); freshness; body-hash equality; both signatures; and
only then nonce check-and-record. A forged or refused proof
therefore never burns a nonce. Nonce stores: the coordinator
persists nonces in SQLite; executor and helper keep
memory-only stores capped at 8192 entries, failing closed at
the cap with no eviction (a restart forgets, bounded by the
60 s + 60 s freshness window). Nonces are pruned once older
than maximum age plus skew.

Expected proof contexts:

| Request | `jti` | `method` | `path` | Signed body bytes | `elevate` |
| --- | --- | --- | --- | --- | --- |
| Session create | `request_id` | `POST` | `/v1/session-requests` | Canonical JSON of the request `body` object | must be false |
| Session poll | `request_id` | `POST` | `/v1/session-requests/{request_id}/poll` | The `request_id` raw bytes | must be false |
| Command | token `jti` | `POST` | `/v1/commands` | Canonical JSON of the `command` object | true only in a sudo session |
| Transfer start | token `jti` | `POST` | `/v1/transfers` | Canonical JSON of the start body (section 10.1) | must be false |
| Upload batch | token `jti` | `POST` | `/v1/transfers/{transfer_id}/chunks` | Canonical re-serialization of the `batch` object | must be false |

"Canonical JSON" means the verifier re-serializes the parsed
structure and hashes that; the client signs the same
re-serialization. Purpose binding: create and poll proofs
must carry the stored request purpose; batch proofs must
carry the transfer-start purpose; command and transfer-start
purposes are free per request (within the purpose rules).


## 6. Session lifecycle

### 6.1 Request

The client generates session keys and a `request_id` (16
random bytes, unpadded base64url), reserves the session file
(section 12.2), and posts the create request (section 8.2).
The coordinator checks, in order: bearer master token
(SHA-384, constant-time); the global create rate limit (one
accepted attempt per 10 s across the whole server, recorded
once the master token passes, before further validation);
field formats; machine/user allowlists; TTL bounds; purpose;
key lengths; proof; nonce; then inserts a `pending` row.
A duplicate `request_id` is `409 duplicate`. Multiple pending
requests may exist. A pending request expires 300 s after
creation; expiry is applied lazily when requests are touched
(there is no background sweeper). An optional Discord webhook
notification with an approval link is fired asynchronously;
notification failure never blocks or approves anything.

TTL: `ttl_secs` absent means 1800 s. The requested TTL must
satisfy `0 < ttl <= 7200`, or `0 < ttl <= 1800` for sudo;
otherwise `400 {"error":"ttl"}`. The approver may narrow the
TTL (and drop sudo) at approval, never widen either.

### 6.2 Poll

The client polls every 5 s, up to 60 attempts (5 minutes,
matching the pending lifetime), each attempt with a fresh
proof. Transient failures (transport errors, HTTP 429 or
5xx) are retried within the budget; other errors are
terminal. The poll response carries the stored request record
and, only when the request is approved, the registry row is
`active`, unexpired, and holds a token, the token itself.
Denied and expired requests never yield a token. Polling
after revocation returns `token: null`.

### 6.3 Approval and denial

Approval happens in the browser UI (section 8.6) behind OIDC
login. The approver's ID token must carry the `admins`
group. Approving a sudo session additionally requires a
**fresh second factor**: `auth_time` within `[-60, 300]` s
of now, an `amr` intersecting `{totp, webauthn, mfa}`, and,
when a two-factor `acr` is configured, an asserted `acr`
exactly equal to it. A stale-sudo approval redirects through
a fresh login (`prompt=login`, `max_age=300`, configured
`acr_values`). Sudo approval also requires a matching
executor to be connected with elevation available at approval
time.

Approval is narrowing-only: the approved TTL must be
`0 < ttl <= requested ttl`, and sudo may be approved only if
requested. On approval the coordinator mints the `jti` and
claims (section 4.2), dual-signs the token, and in one
database transaction inserts the registry row
(`status: "active"`, with approver subject, `auth_time`,
`amr`, and `acr` recorded) and flips the request
`pending -> approved`; if the flip does not affect exactly
one row the transaction rolls back. Denial flips a pending
request to `denied`; denied or expired requests cannot later
be approved.

### 6.4 Registry verification on every use

For each command, transfer start, and upload batch the
coordinator verifies: both issuer signatures; claims
validity at `now`; a registry row exists and matches exactly
(`status: "active"`, machine, user, sudo,
`cnf_thumbprint`, `expires_at` equal to the claims); the
presented session keys thumbprint to `cnf`; the proof
(section 5). The registry is re-checked under lock together
with nonce recording and again across relay registration and
dispatch, so a revocation racing verification or dispatch
refuses the request and does not burn the nonce. Any failure
is `401 {"error":"unauthorized"}` unless a more specific
code applies (section 8.7).

### 6.5 Revocation and expiry

Revocation (UI, section 8.6) marks the registry row
`revoked` and clears the stored token, then cancels
in-flight work for the session: command relays are dropped
and a `cancel` frame is sent per running command (the client
stream ends with a `session_revoked` error record, section
8.4); transfer relays are dropped with a `cancelled` abort;
held uploads are unregistered (a mid-batch upload is refused
at its next batch). Later commands, transfers, and batches
for the `jti` are refused `401`. Poll returns no token.

Session expiry is derived, never stored as a status flip:
effective status is revoked, else expired when
`now >= expires_at`, else active. The stored token is
cleared lazily after expiry. In-flight downloads abort at
session expiry (`session_expired` record); held uploads are
swept without an abort frame so the executor retains the
partial file for fresh-session resume (section 10.3); a
running command's timeout is clamped to the session's
remaining lifetime at dispatch (section 9.2), so no command
outlives its session by design.

Retention (lazy pruning): expired/denied request rows are
deleted 7 days after creation; approved registry rows 30
days after expiry, then their request rows; coordinator
audit rows are never pruned by code; nonces are pruned past
the freshness window. Executor and helper audit logs are
never pruned by code (section 11).

## 7. Executor channel

### 7.1 Transport

The executor connects to `GET /v1/channel` on the coordinator
and upgrades to WebSocket. Each WebSocket binary message
carries exactly one Noise message: during the handshake, one
handshake message; afterwards, one encrypted channel frame
(JSON plaintext, section 7.4). WebSocket message and frame
size caps equal the maximum wire frame size, 32784 bytes
(32768 bytes plaintext + 16-byte ChaChaPoly tag). A frame
whose plaintext would exceed 32768 bytes is never sent;
encode/encrypt failure on a dispatch or transfer frame
cancels that relay so the client fails fast.

Admission is gated before upgrade: at most 32 concurrent
handshakes, excess connections queue FIFO (at most 64
waiters, at most 20 s), beyond that `503 {"error":"busy"}`.
The whole pre-registration phase — WebSocket connect, Noise
handshake, `hello`, allowlist check, `welcome` — is bounded
by a 15 s handshake deadline at both ends.

### 7.2 Noise XK handshake and identity

The pattern is `Noise_XK_25519_ChaChaPoly_BLAKE2s` (three
messages, empty handshake payloads). The executor is the
initiator and pins the coordinator's static public key,
optionally with one backup pin: pins are tried in order,
each attempt a fresh WebSocket and handshake under its own
15 s deadline; a backup equal to the primary refuses
startup. The coordinator is the responder and learns the
executor's static key from the handshake (XK sends it
encrypted in message 3, after responder authentication).

Identity is the allowlist: the coordinator maps
`(machine, user)` to one or more pinned executor static keys
(config format `machine/user=hexkey,hexkey;...`, keys 64 hex
chars). The same key may not appear twice for one instance
or for two instances; distinct keys per instance are the
rotation overlap (add new, overlap, remove old). After the
handshake the executor sends `hello` (section 7.4); the
coordinator checks `(machine, user, remote_static_key)`
against the allowlist. Allowlist failure drops the socket
silently, with no frame. Protocol-version mismatch sends
`refused` (section 2). Success sends `welcome` and registers
the connection.

Low-order and all-zero X25519 keys are refused wherever they
are pinned or loaded: allowlist entries, primary and backup
coordinator pins, and private keys whose derived public key
is low-order (RFC 7748 contributory check). Key generation
validates both halves.

### 7.3 Registration, supersede, keepalive

The registry holds one live connection per `(machine,
user)`, each registration stamped with a monotonically
increasing generation, elevation availability, protocol and
package versions, connect time, and last-seen time.
Reconnecting the same instance **supersedes** the previous
connection: its pump is signalled to exit, and a coordinator
audit row records the supersede. Unregistration only applies
if the generation is still current.

Inbound stream/transfer frames must come from the instance
the relay was admitted for; frames from a wrong instance are
dropped unacknowledged and logged, and a `stream_final`
additionally requires its audit `machine`/`user` to equal the
source and its audit `jti` to equal the relay's session.
Frames from a reconnected generation of the same instance are
accepted (generation is a currency check, not an identity).
Unknown command/transfer frames are never acknowledged,
except an unknown-command `stream_final`, which is
acknowledged (`ack`) but records no audit row. A decrypt or
JSON parse failure drops the connection.

Keepalive is executor-driven: an empty WebSocket ping every
30 s; the first unanswered ping sets a 20 s pong deadline
that later pings do not extend; any inbound pong, ping, or
decrypted frame clears it; expiry enters reconnect backoff.
Channel `ping`/`pong` frames (section 7.4) are answered in
kind. There is no coordinator-side idle deadline after
registration.

Reconnect uses exponential backoff: 1 s doubling to a 60 s
cap, no jitter; a default-route change (polled every 5 s)
interrupts backoff and retries immediately. State that
survives reconnects on the executor: running commands and
transfers (a channel drop alone cancels neither), the cancel
registry, the nonce store, retained unacknowledged chunks
and finals. On reconnect, before normal traffic, the
executor resends, in order: outcomes finished while
disconnected, retained unacknowledged stream chunks in
original emission order, stream frames queued while
disconnected, and retained unacknowledged stream finals.
Coordinator-side, a command relay waits at most the command
cap plus 10 s (130 s) for its final, then ends the client
stream with `accepted_no_result` and sends `cancel`.

Executor disconnect is handled separately from that deadline
(`EXECUTOR_DISCONNECT_GRACE`, 15 s). When the channel pump
for the current connection unregisters an instance, the
coordinator schedules a check after the grace; a superseded
pump unregisters nothing and schedules nothing, and an
instance that reconnects inside the grace is untouched, so
a transient drop still resumes as above. If the instance
is still absent after the grace it is treated as dead: its
in-flight command relays end with an `executor_disconnected`
error record (section 8.4, client transport exit 120) and
its transfer relays end through their closed relays,
instead of waiting out the 130 s relay deadline. Held
uploads are not relays and stay resumable under a fresh
session (section 10.3). Failing the relay does not kill
anything on the executor — the coordinator cannot reach it;
a command on a live but partitioned executor keeps running,
bounded by its own 120 s cap, and its audit completion is
written there. If the executor itself died, its process
group is orphaned and likewise bounded only by that cap;
bounding the whole tree needs a cgroup kill, which is
deployment shape, not protocol.

Outbound frames pass through a priority queue at both ends
(lower class first, FIFO within a class, no preemption of a
frame being written):

| Class | Frames |
| --- | --- |
| 0 | `hello`, `welcome`, `refused`, `ack`, `stream_ack`, `transfer_ack`, `transfer_abort`, `cancel`, `ping`, `pong` (and WebSocket ping/pong on the executor) |
| 1 | `stream` |
| 2 | `stream_final` |
| 3 | `dispatch`, `upload_start`, `download_start` |
| 4 | `transfer_chunk` |
| 5 | `transfer_complete` |

### 7.4 Frame catalogue

Frames are JSON objects tagged by `type`, snake_case,
unknown fields rejected, carried as Noise transport
plaintext. Direction: E = executor to coordinator,
C = coordinator to executor.

| `type` | Dir | Fields |
| --- | --- | --- |
| `hello` | E | `machine: string`, `user: string`, `elevation_available: bool`, `version: string`, `protocol_version: u32` (default 0) |
| `welcome` | C | `now: i64`, `version: string` (default `""`), `protocol_version: u32` (default 0) |
| `refused` | C | `reason: string`, `expected_protocol_version: u32`, `actual_protocol_version: u32` |
| `dispatch` | C | `command_id: string`, `request: CommandRequest` |
| `stream` | E | `command_id: string`, `chunk: StreamChunk` |
| `stream_final` | E | `command_id: string`, `stream_final: StreamFinal`, `audit: AuditReport` |
| `cancel` | C | `command_id: string` |
| `stream_ack` | C | `command_id: string`, `ack: StreamAck` |
| `upload_start` | C | `request: UploadRequest` |
| `download_start` | C | `request: DownloadRequest` |
| `transfer_chunk` | both | `chunk: TransferChunk` |
| `transfer_ack` | both | `ack: TransferAck` |
| `transfer_complete` | both | `trailer: TransferTrailer` |
| `transfer_abort` | both | `transfer_id: string`, `reason: TransferAbortReason` |
| `ack` | C | `command_id: string` (acknowledges a `stream_final`) |
| `ping` | both | `sequence: u64` |
| `pong` | both | `sequence: u64` |

Nested structures:

```json
CommandRequest  = {"token": string, "proof": ProofOfPossession,
                   "command": <command object, section 9.1>,
                   "session_ed25519_public_key": string,
                   "session_ml_dsa_65_public_key": string}
UploadRequest   = {"token": string, "proof": ProofOfPossession,
                   "body": UploadStart,
                   "session_ed25519_public_key": string,
                   "session_ml_dsa_65_public_key": string}
DownloadRequest = same shape, "body": DownloadStart
StreamChunk     = {"stream": "stdout"|"stderr", "offset": u64,
                   "data": "<base64url>"}
StreamFinal     = {"exit_code": i32|null, "timed_out": bool,
                   "cancelled": bool, "signal": i32|null,
                   "stdout_bytes": u64, "stderr_bytes": u64,
                   "stdout_sha384_hex": string,
                   "stderr_sha384_hex": string}
StreamAck       = {"stream": "stdout"|"stderr", "next_offset": u64}
AuditReport     = {"jti": string, "machine": string, "user": string,
                   "sudo": bool, "purpose": string, "command": string,
                   "at": i64, "rejection_reason": string|null}
TransferChunk   = {"transfer_id": string, "offset": u64,
                   "data": "<base64url, at most 18432 raw bytes>"}
TransferAck     = {"transfer_id": string, "next_offset": u64}
TransferTrailer = {"transfer_id": string, "size": u64,
                   "sha384": "<base64url, 48 bytes>"}
```

`command_id` is `{jti}-{16 random bytes, base64url}`, minted
by the coordinator per dispatch. Chunk `offset` is the byte
offset within that stream from 0 and is the dedup/resume
key: receivers accept only the next-expected offset,
acknowledge duplicates and gaps at their current state, and
never advance past a gap. `signal` is `null` on normal exit,
timeout, cancel, and refusal, which distinguishes signal
death from refusal. Streaming is the only output mode; there
is no whole-output result frame.

Concurrency caps on the channel: at most **4 commands**
executing per executor instance (elevated and unflagged
share the cap; excess dispatches are refused immediately,
section 9.3), at most the configured number of concurrent
transfers (section 10.4), at
most 64 live stream relays and 64 live transfer relays at
the coordinator, relay queues of 8 events with a 5 s offer
deadline (a full queue past the deadline cancels the relay
as stalled).


## 8. HTTP API

### 8.1 Common rules

Every response carries `x-content-type-options: nosniff`,
`referrer-policy: no-referrer`, `x-frame-options: DENY`,
`content-security-policy: frame-ancestors 'none'`, and
`cache-control: no-store`. Error bodies are
`{"error": "<code>"}` unless a richer shape is documented.
Request body caps: session create/poll 32 KiB, command and
transfer start 128 KiB, upload batch 1 MiB, UI forms 4 KiB;
over-cap bodies are rejected by the framework (413).

The client never follows redirects, validates the base URL
(https, or http to loopback only; no userinfo, query, or
fragment), and sends no headers beyond `Authorization:
Bearer …` (create/poll only) and `Content-Type:
application/json` (command/transfer routes). The master token
is read only from the environment, never argv.

Route catalogue:

| Method | Path | Auth | Success |
| --- | --- | --- | --- |
| GET | `/healthz` | none | 200 `ok`, else 503 `unavailable` |
| POST | `/v1/session-requests` | master token + proof | 201 request record |
| POST | `/v1/session-requests/{request_id}/poll` | master token + proof | 200 poll outcome |
| POST | `/v1/commands` | token + proof in body | 200 NDJSON stream |
| POST | `/v1/transfers` | token + proof in body | 200 NDJSON |
| POST | `/v1/transfers/{transfer_id}/chunks` | per-batch proof | 200 NDJSON |
| GET | `/v1/channel` | WebSocket + Noise XK + allowlist | upgraded socket |
| GET/POST | `/ui/…` | OIDC session + CSRF | section 8.6 |

`/healthz` is ready only when the store answers with all
four tables present and the configuration is complete
(allowlisted machines/users non-empty; issuer signing,
OIDC, channel, and notifier groups each all-or-none;
section 12.1).

### 8.2 `POST /v1/session-requests`

Request:

```json
{"body": {
   "request_id": "string, 1..=64 chars, [A-Za-z0-9_-]",
   "machine": "string, 1..=128 chars, [A-Za-z0-9_.-]",
   "user": "string, 1..=64 chars, [A-Za-z0-9_.-]",
   "sudo": false,
   "ttl_secs": 1800,
   "purpose": "one sentence",
   "ed25519_public_key": "<base64url, 32 bytes>",
   "ml_dsa_65_public_key": "<base64url, 1952 bytes>"},
 "proof": { "...": "ProofOfPossession, section 5" }}
```

`ttl_secs` may be `null`/absent (default 1800). Response
201 is the stored request record:

```json
{"request_id": string, "machine": string, "user": string,
 "sudo": bool, "ttl_secs": i64,
 "purpose": string,
 "ed25519_public_key": [32 byte numbers],
 "ml_dsa_65_public_key": [1952 byte numbers],
 "status": "pending"|"denied"|"expired"|"approved",
 "created_at": i64, "expires_at": i64,
 "requestor_ip": string|null, "peer_ip": string|null,
 "discord_message_id": string|null}
```

`ttl_secs` in the record is the effective TTL after the
default; `expires_at` is the pending expiry
(`created_at + 300`); `discord_message_id` is `null` in the
create response (set asynchronously). Client IP resolution
honours `X-Forwarded-For` only from configured trusted
proxies; both client and peer IPs are stored and shown to
the approver.

### 8.3 `POST /v1/session-requests/{request_id}/poll`

Request: `{"proof": ProofOfPossession}`. Response 200:
`{"request": <request record>, "token": string|null}` with
the token rules of section 6.2. An unknown `request_id` is
`400 malformed` (after master-token authentication).

### 8.4 `POST /v1/commands`

Request: `{"token": string, "proof": ProofOfPossession,
"command": <command object, section 9.1>}`. No header auth.
Intake refusals, before dispatch, are JSON (not NDJSON):
command JSON over 16384 bytes or `timeout_secs` outside
`1..=120` is 400
`{"error": "command_too_large"|"timeout_out_of_range",
"max_command_json_bytes": 16384,
"max_command_timeout_secs": 120, "hint": "…"}`; a full relay
queue, an offline executor, or missing elevation is 503
`{"verified": true, "executed": false,
"error": "dispatch_queue_full"|"executor_offline"|
"elevation_unavailable", "message": "<code>: <remedy>",
"machine": string, "jti": string}`. Intake refusal happens
before nonce recording.

Success is 200 `application/x-ndjson` with
`x-accel-buffering: no`, one JSON record per line:

```json
{"type": "chunk", "chunk": StreamChunk}
{"type": "final", "stream_final": StreamFinal,
 "audit": AuditReport, "complete": bool}
{"type": "error", "error": "relay_stalled"|"session_revoked"|
 "executor_disconnected"|"accepted_no_result",
 "command_id": string}
```

Zero or more `chunk` records, then exactly one terminal
record (`final` or `error`). `complete` is true when the
bytes received per stream equal the final totals. Client
disconnect dispatches a `cancel` frame to the executor.
`executor_disconnected` ends the body after the 15 s
reconnect grace with the instance still absent (section
7.3); it is a relay failure, not a command cancellation.

### 8.5 Transfer routes

`POST /v1/transfers` body is tagged by `kind`:
`{"kind": "upload", "request": UploadRequest}` or
`{"kind": "download", "request": DownloadRequest}` (section
10). A refused start is an HTTP error before streaming
(section 8.7); an offline executor is 503
`{"verified": true, "dispatched": false,
"error": "executor_offline", "machine": …, "jti": …,
"transfer_id": …}`. Upload success is exactly one NDJSON
record: `{"type": "ack", "ack": TransferAck}` (the retained
offset on resume, 0 fresh), or a terminal
`{"type": "abort", "transfer_id": …, "reason": …}`, or
`{"type": "error", "error": "ack_timeout"|"malformed",
"transfer_id": …}`. Download success is an NDJSON stream of
`{"type": "chunk", "chunk": TransferChunk}` records ending
in `{"type": "complete", "trailer": TransferTrailer}`, an
abort record, or
`{"type": "error", "error": "session_expired"|
"relay_stalled"|"transfer_closed"|"malformed",
"transfer_id": …}`.

`POST /v1/transfers/{transfer_id}/chunks` (upload batches,
section 10.2): body is exactly
`{"proof": ProofOfPossession, "batch": {"chunks":
[TransferChunk, …], "trailer": TransferTrailer|null}}` with
at most 32 chunks. Response is NDJSON `ack` records (one per
dispatched chunk), a synthesized `complete` record on
completion, relayed abort records, or terminal
`{"type": "error", "error": "executor_offline"|
"ack_timeout"|"relay_stalled"|"malformed", …}`. An unknown
held transfer is `404 {"error": "unknown_transfer"}`; an
oversized chunk is `400 {"error": "chunk_too_large",
"max_chunk_raw_bytes": 18432}` before proof verification, so
the nonce is not burned.

### 8.6 Approver UI and OIDC

OIDC authorization-code flow with PKCE S256, confidential
client, scopes `openid profile groups`. Discovery metadata
and JWKS are cached 3600 s (single-flight, 10 s provider
timeout, no redirects); on ID-token verification failure the
cache is invalidated and verification retried once (key
rotation). Pending authorizations expire after 600 s, are
capped at 256 (oldest evicted), and login starts are capped
at 16 concurrent (`503` beyond). The principal is
`{subject, groups, auth_time, amr, acr}`; login requires
`admins` in `groups`, else 401. `return_to` must be a
`/ui/…` path from a restricted charset with no `..`, else it
is dropped (default landing `/ui/audit`).

UI session cookie `musecutor_session` (path `/ui`, Secure,
HttpOnly, SameSite=Lax, 15-minute inactivity and absolute
expiry; in-memory store, lost on coordinator restart — API
sessions persist). CSRF cookie `__Host-musecutor_csrf`
(path `/`, Secure, HttpOnly, SameSite=Lax); every UI POST
form carries the token (`csrf`, except revoke which uses
`csrf_token`); a bad token is `401 bad csrf token`, checked
after the session (unauthenticated POSTs redirect to login
regardless).

| Method | Path | Result |
| --- | --- | --- |
| GET | `/ui/login[?fresh&return_to]` | 303 to provider; `fresh` adds `prompt=login`, `max_age=300`, configured `acr_values` |
| GET | `/ui/callback?code&state` | 303 to return path; 401 `unknown state` / `login failed` |
| GET | `/ui/pending` | HTML, newest at most 100 pending requests |
| GET | `/ui/requests/{request_id}` | HTML approval page (scope, purpose, session-key fingerprint, requestor/peer IP, TTL and sudo controls); 404 `no such request` |
| POST | `/ui/requests/{request_id}/approve` | form `csrf`, `ttl_secs` (required), `sudo` (presence means true); 200 `approved`; stale sudo 303 to fresh login |
| POST | `/ui/requests/{request_id}/deny` | form `csrf`; 200 `denied` |
| GET | `/ui/sessions` | HTML, newest 200 registry rows with effective status and approver |
| POST | `/ui/sessions/{jti}/revoke` | form `csrf_token`; 303 `/ui/sessions` |
| GET | `/ui/executors` | HTML connected instances (elevation, versions, connected/last-seen) |
| GET | `/ui/audit` | HTML, newest 50 coordinator audit rows |
| POST | `/ui/logout` | form `csrf`; 303 `/ui/login`, session flushed |

Unauthenticated UI requests redirect 303 to `/ui/login`.
Deny and revoke report success whether or not a row changed.

### 8.7 HTTP error taxonomy

| HTTP | `error` | Meaning |
| --- | --- | --- |
| 400 | `malformed` | Bad shape, formats, purpose, proof, replay, unknown poll id |
| 400 | `ttl` | Requested TTL outside bounds |
| 400 | `path_invalid`, `mode_invalid` | Transfer start body validation |
| 400 | `command_too_large`, `timeout_out_of_range` | Command intake caps (richer body, section 8.4) |
| 400 | `chunk_too_large` | Upload chunk over 18432 raw bytes |
| 401 | `unauthorized` | Master token, token, registry, key binding, or proof failure |
| 403 | `policy` | Machine/user not allowlisted; sudo approval policy |
| 403 | `root_refused` | File transfer for user `root` |
| 404 | `unknown_transfer` | Upload batch for an unheld transfer |
| 409 | `duplicate` | Duplicate `request_id`; transfer id held by another scope |
| 409 | `transfer_id_conflict` | Same transfer id, changed body |
| 413 | (framework) | Body over the route cap |
| 429 | `rate_limited` | Session-create rate limit (1 per 10 s, global) |
| 500 | `store` | Store failure; database newer than the binary |
| 503 | `busy` | Channel handshake gate full |
| 503 | `executor_offline`, `elevation_unavailable`, `dispatch_queue_full` | Verified but not dispatched (richer body) |

NDJSON terminal error codes: `relay_stalled`,
`session_revoked`, `executor_disconnected`,
`accepted_no_result` (commands);
`ack_timeout`, `malformed`, `session_expired`,
`transfer_closed`, `executor_offline` (transfers). Transfer
abort reasons are enumerated in section 10.4. Executor
refusal reasons ride in the audit report and stderr marker
(section 9.3). Client exit codes are in section 12.3.


## 9. Command transaction

### 9.1 Command object

```json
{"argv": ["program", "arg", …],
 "cwd": "/absolute/or/relative/path" | null,
 "env": [["KEY", "VALUE"], …],
 "timeout_secs": 120}
```

Exactly these four fields. `argv` is exec-form, never a shell
string (a shell is available only by explicitly passing
`["sh", "-c", …]`); empty `argv` is refused. `cwd: null`
inherits the executor/helper working directory. `env` pairs
apply in order over a cleared environment whose only preset
is `PATH=/usr/local/bin:/usr/bin:/bin` (a later `PATH` pair
replaces it). `timeout_secs` is an integer in `1..=120`; the
serialized command object is at most 16384 bytes. Command
stdin is null; there is no interactive stdin. The proof
(section 5) covers the canonical JSON of this object, so
`argv`, `cwd`, `env`, and `timeout_secs` are all inside the
signed bytes and recorded exactly in audit logs — never pass
secrets in `env`.

### 9.2 Execution semantics

Dispatch routing is exactly `proof.payload.elevate`: true
goes to the root helper (section 9.4), false runs on the
executor as its user. The executor never runs an
elevate-flagged command itself and never falls back to
unprivileged execution when no helper is configured.

Verification at the executing side (executor or helper,
shared code), in order: session public keys decode;
issuer signatures; claims validity; `aud` and scope machine
equal the configured machine; scope user matches the
instance user (executor) or is in the sudo allowlist with
`require_elevate` (helper); sudo scope requires the instance
to allow sudo (executor: helper socket configured); elevate
requires sudo scope; session keys are exactly 32/1952 bytes
and thumbprint to `cnf`; proof verifies for
`POST /v1/commands` over the command object with nonce
recording; the command object deserializes; timeout within
cap (over-cap is refused, not clamped into acceptance), then
the effective timeout is `min(requested, exp - now)`;
execution identity matches exactly (non-elevate: claims user
resolves via NSS to a non-zero uid/gid equal to the process
uid/gid; elevate: process uid/gid exactly 0/0).

**Audit before execute.** The audit start entry (section
11.1) is appended and fsynced before spawn; if the append
fails, nothing runs. A completion entry follows execution;
its append failure is logged but does not discard the
result. A spawn-core failure after the start entry (empty
argv, spawn failure, pipe failure) can leave a start entry
without a completion entry.

Spawn: `argv[0]` is the program, remaining elements are
arguments, environment per section 9.1, stdin null,
stdout/stderr piped, child is a process-group leader. No
uid/gid switching occurs in the spawn core; identity must
already match. Output streams as `stream` frames of at most
18432 raw bytes per chunk, offset-tagged per stream, through
bounded queues (8/16/16/16/16) that backpressure the pipes:
output is never intentionally dropped, and a command whose
consumer stalls blocks on pipe write. Byte totals and
SHA-384 hashes in the final cover every byte read, including
a chunk read but abandoned before queueing (which then
appears as a gap against the totals). After child exit, open
pipes drain for a 250 ms grace, then remaining output is
abandoned so a daemonizing grandchild cannot hang the
command; unread bytes are not counted.

Timeout and cancellation kill the whole process group with
`SIGKILL` (no SIGTERM grace) and reap the child. The
effective deadline is `now + max(timeout_secs, 1)`.
Cancellation sources: coordinator `cancel` frame (client
disconnect, revocation, relay deadline, stalled relay),
executor shutdown (SIGTERM/SIGINT cancels all live commands,
5 s grace), helper connection loss (section 9.4). A command
cancelled before spawn reports `cancelled: true`, no exit
code or signal, zero bytes, and still writes audit start and
completion. Channel disconnect alone does not cancel running
commands (section 7.3): past the 15 s reconnect grace the
coordinator fails the client relay with
`executor_disconnected`, but the command itself continues
on the executor, bounded by the 120 s cap. Executor
shutdown does not explicitly cancel transfers.

One command runs at most 120 s, enforced by client,
coordinator, and executor alike. Longer work is started as a
background process on the executor (`nohup … >log 2>&1 &`)
and polled with later commands; a detached process is
outside the timeout/cancel/revocation envelope once the
command that started it has returned.

### 9.3 Refusals

A refused dispatch streams one stderr marker chunk (appended
at the already-forwarded stderr offset) and a final with
`exit_code: null`, `signal: null`, `timed_out: false`, the
applicable `cancelled` flag, and totals/hashes covering
forwarded bytes plus the marker. The audit report carries
the matching `rejection_reason`. No local audit entry is
written for a command that never ran (except the
post-audit-start failures above).

| Marker (stderr chunk) | `rejection_reason` |
| --- | --- |
| `[musecutor: executor concurrency limit reached; command not executed]` | `executor concurrency limit reached` |
| `[musecutor: executor unacknowledged-final buffer full; command not executed]` | `executor unacknowledged-final buffer full` |
| `[musecutor: executor verification failed; command not executed]` | `executor verification failed` |
| `[musecutor: executor policy refused the command; not executed]` | `executor policy refused the command` |
| `[musecutor: audit log write failed; command not executed: {reason}]` | `audit log write failed: {reason}` |
| `[musecutor: no root helper configured; elevated command not executed]` | `no root helper configured` |
| `[musecutor: root helper unavailable; elevated command not executed]` | same as marker |
| `[musecutor: root helper rejected the elevated command; not executed]` | same as marker |
| `[musecutor: elevated command cancelled; output consumer went away]` | same as marker, `cancelled: true` |

Retention: unacknowledged finals and chunks are capped at
64 each on the executor; at the chunk cap the channel loop
stops draining stream queues so pipes backpressure until
`stream_ack` pruning. `ack` drops a command's final and
retained chunks; `stream_ack` prunes chunks fully at or
below `next_offset` for that stream. Retention is
memory-only; an executor restart loses unacknowledged
chunks/finals and the nonce store.

### 9.4 Elevated commands and the root helper

The helper listens on a Unix socket (default
`/run/musecutor/helper.sock`, mode `0660` with a configured
socket group, else `0600`; parent directory must pre-exist,
be a real directory owned by root or the helper euid, and
not group/other-writable unless sticky; a live socket at the
path refuses startup, a stale one is unlinked and rebound, a
non-socket is left untouched and refuses startup).

Framing is newline-delimited JSON, one request per
connection, request line at most 1 MiB excluding the newline,
complete within 30 s of accept; at most 16 incomplete
requests are held, excess connections are accepted and
dropped. Requests are handled sequentially in accept order:
**at most one elevated command executes at a time**, however
many incomplete connections are pending.

```json
{"type": "ping"}
{"type": "execute_streaming", "request": CommandRequest}
```
```json
{"type": "pong"}
{"type": "stream_chunk", "chunk": StreamChunk}
{"type": "stream_final", "stream_final": StreamFinal,
 "audit": AuditReport}
{"type": "rejected", "reason": "rejected"|"oversized"|"malformed"}
```

Execution answers zero or more `stream_chunk` replies then
exactly one `stream_final`; `rejected` is valid only before
any chunk. Reasons are coarse, with no oracle detail. Reply
writes abandon the connection after 30 s without progress.
Closing the connection before the final reply is
cancellation: the process group is killed, the completion
audit entry is still appended, and no final is sent. Helper
SIGTERM/SIGINT likewise kill a running root command rather
than orphaning it.

Trust checks, in order: the executor requires the helper
peer uid to be exactly 0 (`SO_PEERCRED`) before sending
anything. The helper requires the peer uid to resolve to a
user in its sudo allowlist *before* signature verification
or nonce recording (an outside-allowlist socket member
cannot burn a nonce or force sequential ML-DSA
verification), then runs the full shared verification
(section 9.2) with `require_elevate`, then requires the peer
uid to resolve to exactly `claims.scope.user`. The helper
owns its nonce store and the authoritative audit log for
elevated commands; the executor writes no local audit entry
for them. After the final, the executor sanity-checks the
returned audit report against the forwarded request (`jti`,
machine, user, `sudo: true`, purpose, space-joined argv, no
rejection reason) and requires final totals to equal the
bytes received; mismatch is treated as helper unavailable.
Executor-side, a helper silent beyond
`clamp(timeout_secs, 1, 3600) + 30` s per read fails as
unavailable; reply lines are capped at 1 MiB.

## 10. File transfer transactions

Transfers are command-shaped: there is no signed manifest.
The token and proof are the only signed objects; the start
body is inside the proof hash, and continuation or resume is
the same semantic body under a fresh proof. `transfer_id`
(16+ random bytes, unpadded base64url, charset
`[A-Za-z0-9_-]`) is correlation, dedupe, and audit only —
never authority. File transfer as root is refused in both
directions (`root_refused`); the helper never receives
chunks. A sudo session may transfer as the executor user
when elevation is configured, but the proof must not be
elevate-flagged.

### 10.1 Start bodies

```json
UploadStart   = {"transfer_id": string, "path": string,
                 "size": u64, "sha384": "<base64url, 48 bytes>",
                 "mode": u32,        // skipped when absent
                 "overwrite": true}  // skipped when false
DownloadStart = {"transfer_id": string, "path": string,
                 "offset": u64}
```

Validation: `transfer_id` decodes to at least 16 bytes;
`path` is absolute, not `/`, no trailing `/`, no NUL;
upload `sha384` decodes to exactly 48 bytes; `mode` at most
`0o777` (setuid/setgid/sticky rejected; absent mode means
the executor umask decides the landed mode; absent
`overwrite` means false). The proof covers the body's
canonical JSON with path `/v1/transfers` (section 5), and
both coordinator and executor verify token, registry (coordinator),
claims, key binding, proof, and execution identity before
admission. Direction is named by the `kind` discriminator /
frame variant, never by a signed field.

### 10.2 Upload

1. Client hashes the local regular file (size counted from
   bytes read), signs the start body, posts the start. The
   single response record is an `ack` naming the retained
   offset (0 fresh, nonzero on resume).
2. The client sends windowed batches of at most 32 chunks
   (each at most 18432 raw bytes; about 576 KiB raw per
   batch) to `POST /v1/transfers/{transfer_id}/chunks`,
   each batch under a fresh proof over the canonical batch
   (section 5). The trailer rides only the batch whose end
   equals `size` — including the empty-file and
   fully-acked-resume cases, which send one zero-chunk batch
   with the trailer.
3. The coordinator validates the batch before dispatch
   (chunk ids match the path, chunks non-empty and within
   `size`, trailer matches the admitted id/size/hash and
   batch end), re-verifies registry and proof every batch,
   dispatches chunks sequentially awaiting each executor
   `transfer_ack` (30 s deadline per ack), and relays acks.
   A gap or regressed ack ends the batch with that ack; the
   client resends from the acknowledged offset. Completion
   is the ack at full size plus a synthesized `complete`
   record whose trailer must exactly match the start body.
4. The executor writes chunks only at the exact received
   offset into a same-directory temp file
   `.{parent}/.musecutor-upload-{transfer_id}.part`, mode
   `0600` while bytes land, flushing before each ack.
   Exact duplicates are byte-compared against stored bytes
   and acked without writing; gaps are acked at the expected
   offset; partial overlaps and over-size appends abort.
5. On the trailer, the executor requires received == size
   (else it acks the received offset and stays active),
   verifies the whole-file SHA-384, rechecks the
   destination, fsyncs, applies the mode exactly (signed
   mode, else captured umask mode), and lands atomically:
   rename over the destination with `overwrite`, otherwise
   hard-link plus unlink, so a destination that appeared
   meanwhile fails instead of being replaced. Parent
   directory fsync is best-effort after landing.

Destination rules: the parent must pre-exist as a directory
(nothing creates directories); an existing non-regular
destination (including symlink) is refused; an existing
regular file requires `overwrite`. The destination is
checked at open and again at finish.

### 10.3 Download

1. The client prepares a local temp
   `{parent}/.musecutor-download-{transfer_id}.part`
   (mode `0600` while receiving; destination parent must
   exist, existing destination requires `--overwrite`,
   existing non-regular destination is refused outright).
   A retained temp is rehashed and its length becomes the
   start body's `offset`.
2. The executor opens the source refusing symlinks and
   non-regular files, requires `offset <= size`, hashes the
   prefix before `offset` without emitting it (the trailer
   hash covers the whole file), then streams contiguous
   chunks of at most 18432 raw bytes. Size and mtime must be
   unchanged at finish, with an EOF probe; a changed file
   aborts `changed_while_reading`.
3. The client appends only at the exact received offset,
   dedupes byte-identical duplicates, retains the temp on
   gap/error/EOF for resume, and enforces `--max-bytes`
   locally (never sent or signed). Bytes land only after
   the trailer size and SHA-384 verify; landing mirrors
   upload (fsync, exact mode, rename or hard-link, parent
   fsync).

Resume, both directions: re-present the identical start
body under a fresh proof (a fresh session is allowed) with
the same `transfer_id`. Upload resume continues from the
executor's retained temp length after rehashing it; download
resume continues from the client's retained temp length. A
changed body under the same id is `transfer_id_conflict`
and keeps the retained temp for the original. An explicit
abort deletes the retained temp; expiry and idle timeout
keep it.

### 10.4 Admission, expiry, abort reasons

Transfers require both executor limits to be configured
(`max_file_bytes`, `max_concurrent`); there are no defaults.
Without both, starts abort `transfers_not_configured`.
`max_concurrent: 0` refuses executor startup;
`max_file_bytes: 0` admits only empty files. Uploads are
admitted on declared size; downloads are checked against
the byte cap at open and cumulatively while streaming. A
transfer id already holding a slot is not re-admitted.
Upload start/chunk/complete handling runs inline in the
executor channel loop; each download streams from its own
task through the shared frame queue, parking under
backpressure subject to expiry.

Idle/expiry: a transfer is past deadline when
`now >= claims.exp` or it has been idle over 300 s
(activity: start/resume, chunk and complete handling,
queued download chunks, valid acks). The sweep runs on the
30 s keepalive tick. Stale uploads are retained for resume
(at most 64 retained; past the cap the oldest is evicted
and its temp deleted) and abort `policy`; stale downloads
abort `policy` mid-stream. Frames arriving past the
deadline do not revive a transfer. Active transfers survive
channel reconnects; if the instance is still absent after
the 15 s reconnect grace (section 7.3), its in-flight
transfer bodies end through their closed relays, while held
uploads stay resumable under a fresh session.

Abort reasons (`TransferAbortReason`, snake_case on the
wire, each with a client-facing `code: message; remedy`
form):

`cancelled`, `purpose_invalid`, `root_refused`,
`path_invalid`, `mode_invalid`, `parent_missing`,
`path_not_found`, `destination_exists`,
`size_cap_exceeded`, `transfers_not_configured`,
`concurrency_limit`, `not_regular_file`, `policy`,
`hash_mismatch`, `changed_while_reading`, `io`,
`transfer_id_conflict`.

Start-refusal HTTP mapping: 400 `path_invalid` /
`mode_invalid` / `malformed`, 401 token/registry/key/proof,
403 `root_refused`, 409 `transfer_id_conflict` /
`duplicate`, 503 `executor_offline`.

### 10.5 Integrity and the coordinator trust boundary

Upload integrity is end-to-end: the signed start body
commits to size and SHA-384, and the executor verifies the
landed bytes against it, so a relay that alters chunks is
detected. Download integrity is verified against the
trailer size and SHA-384 before landing, but the trailer
itself is not executor-signed: a compromised coordinator
could substitute both bytes and trailer. Download integrity
therefore relies on coordinator relay faithfulness; an
executor-signed trailer is deferred future work. Chunks in
both directions carry only id, offset, and data — no
per-chunk signature; the channel encryption and the
start/batch proofs are what bind them to the session.


## 11. Audit records and key management

### 11.1 Executor and helper audit log (JSONL)

Executor and helper append to separate owner-only JSONL logs
(helper path must differ from every executor path). Every
append opens create+append mode `0600` with
`O_NOFOLLOW|O_NONBLOCK`, refuses symlinks, non-regular
files, foreign ownership, and `nlink != 1`, chmods `0600`,
writes one JSON line, and fsyncs before returning. Code
never deletes or prunes these logs; rotation and disk
capacity are deployment-owned. Start-entry append failure
blocks the command or transfer; completion append failure
is logged and does not undo execution or file landing.

Start entry (no `event` field):

```json
{"jti": string, "machine": string, "user": string,
 "sudo": bool, "purpose": string, "command": string,
 "argv": [string], "cwd": string|null,
 "env": [[string, string]], "at": i64}
```

For commands, `command` is the lossy space-joined argv and
`argv`/`cwd`/`env` are exact and unredacted. For transfers,
`argv: []`, `cwd: null`, `env: []`, and `command` is
`upload {path} ({size} bytes)` or `download {path}`.

Command completion entry:

```json
{"event": "completion", "jti": …, "machine": …, "user": …,
 "sudo": …, "purpose": …, "command": …, "argv": […],
 "cwd": …, "env": […], "at": i64,
 "exit_code": i32|null, "timed_out": bool, "cancelled": bool,
 "stdout_bytes": u64, "stderr_bytes": u64,
 "stdout_sha384_hex": string, "stderr_sha384_hex": string,
 "stdout_base64url": string, "stderr_base64url": string,
 "stdout_truncated": bool, "stderr_truncated": bool}
```

Recorded output is the contiguous prefix per stream, capped
at 65536 decoded bytes, unpadded base64url; totals and
hashes cover all bytes read. There is no `signal` field in
the audit completion. The helper appends its completion
entry before sending the final reply.

Transfer outcome entry:

```json
{"event": "transfer_completion"|"transfer_abort",
 "jti": …, "machine": …, "user": …, "sudo": …,
 "purpose": …, "command": …, "at": i64,
 "transfer_id": string, "direction": "upload"|"download",
 "path": string, "bytes_transferred": u64,
 "sha384": string,        // completion only, skipped on abort
 "abort_reason": string}  // abort only, skipped on completion
```

File content is never recorded in transfer audit.

### 11.2 Coordinator audit store and database

The coordinator stores SQLite (WAL, `secure_delete=ON`,
`synchronous=FULL`, file mode `0600`, symlink refused;
schema versioned by migrations, a database newer than the
binary refuses startup naming found/supported versions and
the restore remedy). Tables:

- `session_requests(request_id PK, machine, user, sudo,
  ttl_secs, purpose, ed25519_public_key,
  ml_dsa_65_public_key, status, created_at, expires_at,
  denied_at, requestor_ip, discord_message_id, peer_ip)`
- `approved_sessions(jti PK, request_id UNIQUE, request_hash,
  machine, user, sudo, cnf_thumbprint,
  ed25519_public_key, ml_dsa_65_public_key, token, status,
  issued_at, expires_at, approver_subject,
  approver_auth_time, approver_amr, approver_acr)` — token
  cleared to `""` on revoke/expiry; purpose read via join.
- `seen_nonces(jti, nonce, seen_at, PK(jti, nonce))` —
  shared by create/poll (`jti = request_id`) and
  command/transfer/batch (`jti` = session `jti`).
- `audit_entries(id PK, jti, machine, user, sudo, purpose,
  command, at, command_id, exit_code, timed_out, cancelled,
  stdout_bytes, stderr_bytes, stdout_sha384_hex,
  stderr_sha384_hex, rejection_reason, stdout_base64url,
  stderr_base64url, stdout_truncated, stderr_truncated)`
  with a partial unique index on non-empty `command_id`.

Coordinator audit rows are written only for
identity-verified `stream_final` frames completing or
outliving their relay, plus channel-supersede notices
(empty `jti`/`command_id`, purpose `Executor channel
reconnect superseded previous connection.`, command
`channel-reconnect`). Recorded output prefixes accumulate
from accepted chunks only, capped at 65536 bytes per stream
(worst case about 160 KiB per row); `rejection_reason` is
truncated to 512 chars; resent finals dedupe on
`command_id`. Audit rows are never pruned by code. The UI
shows the newest 50.

In-memory only, lost on coordinator restart: UI sessions,
pending OIDC authorizations, channel registry, stream and
transfer relays, held uploads, the create rate-limit
timestamp, provider metadata cache. API sessions, registry,
nonces, and audit persist; executors reconnect and
re-register automatically.

### 11.3 Key files

- Owner-only key files (issuer seeds, channel private keys):
  regular file, mode with no group/other bits, at most 1024
  bytes, checked on the opened handle. Public-key files:
  regular, owned by root or the process euid, not
  group/other-writable, exact length (32 / 1952).
- Key generation writes with `create_new` (refuses
  overwrite), mode `0600` for secrets, fsync per file and
  of the directory after the set; on later failure,
  already-written files of the set are removed.
- Session seeds exist only in the client session file
  (section 12.2). All-zero issuer/session/channel seeds and
  low-order channel keys are refused at load (section 7.2).

### 11.4 Key ceremonies (offline tools)

- `musecutor-keygen <output-dir> <kid>` writes issuer seeds,
  issuer public keys, and a master token file (0600), prints
  the `kid`, SHA-384 fingerprints (hex) of both public keys,
  and the master-token SHA-384 hex for coordinator config.
  Refuses to overwrite.
- `musecutor-channel-keygen <output-dir>` writes a Noise
  static keypair (private 0600) and prints the public key
  hex for pinning (executor allowlist or coordinator pin).
  Refuses to overwrite.

## 12. Client behaviour

### 12.1 Configuration

`--base-url` or `MUSECUTOR_BASE_URL`; `MUSECUTOR_BEARER_TOKEN`
from the environment only (a command-line value is a parse
error and is never echoed); `SSL_CERT_FILE` adds PEM roots
to the webpki set (an unreadable or certificate-free file is
a loud error, never a silent fallback). TLS is rustls with
the aws-lc-rs provider. Coordinator, executor, and helper
configuration is environment/flag based with all-or-none
groups (issuer signing, previous issuer, OIDC, channel,
notifier); partial groups refuse startup naming the missing
variables, and secret values are env-only and never logged.
See `.llms/runtime.md` for the full variable list.

### 12.2 Session file

```json
{"version": 1, "request_id": string, "token": string,
 "ed25519_seed": "<base64url, 32 bytes>",
 "ml_dsa_65_seed": "<base64url, 32 bytes>"}
```

Exactly these fields; `version` other than 1 is refused, not
guessed; all-zero seeds are refused. The file is reserved
before the session request with `create_new` at mode exactly
`0600`, never overwritten (including via symlink); an
existing empty file is reported as a stale reservation, a
non-empty one as already existing. On any start-session
failure the reservation is deleted. Reads cap at 64 KiB,
require a regular file opened `O_NOFOLLOW|O_NONBLOCK` with
matching dev/ino, `nlink == 1`, and no group/other mode
bits, and validate version, ids, seeds, and token metadata
up front. Before signing anything the client refuses an
expired session (`now >= exp`).

`start-session` prints `request {request_id} pending
approval` to stderr and, on success, only metadata JSON to
stdout: `{"machine", "user", "expiry", "remaining_secs",
"sudo", "jti"}`. Upload success prints
`{"transfer_id", "path", "size", "sha384"}`; download
success `{"transfer_id", "destination", "size", "sha384"}`
(sha384 base64url, not hex).

### 12.3 Commands and exit codes

```text
musecutor-client start-session <machine> <user> [--sudo]
    [--ttl SECS] --session-file <path> <purpose...>
musecutor-client run-command [--elevate] [--plain]
    [--timeout-secs SECS] [--cwd PATH] [--env KEY=VALUE]...
    <session.json> <purpose...> -- <argv...>
musecutor-client curl-command [--elevate] [--timeout-secs SECS]
    [--cwd PATH] [--env KEY=VALUE]...
    <session.json> <purpose...> -- <argv...>
musecutor-client upload [--overwrite] [--mode OCTAL]
    [--transfer-id ID]
    <session.json> <purpose...> -- <local-source> <absolute-destination>
musecutor-client download [--overwrite] [--mode OCTAL]
    [--max-bytes BYTES] [--transfer-id ID]
    <session.json> <purpose...> -- <absolute-source> <local-destination>
```

`--timeout-secs` defaults to 120, range `1..=120`.
`--mode` is octal, at most `0o777`. `curl-command` prints
the equivalent single-use `curl -sS -X POST …/v1/commands`
invocation (contains token and a fresh proof, never the
seeds; treat it as a credential until used). Purpose words
are joined with single spaces.

`run-command` exit codes:

| Code | Meaning |
| --- | --- |
| command's own code | Normal exit, passed through unchanged (JSON fields / plain markers disambiguate reserved values); a code not fitting `u8` maps to 1 |
| 120 | Transport failure; relay `error` other than `session_revoked`; malformed response |
| 121 | Refused before execution (HTTP error, enumerated refusal, invalid purpose) |
| 122 | Incomplete streamed output (`complete: false`) |
| 124 | Timed out |
| 125 | Cancelled, including `session_revoked` |
| 126 | Executor refusal final (nothing ran) |
| 128 + signal | Killed by signal (overflow maps to 128) |
| 1 | Local failure (session file, expiry, base URL, intake cap) |

Precedence: relay error first (`session_revoked` 125, other
120), then incomplete 122 outranks timeout/cancel/signal/
exit. Other subcommands exit 0 on success and 1 on any
failure; the taxonomy applies only to `run-command`.

### 12.4 Output modes

Default JSON mode prints one line:
`{"response": {…}, "audit": <AuditReport|null>}` where
`response` carries `jti`, `exit_code`, `signal`, `stdout`,
`stderr`, per-stream `*_bytes_received` /
`received_*_bytes` (duplicate totals), `*_truncated`,
`*_binary`, `timed_out`, `cancelled`, `complete`,
executor-reported `stdout_bytes`/`stderr_bytes`, and
`*_sha384_hex`. Per stream, the first 256 KiB are retained;
the rest is counted and discarded, with a truncation suffix
naming retained and total bytes. A stream containing a NUL
byte or invalid UTF-8 anywhere is flagged `*_binary` and
rendered lossy; there is no base64 mode. A partial-error
response (error record after output, or EOF without final
but with output) preserves the output with `complete:
false`, an `error` field, and no executor totals/hashes;
EOF with zero output is a transport error with no JSON.

`--plain` streams exact chunk bytes to stdout/stderr as
records arrive, uncapped, offset-checked per stream, with
stderr markers for incomplete output, timeout, cancel, and
signal death. Executor-refusal text arrives as a stderr
chunk (section 9.3).

Client transport bounds: relay lines capped at 128 KiB,
JSON responses at 128 KiB, error bodies at 16 KiB. HTTP
timeouts per route class (global/per-read): create/poll
45 s/30 s, command 200 s/150 s, upload start 90 s/60 s,
upload batch 20 min/90 s, download none/60 s; resolve 10 s,
connect 15 s, send 15 s, receive-response 30 s. Only polling
retries (section 6.2); transfer recovery is manual
re-invocation with `--transfer-id`.

## 13. Limits and rate limits

| Limit | Value |
| --- | --- |
| Protocol version | 1 |
| Session lifetime | default 1800 s, max 7200 s, sudo max 1800 s |
| Pending request lifetime | 300 s |
| Session-create rate limit | 1 accepted attempt / 10 s, global |
| Proof freshness | age at most 60 s, future skew at most 60 s |
| Proof nonce | 16..=32 bytes (client sends 16) |
| Purpose | at most 280 chars, one line |
| Memory nonce store | 8192 entries, fail closed |
| Command timeout | 1..=120 s, clamped to session remaining life |
| Command object JSON | at most 16384 bytes |
| Concurrent commands per executor | 4 |
| Concurrent transfers per executor | configured, no default |
| Transfer file size | configured `max_file_bytes`, no default |
| Transfer idle deadline | 300 s; retained uploads at most 64 |
| Chunk raw bytes | 18432 (24 KiB base64url) |
| Upload batch | at most 32 chunks (~576 KiB raw) |
| Channel frame plaintext | at most 32768 bytes; wire 32784 |
| Handshake deadline | 15 s; 32 concurrent, 64 queued, 20 s queue wait |
| Keepalive | ping 30 s, pong deadline 20 s |
| Reconnect backoff | 1 s doubling to 60 s |
| Executor disconnect grace | 15 s, then in-flight relays fail `executor_disconnected` |
| Coordinator relays | 64 stream + 64 transfer, queues of 8, 5 s offer deadline |
| Command relay deadline | 130 s (120 + 10 grace) |
| Transfer ack deadline | 30 s per ack |
| Executor retained chunks / finals | 64 / 64 |
| Helper | 16 pending, 1 MiB request line, 30 s request deadline, 30 s reply stall, 1 elevated at a time |
| Audit output prefix | 65536 bytes per stream (executor, helper, coordinator) |
| JSON-mode retained output | 262144 bytes per stream |
| HTTP body caps | 32 KiB create/poll, 128 KiB command/transfer start, 1 MiB batch, 4 KiB UI forms |
| OIDC | 16 concurrent logins, 256 pending auths (600 s), metadata cache 3600 s |
| UI session | 900 s; sudo fresh-auth window 300 s |
| Retention | requests 7 d, registry 30 d, audit never pruned |

There is no in-process per-IP failed-auth limit; a
deployment must rate-limit `/ui/login`, `/v1/channel`, and
session create at the fronting layer.

## 14. Sequence diagrams

### 14.1 Session request and approval

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant A as approver (OIDC UI)
    C->>C: generate session keys, request_id, reserve session file
    C->>S: POST /v1/session-requests (master token, body + proof)
    S->>S: rate limit, allowlists, TTL, proof, nonce, insert pending
    S-->>C: 201 request record (pending, expires +300s)
    A->>S: GET /ui/requests/{id} (admins group)
    A->>S: POST approve (CSRF, ttl, sudo, fresh 2FA if sudo)
    S->>S: mint jti + claims, dual-sign, registry insert + flip (one tx)
    loop every 5s, max 60
        C->>S: POST /v1/session-requests/{id}/poll (master token, fresh proof)
        S-->>C: {request, token|null}
    end
    C->>C: write session file (0600), print metadata JSON
```

### 14.2 Command

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>S: POST /v1/commands {token, proof, command}
    S->>S: signatures, claims, registry, key binding, proof, nonce
    S->>E: dispatch {command_id, request} (Noise channel)
    E->>E: re-verify all, audit start + fsync, spawn
    loop output
        E-->>S: stream {command_id, chunk}
        S-->>C: {"type":"chunk",…} NDJSON
        S-->>E: stream_ack {next_offset}
    end
    E-->>S: stream_final {stream_final, audit}
    S->>S: write coordinator audit row
    S-->>C: {"type":"final",…,"complete":bool}
    S-->>E: ack {command_id}
```

### 14.3 Elevated command

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    participant H as root helper
    C->>S: POST /v1/commands (sudo session, proof elevate=true)
    S->>E: dispatch {command_id, request}
    E->>E: check helper peer uid == 0
    E->>H: {"type":"execute_streaming","request":…} (Unix socket)
    H->>H: peer allowlist, re-verify all, peer == claims user
    H->>H: audit start + fsync, spawn as root
    loop output
        H-->>E: {"type":"stream_chunk",…}
        E-->>S: stream {command_id, chunk}
        S-->>C: NDJSON chunk
    end
    H->>H: audit completion + fsync
    H-->>E: {"type":"stream_final",…}
    E-->>S: stream_final {stream_final, audit}
    S-->>C: NDJSON final
```

### 14.4 Upload

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>S: POST /v1/transfers {kind:upload, request{token,proof,body}}
    S->>E: upload_start {request}
    E->>E: verify, admit, audit start, open temp (0600)
    E-->>S: transfer_ack {next_offset}
    S-->>C: {"type":"ack",…} (single record)
    loop batches of at most 32 chunks
        C->>S: POST /v1/transfers/{id}/chunks {proof, batch{chunks, trailer?}}
        S->>S: registry + fresh proof re-verified
        loop per chunk
            S->>E: transfer_chunk {chunk}
            E-->>S: transfer_ack {next_offset}
        end
        S-->>C: NDJSON ack records (+ complete on trailer)
    end
    E->>E: verify size + SHA-384, fsync, mode, atomic land, audit
```

### 14.5 Download

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>C: prepare temp, offset = retained length
    C->>S: POST /v1/transfers {kind:download, request{token,proof,body}}
    S->>E: download_start {request}
    E->>E: verify, admit, audit start, open, hash prefix
    loop chunks
        E-->>S: transfer_chunk {chunk}
        S-->>C: {"type":"chunk",…} NDJSON
        S-->>E: transfer_ack {next_offset}
    end
    E-->>S: transfer_complete {trailer}
    S-->>C: {"type":"complete",…}
    C->>C: verify size + SHA-384, fsync, mode, atomic land
```

### 14.6 Revocation

```mermaid
sequenceDiagram
    participant A as approver (UI)
    participant S as coordinator
    participant E as executor
    participant C as client
    A->>S: POST /ui/sessions/{jti}/revoke (CSRF)
    S->>S: registry row revoked, token cleared
    S->>E: cancel {command_id} per running command
    S->>E: transfer_abort {cancelled} per transfer
    E->>E: SIGKILL process groups, audit completions
    S-->>C: {"type":"error","error":"session_revoked"}
    Note over S,C: later commands/transfers/batches for jti: 401
```

### 14.7 Executor reconnect and supersede

```mermaid
sequenceDiagram
    participant E as executor
    participant S as coordinator
    E->>S: GET /v1/channel (WebSocket upgrade)
    E->>S: Noise XK msg 1 (initiator, pinned coordinator key)
    S-->>E: Noise XK msg 2
    E->>S: Noise XK msg 3 (executor static key, encrypted)
    E->>S: hello {machine, user, elevation_available, version, protocol_version}
    alt allowlist failure
        S->>S: drop socket silently
    else protocol mismatch
        S-->>E: refused {reason, expected, actual}
    else ok
        S-->>E: welcome {now, version, protocol_version}
        S->>S: register generation, supersede previous connection
        E->>S: resend outcomes, retained chunks, queued frames, retained finals
    end
    loop every 30s
        E->>S: WebSocket ping (20s pong deadline)
    end
    Note over E,S: channel drop: 15s reconnect grace,<br/>reconnect inside it resumes, supersede schedules nothing
    Note over S: still absent after grace: command relays end<br/>executor_disconnected, transfer relays close,<br/>held uploads stay resumable
```

## 15. Security invariants

1. The master token can only request and poll sessions; it
   cannot approve or execute.
2. Every session is human-approved in an OIDC UI scoped to
   exactly `{machine, user, sudo}`; sudo needs a fresh
   second factor and a connected elevation-capable executor.
3. Session tokens and proofs are AND-combined hybrid
   Ed25519 + ML-DSA-65; neither half alone is ever
   sufficient, and there is no algorithm negotiation.
4. Claims are decoded only after both token signatures
   verify; unknown fields are rejected at every layer.
5. Every execution request carries a single-use,
   route-pinned, body-hashed, purpose-bearing proof;
   refused proofs never burn nonces, and replay is scoped
   to `(jti, nonce)`.
6. The coordinator registry is checked on every use, so
   revocation and expiry take effect immediately at the
   coordinator; in-flight work is cancelled on revocation.
7. Executors and the helper independently re-verify token,
   claims, key binding, proof, and local policy; channel
   identity is never authorization.
8. Audit start is appended and fsynced before execution or
   file landing; audit failure blocks the action.
9. Commands are argv-form, stdin-null, environment-cleared,
   process-group-killed on timeout/cancel, and capped at
   120 s by client, coordinator, and executor.
10. Elevation exists only through the root helper, which
    re-verifies everything, checks peer credentials before
    and after verification, and runs one command at a time.
    File transfer as root is refused in both directions.
11. Transfer start bodies are inside the proof hash;
    `transfer_id` is never authority; resume re-presents the
    identical body under a fresh proof.
12. Upload integrity is end-to-end (signed size + SHA-384
    verified by the executor); download bytes land only
    after trailer verification, with the coordinator-trust
    caveat of section 10.5.
13. Low-order/all-zero keys are refused at load and pin
    time; key files are owner-only and never overwritten;
    session seeds never leave the client session file.
14. Every queue, relay, store, and retained state is
    capped and fails closed or refuses diagnosably rather
    than growing without bound (section 13).
15. Lockstep upgrades only: a protocol-version mismatch is
    refused explicitly, never negotiated or silently
    tolerated.
