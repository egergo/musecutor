#!/usr/bin/env python3
"""End-to-end test: start every musecutor binary and drive them.

Spawns the real binaries (keygens, server, executor, root helper,
client) on localhost with a temp directory and throwaway keys from
the keygens. Approval goes through the real OIDC flow against a
stub provider in this harness (discovery, authorize redirect, token
endpoint, HS256 ID token signed with the test client secret); there
is no test hook or backdoor in server code. The Discord webhook
points at the same stub. The executor channel runs over wss://
through a TLS-terminating proxy in this harness, presenting a
throwaway localhost leaf certificate signed by a throwaway harness
CA the executor trusts through SSL_CERT_FILE; the client and
browser use plain http on localhost.
Noise still runs end to end inside the TLS.

Usage: cargo build --workspace --locked && python3 scripts/e2e.py
       [--bin-dir target/debug] [--log-dir DIR]

With --log-dir, spawned-process logs (server/executor/helper) are
written there and the executor/helper audit logs are copied there
best-effort, so CI can upload them as a failure artifact. Only
those whitelisted log files leave the temp directory; throwaway
key material and session files never do.
"""

import argparse
import base64
import getpass
import grp
import html
import hashlib
import hmac
import http.client
import json
import os
import re
import signal
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MACHINE = "e2e-host"
CLIENT_ID = "musecutor-e2e"
CLIENT_SECRET = "e2e-test-client-secret-not-production"
KID = "e2e-test"
# Throwaway harness CA (CA:TRUE, pathlen:0) and localhost leaf
# certificate (CA:FALSE, SAN IP:127.0.0.1/DNS:localhost, EKU
# serverAuth) signed by it, plus the leaf key, for the harness TLS
# proxy. Test-only material, never used outside this harness; the
# proxy presents the leaf with the CA as its chain and the executor
# trusts the CA through SSL_CERT_FILE. A CA certificate must not be
# presented as the end-entity certificate: rustls-webpki rejects
# that (CaUsedAsEndEntity).
TLS_CA_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUBiMe0NMSXlcDBeG11qwzRnFXKzgwCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBoYXJuZXNzIENBMB4XDTI2MTIyNTA3
NDkwN1oXDTM2MTIyMjA3NDkwN1owIzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBo
YXJuZXNzIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiDoO6jIopNSNGng4
cyWnE7KDJBLXt7Wt/hDFsZPyZ7ln1HDRr41a724mFheVCFUfaMnkk+J4Yvb2kWLO
mydHxqNFMEMwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYD
VR0OBBYEFJ9skO068ZT0t0DlR9qpq2eavG+bMAoGCCqGSM49BAMCA0gAMEUCIGuN
MzIaQo9eB5fhMbfBKhzm4kfZMRQd/aP92NZ/GhuDAiEAumzEr3sQwQ82oHcYrkha
ApU50be3bkNVDRLeDZeEoag=
-----END CERTIFICATE-----
"""
TLS_LEAF_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIByzCCAXKgAwIBAgIUWDIcV5yf+AtTQ3I3yzMET950A2owCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBoYXJuZXNzIENBMB4XDTI2MTIyNTA3
NDkwN1oXDTM2MTIyMjA3NDkwN1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEIyYu06bXsPIpIjdjjv6L7ZTchMn1HPMQRSXe
T9YXYTESnHpn6Vk7lVvKSGnu1ujfSx1UAUZspwF7QPoiNhSh2qOBkjCBjzAMBgNV
HRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAa
BgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwHQYDVR0OBBYEFJ557fcLW0ZZgaUH
gbh/e6cVmtipMB8GA1UdIwQYMBaAFJ9skO068ZT0t0DlR9qpq2eavG+bMAoGCCqG
SM49BAMCA0cAMEQCIF8nqnk/jYh9dCvaK5SxPwLV0/YAzBDCKRdL1Ru+kNh/AiAV
hE21tfCdeb0+En85a8EQtiWTuOCqkte2cfuUAcxKpQ==
-----END CERTIFICATE-----
"""
TLS_LEAF_KEY_PEM = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIBKZ2wx2B5lL1cBfVgctIwkJljQTzrzxM19ziSO24yonoAoGCCqGSM49
AwEHoUQDQgAEIyYu06bXsPIpIjdjjv6L7ZTchMn1HPMQRSXeT9YXYTESnHpn6Vk7
lVvKSGnu1ujfSx1UAUZspwF7QPoiNhSh2g==
-----END EC PRIVATE KEY-----
"""


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"ok: {message}")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Stub:
    """OIDC provider + Discord webhook stub, recording messages."""

    def __init__(self):
        self.codes = {}
        self.messages = []  # (kind, content)
        self.lock = threading.Lock()
        self.counter = 0
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, body=b"", headers=None):
                self.send_response(code)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def reply_json(self, code, value):
                self.reply(
                    code,
                    json.dumps(value).encode(),
                    {"Content-Type": "application/json"},
                )

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                query = dict(urllib.parse.parse_qsl(parsed.query))
                base = f"http://127.0.0.1:{stub.port}"
                if parsed.path == "/.well-known/openid-configuration":
                    self.reply_json(200, {
                        "issuer": base,
                        "authorization_endpoint": f"{base}/authorize",
                        "token_endpoint": f"{base}/token",
                        "jwks_uri": f"{base}/jwks",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["HS256"],
                        "scopes_supported": ["openid", "profile", "groups"],
                        "grant_types_supported": ["authorization_code"],
                        "token_endpoint_auth_methods_supported": [
                            "client_secret_basic"
                        ],
                    })
                elif parsed.path == "/jwks":
                    # HS256 verifies against the client secret; no
                    # asymmetric keys to publish.
                    self.reply_json(200, {"keys": []})
                elif parsed.path == "/authorize":
                    with stub.lock:
                        stub.counter += 1
                        code = f"e2e-code-{stub.counter}"
                    stub.codes[code] = query
                    location = (
                        query["redirect_uri"]
                        + "?"
                        + urllib.parse.urlencode(
                            {"code": code, "state": query["state"]}
                        )
                    )
                    self.reply(302, headers={"Location": location})
                else:
                    self.reply(404)

            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                if parsed.path == "/token":
                    form = dict(urllib.parse.parse_qsl(raw.decode()))
                    auth = stub.codes.pop(form.get("code", ""), None)
                    if auth is None or form.get("grant_type") != "authorization_code":
                        self.reply_json(400, {"error": "invalid_grant"})
                        return
                    # PKCE S256: verifier must hash to the challenge
                    # from the authorize request.
                    verifier = form.get("code_verifier", "")
                    challenge = b64url(
                        hashlib.sha256(verifier.encode()).digest()
                    )
                    if challenge != auth.get("code_challenge"):
                        self.reply_json(400, {"error": "invalid_grant"})
                        return
                    now = int(time.time())
                    header = {"alg": "HS256", "typ": "JWT"}
                    claims = {
                        "iss": f"http://127.0.0.1:{stub.port}",
                        "aud": CLIENT_ID,
                        "sub": "e2e-admin",
                        "exp": now + 600,
                        "iat": now,
                        "auth_time": now,
                        "nonce": auth["nonce"],
                        "groups": ["admins"],
                        "amr": ["pwd", "totp"],
                    }
                    signing = (
                        b64url(json.dumps(header).encode())
                        + "."
                        + b64url(json.dumps(claims).encode())
                    )
                    signature = hmac.new(
                        CLIENT_SECRET.encode(),
                        signing.encode(),
                        hashlib.sha256,
                    ).digest()
                    self.reply_json(200, {
                        "access_token": "e2e-access-token",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "id_token": signing + "." + b64url(signature),
                    })
                elif parsed.path == "/discord/webhook":
                    content = json.loads(raw)["content"]
                    with stub.lock:
                        stub.counter += 1
                        message_id = f"msg-{stub.counter}"
                        stub.messages.append(("send", content))
                    self.reply_json(200, {"id": message_id})
                else:
                    self.reply(404)

            def do_PATCH(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                if parsed.path.startswith("/discord/webhook/messages/"):
                    with stub.lock:
                        stub.messages.append(
                            ("edit", json.loads(raw)["content"])
                        )
                    self.reply_json(200, {})
                else:
                    self.reply(404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def wait_message(self, needle, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                for kind, content in self.messages:
                    if needle in content:
                        return kind, content
            time.sleep(0.1)
        raise AssertionError(f"no stub message containing {needle!r}")


class TlsProxy:
    """TLS-terminating TCP proxy in front of the plain server.

    The executor dials wss:// to this proxy; bytes are forwarded
    verbatim to the server port, so the WebSocket upgrade and the
    Noise channel inside it run exactly as through a deployment
    reverse proxy. Records each TLS connection version so the
    harness can assert the channel really arrived over TLS.
    """

    def __init__(self, cert_file, key_file, upstream_port):
        self.versions = []
        self.lock = threading.Lock()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    tls = context.wrap_socket(
                        self.request, server_side=True
                    )
                except (ssl.SSLError, OSError):
                    return
                with proxy.lock:
                    proxy.versions.append(tls.version())
                try:
                    upstream = socket.create_connection(
                        ("127.0.0.1", upstream_port), timeout=30
                    )
                except OSError:
                    tls.close()
                    return
                threads = [
                    threading.Thread(
                        target=proxy._pump, args=(tls, upstream),
                        daemon=True,
                    ),
                    threading.Thread(
                        target=proxy._pump, args=(upstream, tls),
                        daemon=True,
                    ),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()

        self.server = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), Handler
        )
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    @staticmethod
    def _pump(source, sink):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                sink.sendall(data)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()


class Browser:
    """Minimal cookie-keeping HTTP client; redirects are manual.

    Cookies are replayed verbatim, so the Secure attribute on the
    UI session and CSRF cookies does not block plain-http localhost.
    """

    def __init__(self):
        self.cookies = {}

    def request(self, method, url, form=None):
        parsed = urllib.parse.urlparse(url)
        body = None
        headers = {}
        if self.cookies:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection(
            parsed.hostname, parsed.port, timeout=30
        )
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read().decode(errors="replace")
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                if "=" in pair:
                    cookie_name, cookie_value = pair.split("=", 1)
                    if cookie_value:
                        self.cookies[cookie_name.strip()] = cookie_value.strip()
                    else:
                        self.cookies.pop(cookie_name.strip(), None)
        location = response.getheader("Location")
        conn.close()
        return response.status, location, data


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def clean_env(extra):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("MUSECUTOR_")
        and key.lower() not in ("http_proxy", "https_proxy", "all_proxy")
    }
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env.update(extra)
    return env


def run(binary, args, env=None, timeout=60):
    result = subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", default="target/debug")
    parser.add_argument(
        "--log-dir",
        default=None,
        help="write spawned-process logs here and copy audit logs "
        "here, for CI failure artifacts",
    )
    args = parser.parse_args()
    bin_dir = os.path.abspath(args.bin_dir)
    log_dir = os.path.abspath(args.log_dir) if args.log_dir else None
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    user = getpass.getuser()

    def binary(name):
        path = os.path.join(bin_dir, name)
        check(os.access(path, os.X_OK), f"binary exists: {name}")
        return path

    keygen = binary("musecutor-keygen")
    channel_keygen = binary("musecutor-channel-keygen")
    server_bin = binary("musecutor-server")
    executor_bin = binary("musecutor-executor")
    helper_bin = binary("musecutor-root-helper")
    client_bin = binary("musecutor-client")

    stub = Stub()
    processes = []
    proxies = []
    # Not a TemporaryDirectory context manager: the finally
    # block copies audit logs out before removing the directory.
    work = tempfile.mkdtemp(prefix="musecutor-e2e-")
    try:
            # --- key ceremony with the real keygens ---
            issuer_dir = os.path.join(work, "issuer")
            result = run(keygen, [issuer_dir, KID])
            check(result.returncode == 0, f"keygen runs: {result.stderr}")
            match = re.search(
                r"MUSECUTOR_MASTER_TOKEN_SHA384_HEX=([0-9a-f]{96})",
                result.stdout,
            )
            check(match is not None, "keygen prints master-token hash")
            master_hash = match.group(1)
            with open(os.path.join(issuer_dir, "master-token")) as handle:
                master_token = handle.read().strip()

            channel_hex = {}
            for name in ("coordinator", "executor"):
                result = run(
                    channel_keygen, [os.path.join(work, name)]
                )
                check(
                    result.returncode == 0,
                    f"channel-keygen {name}: {result.stderr}",
                )
                match = re.search(
                    r"channel public key hex: ([0-9a-f]{64})",
                    result.stdout,
                )
                check(match is not None, f"channel-keygen {name} prints hex")
                channel_hex[name] = match.group(1)

            server_port = free_port()
            base = f"http://127.0.0.1:{server_port}"
            stub_base = f"http://127.0.0.1:{stub.port}"

            def spawn(name, argv, env):
                log = open(
                    os.path.join(log_dir or work, f"{name}.log"), "wb"
                )
                proc = subprocess.Popen(
                    argv, stdout=log, stderr=subprocess.STDOUT, env=env
                )
                processes.append((name, proc, log))
                return proc

            # --- root helper ---
            # Elevated execution requires the helper to run as
            # root (execution-identity check); use passwordless
            # sudo where the harness itself is not root, as on
            # CI runners.
            helper_dir = os.path.join(work, "helper")
            os.mkdir(helper_dir)
            helper_socket = os.path.join(helper_dir, "helper.sock")
            if os.geteuid() != 0:
                # Model the deployment trust shape the helper
                # enforces (#555): issuer public keys root-owned
                # and not group/other-writable, socket parent
                # root-owned 0750 with the socket group. The
                # keygen ran as the harness user, so hand the
                # public keys and socket directory to root; the
                # executor still reads the keys and traverses
                # the directory through group access.
                group = grp.getgrgid(os.getgid()).gr_name
                for argv in (
                    ["sudo", "-n", "chown", "root:root",
                     os.path.join(issuer_dir, "issuer-ed25519.pub"),
                     os.path.join(issuer_dir, "issuer-ml-dsa-65.pub")],
                    ["sudo", "-n", "chmod", "0644",
                     os.path.join(issuer_dir, "issuer-ed25519.pub"),
                     os.path.join(issuer_dir, "issuer-ml-dsa-65.pub")],
                    ["sudo", "-n", "chown", f"root:{group}", helper_dir],
                    ["sudo", "-n", "chmod", "0750", helper_dir],
                ):
                    result = subprocess.run(
                        argv, capture_output=True, text=True,
                    )
                    check(
                        result.returncode == 0,
                        f"helper trust setup {' '.join(argv[2:4])}: "
                        f"{result.stderr}",
                    )
            helper_env = clean_env({
                "MUSECUTOR_MACHINE": MACHINE,
                "MUSECUTOR_SUDO_ALLOWED_USERS": user,
                "MUSECUTOR_ISSUER_KID": KID,
                "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.pub"),
                "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.pub"),
                "MUSECUTOR_AUDIT_LOG": os.path.join(work, "helper-audit.jsonl"),
                "MUSECUTOR_HELPER_SOCKET": helper_socket,
                # Executor (harness user) must connect to the
                # root-owned socket: group access, mode 0660.
                "MUSECUTOR_HELPER_SOCKET_GROUP":
                    grp.getgrgid(os.getgid()).gr_name,
            })
            if os.geteuid() == 0:
                helper_argv = [helper_bin]
                elevated_user = user
            else:
                helper_argv = [
                    "sudo", "-n", "env",
                    *(
                        f"{key}={value}"
                        for key, value in helper_env.items()
                        if key.startswith("MUSECUTOR_")
                    ),
                    helper_bin,
                ]
                elevated_user = "root"
            spawn("helper", helper_argv, helper_env)

            # --- server ---
            spawn("server", [server_bin], clean_env({
                "MUSECUTOR_BIND": f"127.0.0.1:{server_port}",
                "MUSECUTOR_DB": os.path.join(work, "server.sqlite3"),
                "MUSECUTOR_MASTER_TOKEN_SHA384_HEX": master_hash,
                "MUSECUTOR_ALLOWED_MACHINES": MACHINE,
                "MUSECUTOR_ALLOWED_USERS": user,
                "MUSECUTOR_DISCORD_WEBHOOK_URL":
                    f"{stub_base}/discord/webhook",
                "MUSECUTOR_ISSUER_KID": KID,
                "MUSECUTOR_ISSUER_ED25519_SEED_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.seed"),
                "MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.seed"),
                "MUSECUTOR_APPROVAL_BASE": base,
                "MUSECUTOR_OIDC_ISSUER": stub_base,
                "MUSECUTOR_OIDC_CLIENT_ID": CLIENT_ID,
                "MUSECUTOR_OIDC_REDIRECT_URI": f"{base}/ui/callback",
                "MUSECUTOR_OIDC_CLIENT_SECRET": CLIENT_SECRET,
                "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE": os.path.join(
                    work, "coordinator", "channel-private.key"
                ),
                "MUSECUTOR_EXECUTOR_ALLOWLIST":
                    f"{MACHINE}/{user}={channel_hex['executor']}",
            }))

            browser = Browser()
            deadline = time.time() + 30
            while True:
                try:
                    status, _, body = browser.request(
                        "GET", f"{base}/healthz"
                    )
                    if status == 200 and body.strip() == "ok":
                        break
                except OSError:
                    pass
                check(time.time() < deadline, "server healthz within 30s")
                time.sleep(0.2)
            print("ok: server healthz")

            # --- TLS proxy for the executor channel (wss://) ---
            tls_ca = os.path.join(work, "tls-ca.pem")
            tls_chain = os.path.join(work, "tls-leaf-chain.pem")
            tls_key = os.path.join(work, "tls-leaf-key.pem")
            with open(tls_ca, "w") as handle:
                handle.write(TLS_CA_CERT_PEM)
            with open(tls_chain, "w") as handle:
                handle.write(TLS_LEAF_CERT_PEM)
                handle.write(TLS_CA_CERT_PEM)
            with open(tls_key, "w") as handle:
                handle.write(TLS_LEAF_KEY_PEM)
            os.chmod(tls_key, 0o600)
            tls_proxy = TlsProxy(tls_chain, tls_key, server_port)
            proxies.append(tls_proxy)

            # --- executor as the current user ---
            audit_log = os.path.join(work, "executor-audit.jsonl")

            def spawn_executor():
                return spawn("executor", [executor_bin], clean_env({
                    "MUSECUTOR_MACHINE": MACHINE,
                    "MUSECUTOR_USER": user,
                    "MUSECUTOR_HELPER_SOCKET": helper_socket,
                    # Executor (harness user) must connect to the
                    # root-owned socket: group access, mode 0660.
                    "MUSECUTOR_HELPER_SOCKET_GROUP":
                    grp.getgrgid(os.getgid()).gr_name,
                    "MUSECUTOR_ISSUER_KID": KID,
                    "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.pub"),
                    "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.pub"),
                    "MUSECUTOR_AUDIT_LOG": audit_log,
                    "MUSECUTOR_CHANNEL_URL":
                    f"wss://127.0.0.1:{tls_proxy.port}/v1/channel",
                    # Trust the harness CA on top of the webpki roots.
                "SSL_CERT_FILE": tls_ca,
                    "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE": os.path.join(
                    work, "executor", "channel-private.key"
                ),
                    "MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX":
                    channel_hex["coordinator"],
                    # Transfer is refused without both explicit
                    # limits; size for the payload below.
                    "MUSECUTOR_TRANSFER_MAX_FILE_BYTES": "1048576",
                    "MUSECUTOR_TRANSFER_MAX_CONCURRENT": "2",
                }))

            executor_proc = spawn_executor()
            deadline = time.time() + 30
            while not os.path.exists(helper_socket):
                check(time.time() < deadline, "helper socket within 30s")
                time.sleep(0.1)
            print("ok: root helper bound its socket")
            time.sleep(1)  # executor channel connect + hello

            client_env = clean_env({
                "MUSECUTOR_BASE_URL": base,
                "MUSECUTOR_BEARER_TOKEN": master_token,
            })

            # --- negative: wrong master token ---
            wrong = run(client_bin, [
                "start-session", MACHINE, user,
                "--session-file", os.path.join(work, "wrong.json"),
                "E2E wrong-token probe.",
            ], env=clean_env({
                "MUSECUTOR_BASE_URL": base,
                "MUSECUTOR_BEARER_TOKEN": "wrong-token",
            }))
            check(wrong.returncode != 0, "wrong master token refused")

            # --- login through the stub OIDC provider ---
            status, location, _ = browser.request("GET", f"{base}/ui/login")
            check(
                status in (302, 303) and location
                and location.startswith(f"{stub_base}/authorize"),
                f"login redirects to provider ({status})",
            )
            status, location, _ = browser.request("GET", location)
            check(
                status == 302 and location
                and location.startswith(f"{base}/ui/callback"),
                "provider redirects back with code",
            )
            status, location, _ = browser.request("GET", location)
            check(
                status in (302, 303),
                f"callback establishes UI session ({status})",
            )
            status, _, body = browser.request("GET", f"{base}/ui/pending")
            check(status == 200, "pending page loads after login")

            def start_session(session_file, purpose, sudo=False):
                argv = [
                    client_bin, "start-session", MACHINE, user,
                    "--session-file", session_file,
                ]
                if sudo:
                    argv.append("--sudo")
                argv.append(purpose)
                return subprocess.Popen(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=client_env,
                )

            def csrf_from(page):
                match = re.search(
                    r'name="csrf" value="([^"]+)"', page
                ) or re.search(r"name='csrf' value='([^']+)'", page)
                check(match is not None, "CSRF token present in form")
                return html.unescape(match.group(1))

            # --- approve a session, run commands ---
            session_file = os.path.join(work, "session.json")
            create_started = time.time()
            client = start_session(session_file, "E2E approved session.")
            _, ping = stub.wait_message("session request")
            match = re.search(r"/ui/requests/([A-Za-z0-9_-]+)", ping)
            check(match is not None, "Discord ping carries approval link")
            request_id = match.group(1)
            check(
                "E2E approved session." in ping,
                "Discord ping carries purpose",
            )
            status, _, page = browser.request(
                "GET", f"{base}/ui/requests/{request_id}"
            )
            check(status == 200 and MACHINE in page, "approval page renders")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/requests/{request_id}/approve",
                form={"csrf": csrf_from(page), "ttl_secs": "1800"},
            )
            check(
                status == 200 and body.strip() == "approved",
                f"approve succeeds ({status} {body.strip()})",
            )
            stdout, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"start-session completes ({stderr.strip()})",
            )
            metadata = json.loads(stdout)
            jti = metadata["jti"]
            check(metadata["machine"] == MACHINE, "session metadata machine")
            mode = stat.S_IMODE(os.stat(session_file).st_mode)
            check(mode == 0o600, f"session file mode 0600 (got {oct(mode)})")
            stub.wait_message("session minted")
            print("ok: Discord mint ping")

            def run_command(
                purpose, argv, session=None, elevate=False,
                timeout_secs=None,
            ):
                command = ["run-command"]
                if elevate:
                    command.append("--elevate")
                if timeout_secs is not None:
                    command += ["--timeout-secs", str(timeout_secs)]
                command += [session or session_file, purpose, "--", *argv]
                return run(
                    client_bin, command, env=client_env, timeout=60
                )

            result = run_command("E2E echo check.", ["echo", "e2e-hello"])
            check(
                result.returncode == 0 and "e2e-hello" in result.stdout,
                f"run-command echo ({result.stdout.strip()[:200]})",
            )
            check(
                tls_proxy.versions
                and all(
                    version and version.startswith("TLSv1.")
                    for version in tls_proxy.versions
                ),
                "executor channel arrived over TLS "
                f"({tls_proxy.versions})",
            )
            time.sleep(1.1)  # command_id is jti + whole seconds
            result = run_command("E2E whoami check.", ["whoami"])
            check(
                result.returncode == 0 and user in result.stdout,
                f"run-command whoami is {user}",
            )
            with open(audit_log) as handle:
                audit = handle.read()
            check(
                "E2E echo check." in audit,
                "executor audit log records command purpose",
            )
            status, _, page = browser.request("GET", f"{base}/ui/audit")
            check(
                status == 200 and "<pre>e2e-hello" in page,
                "coordinator audit UI shows recorded command output",
            )

            # --- large streamed output, both streams ---
            # Well over the 32 KiB channel frame cap on stdout
            # and stderr: the whole output must survive the
            # executor stream, the coordinator NDJSON relay,
            # and client assembly byte-exact (#68, #328).
            time.sleep(1.1)  # command_id is jti + whole seconds
            stdout_len = 200_000
            stderr_len = 50_000
            result = run_command(
                "E2E large streamed output check.",
                [
                    "sh", "-c",
                    f"head -c {stdout_len} /dev/zero | tr '\\0' x; "
                    f"head -c {stderr_len} /dev/zero | tr '\\0' y >&2",
                ],
            )
            check(
                result.returncode == 0,
                "large streamed command exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            payload = json.loads(result.stdout)
            response = payload["response"]
            check(
                response["stdout"] == "x" * stdout_len,
                "large streamed stdout is byte-exact "
                f"({len(response['stdout'])} of {stdout_len} bytes)",
            )
            check(
                response["stderr"] == "y" * stderr_len,
                "large streamed stderr is byte-exact "
                f"({len(response['stderr'])} of {stderr_len} bytes)",
            )
            with open(audit_log) as handle:
                completions = [
                    json.loads(line) for line in handle
                    if line.strip()
                ]
            completion = [
                entry for entry in completions
                if entry.get("event") == "completion"
                and entry.get("purpose")
                == "E2E large streamed output check."
            ]
            check(
                len(completion) == 1,
                "executor audit log has one large-output "
                f"completion record ({len(completion)})",
            )
            completion = completion[0]
            check(
                completion["stdout_bytes"] == stdout_len
                and completion["stderr_bytes"] == stderr_len,
                "audit completion byte counts match streamed "
                f"output ({completion['stdout_bytes']}/"
                f"{completion['stderr_bytes']})",
            )
            check(
                completion["stdout_truncated"] is True
                and completion["stderr_truncated"] is False,
                "audit output cap truncates only the stream "
                "over the cap",
            )
            print("ok: large streamed output byte-exact")

            # --- file upload and download, byte-exact ---
            # 700,001 deterministic bytes span multiple
            # 18 KiB transfer chunks and multiple 32-chunk
            # upload batches (#58, #353).
            payload = bytes(
                (index * 31 + 7) % 256 for index in range(700_001)
            )
            payload_hash = hashlib.sha384(payload).hexdigest()
            upload_src = os.path.join(work, "upload-src.bin")
            upload_dst = os.path.join(work, "upload-dst.bin")
            download_dst = os.path.join(work, "download-dst.bin")
            with open(upload_src, "wb") as handle:
                handle.write(payload)
            result = run(client_bin, [
                "upload", session_file,
                "E2E file upload check.", "--",
                upload_src, upload_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(upload_dst, "rb") as handle:
                uploaded = handle.read()
            check(
                uploaded == payload
                and hashlib.sha384(uploaded).hexdigest()
                == payload_hash,
                "uploaded bytes are byte-exact "
                f"({len(uploaded)} of {len(payload)} bytes)",
            )
            result = run(client_bin, [
                "download", session_file,
                "E2E file download check.", "--",
                upload_dst, download_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "download exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(download_dst, "rb") as handle:
                downloaded = handle.read()
            check(
                downloaded == payload
                and hashlib.sha384(downloaded).hexdigest()
                == payload_hash,
                "downloaded bytes are byte-exact "
                f"({len(downloaded)} of {len(payload)} bytes)",
            )
            with open(audit_log) as handle:
                audit = handle.read()
            check(
                "E2E file upload check." in audit
                and "E2E file download check." in audit,
                "executor audit log records transfer purposes",
            )
            print("ok: file upload and download byte-exact")

            # --- interrupted download resumes by transfer ID ---
            # A retained temp holding the first 100,000 bytes
            # plus the printed transfer ID is the whole resume
            # state: a new client process re-prepares under
            # that ID, the start body carries offset 100000
            # under a fresh proof, and only the tail streams.
            resume_dst = os.path.join(work, "download-resume.bin")
            resume_id = "BwcHBwcHBwcHBwcHBwcHBw"
            resume_temp = os.path.join(
                work, f".musecutor-download-{resume_id}.part"
            )
            with open(resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "download", "--transfer-id", resume_id,
                session_file,
                "E2E resumed download check.", "--",
                upload_dst, resume_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "resumed download exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(resume_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(resume_temp),
                "resumed download byte-exact, temp landed "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: interrupted download resumed byte-exact")

            # --- interrupted upload resumes by transfer ID ---
            # A retained executor temp holding the first
            # 100,000 bytes plus the transfer ID is the whole
            # resume state (#550): re-presenting the identical
            # body under a fresh proof acks the retained
            # offset and only the tail streams. Same session
            # first, then a fresh approved session.
            upload_resume_id = "CAgICAgICAgICAgICAgICA"
            upload_resume_dst = os.path.join(work, "upload-resume.bin")
            upload_resume_temp = os.path.join(
                work, f".musecutor-upload-{upload_resume_id}.part"
            )
            with open(upload_resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "upload", "--transfer-id", upload_resume_id,
                session_file,
                "E2E resumed upload check.", "--",
                upload_src, upload_resume_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "resumed upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(upload_resume_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(upload_resume_temp),
                "resumed upload byte-exact, temp landed "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: interrupted upload resumed byte-exact")

            # Fresh session: a second approval re-authorizes
            # the same transfer ID and hash (#550).
            wait = create_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            fresh_file = os.path.join(work, "fresh-session.json")
            client = start_session(fresh_file, "E2E fresh session.")
            _, ping = stub.wait_message("E2E fresh session.")
            request_id = re.search(
                r"/ui/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, _, page = browser.request(
                "GET", f"{base}/ui/requests/{request_id}"
            )
            check(status == 200, "fresh approval page renders")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/requests/{request_id}/approve",
                form={"csrf": csrf_from(page), "ttl_secs": "1800"},
            )
            check(
                status == 200 and body.strip() == "approved",
                f"fresh approve succeeds ({status} {body.strip()})",
            )
            _, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"fresh start-session completes ({stderr.strip()})",
            )
            stub.wait_message("session minted")
            fresh_dst = os.path.join(work, "upload-fresh-resume.bin")
            with open(upload_resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "upload", "--transfer-id", upload_resume_id,
                fresh_file,
                "E2E fresh-session resumed upload check.", "--",
                upload_src, fresh_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "fresh-session resumed upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(fresh_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(upload_resume_temp),
                "fresh-session resumed upload byte-exact "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: upload resumed under fresh session byte-exact")

            # --- command timeout kills the process group ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            pid_file = os.path.join(work, "timeout-child.pid")
            started = time.time()
            result = run_command(
                "E2E command timeout check.",
                [
                    "sh", "-c",
                    f"sleep 30 & echo $! > {pid_file}; wait",
                ],
                timeout_secs=2,
            )
            elapsed = time.time() - started
            check(
                elapsed < 20,
                f"timeout returns promptly ({elapsed:.1f}s)",
            )
            payload = json.loads(result.stdout)
            check(
                payload["response"]["timed_out"] is True,
                "timed-out final reported "
                f"({result.stdout.strip()[:200]})",
            )
            with open(pid_file) as handle:
                child_pid = int(handle.read().strip())
            deadline = time.time() + 5
            while True:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                check(
                    time.time() < deadline,
                    "timeout kills the whole process group "
                    f"(child {child_pid} still alive)",
                )
                time.sleep(0.1)
            print("ok: command timeout kills process group")

            # --- executor death mid-command fails fast (#599) ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            child_pid_file = os.path.join(work, "orphan-child.pid")
            long_client = subprocess.Popen(
                [
                    client_bin, "run-command", session_file,
                    "E2E executor death check.", "--",
                    "sh", "-c",
                    f"echo $$ > {child_pid_file}; exec sleep 30",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=client_env,
            )
            deadline = time.time() + 30
            while not os.path.exists(child_pid_file):
                check(
                    time.time() < deadline,
                    "executor-death command child started",
                )
                time.sleep(0.1)
            with open(child_pid_file) as handle:
                orphan_pid = int(handle.read().strip())
            killed_at = time.time()
            executor_proc.kill()  # SIGKILL: no cleanup runs
            executor_proc.wait(timeout=10)
            stdout, stderr = long_client.communicate(timeout=60)
            check(
                time.time() - killed_at < 30,
                "executor death ends the long command promptly "
                f"({time.time() - killed_at:.1f}s, not the 130s "
                "relay deadline)",
            )
            check(
                long_client.returncode != 0
                and "executor_disconnected" in stdout,
                "executor death yields executor_disconnected "
                f"({stdout.strip()[:200]} {stderr.strip()[:200]})",
            )
            # The orphaned sleep is the documented residual
            # (#599): PDEATHSIG would need unsafe pre_exec in a
            # zero-unsafe workspace, so only the coordinator
            # fast-fail is asserted; clean the orphan up here.
            try:
                os.kill(orphan_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            print("ok: executor death fails fast")
            executor_proc = spawn_executor()
            time.sleep(2)  # channel reconnect + hello
            result = run_command(
                "E2E after executor restart.", ["echo", "back"]
            )
            check(
                result.returncode == 0 and "back" in result.stdout,
                "respawned executor serves commands",
            )

            # --- revoke mid-command cancels it ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            long_client = subprocess.Popen(
                [
                    client_bin, "run-command", session_file,
                    "E2E revoke mid-command check.", "--",
                    "sleep", "30",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=client_env,
            )
            deadline = time.time() + 30
            while True:
                with open(audit_log) as handle:
                    if "E2E revoke mid-command check." in handle.read():
                        break
                check(
                    time.time() < deadline,
                    "long command reached executor audit log",
                )
                time.sleep(0.1)

            # --- revoke, next command refused ---
            status, _, page = browser.request("GET", f"{base}/ui/sessions")
            check(status == 200 and "active" in page, "sessions page loads")
            match = re.search(
                r"name=csrf_token value='([^']+)'", page
            ) or re.search(r'name="csrf_token" value="([^"]+)"', page)
            check(match is not None, "revoke CSRF token present")
            status, _, _ = browser.request(
                "POST",
                f"{base}/ui/sessions/{jti}/revoke",
                form={"csrf_token": html.unescape(match.group(1))},
            )
            check(status in (200, 302, 303), f"revoke succeeds ({status})")
            started = time.time()
            stdout, stderr = long_client.communicate(timeout=60)
            check(
                time.time() - started < 20,
                "revoke ends the long command promptly",
            )
            check(
                long_client.returncode == 125
                and "session_revoked" in stdout,
                "revoke mid-command yields session_revoked "
                f"({stdout.strip()[:200]} {stderr.strip()[:200]})",
            )
            deadline = time.time() + 10
            while True:
                with open(audit_log) as handle:
                    completions = [
                        json.loads(line) for line in handle
                        if line.strip()
                    ]
                cancelled = [
                    entry for entry in completions
                    if entry.get("event") == "completion"
                    and entry.get("purpose")
                    == "E2E revoke mid-command check."
                    and entry.get("cancelled") is True
                ]
                if cancelled:
                    break
                check(
                    time.time() < deadline,
                    "executor audit records cancelled completion",
                )
                time.sleep(0.1)
            print("ok: revoke mid-command cancels")
            time.sleep(1.1)
            result = run_command("E2E after revoke.", ["echo", "nope"])
            check(
                result.returncode != 0 or "nope" not in result.stdout,
                "command after revoke refused",
            )

            # --- deny a second request (create rate limit 10s) ---
            wait = create_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            denied_file = os.path.join(work, "denied.json")
            denied_started = time.time()
            client = start_session(denied_file, "E2E denied session.")
            _, ping = stub.wait_message("E2E denied session.")
            request_id = re.search(
                r"/ui/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, _, page = browser.request(
                "GET", f"{base}/ui/requests/{request_id}"
            )
            check(status == 200, "second approval page renders")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/requests/{request_id}/deny",
                form={"csrf": csrf_from(page)},
            )
            check(
                status == 200 and body.strip() == "denied",
                "deny succeeds",
            )
            _, stderr = client.communicate(timeout=60)
            check(
                client.returncode != 0,
                f"denied start-session fails ({stderr.strip()})",
            )
            check(
                not os.path.exists(denied_file),
                "denied session file discarded",
            )

            # --- elevated command through the root helper ---
            wait = denied_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            sudo_file = os.path.join(work, "sudo-session.json")
            client = start_session(
                sudo_file, "E2E sudo session.", sudo=True
            )
            _, ping = stub.wait_message("E2E sudo session.")
            request_id = re.search(
                r"/ui/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, _, page = browser.request(
                "GET", f"{base}/ui/requests/{request_id}"
            )
            check(status == 200, "sudo approval page renders")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/requests/{request_id}/approve",
                form={
                    "csrf": csrf_from(page),
                    "ttl_secs": "1800",
                    "sudo": "on",
                },
            )
            check(
                status == 200 and body.strip() == "approved",
                f"sudo approve succeeds ({status} {body.strip()})",
            )
            stdout, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"sudo start-session completes ({stderr.strip()})",
            )
            stub.wait_message("session minted")
            result = run_command(
                "E2E elevated whoami check.",
                ["whoami"],
                session=sudo_file,
                elevate=True,
            )
            check(
                result.returncode == 0 and elevated_user in result.stdout,
                "elevated run-command executes through helper "
                f"({result.stdout.strip()[:200]} "
                f"{result.stderr.strip()[:200]})",
            )
            # The helper audit log is owner-only (0600) and
            # root-owned when the helper ran via sudo, so the
            # unprivileged harness reads it back through sudo.
            helper_audit_path = os.path.join(
                work, "helper-audit.jsonl"
            )
            if os.geteuid() == 0:
                with open(helper_audit_path) as handle:
                    helper_audit = handle.read()
            else:
                helper_audit = subprocess.run(
                    ["sudo", "-n", "cat", helper_audit_path],
                    capture_output=True, text=True, check=True,
                ).stdout
            check(
                "E2E elevated whoami check." in helper_audit,
                "helper audit log records elevated command purpose",
            )
            print("ok: elevated command through root helper")

            print("E2E PASSED")
    except BaseException:
        for name, proc, log in processes:
            log.flush()
            try:
                with open(log.name) as handle:
                    tail = handle.read()[-2000:]
            except OSError:
                tail = ""
            print(f"--- {name} log tail ---\n{tail}", file=sys.stderr)
        raise
    finally:
        for _, proc, log in processes:
            if proc.poll() is None:
                proc.terminate()
        for _, proc, log in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()
        for proxy in proxies:
            proxy.shutdown()
        stub.server.shutdown()
        if log_dir:
            # Whitelist only: audit logs may leave the temp
            # directory, key material and session files may not.
            # The helper audit log is root-owned and owner-only
            # when the helper ran via sudo, so its copy is
            # best-effort and skipped when unreadable.
            for name in ("executor-audit.jsonl", "helper-audit.jsonl"):
                try:
                    shutil.copyfile(
                        os.path.join(work, name),
                        os.path.join(log_dir, name),
                    )
                except OSError:
                    pass
        if os.geteuid() != 0:
            # The helper socket directory is root-owned 0750;
            # the harness cannot unlink the socket inside it.
            subprocess.run(
                ["sudo", "-n", "rm", "-rf",
                 os.path.join(work, "helper")],
                capture_output=True,
            )
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
