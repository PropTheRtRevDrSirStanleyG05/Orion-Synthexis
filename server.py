#!/usr/bin/env python3
"""LinuxOne API gateway preview for Orion-Synthexis.

The gateway defaults to loopback and can be configured for one exact local
IPv4/IPv6 address. Wildcard addresses and DNS names are rejected. Binding
alone does not configure DNS, TLS, firewall rules, or public ingress.
"""
from __future__ import annotations

import base64
from collections import deque
from contextlib import contextmanager
import hashlib
import hmac
import http.cookies
import http.client
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import account_memory
import community_packs

ROOT = Path(__file__).resolve().parent
PROCESS_START_MONOTONIC = time.monotonic()
DB_PATH = Path(os.environ.get("ORION_DB_PATH", "/var/lib/orion-linuxone/gateway.sqlite3"))
HOST = os.environ.get("ORION_GATEWAY_HOST", "127.0.0.1")
PORT = int(os.environ.get("ORION_GATEWAY_PORT", "8780"))
COOKIE_SECURE = os.environ.get("ORION_COOKIE_SECURE", "1") != "0"
SESSION_SECONDS = 12 * 60 * 60
GATEWAY_STATUS_PANEL_HTML = """<section><h2>Gateway status</h2><p id="gatewayProcessStatus" class="muted" role="status">Checking process status…</p><ul><li id="gatewayPseudoStatus" class="muted">Checking local Pseudo-AI endpoint configuration…</li><li id="gatewayGgufStatus" class="muted">Checking local GGUF endpoint configuration…</li><li id="gatewayRoutesStatus" class="muted">Checking route registry configuration…</li></ul><p id="gatewayUpstreamStatus" class="muted">External upstream availability is not checked.</p><p class="muted">Endpoint configuration is not a connectivity check. The dashboard does not probe local cores or external services; no provider availability or uptime is implied.</p></section>"""
GATEWAY_STATUS_SCRIPT = r"""
const formatGatewayUptime=seconds=>{let n=Math.max(0,Number(seconds)||0);const d=Math.floor(n/86400);n%=86400;const h=Math.floor(n/3600);n%=3600;const m=Math.floor(n/60);const s=n%60;return[d?`${d}d`:null,h?`${h}h`:null,m?`${m}m`:null,`${s}s`].filter(Boolean).join(' ')};
async function loadGatewayStatus(){try{const s=await api('/dashboard/api/status');const g=s.gateway||{};const deps=s.dependencies||{};const routes=s.route_registry||{};document.getElementById('gatewayProcessStatus').textContent=`Gateway process: ${g.state||'unknown'} — uptime ${formatGatewayUptime(g.uptime_seconds)}.`;document.getElementById('gatewayPseudoStatus').textContent=`Local Pseudo-AI endpoint: ${deps.pseudo_core?.configured?'configured':'not configured'}; reachability not checked.`;document.getElementById('gatewayGgufStatus').textContent=`Local GGUF endpoint: ${deps.local_gguf?.configured?'configured':'not configured'}; reachability not checked.`;document.getElementById('gatewayRoutesStatus').textContent=routes.state==='valid'?`External route registry: valid; ${routes.configured_routes} route(s) configured.`:'External route registry: invalid or unavailable.';document.getElementById('gatewayUpstreamStatus').textContent='External upstream availability: not checked.'}catch(e){document.getElementById('gatewayProcessStatus').textContent='Gateway status is temporarily unavailable.'}}
loadGatewayStatus();setInterval(loadGatewayStatus,30000);
"""


def configured_nonnegative_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a non-negative integer") from exc
    if value < 0:
        raise RuntimeError(f"{name} must be a non-negative integer")
    return value


def gateway_bind_target(host: str | None = None) -> tuple[str, int]:
    """Return a specific IP literal and socket family; never bind a wildcard."""
    configured = os.environ.get("ORION_GATEWAY_HOST", "127.0.0.1") if host is None else host
    if not isinstance(configured, str) or not configured.strip() or "%" in configured:
        raise RuntimeError("ORION_GATEWAY_HOST must be a specific IPv4 or IPv6 address literal")
    try:
        address = ipaddress.ip_address(configured.strip())
    except ValueError as exc:
        raise RuntimeError("ORION_GATEWAY_HOST must be a specific IPv4 or IPv6 address literal") from exc
    if address.is_unspecified or address.is_multicast:
        raise RuntimeError("ORION_GATEWAY_HOST must be a specific unicast address; wildcards are not allowed")
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    return str(address), family


BODY_LIMIT = min(max(configured_nonnegative_int("ORION_BODY_LIMIT", 1024 * 1024), 64 * 1024), 16 * 1024 * 1024)
COMMUNITY_IMPORT_BODY_LIMIT = community_packs.MAX_PACK_BYTES + 64 * 1024
RPM_LIMIT = configured_nonnegative_int("ORION_RPM_LIMIT", 60_000)
DAILY_LIMIT = configured_nonnegative_int("ORION_DAILY_LIMIT", 0)
INPUT_TPM_LIMIT = configured_nonnegative_int("ORION_INPUT_TPM_LIMIT", 360_000_000)
OUTPUT_TPM_LIMIT = configured_nonnegative_int("ORION_OUTPUT_TPM_LIMIT", 4_000_000)
MAX_OUTPUT_TOKENS = min(max(configured_nonnegative_int("ORION_MAX_OUTPUT_TOKENS", 128_000), 1), 1_000_000)
MAX_CONTEXT_TOKENS = min(max(configured_nonnegative_int("ORION_MAX_CONTEXT_TOKENS", 128_000), 256), 1_000_000)
MAX_PSEUDO_CONTEXT_BYTES = min(max(configured_nonnegative_int("ORION_MAX_PSEUDO_CONTEXT_BYTES", 256 * 1024), 4_096), 4 * 1024 * 1024)
MAX_PROVIDER_KEY_CHARS = 4096
CORE_TOKEN = os.environ.get("ORION_CORE_TOKEN", "")
PSEUDO_URL = os.environ.get("ORION_PSEUDO_URL", "http://127.0.0.1:8766")
GGUF_URL = os.environ.get("ORION_GGUF_URL", "http://127.0.0.1:8767")
# External contribution submission remains disabled; review and pack export are local-only.
COMMUNITY_CONTRIBUTIONS_ACTIVE = False
COMMUNITY_PACK_REVIEW_ACTIVE = True
DB_LOCK = threading.RLock()
LOGIN_COUNTS: dict[str, tuple[int, int]] = {}
LOGIN_LOCK = threading.Lock()
REGISTER_COUNTS: dict[str, tuple[int, int]] = {}
REGISTER_LOCK = threading.Lock()

# Only candidates cleared for ordinary routing by the current public-source
# review are accepted. Limits aggregate across this gateway process. Unknown
# upstream concurrency is conservatively capped at one local in-flight call.
PROVIDER_POLICIES = {
    "wikimedia-liftwing": {"name": "Wikimedia Foundation", "hosts": {"api.wikimedia.org"}, "windows": ((3600, 100),), "max_concurrency": 1, "required_contact": True, "attribution": "Wikimedia Foundation", "model_path": True},
    "ovhcloud-ai-endpoints": {"name": "OVHcloud AI Endpoints", "hosts_suffix": ".endpoints.kepler.ai.cloud.ovh.net", "windows": ((60, 400),), "scope_model": True, "max_concurrency": 1, "key_env": "ORION_OVHCLOUD_API_KEY", "terms_required": True},
    "ai-horde": {"name": "AI Horde", "hosts": {"oai.aihorde.net"}, "windows": ((60, 90), (1, 2)), "max_concurrency": 1, "anonymous_key": "0000000000", "horde_attribution": True},
    "pollinations": {"name": "Pollinations", "hosts": {"gen.pollinations.ai"}, "windows": ((60, 20), (86400, 2000)), "max_concurrency": 20, "key_env": "ORION_POLLINATIONS_API_KEY"},
}

# The public no-key routes are configured out of the box, but remain unavailable
# to each account until that account opts into third-party AI processing. The
# Horde model ID is a current public model with multiple workers; the service's
# model/worker inventory can change at any time, so the route must fail over.
DEFAULT_NOAUTH_PROVIDERS = [
    {"id": "ai-horde", "base_url": "https://oai.aihorde.net/v1", "model": "koboldcpp/Llama-3.2-3B-Instruct"},
    {"id": "wikimedia-liftwing", "base_url": "https://api.wikimedia.org/service/lw/inference/v1", "model": "llm-qwen3-14b"},
]


class ProviderLimiter:
    """Shared rolling-window and in-flight controls for upstream requests."""

    def __init__(self):
        self.lock = threading.Lock()
        self.events: dict[str, deque[float]] = {}
        self.semaphores: dict[str, threading.BoundedSemaphore] = {}

    def acquire(self, provider_id: str, model: str = "", credential_scope: str = ""):
        policy = PROVIDER_POLICIES[provider_id]
        scope = provider_id + (":" + model if policy.get("scope_model") else "")
        if credential_scope:
            scope += ":" + credential_scope
        now = time.monotonic()
        max_window = max(window for window, _ in policy["windows"])
        with self.lock:
            events = self.events.setdefault(scope, deque())
            while events and now - events[0] >= max_window:
                events.popleft()
            if any(sum(now - stamp < window for stamp in events) >= limit for window, limit in policy["windows"]):
                return None
            semaphore = self.semaphores.setdefault(scope, threading.BoundedSemaphore(policy["max_concurrency"]))
            if not semaphore.acquire(blocking=False):
                return None
            events.append(now)
            return semaphore


UPSTREAM_LIMITER = ProviderLimiter()


def key_pepper() -> bytes:
    value = os.environ.get("ORION_KEY_PEPPER", "")
    if len(value) < 32:
        raise RuntimeError("ORION_KEY_PEPPER must be at least 32 characters")
    return value.encode("utf-8")


@contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    with DB_LOCK, connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
            community_contributions_opt_in INTEGER NOT NULL DEFAULT 1,
            on_host_learning_enabled INTEGER NOT NULL DEFAULT 1,
            chimera_memory_enabled INTEGER NOT NULL DEFAULT 1,
            allow_noauth_providers INTEGER NOT NULL DEFAULT 0,
            account_memory_enabled INTEGER NOT NULL DEFAULT 1,
            external_memory_processing_enabled INTEGER NOT NULL DEFAULT 0,
            account_context_shared_learning_enabled INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            prefix TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            revoked_at INTEGER,
            requests_total INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS quota_buckets (
            key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
            minute_bucket INTEGER NOT NULL,
            day_bucket TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            input_tokens INTEGER NOT NULL DEFAULT 0,
            output_tokens INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(key_id, minute_bucket, day_bucket)
        );
        CREATE TABLE IF NOT EXISTS provider_terms_acceptances (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            provider_id TEXT NOT NULL,
            terms_version TEXT NOT NULL,
            accepted_at INTEGER NOT NULL,
            PRIMARY KEY(user_id, provider_id)
        );
        """)
        community_packs.init_schema(db)
        account_memory.init_schema(db)
        quota_columns = {row[1] for row in db.execute("PRAGMA table_info(quota_buckets)").fetchall()}
        if "input_tokens" not in quota_columns:
            db.execute("ALTER TABLE quota_buckets ADD COLUMN input_tokens INTEGER NOT NULL DEFAULT 0")
        if "output_tokens" not in quota_columns:
            db.execute("ALTER TABLE quota_buckets ADD COLUMN output_tokens INTEGER NOT NULL DEFAULT 0")
        columns = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        if "allow_noauth_providers" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN allow_noauth_providers INTEGER NOT NULL DEFAULT 0")
        if "community_contributions_opt_in" not in columns:
            # Accounts with no saved contribution preference receive the current
            # default. Existing explicit values are never rewritten.
            db.execute("ALTER TABLE users ADD COLUMN community_contributions_opt_in INTEGER NOT NULL DEFAULT 1")
        if "on_host_learning_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN on_host_learning_enabled INTEGER NOT NULL DEFAULT 1")
        if "chimera_memory_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN chimera_memory_enabled INTEGER NOT NULL DEFAULT 1")
        if "account_memory_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN account_memory_enabled INTEGER NOT NULL DEFAULT 1")
        if "external_memory_processing_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN external_memory_processing_enabled INTEGER NOT NULL DEFAULT 0")
        if "account_context_shared_learning_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN account_context_shared_learning_enabled INTEGER NOT NULL DEFAULT 0")
        count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            username = os.environ.get("ORION_ADMIN_USER", "").strip()
            password = os.environ.get("ORION_ADMIN_PASSWORD", "")
            if not username or len(password) < 16:
                raise RuntimeError(
                    "First run requires ORION_ADMIN_USER and ORION_ADMIN_PASSWORD "
                    "(at least 16 characters) to create the site administrator; "
                    "users can then create free accounts through /register"
                )
            db.execute(
                "INSERT INTO users(username,password_hash,role,community_contributions_opt_in,on_host_learning_enabled,chimera_memory_enabled,created_at) VALUES(?,?,?,?,?,?,?)",
                (username, password_hash(password), "admin", 1, 1, 1, int(time.time())),
            )


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    iterations = 310_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, dklen=32)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.urlsafe_b64encode(salt).decode().rstrip("="),
        base64.urlsafe_b64encode(digest).decode().rstrip("="),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_text, digest_text = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text + "=" * (-len(salt_text) % 4))
        expected = base64.urlsafe_b64decode(digest_text + "=" * (-len(digest_text) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iterations), dklen=32)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def token_digest(token: str) -> str:
    return hmac.new(key_pepper(), token.encode("utf-8"), hashlib.sha256).hexdigest()


def namespaced_session(user_id: int, session_id: str) -> str:
    normalized = session_id.strip()[:512]
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]
    return f"tenant-{user_id}-{digest}"


def parse_registry(variable: str, *, require_key: bool) -> list[dict]:
    if variable in os.environ:
        raw = os.environ[variable]
    elif variable == "ORION_NOAUTH_PROVIDERS":
        raw = json.dumps(DEFAULT_NOAUTH_PROVIDERS)
    else:
        raw = "[]"
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{variable} must be a JSON list: {exc}") from exc
    if not isinstance(entries, list):
        raise RuntimeError(f"{variable} must be a JSON list")
    result = []
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            raise RuntimeError(f"{variable} entries must be objects")
        provider_id = str(item.get("id", "")).strip()
        policy = PROVIDER_POLICIES.get(provider_id)
        base_url = str(item.get("base_url", "")).strip().rstrip("/")
        model = str(item.get("model", "")).strip()
        parsed = urllib.parse.urlsplit(base_url)
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", provider_id)
            or provider_id in seen
            or policy is None
            or not model
            or len(model) > 256
            or any(ord(char) < 32 for char in model)
            or len(base_url) > 2048
        ):
            raise RuntimeError(f"{variable} contains an unsupported or malformed provider entry")
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(f"{variable} entries must use credential-free HTTPS base URLs")
        try:
            port = parsed.port
        except ValueError as exc:
            raise RuntimeError(f"{variable} entry has an invalid HTTPS port") from exc
        if port not in (None, 443):
            raise RuntimeError(f"{variable} entries must use standard HTTPS port 443")
        try:
            literal = ipaddress.ip_address(parsed.hostname)
            if not literal.is_global:
                raise RuntimeError(f"{variable} entries cannot use private or reserved addresses")
        except ValueError:
            pass
        host = parsed.hostname.lower()
        if policy.get("hosts") and host not in policy["hosts"]:
            raise RuntimeError(f"{variable} entry uses a host not allowed for its reviewed route")
        if policy.get("hosts_suffix") and not host.endswith(policy["hosts_suffix"]):
            raise RuntimeError(f"{variable} entry uses a host not allowed for its reviewed route")
        path = parsed.path.rstrip("/")
        if provider_id == "wikimedia-liftwing" and (
            path != "/service/lw/inference/v1" or not re.fullmatch(r"llm-[a-zA-Z0-9._-]+", model)
        ):
            raise RuntimeError(f"{variable} Wikimedia route must use the public LLM API path and an llm-* model")
        if provider_id == "ai-horde" and path != "/v1":
            raise RuntimeError(f"{variable} entry must use the OpenAI-compatible /v1 endpoint")
        if provider_id == "pollinations" and path not in ("", "/v1"):
            raise RuntimeError(f"{variable} entry must use the /v1 endpoint")
        if require_key and item.get("no_auth") is True:
            raise RuntimeError(f"{variable} cannot mark a caller-key route as no-auth")
        if require_key and policy.get("required_contact"):
            raise RuntimeError(f"{variable} does not accept caller-supplied provider keys for this route")
        entry = {"id": provider_id, "base_url": base_url, "model": model}
        if policy.get("terms_required"):
            terms_url = str(item.get("terms_url", "")).strip()
            terms_version = str(item.get("terms_version", "")).strip()
            terms_parsed = urllib.parse.urlsplit(terms_url)
            if (
                terms_parsed.scheme != "https" or not terms_parsed.hostname
                or terms_parsed.username or terms_parsed.password or terms_parsed.fragment
                or not terms_version or len(terms_version) > 100
            ):
                raise RuntimeError(f"{variable} requires a current HTTPS service/model terms URL and version")
            entry.update({"terms_url": terms_url, "terms_version": terms_version})
        seen.add(provider_id)
        result.append(entry)
    return result


def gateway_status_snapshot() -> dict:
    """Report process/configuration facts only; never contact a dependency."""
    try:
        byok_count = len(parse_registry("ORION_BYOK_PROVIDERS", require_key=True))
        noauth_count = len(parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False))
        registry_state = "valid"
        route_count = byok_count + noauth_count
    except (RuntimeError, ValueError):
        registry_state = "invalid"
        route_count = None
    return {
        "gateway": {
            "state": "running",
            "uptime_seconds": max(0, int(time.monotonic() - PROCESS_START_MONOTONIC)),
        },
        "dependencies": {
            "pseudo_core": {"configured": bool(PSEUDO_URL), "availability": "not_probed"},
            "local_gguf": {"configured": bool(GGUF_URL), "availability": "not_probed"},
        },
        "route_registry": {"state": registry_state, "configured_routes": route_count},
        "external_upstream_availability": "not_probed",
    }


def resolve_public_addresses(host: str, port: int = 443) -> list[str]:
    """Resolve once and reject a host if any returned address is non-public."""
    try:
        literal = ipaddress.ip_address(host)
        return [str(literal)] if literal.is_global else []
    except ValueError:
        pass
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return []
    addresses: list[str] = []
    for answer in answers:
        try:
            address = str(ipaddress.ip_address(answer[4][0]))
        except (IndexError, TypeError, ValueError):
            return []
        if not ipaddress.ip_address(address).is_global:
            return []
        if address not in addresses:
            addresses.append(address)
    return addresses


def external_url_is_public(base_url: str) -> bool:
    """Check public DNS answers. HTTPS requests also pin these answers at connect time."""
    try:
        parsed = urllib.parse.urlsplit(base_url)
        return parsed.scheme == "https" and parsed.port in (None, 443) and bool(
            parsed.hostname and resolve_public_addresses(parsed.hostname, 443)
        )
    except ValueError:
        return False


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a vetted IP while retaining TLS hostname/SNI verification."""

    def __init__(self, host: str, pinned_ip: str, *, port: int = 443, timeout: int = 35):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self.pinned_ip = pinned_ip

    def connect(self):
        if self._tunnel_host:
            raise OSError("HTTPS proxy tunneling is not supported for provider requests")
        raw = socket.create_connection(
            (self.pinned_ip, self.port), timeout=self.timeout, source_address=self.source_address
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _post_pinned_https(url: str, body: bytes, headers: dict, timeout: int = 35):
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port or 443
        if parsed.scheme != "https" or not parsed.hostname or port != 443:
            return None, "provider must use standard HTTPS port 443"
    except ValueError:
        return None, "provider URL is invalid"
    addresses = resolve_public_addresses(parsed.hostname, port)
    if not addresses:
        return None, "provider hostname did not resolve exclusively to public addresses"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    last_error = "upstream unavailable (ConnectionError)"
    for address in addresses:
        connection = PinnedHTTPSConnection(parsed.hostname, address, port=port, timeout=timeout)
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            if response.status >= 300:
                # Do not follow redirects or expose upstream error bodies.
                return None, f"upstream returned HTTP {response.status}"
            raw = response.read(BODY_LIMIT + 1)
            if len(raw) > BODY_LIMIT:
                return None, "upstream response exceeds the 64 KiB gateway limit"
            try:
                value = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeError):
                return None, "upstream response is not valid JSON"
            if not isinstance(value, dict):
                return None, "upstream response is not a JSON object"
            return value, None
        except (http.client.HTTPException, OSError, TimeoutError, ValueError, UnicodeError) as exc:
            last_error = f"upstream unavailable ({type(exc).__name__})"
        finally:
            connection.close()
    return None, last_error


def open_no_redirect(request: urllib.request.Request, timeout: int | None = None):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    if timeout is None:
        return opener.open(request)
    return opener.open(request, timeout=timeout)


def post_json(url: str, payload: dict, *, bearer: str = "", extra_headers: dict | None = None):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if extra_headers:
        headers.update(extra_headers)
    parsed_url = urllib.parse.urlsplit(url)
    if parsed_url.scheme == "https":
        return _post_pinned_https(url, body, headers)
    # Provider routes require HTTPS; plain HTTP is reserved for private local
    # cores and has no gateway deadline for cold loads or CPU inference.
    timeout = None if parsed_url.scheme == "http" else 35
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with open_no_redirect(request, timeout=timeout) as response:
            raw = response.read(BODY_LIMIT + 1)
            if len(raw) > BODY_LIMIT:
                return None, "upstream response exceeds the 64 KiB gateway limit"
            value = json.loads(raw.decode("utf-8"))
            if not isinstance(value, dict):
                return None, "upstream response is not a JSON object"
            return value, None
    except urllib.error.HTTPError as exc:
        # Deliberately discard provider error bodies; they can contain reflected credentials.
        return None, f"upstream returned HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, UnicodeError) as exc:
        return None, f"upstream unavailable ({type(exc).__name__})"


def _core_session_action(user_id: int, client_session: str, action: str) -> tuple[bool, str]:
    """Apply a lifecycle action to one tenant-scoped private-core session."""
    if action not in ("reset", "delete"):
        return False, "private GGUF core session action is invalid"
    if not GGUF_URL:
        return False, "private GGUF core is not configured"
    try:
        parsed = urllib.parse.urlsplit(GGUF_URL)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            return False, "private GGUF core URL is invalid"
        parsed.port
    except ValueError:
        return False, "private GGUF core URL is invalid"
    endpoint = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, f"/v1/orion-synthexis/session/{action}", "", "")
    )
    response, error = post_json(
        endpoint,
        {
            "model_id": "orion-synthexis",
            "session_id": namespaced_session(user_id, client_session),
        },
        bearer=CORE_TOKEN,
    )
    if error:
        return False, f"private GGUF core did not confirm the session {action}"
    result_field = "reset" if action == "reset" else "deleted"
    if (
        not isinstance(response, dict)
        or response.get("tool") != f"session_{action}"
        or not isinstance(response.get("result"), dict)
        or response["result"].get(result_field) is not True
    ):
        return False, f"private GGUF core returned an invalid session {action} response"
    return True, ""


def reset_core_session(user_id: int, client_session: str) -> tuple[bool, str]:
    """Replace one tenant-scoped GGUF session with empty state."""
    return _core_session_action(user_id, client_session, "reset")


def delete_core_session(user_id: int, client_session: str) -> tuple[bool, str]:
    """Delete one tenant-scoped GGUF session from live and persisted core state."""
    return _core_session_action(user_id, client_session, "delete")


def provider_url(provider: dict) -> str:
    base = provider["base_url"].rstrip("/")
    if provider["id"] == "wikimedia-liftwing":
        return f"{base}/models/{provider['model']}/openai/v1/chat/completions"
    return base + "/chat/completions" if base.endswith("/v1") else base + "/v1/chat/completions"


def provider_request_details(provider: dict, supplied_key: str = "") -> tuple[str, dict, bool]:
    """Return upstream auth, truthful client headers, and whether config is ready."""
    policy = PROVIDER_POLICIES[provider["id"]]
    headers = {"User-Agent": "Orion-Synthexis-LinuxONE-API/0.1"}
    if policy.get("required_contact"):
        contact = os.environ.get("ORION_WIKIMEDIA_CONTACT", "").strip()
        if not contact or any(ord(char) < 32 for char in contact):
            return "", headers, False
        agent = f"Orion-Synthexis-LinuxONE-API/0.1 (contact: {contact})"
        headers["User-Agent"] = agent
        headers["Api-User-Agent"] = agent
    if policy.get("horde_attribution"):
        headers["X-Title"] = "Orion-Synthexis"
    if supplied_key:
        return supplied_key, headers, True
    if policy.get("key_env"):
        key = os.environ.get(policy["key_env"], "").strip()
        return key, headers, bool(key)
    return policy.get("anonymous_key", ""), headers, True


def provider_terms_accepted(provider: dict, user: sqlite3.Row | dict) -> bool:
    if not PROVIDER_POLICIES[provider["id"]].get("terms_required"):
        return True
    user_id = dict(user).get("id")
    if user_id is None:
        return False
    with DB_LOCK, connect() as db:
        row = db.execute(
            "SELECT terms_version FROM provider_terms_acceptances WHERE user_id=? AND provider_id=?",
            (user_id, provider["id"]),
        ).fetchone()
    return bool(row and row["terms_version"] == provider.get("terms_version"))


def provider_terms_for_user(user_id: int) -> list[dict]:
    configured = parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
    configured += parse_registry("ORION_BYOK_PROVIDERS", require_key=True)
    required_by_id = {
        item["id"]: item for item in configured
        if PROVIDER_POLICIES[item["id"]].get("terms_required")
    }
    required = list(required_by_id.values())
    if not required:
        return []
    with DB_LOCK, connect() as db:
        accepted_rows = db.execute(
            "SELECT provider_id,terms_version FROM provider_terms_acceptances WHERE user_id=?",
            (user_id,),
        ).fetchall()
    accepted = {row["provider_id"]: row["terms_version"] for row in accepted_rows}
    return [
        {
            "id": item["id"],
            "name": PROVIDER_POLICIES[item["id"]]["name"],
            "model": item["model"],
            "terms_url": item["terms_url"],
            "terms_version": item["terms_version"],
            "accepted": accepted.get(item["id"]) == item["terms_version"],
        }
        for item in required
    ]


def provider_attribution(provider: dict) -> str:
    return PROVIDER_POLICIES[provider["id"]].get("attribution", "")


def external_payload(body: dict, model: str) -> dict:
    allowed = {
        "messages", "temperature", "top_p", "max_tokens", "stop", "presence_penalty",
        "frequency_penalty", "n", "response_format", "seed", "tools", "tool_choice",
        "parallel_tool_calls", "reasoning_effort",
    }
    payload = {key: value for key, value in body.items() if key in allowed}
    payload["model"] = model
    return payload


def provider_payload(
    provider: dict, body: dict, *, anonymous: bool = False
) -> tuple[dict | None, str | None]:
    """Adapt the OpenAI-compatible request to a route's documented contract.

    AI Horde rejects unsupported top-level fields, requires 16–16,384 output
    tokens, and its default model is text-only with n=1. For anonymous access,
    cap requests at the documented 512-token minimum free-output allowance;
    skip this route rather than silently changing a caller's requested limit.
    """
    payload = external_payload(body, provider["model"])
    if provider["id"] != "ai-horde":
        return payload, None

    if payload.get("max_tokens", 512) < 16:
        return None, "unsupported_request"
    if "n" in payload and payload["n"] != 1:
        return None, "unsupported_request"
    if "frequency_penalty" in payload or "tool_choice" in payload:
        return None, "unsupported_request"
    if anonymous and payload.get("max_tokens", 512) > 512:
        return None, "anonymous_free_output_limit"
    return payload, None


def last_user_text(messages: list) -> str:
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            content = message.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return ""


def pseudo_query(messages: list) -> str:
    selected = messages[-8:]
    chunks = []
    for item in selected:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "user"))[:20]
        content = item.get("content", "")
        if isinstance(content, str):
            chunks.append(f"{role.title()}: {content}")
    text = "\n".join(chunks)
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_PSEUDO_CONTEXT_BYTES:
        text = encoded[-MAX_PSEUDO_CONTEXT_BYTES:].decode("utf-8", "ignore")
    return text


def approximate_tokens(value) -> int:
    """Conservatively estimate tokens at approximately four UTF-8 bytes each."""
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return (len(encoded) + 3) // 4


def consume_token_quota(api_user: sqlite3.Row, body: dict) -> dict | None:
    messages = body.get("messages")
    raw_output = body.get("max_completion_tokens", body.get("max_tokens", 512))
    if not isinstance(messages, list) or isinstance(raw_output, bool) or not isinstance(raw_output, int) or raw_output < 1:
        return None
    input_tokens = approximate_tokens(messages)
    output_tokens = min(raw_output, MAX_OUTPUT_TOKENS)
    now = int(time.time())
    minute = now // 60
    day = datetime.now(timezone.utc).date().isoformat()
    with DB_LOCK, connect() as db:
        db.execute("BEGIN IMMEDIATE")
        current = db.execute(
            "SELECT COALESCE(SUM(b.input_tokens),0),COALESCE(SUM(b.output_tokens),0) "
            "FROM quota_buckets b JOIN api_keys k ON k.id=b.key_id "
            "WHERE k.user_id=? AND b.minute_bucket=?",
            (api_user["user_id"], minute),
        ).fetchone()
        input_total, output_total = current[0], current[1]
        if input_total + input_tokens > INPUT_TPM_LIMIT or output_total + output_tokens > OUTPUT_TPM_LIMIT:
            db.execute("ROLLBACK")
            return {
                "error": "per-account estimated token quota exceeded across all API keys",
                "input_tpm_limit": INPUT_TPM_LIMIT,
                "output_tpm_limit": OUTPUT_TPM_LIMIT,
                "token_estimate": "UTF-8 JSON bytes divided by four, rounded up; approximate only",
            }
        db.execute(
            "INSERT INTO quota_buckets(key_id,minute_bucket,day_bucket,requests,input_tokens,output_tokens) "
            "VALUES(?,?,?,0,?,?) ON CONFLICT(key_id,minute_bucket,day_bucket) DO UPDATE SET "
            "input_tokens=input_tokens+excluded.input_tokens,output_tokens=output_tokens+excluded.output_tokens",
            (api_user["id"], minute, day, input_tokens, output_tokens),
        )
        db.execute("COMMIT")
    return None


def response_text(value: dict | None) -> str:
    try:
        content = value["choices"][0]["message"]["content"]
        return content.strip() if isinstance(content, str) else ""
    except (TypeError, KeyError, IndexError):
        return ""


def route_outcome(value: dict | None, error: str | None) -> str:
    if error:
        match = re.search(r"upstream returned HTTP (\d{3})", error)
        if match:
            status = int(match.group(1))
            if status == 429:
                return "rate_limited"
            if status == 401:
                return "authentication_failed"
            if status in (400, 403, 422):
                return "policy_rejected"
            return "upstream_rejected" if 400 <= status < 500 else "upstream_error"
        if "did not resolve exclusively" in error:
            return "destination_blocked"
        if "response exceeds" in error:
            return "response_too_large"
        if "valid JSON" in error or "JSON object" in error:
            return "invalid_response"
        if "unavailable" in error:
            return "unavailable"
        return "request_failed"
    if not isinstance(value, dict):
        return "invalid_response"
    return "answered" if response_text(value) else "empty_response"


def pseudo_outcome(value: dict | None, error: str | None) -> tuple[str, str]:
    if error or not isinstance(value, dict):
        return route_outcome(value, error), ""
    if not response_text(value):
        return "empty_response", ""
    meta = value.get("orion_synthexis")
    if not isinstance(meta, dict):
        return "invalid_metadata", ""
    tier = meta.get("tier")
    if not isinstance(tier, str) or not tier.strip():
        return "invalid_metadata", ""
    tier = tier.strip()
    if tier.lower() in {"no-match", "none", "decline", "declined"}:
        return "declined", tier
    return "answered", tier


def routing_explanation(tier: str) -> str:
    if tier == "pseudo-ai":
        return "Pseudo-AI returned an answer."
    if tier == "byok":
        return "The caller-selected external AI service answered after Pseudo-AI did not."
    if tier == "no-auth-provider":
        return "An opted-in, operator-configured external AI service answered after earlier routes did not."
    if tier == "gguf":
        return "The fixed GGUF fallback answered after earlier routes did not."
    return "No configured backend returned an answer."


def set_attribution(
    value: dict,
    tier: str,
    *,
    required_attribution: str = "",
    reason: str = "",
    routing_trace: list[dict] | None = None,
) -> dict:
    value = dict(value)
    value["model"] = "orion-synthexis"
    existing = value.get("orion_synthexis")
    info = dict(existing) if isinstance(existing, dict) else {}
    for private_key in ("provider", "provider_id", "provider_name", "upstream_attribution", "routing_trace"):
        info.pop(private_key, None)
    info.update({"service": "orion-synthexis", "tier": tier, "expert_wakes": 0})
    if tier == "gguf":
        info["expert_wakes"] = 1
    elif tier != "pseudo-ai":
        info["provider_wakes"] = 1
    if tier in {"byok", "no-auth-provider"}:
        info["external_processing"] = "third-party-ai-service"
    if required_attribution:
        info["upstream_attribution"] = required_attribution
    if reason:
        info["fallback_reason"] = reason
    if routing_trace is not None:
        info["routing_trace"] = routing_trace
        info["routing_explanation"] = routing_explanation(tier)
    value["orion_synthexis"] = info
    return value


def account_memory_attribution(
    value: dict,
    *,
    local_context_supplied: bool,
    external_context_sent: bool,
    shared_learning_enabled: bool,
) -> dict:
    value = dict(value)
    existing = value.get("orion_synthexis")
    info = dict(existing) if isinstance(existing, dict) else {}
    info["account_memory"] = {
        "type": "retrieved_user_managed_notes" if local_context_supplied else "not_used",
        "supplied_to_local_ai": local_context_supplied,
        "sent_to_third_party": external_context_sent,
        "notes_saved_as_training_data": False,
        "shared_on_host_learning_enabled": shared_learning_enabled,
    }
    if external_context_sent:
        info["external_processing_notice"] = "Saved notes were included in a third-party AI request under this account's opt-in; third-party handling and retention vary."
    if shared_learning_enabled:
        info["shared_learning_notice"] = "This note-conditioned answer may update the host-shared learner and affect other accounts."
    value["orion_synthexis"] = info
    return value


def response_from_error(
    message: str,
    status: int = 503,
    *,
    routing_trace: list[dict] | None = None,
) -> tuple[int, dict]:
    value = {"error": {"message": message, "type": "service_unavailable", "code": "orion_backend_unavailable"}}
    if routing_trace is not None:
        value["orion_synthexis"] = {
            "service": "orion-synthexis",
            "tier": "unavailable",
            "routing_trace": routing_trace,
            "routing_explanation": routing_explanation("unavailable"),
        }
    return status, value


def choose_backend(
    body: dict,
    user: sqlite3.Row,
    byok_id: str,
    byok_key: str,
    *,
    account_memory_notes: list[dict] | None = None,
) -> tuple[int, dict]:
    if "account_memory_context" in body:
        return 400, {"error": {"message": "account_memory_context is managed by the gateway", "type": "invalid_request_error"}}
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages or not last_user_text(messages):
        return 400, {"error": {"message": "messages must contain at least one non-empty user message", "type": "invalid_request_error"}}
    if "stream" in body and not isinstance(body["stream"], bool):
        return 400, {"error": {"message": "stream must be a boolean", "type": "invalid_request_error"}}
    if body.get("stream") is True:
        return 400, {"error": {"message": "streaming is not enabled in this LinuxOne preview", "type": "invalid_request_error"}}
    raw_max = body.get("max_completion_tokens", body.get("max_tokens", 512))
    if isinstance(raw_max, bool) or not isinstance(raw_max, int):
        return 400, {"error": {"message": "this service requires a finite integer output-token limit", "type": "invalid_request_error"}}
    requested_max = raw_max
    if requested_max < 1:
        return 400, {"error": {"message": "max_tokens must be a positive integer", "type": "invalid_request_error"}}
    if "context_limit" in body:
        requested_context = body["context_limit"]
        if isinstance(requested_context, bool) or not isinstance(requested_context, int):
            return 400, {"error": {"message": "context_limit must be a positive integer", "type": "invalid_request_error"}}
        if requested_context < 256:
            return 400, {"error": {"message": "context_limit must be at least 256", "type": "invalid_request_error"}}
        body = dict(body)
        body["context_limit"] = min(requested_context, MAX_CONTEXT_TOKENS)
    request_max = min(requested_max, MAX_OUTPUT_TOKENS)
    for flag in ("pseudo_generation_memory", "session_state"):
        if flag in body and not isinstance(body[flag], bool):
            return 400, {"error": {"message": f"{flag} must be a boolean", "type": "invalid_request_error"}}
    memory_enabled = bool(dict(user).get("chimera_memory_enabled", 1))
    session_state_on = memory_enabled and body.get("session_state") is not False
    on_host_learning_enabled = bool(dict(user).get("on_host_learning_enabled", 1))
    account_memory_enabled = bool(dict(user).get("account_memory_enabled", 1))
    external_memory_opt_in = bool(dict(user).get("external_memory_processing_enabled", 0))
    account_context_shared_learning = bool(dict(user).get("account_context_shared_learning_enabled", 0))
    notes = account_memory_notes if account_memory_enabled and account_memory_notes else []
    local_context = account_memory.format_context(notes)
    external_context_sent = bool(notes and external_memory_opt_in)
    request_learning_enabled = on_host_learning_enabled and (
        not notes or account_context_shared_learning
    )
    allow_noauth = bool(dict(user).get("allow_noauth_providers", 0))
    candidate_session = body.get("session_id")
    if candidate_session in (None, ""):
        candidate_session = body.get("user")
    if candidate_session in (None, ""):
        client_session = secrets.token_urlsafe(16)
    elif not isinstance(candidate_session, str):
        return 400, {"error": {"message": "session_id must be a string", "type": "invalid_request_error"}}
    else:
        client_session = candidate_session.strip()
        if len(client_session.encode("utf-8")) > 512:
            return 400, {"error": {"message": "session_id must be at most 512 UTF-8 bytes", "type": "invalid_request_error"}}
        if not client_session:
            client_session = secrets.token_urlsafe(16)
    if len(byok_id) > 64 or len(byok_key) > MAX_PROVIDER_KEY_CHARS or "\r" in byok_key or "\n" in byok_key:
        return 400, {"error": {"message": "provider selection or key has an invalid size or format", "type": "invalid_request_error"}}
    if byok_key and not byok_id:
        return 400, {"error": {"message": "X-Orion-Provider-Key requires X-Orion-Provider", "type": "invalid_request_error"}}
    request_body = dict(body)
    request_body.pop("account_memory_context", None)
    request_body["model"] = "orion-synthexis"
    request_body["max_tokens"] = request_max
    request_body.pop("max_completion_tokens", None)
    request_body["session_id"] = namespaced_session(user["id"], client_session)
    # Local learning is independently controlled per account and is sent only
    # to the private GGUF core. The PseudoOnly path below remains stateless.
    request_body["pseudo_generation_memory"] = request_learning_enabled
    request_body["post_answer_training"] = request_learning_enabled
    request_body["session_state"] = session_state_on
    if local_context:
        request_body["account_memory_context"] = local_context
    external_request_body = dict(body)
    external_request_body["model"] = "orion-synthexis"
    external_request_body["max_tokens"] = request_max
    external_request_body.pop("max_completion_tokens", None)
    if external_context_sent:
        external_request_body["messages"] = account_memory.messages_with_context(
            messages, notes, external=True
        )
    routing_trace: list[dict] = []

    # Stage 1: the PseudoOnly launcher is stateless. A gateway namespace is not
    # Chimera memory, so never send it to this one-turn endpoint.
    pseudo_payload = {
        "model": "orion-synthexis",
        "messages": [{"role": "user", "content": pseudo_query(messages)}],
        "session_state": False,
        "pseudo_generation_memory": False,
        "post_answer_training": False,
    }
    if local_context:
        pseudo_payload["account_memory_context"] = local_context
    pseudo, pseudo_error = post_json(
        PSEUDO_URL.rstrip("/") + "/v1/chat/completions",
        pseudo_payload,
        bearer=CORE_TOKEN,
    )
    pseudo_result, pseudo_tier = pseudo_outcome(pseudo, pseudo_error)
    if pseudo_result == "answered":
        routing_trace.append({"stage": "pseudo-ai", "outcome": "answered", "backend_tier": pseudo_tier})
        result = set_attribution(pseudo, "pseudo-ai", routing_trace=routing_trace)
        return 200, account_memory_attribution(
            result,
            local_context_supplied=bool(local_context),
            external_context_sent=False,
            shared_learning_enabled=False,
        )
    routing_trace.append({"stage": "pseudo-ai", "outcome": pseudo_result})
    external_retry_blocked = False

    # Stage 2a: caller's explicitly selected BYOK provider. The key is supplied
    # per request and is never written to SQLite, environment, or logs.
    byok_providers = parse_registry("ORION_BYOK_PROVIDERS", require_key=True)
    if byok_id:
        provider = next((item for item in byok_providers if item["id"] == byok_id), None)
        if provider is None:
            return 400, {"error": {"message": "requested BYOK provider is not enabled by the operator", "type": "invalid_request_error"}}
        if not byok_key:
            return 401, {"error": {"message": "selected BYOK provider requires X-Orion-Provider-Key", "type": "authentication_error"}}
        if not provider_terms_accepted(provider, user):
            outcome, result, error = "terms_not_accepted", None, None
        else:
            payload, payload_outcome = provider_payload(provider, external_request_body)
            headers, upstream_headers, configured = provider_request_details(provider, byok_key)
            slot = UPSTREAM_LIMITER.acquire(provider["id"], provider["model"]) if configured and payload is not None else None
            if payload_outcome:
                outcome, result, error = payload_outcome, None, None
            elif not configured:
                outcome, result, error = "not_configured", None, None
            elif slot is None:
                outcome, result, error = "rate_limited", None, None
            else:
                try:
                    result, error = post_json(
                        provider_url(provider), payload,
                        bearer=headers, extra_headers=upstream_headers,
                    )
                    outcome = route_outcome(result, error)
                finally:
                    slot.release()
        trace_step = {"stage": "byok", "outcome": outcome}
        attribution = provider_attribution(provider)
        if attribution:
            trace_step["upstream_attribution"] = attribution
        routing_trace.append(trace_step)
        if outcome == "answered":
            attributed = set_attribution(
                result, "byok", required_attribution=attribution, routing_trace=routing_trace
            )
            return 200, account_memory_attribution(
                attributed,
                local_context_supplied=bool(local_context),
                external_context_sent=external_context_sent,
                shared_learning_enabled=False,
            )
        external_retry_blocked = outcome in {"rate_limited", "policy_rejected"}

    # Stage 2b: operator-configured external services, always empty by default.
    if external_retry_blocked:
        routing_trace.append({"stage": "no-auth", "outcome": "skipped_after_upstream_rejection"})
    elif not allow_noauth:
        routing_trace.append({"stage": "no-auth", "outcome": "account_opt_out"})
    else:
        noauth_providers = parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
        if not noauth_providers:
            routing_trace.append({"stage": "no-auth", "outcome": "not_configured"})
        for provider in noauth_providers:
            if not provider_terms_accepted(provider, user):
                outcome, result, error = "terms_not_accepted", None, None
            else:
                payload, payload_outcome = provider_payload(provider, external_request_body, anonymous=True)
                bearer, upstream_headers, configured = provider_request_details(provider)
                slot = UPSTREAM_LIMITER.acquire(provider["id"], provider["model"]) if configured and payload is not None else None
                if payload_outcome:
                    outcome, result, error = payload_outcome, None, None
                elif not configured:
                    outcome, result, error = "not_configured", None, None
                elif slot is None:
                    outcome, result, error = "rate_limited", None, None
                else:
                    try:
                        result, error = post_json(
                            provider_url(provider), payload,
                            bearer=bearer, extra_headers=upstream_headers,
                        )
                        outcome = route_outcome(result, error)
                    finally:
                        slot.release()
            trace_step = {"stage": "no-auth", "outcome": outcome}
            attribution = provider_attribution(provider)
            if attribution:
                trace_step["upstream_attribution"] = attribution
            routing_trace.append(trace_step)
            if outcome == "answered":
                attributed = set_attribution(
                    result, "no-auth-provider", required_attribution=attribution, routing_trace=routing_trace
                )
                return 200, account_memory_attribution(
                    attributed,
                    local_context_supplied=bool(local_context),
                    external_context_sent=external_context_sent,
                    shared_learning_enabled=False,
                )
            if outcome in {"rate_limited", "policy_rejected"}:
                break

    # Stage 3: the one configured local GGUF backend. Its Rust core is started
    # separately and validates the exact LFM2.5 artifact/hash on LinuxOne.
    if GGUF_URL:
        result, error = post_json(
            GGUF_URL.rstrip("/") + "/v1/chat/completions",
            request_body,
            bearer=CORE_TOKEN,
        )
        outcome = route_outcome(result, error)
        routing_trace.append({"stage": "gguf", "outcome": outcome})
        if outcome == "answered":
            attributed = set_attribution(
                result, "gguf", reason="earlier routes did not return an answer", routing_trace=routing_trace
            )
            return 200, account_memory_attribution(
                attributed,
                local_context_supplied=bool(local_context),
                external_context_sent=False,
                shared_learning_enabled=bool(
                    notes and account_context_shared_learning and on_host_learning_enabled
                ),
            )
    else:
        routing_trace.append({"stage": "gguf", "outcome": "not_configured"})
    return response_from_error("No enabled AI backend returned an answer.", routing_trace=routing_trace)


LOGIN_HTML = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Orion-Synthexis sign in</title><style>body{font:16px system-ui;max-width:32rem;margin:10vh auto;padding:1rem;color:#17212b}input,button{font:inherit;padding:.7rem;margin:.35rem 0;width:100%;box-sizing:border-box}button{background:#1457d4;color:#fff;border:0;border-radius:.4rem}small{color:#526273}</style><h1>Orion-Synthexis API</h1><p>Sign in to manage your service API keys.</p><form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form><small>Need an account? <a href="/register">Create a free account</a>. There is no payment or approval step.</small></html>"""

REGISTER_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Create Orion-Synthexis account</title><style>body{font:16px system-ui;max-width:32rem;margin:8vh auto;padding:1rem;color:#17212b;background:#f5f7fa}main{background:white;border:1px solid #dbe2ea;border-radius:12px;padding:1.25rem}input,button{font:inherit;padding:.7rem;margin:.35rem 0;width:100%;box-sizing:border-box}button{background:#1457d4;color:#fff;border:0;border-radius:.4rem}small,.muted{color:#526273}.secret{font-family:monospace;overflow-wrap:anywhere;background:#f1f4f7;padding:.8rem;border-radius:6px}</style></head><body><main><h1>Create a free account</h1><p>Accounts separate API keys and preferences. No payment, paid tier, approval, invitation, or waitlist is required. Operational request quotas and abuse controls apply.</p><form id="registerForm"><label>Username<input name="username" autocomplete="username" minlength="3" maxlength="80" required></label><label>Password<input name="password" type="password" autocomplete="new-password" minlength="16" maxlength="1024" required></label><button>Create account and API key</button></form><p id="status" class="muted" role="status"></p><p><a href="/login">Already have an account? Sign in</a></p></main><script>document.getElementById('registerForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);const status=document.getElementById('status');status.textContent='Creating account…';try{const r=await fetch('/register',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({username:f.get('username'),password:f.get('password')})});const v=await r.json().catch(()=>({error:'Bad response'}));if(!r.ok)throw new Error(v.error||'Account creation failed');status.textContent='Account created. Copy this API key now; it will not be shown again.';const key=document.createElement('p');key.className='secret';key.textContent=v.api_key;status.appendChild(key);const link=document.createElement('a');link.href='/dashboard';link.textContent='Open your dashboard';status.appendChild(document.createElement('br'));status.appendChild(link);e.target.remove()}catch(x){status.textContent=x.message}};</script></body></html>"""

DASHBOARD_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="csrf" content="__CSRF__"><title>Orion-Synthexis API dashboard</title><style>
:root{color-scheme:light dark}body{font:16px system-ui;max-width:54rem;margin:2rem auto;padding:0 1rem;color:#17212b;background:#f5f7fa}main{background:white;border:1px solid #dbe2ea;border-radius:12px;padding:1.25rem;box-shadow:0 4px 18px #1b2b3a12}h1{margin-top:.2rem}section{border-top:1px solid #dbe2ea;margin-top:1.2rem;padding-top:1rem}button,input{font:inherit;padding:.65rem;margin:.25rem 0}button{background:#1457d4;color:white;border:0;border-radius:6px;cursor:pointer}input{max-width:26rem;border:1px solid #aab6c3;border-radius:6px}li{margin:.6rem 0;overflow-wrap:anywhere}.muted{color:#536273;font-size:.92rem}.warning{background:#fff6d8;padding:.75rem;border-radius:8px}.ok{color:#0b6b42}.secret{font-family:monospace;background:#f1f4f7;padding:.7rem;overflow-wrap:anywhere}.row{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}@media(prefers-color-scheme:dark){body{background:#121820;color:#e8eef5}main{background:#1c2631;border-color:#3a4a5b}.muted{color:#bac8d7}.secret{background:#273544}}
</style></head><body><main><div class="row"><h1>API key dashboard</h1><form method="post" action="/logout" style="margin-left:auto"><input type="hidden" name="csrf" value="__CSRF__"><button>Sign out</button></form></div>
<p id="who" class="muted">Loading account…</p>
<section><h2>Your API keys</h2><p class="muted">Keys are shown only once. Store one in your application secret manager; the service stores only a keyed hash.</p><form id="keyForm"><label>Label <input name="label" maxlength="60" required placeholder="local app"></label><button>Create API key</button></form><div id="newKey" role="status"></div><ul id="keys"></ul></section>
<section><h2>On-host learning</h2><p class="warning">Enabled by default for new accounts. When a request reaches the private GGUF core and it generates an answer, this permits a verified Pseudo-AI generation-memory update only after the response is fully written and flushed. That learner is shared by accounts using this host and can affect other accounts. Request-triggered session/Chimera learning writes and full checkpoint-training scheduling are disabled in this build until a safe post-flush handler exists. It is separate from community contributions. PseudoOnly remains stateless. Turn this off and save to stop on-host learning for your account's requests.</p><label><input type="checkbox" id="onHostLearningEnabled"> Enable on-host learning for my requests</label> <button id="saveOnHostLearning">Save preference</button></section>
<section><h2>Private GGUF session memory</h2><p class="warning">When enabled, the private GGUF core persists tenant-scoped session state, including Chimera recurrence and accumulated dialogue text, in its configured session directory. PseudoOnly remains stateless. Turning this off stops new session-state updates but does not clear existing sessions. Reset replaces one session with an empty record; Delete unlinks its live session and persisted session file. There is no automatic expiry, so sessions remain until deleted. Delete does not erase the separate host-shared learner/checkpoint, backups, or storage snapshots, and a future request can create a new session.</p><label><input type="checkbox" id="memoryEnabled"> Enable per-user session state on GGUF requests</label> <button id="saveMemory">Save preference</button><form id="memoryResetForm"><label>Client session ID to reset or delete <input name="session_id" maxlength="512" required placeholder="the session_id used by your client"></label><button>Reset this session's state</button> <button type="button" id="deleteMemoryButton">Delete stored session data</button></form><p id="memoryStatus" class="muted" role="status"></p></section>
<section><h2>Local community knowledge packs</h2><p class="warning">Enabled by default. This is a manual, local-only review queue: you paste a pack; records carrying the expected local-verifier ID and score claim are staged unselected. Those fields come from the pack and are not cryptographically authenticated, so inspect provenance, evidence, and caveats before selecting records for a downloadable JSON export. No pack is submitted over the network. It never reads raw chats, host-shared generation memory, model weights, or private checkpoints. Exporting creates a local file for you to handle; it does not write to GitHub or update a model. Turning this preference off deletes only your account's staged queue and disables import/export.</p><label><input type="checkbox" id="communityOptIn"> Enable local pack review and manual export</label> <button id="saveCommunity">Save preference</button><p id="communityStatus" class="muted" role="status"></p><form id="communityImportForm"><label>Paste a Synthexis knowledge-pack JSON<textarea id="communityPackInput" rows="8" style="width:100%;max-width:100%;box-sizing:border-box"></textarea></label><button>Import records with verifier claims for review</button></form><div id="communityRecords"></div><button type="button" id="communityExport">Download selected records as JSON</button></section>
<section><h2>External AI processing</h2><p class="warning">After Pseudo-AI declines, if external routing is enabled and configured, your prompt and conversation may be sent to third-party AI services for processing. This is not first-party processing; handling and retention vary by service. The dashboard and API keep service identities private except where a service rule requires attribution or your specific terms acceptance. Review the operator privacy notice before enabling and avoid sending sensitive material unless you have reviewed the applicable terms.</p><label><input type="checkbox" id="allowNoauth"> Allow operator-configured external AI services</label> <button id="saveNoauth">Save preference</button></section>
<section id="providerTermsSection" hidden><h2>Required service terms</h2><p class="muted">Some routes require acceptance of the current service and model terms before your requests can be sent. Names are shown here because that acceptance requires them.</p><div id="providerTerms"></div></section>
<section><h2>Change password</h2><form id="passwordForm"><label>Current password <input name="current_password" type="password" required></label><label>New password <input name="new_password" type="password" minlength="16" required></label><button>Change password</button></form></section>
<section id="usersSection" hidden><h2>Manage accounts</h2><p class="muted">Users can register free accounts themselves at <code>/register</code> to separate API keys. This optional administrator flow can still create an account for someone. New accounts start with on-host learning and private session memory enabled, plus the saved community-contribution preference enabled. External contribution remains inactive in this build. Share any temporary password with the account owner through a secure channel; they must change it after signing in.</p><form id="userForm"><div><label>Username <input name="username" maxlength="80" required></label></div><div><label>Temporary password <input name="password" type="password" minlength="16" required></label></div><button>Create account</button></form><ul id="users"></ul></section>
<section><h2>Service status</h2><p class="muted">The public endpoint is limited by service quotas and configured upstream entitlements. “Unlimited free” usage is not enabled or promised.</p></section></main><script>
const csrf=document.querySelector('meta[name="csrf"]').content;const api=async(path,method='GET',body)=>{const r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});const v=await r.json().catch(()=>({error:'Bad response'}));if(!r.ok)throw new Error(v.error||v.message||'Request failed');return v};
function renderCommunityRecords(items){const root=document.getElementById('communityRecords');root.replaceChildren();if(!items.length){const empty=document.createElement('p');empty.className='muted';empty.textContent='No staged records. Imports are manual and remain unselected until you choose them.';root.appendChild(empty);return}for(const item of items){const r=item.record;const card=document.createElement('article');card.style.cssText='border:1px solid #dbe2ea;border-radius:8px;padding:.8rem;margin:.8rem 0;overflow-wrap:anywhere';const title=document.createElement('h3');title.textContent=r.question;const answer=document.createElement('p');answer.textContent=`Answer: ${r.answer}`;const source=document.createElement('p');source.className='muted';source.textContent=`Source: ${r.source} — verifier claim: ${r.verification.status||'missing'} (${r.verification.verifier_id||'none'}) — reported score: ${r.verification.score??'—'}`;card.append(title,answer,source);const field=(name,value)=>{const label=document.createElement('label');label.textContent=name;const area=document.createElement('textarea');area.value=value;area.rows=3;area.style.cssText='display:block;width:100%;max-width:100%;box-sizing:border-box';label.appendChild(area);card.appendChild(label);return area};const provenance=field('Review provenance',r.provenance);const evidence=field('Evidence (one item per line)',r.evidence.join('\n'));const caveats=field('Caveats',r.caveats);const save=document.createElement('button');save.textContent='Save review notes';save.onclick=async()=>{try{await api('/dashboard/api/community/metadata','POST',{id:item.id,provenance:provenance.value,evidence:evidence.value,caveats:caveats.value});document.getElementById('communityStatus').textContent='Review notes saved locally.';await loadCommunity()}catch(x){alert(x.message)}};const selectLabel=document.createElement('label');const select=document.createElement('input');select.type='checkbox';select.checked=item.selected;select.onchange=async()=>{try{await api('/dashboard/api/community/select','POST',{id:item.id,selected:select.checked});await loadCommunity()}catch(x){select.checked=!select.checked;alert(x.message)}};selectLabel.append(select,document.createTextNode(' Select for manual export'));const remove=document.createElement('button');remove.textContent='Delete staged record';remove.onclick=async()=>{try{await api('/dashboard/api/community/delete','POST',{id:item.id});await loadCommunity()}catch(x){alert(x.message)}};card.append(save,document.createElement('br'),selectLabel,document.createElement('br'),remove);root.appendChild(card)}}
async function renderProviderTerms(items){const section=document.getElementById('providerTermsSection');const root=document.getElementById('providerTerms');root.replaceChildren();section.hidden=!items.length;for(const item of items){const card=document.createElement('div');const title=document.createElement('p');title.textContent=`${item.name} — model ${item.model} — terms version ${item.terms_version}`;const link=document.createElement('a');link.href=item.terms_url;link.target='_blank';link.rel='noopener noreferrer';link.textContent='Review service and model terms';const label=document.createElement('label');const check=document.createElement('input');check.type='checkbox';check.checked=item.accepted;label.append(check,document.createTextNode(` I have read and accept these current terms for my requests.`));const button=document.createElement('button');button.textContent=item.accepted?'Revoke acceptance':'Accept terms';button.onclick=async()=>{try{await api('/dashboard/api/account/provider-terms','POST',{provider_id:item.id,terms_version:item.terms_version,accepted:check.checked});await load()}catch(x){alert(x.message)}};card.append(title,link,document.createElement('br'),label,document.createElement('br'),button);root.appendChild(card)}}
async function loadCommunity(){const s=await api('/dashboard/api/state');const enabled=s.community_contributions_opt_in;document.getElementById('communityOptIn').checked=enabled;document.getElementById('communityImportForm').hidden=!enabled;document.getElementById('communityExport').hidden=!enabled;renderCommunityRecords(s.community_records||[])}
async function load(){const s=await api('/dashboard/api/state');document.getElementById('who').textContent=`Signed in as ${s.username} (${s.role})`;document.getElementById('communityOptIn').checked=s.community_contributions_opt_in;document.getElementById('communityImportForm').hidden=!s.community_contributions_opt_in;document.getElementById('communityExport').hidden=!s.community_contributions_opt_in;renderCommunityRecords(s.community_records||[]);document.getElementById('onHostLearningEnabled').checked=s.on_host_learning_enabled;document.getElementById('memoryEnabled').checked=s.chimera_memory_enabled;document.getElementById('allowNoauth').checked=s.allow_noauth_providers;await renderProviderTerms(s.required_provider_terms||[]);document.getElementById('keys').innerHTML='';for(const k of s.keys){const li=document.createElement('li');li.textContent=`${k.label} — ${k.prefix}… — ${k.active?'active':'revoked'} — ${k.requests_total} requests `;if(k.active){const b=document.createElement('button');b.textContent='Revoke';b.onclick=async()=>{await api('/dashboard/api/keys/revoke','POST',{id:k.id});load()};li.appendChild(b)}document.getElementById('keys').appendChild(li)}if(s.role==='admin'){document.getElementById('usersSection').hidden=false;const ul=document.getElementById('users');ul.innerHTML='';for(const u of s.users){const li=document.createElement('li');li.textContent=`${u.username} (${u.role}), on-host learning ${u.on_host_learning_enabled?'on':'off'}, contributions ${u.community_contributions_opt_in?'preference on':'preference off'} (inactive), private memory ${u.chimera_memory_enabled?'on':'off'}`;ul.appendChild(li)}}}
document.getElementById('keyForm').onsubmit=async e=>{e.preventDefault();try{const label=new FormData(e.target).get('label');const v=await api('/dashboard/api/keys','POST',{label});document.getElementById('newKey').innerHTML='';const p=document.createElement('p');p.className='secret';p.textContent=v.key;document.getElementById('newKey').append(p);await load()}catch(x){alert(x.message)}};
document.getElementById('saveCommunity').onclick=async()=>{try{const enabled=document.getElementById('communityOptIn').checked;const v=await api('/dashboard/api/account/community','POST',{enabled});document.getElementById('communityStatus').textContent=enabled?'Local review is enabled; nothing is sent externally.':`Opted out and cleared ${v.cleared_records} staged record(s).`;await load();await loadCommunity()}catch(x){alert(x.message)}};
document.getElementById('communityImportForm').onsubmit=async e=>{e.preventDefault();try{const pack=JSON.parse(document.getElementById('communityPackInput').value);const v=await api('/dashboard/api/community/import','POST',{pack});document.getElementById('communityPackInput').value='';document.getElementById('communityStatus').textContent=`Added ${v.added}; skipped ${v.skipped_unverified} unverified, ${v.skipped_duplicate} duplicate, ${v.skipped_limit} over the queue limit. Review each staged record before selection.`;await loadCommunity()}catch(x){document.getElementById('communityStatus').textContent=x.message}};
document.getElementById('communityExport').onclick=async()=>{try{const v=await api('/dashboard/api/community/export','POST',{});const blob=new Blob([JSON.stringify(v.pack,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='synthexis-community-knowledge-pack.json';a.click();URL.revokeObjectURL(url);document.getElementById('communityStatus').textContent=`Downloaded ${v.pack.records.length} selected record(s). No network submission was made.`}catch(x){document.getElementById('communityStatus').textContent=x.message}};
document.getElementById('saveOnHostLearning').onclick=async()=>{try{await api('/dashboard/api/account/on-host-learning','POST',{enabled:document.getElementById('onHostLearningEnabled').checked});await load()}catch(x){alert(x.message)}};
document.getElementById('saveMemory').onclick=async()=>{try{await api('/dashboard/api/account/memory','POST',{enabled:document.getElementById('memoryEnabled').checked});await load()}catch(x){alert(x.message)}};
document.getElementById('memoryResetForm').onsubmit=async e=>{e.preventDefault();try{const session_id=new FormData(e.target).get('session_id');const v=await api('/dashboard/api/memory/reset','POST',{session_id});document.getElementById('memoryStatus').textContent=v.message}catch(x){document.getElementById('memoryStatus').textContent=x.message}};
document.getElementById('deleteMemoryButton').onclick=async()=>{const form=document.getElementById('memoryResetForm');if(!form.reportValidity())return;if(!window.confirm('Delete this session’s live and persisted state? A later request may create a new session.'))return;try{const session_id=new FormData(form).get('session_id');const v=await api('/dashboard/api/memory/delete','POST',{session_id});document.getElementById('memoryStatus').textContent=v.message}catch(x){document.getElementById('memoryStatus').textContent=x.message}};
document.getElementById('saveNoauth').onclick=async()=>{try{await api('/dashboard/api/account/noauth','POST',{enabled:document.getElementById('allowNoauth').checked});await load()}catch(x){alert(x.message)}};
document.getElementById('passwordForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{await api('/dashboard/api/account/password','POST',{current_password:f.get('current_password'),new_password:f.get('new_password')});e.target.reset();alert('Password changed.')}catch(x){alert(x.message)}};
document.getElementById('userForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{await api('/dashboard/api/users','POST',{username:f.get('username'),password:f.get('password')});e.target.reset();await load();alert('Account created. Deliver the temporary password securely.')}catch(x){alert(x.message)}};
load().catch(x=>{document.getElementById('who').textContent=x.message});
</script></body></html>"""

ACCOUNT_MEMORY_SECTION = r"""<section id="accountContextMemory"><h2>Private account context notes</h2><p class="warning">These are short notes you add and manage yourself. They are stored as account-owned context in the gateway database and retrieved into local Pseudo-AI/GGUF requests by default; they are not chat-history capture, Chimera recurrence, or trained Pseudo-AI memory. They are never added to notes automatically. Saved notes can be included in prompts, so avoid sensitive details you do not want processed. Reset/delete removes live database rows; database backups or storage snapshots may retain older copies, and a request already in progress may still use a note it loaded.</p><form id="accountNoteForm"><label>Add a note<textarea id="accountNoteInput" rows="3" maxlength="2048" style="display:block;width:100%;max-width:100%;box-sizing:border-box" required placeholder="A preference or context you want future answers to use"></textarea></label><button>Add note</button></form><ul id="accountNotes"></ul><button type="button" id="resetAccountNotes">Reset all notes</button> <button type="button" id="deleteAccountMemory">Delete notes and turn off note processing</button><p><label><input type="checkbox" id="externalMemoryProcessingEnabled"> I explicitly allow these saved notes to be sent to a third-party BYOK or operator-enabled no-key AI service when it answers.</label></p><p class="muted">Third-party note sharing is off by default. When enabled, a generic disclosure is included in the prompt; the third-party service's handling and retention vary. This consent is separate from allowing external AI requests in the section above.</p><p><label><input type="checkbox" id="accountContextSharedLearningEnabled"> Allow note-conditioned GGUF requests to update host-shared verified generation memory.</label></p><p class="muted">With this opt-in and the separate on-host learning preference enabled, an answer using notes may update shared generation memory only after successful response flush and may affect other accounts. Full checkpoint training and request-triggered session/Chimera updates are disabled in this build. This is not private per-account learning.</p><label><input type="checkbox" id="accountMemoryEnabled"> Use my saved notes as local retrieval context</label><p class="muted">Local retrieval is on by default. Turning it off keeps notes stored for viewing but stops adding them to future prompts.</p><button type="button" id="saveAccountMemorySettings">Save note preferences</button><p id="accountMemoryStatus" class="muted" role="status"></p></section>"""

ACCOUNT_MEMORY_SCRIPT = r"""
async function loadAccountMemory(){const s=await api('/dashboard/api/state');document.getElementById('accountMemoryEnabled').checked=s.account_memory_enabled;document.getElementById('externalMemoryProcessingEnabled').checked=s.external_memory_processing_enabled;document.getElementById('accountContextSharedLearningEnabled').checked=s.account_context_shared_learning_enabled;const root=document.getElementById('accountNotes');root.replaceChildren();for(const item of s.account_memory_notes||[]){const li=document.createElement('li');const note=document.createElement('span');note.textContent=item.note;const remove=document.createElement('button');remove.textContent='Delete';remove.onclick=async()=>{try{await api('/dashboard/api/account/context-memory/note/delete','POST',{id:item.id});await loadAccountMemory()}catch(x){document.getElementById('accountMemoryStatus').textContent=x.message}};li.append(note,document.createTextNode(' '),remove);root.appendChild(li)}if(!root.children.length){const empty=document.createElement('li');empty.className='muted';empty.textContent=`No saved notes. Limits: ${s.account_memory_limits.max_notes} notes, ${s.account_memory_limits.max_note_bytes} bytes per note, ${s.account_memory_limits.max_total_bytes} bytes total.`;root.appendChild(empty)}}
document.getElementById('accountNoteForm').onsubmit=async e=>{e.preventDefault();const input=document.getElementById('accountNoteInput');try{await api('/dashboard/api/account/context-memory/note','POST',{note:input.value});input.value='';document.getElementById('accountMemoryStatus').textContent='Note saved to your account only; it was not submitted as training data.';await loadAccountMemory()}catch(x){document.getElementById('accountMemoryStatus').textContent=x.message}};
document.getElementById('saveAccountMemorySettings').onclick=async()=>{try{const result=await api('/dashboard/api/account/context-memory/settings','POST',{enabled:document.getElementById('accountMemoryEnabled').checked,external_processing_opt_in:document.getElementById('externalMemoryProcessingEnabled').checked,shared_learning_opt_in:document.getElementById('accountContextSharedLearningEnabled').checked});const disclosures=[result.external_processing_disclosure,result.shared_learning_disclosure].filter(Boolean);document.getElementById('accountMemoryStatus').textContent=disclosures.length?`Saved. ${disclosures.join(' ')}`:'Note preferences saved.';await loadAccountMemory()}catch(x){document.getElementById('accountMemoryStatus').textContent=x.message}};
document.getElementById('resetAccountNotes').onclick=async()=>{if(!window.confirm('Permanently delete all current account-note rows? Backups or snapshots may retain prior copies.'))return;try{const v=await api('/dashboard/api/account/context-memory/reset','POST',{});document.getElementById('accountMemoryStatus').textContent=`Deleted ${v.deleted_notes} stored note(s). Note-processing preferences are unchanged.`;await loadAccountMemory()}catch(x){document.getElementById('accountMemoryStatus').textContent=x.message}};
document.getElementById('deleteAccountMemory').onclick=async()=>{if(!window.confirm('Delete every stored account note and turn off local retrieval, external note processing, and note-conditioned shared learning? Backups or snapshots may retain prior copies.'))return;try{const v=await api('/dashboard/api/account/context-memory/delete','POST',{});document.getElementById('accountMemoryStatus').textContent=`Deleted ${v.deleted_notes} stored note(s) and turned off all note-related processing preferences.`;await loadAccountMemory()}catch(x){document.getElementById('accountMemoryStatus').textContent=x.message}};
loadAccountMemory().catch(x=>{document.getElementById('accountMemoryStatus').textContent=x.message});
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "OrionLinuxOneGateway/0.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Never log request bodies, Authorization, provider keys, or cookies.
        safe_path = urllib.parse.urlsplit(self.path).path
        status = args[1] if len(args) > 1 else ""
        print(f"{self.log_date_time_string()} {self.client_address[0]} {safe_path} {status}", flush=True)

    def headers_secure(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")

    def send_bytes(self, status: int, content_type: str, body: bytes, extra: list[tuple[str, str]] | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.headers_secure()
        for key, value in extra or []:
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_json(self, status: int, value: dict):
        self.send_bytes(status, "application/json; charset=utf-8", json.dumps(value).encode("utf-8"))

    def read_body(self, limit: int = BODY_LIMIT) -> bytes:
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1:
            raise ValueError("multiple Content-Length headers are not allowed")
        if self.headers.get_all("Transfer-Encoding", []):
            raise ValueError("Transfer-Encoding is not supported")
        raw_length = lengths[0] if lengths else "0"
        if not raw_length.isascii() or not raw_length.isdecimal() or len(raw_length) > len(str(limit)):
            raise ValueError("Content-Length must be a non-negative decimal integer")
        length = int(raw_length)
        if length < 0 or length > limit:
            label = "64 KiB" if limit == BODY_LIMIT else f"{limit} bytes"
            raise ValueError(f"request body exceeds the {label} limit")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("request body is truncated")
        return body

    def read_json(self, *, limit: int = BODY_LIMIT) -> dict:
        raw = self.read_body(limit)
        value = json.loads(raw or b"{}")
        if not isinstance(value, dict):
            raise ValueError("request body must be a JSON object")
        return value

    def get_cookie(self, name: str) -> str:
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            return cookie[name].value if name in cookie else ""
        except http.cookies.CookieError:
            return ""

    def current_session(self):
        token = self.get_cookie("orion_session")
        if not token:
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        with DB_LOCK, connect() as db:
            row = db.execute("SELECT s.csrf_token,s.expires_at,u.id,u.username,u.role,u.community_contributions_opt_in,u.on_host_learning_enabled,u.chimera_memory_enabled,u.allow_noauth_providers,u.account_memory_enabled,u.external_memory_processing_enabled,u.account_context_shared_learning_enabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (digest,)).fetchone()
            if not row or row["expires_at"] < int(time.time()):
                db.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))
                return None
            return row

    def require_session(self):
        session = self.current_session()
        if not session:
            self.send_json(401, {"error": "sign in required"})
            return None
        return session

    def require_csrf(self, session) -> bool:
        supplied = self.headers.get("X-CSRF-Token", "")
        if not supplied:
            # Form-based logout only.
            try:
                supplied = urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace")).get("csrf", [""])[0]
            except (ValueError, UnicodeError):
                self.send_json(400, {"error": "invalid logout form"})
                return False
        if not hmac.compare_digest(str(session["csrf_token"]), supplied):
            self.send_json(403, {"error": "invalid CSRF token"})
            return False
        return True

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self.send_json(200, {"status": "ok", "service": "orion-linuxone-gateway", "model": "orion-synthexis"})
        elif path == "/login":
            self.send_bytes(200, "text/html; charset=utf-8", LOGIN_HTML.encode())
        elif path == "/register":
            self.send_bytes(200, "text/html; charset=utf-8", REGISTER_HTML.encode())
        elif path == "/dashboard":
            session = self.current_session()
            if not session:
                self.send_response(303)
                self.send_header("Location", "/login")
                self.headers_secure()
                self.end_headers()
                return
            placeholder = '<section><h2>Service status</h2><p class="muted">The public endpoint is limited by service quotas and configured upstream entitlements. “Unlimited free” usage is not enabled or promised.</p></section>'
            page = DASHBOARD_HTML.replace(placeholder, GATEWAY_STATUS_PANEL_HTML)
            page = page.replace("__CSRF__", html.escape(session["csrf_token"], quote=True))
            page = page.replace("</main><script>", ACCOUNT_MEMORY_SECTION + "</main><script>")
            page = page.replace("</script></body>", ACCOUNT_MEMORY_SCRIPT + GATEWAY_STATUS_SCRIPT + "</script></body>")
            self.send_bytes(200, "text/html; charset=utf-8", page.encode())
        elif path == "/dashboard/api/status":
            session = self.require_session()
            if not session:
                return
            self.send_json(200, gateway_status_snapshot())
        elif path == "/dashboard/api/state":
            session = self.require_session()
            if not session:
                return
            with DB_LOCK, connect() as db:
                keys = db.execute("SELECT id,label,prefix,created_at,revoked_at,requests_total FROM api_keys WHERE user_id=? ORDER BY id DESC", (session["id"],)).fetchall()
                users = []
                if session["role"] == "admin":
                    users = db.execute("SELECT username,role,community_contributions_opt_in,on_host_learning_enabled,chimera_memory_enabled,account_memory_enabled,external_memory_processing_enabled,account_context_shared_learning_enabled FROM users ORDER BY id").fetchall()
                community_records = (
                    community_packs.list_records(db, session["id"])
                    if session["community_contributions_opt_in"] else []
                )
                account_notes = account_memory.list_notes(db, session["id"])
            try:
                required_provider_terms = provider_terms_for_user(session["id"])
            except RuntimeError:
                self.send_json(503, {"error": "external routing configuration is invalid"})
                return
            self.send_json(200, {
                "username": session["username"], "role": session["role"],
                "community_contributions_opt_in": bool(session["community_contributions_opt_in"]),
                "community_contributions_active": COMMUNITY_CONTRIBUTIONS_ACTIVE,
                "community_pack_review_active": COMMUNITY_PACK_REVIEW_ACTIVE,
                "community_records": community_records,
                "on_host_learning_enabled": bool(session["on_host_learning_enabled"]),
                "chimera_memory_enabled": bool(session["chimera_memory_enabled"]),
                "account_memory_enabled": bool(session["account_memory_enabled"]),
                "external_memory_processing_enabled": bool(session["external_memory_processing_enabled"]),
                "account_context_shared_learning_enabled": bool(session["account_context_shared_learning_enabled"]),
                "account_memory_notes": account_notes,
                "account_memory_limits": {"max_notes": account_memory.MAX_NOTES_PER_ACCOUNT, "max_note_bytes": account_memory.MAX_NOTE_BYTES, "max_total_bytes": account_memory.MAX_TOTAL_NOTE_BYTES},
                "allow_noauth_providers": bool(session["allow_noauth_providers"]),
                "required_provider_terms": required_provider_terms,
                "keys": [{"id": k["id"], "label": k["label"], "prefix": k["prefix"], "created_at": k["created_at"], "requests_total": k["requests_total"], "active": k["revoked_at"] is None} for k in keys],
                "users": [{"username": u["username"], "role": u["role"], "community_contributions_opt_in": bool(u["community_contributions_opt_in"]), "on_host_learning_enabled": bool(u["on_host_learning_enabled"]), "chimera_memory_enabled": bool(u["chimera_memory_enabled"]), "account_memory_enabled": bool(u["account_memory_enabled"]), "external_memory_processing_enabled": bool(u["external_memory_processing_enabled"]), "account_context_shared_learning_enabled": bool(u["account_context_shared_learning_enabled"])} for u in users],
            })
        elif path == "/v1/orion-synthexis/memory":
            api_user = self.authenticate_api_key()
            if not api_user:
                return
            with DB_LOCK, connect() as db:
                notes = account_memory.list_notes(db, api_user["user_id"])
            self.send_json(200, {
                "enabled": bool(api_user["account_memory_enabled"]),
                "external_processing_opt_in": bool(api_user["external_memory_processing_enabled"]),
                "shared_learning_opt_in": bool(api_user["account_context_shared_learning_enabled"]),
                "notes": notes,
                "limits": {"max_notes": account_memory.MAX_NOTES_PER_ACCOUNT, "max_note_bytes": account_memory.MAX_NOTE_BYTES, "max_total_bytes": account_memory.MAX_TOTAL_NOTE_BYTES},
            })
        elif path == "/v1/models":
            api_key = self.authenticate_api_key()
            if not api_key:
                return
            self.send_json(200, {"object": "list", "data": [{"id": "orion-synthexis", "object": "model", "owned_by": "orion-synthexis"}]})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/register":
            self.register()
            return
        if path == "/login":
            self.login()
            return
        if path == "/logout":
            session = self.current_session()
            if not session:
                self.send_json(401, {"error": "sign in required"})
                return
            if not self.require_csrf(session):
                return
            token = self.get_cookie("orion_session")
            with DB_LOCK, connect() as db:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
            extra = [("Set-Cookie", f"orion_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")), ("Location", "/login")]
            self.send_response(303)
            for k, v in extra:
                self.send_header(k, v)
            self.headers_secure()
            self.end_headers()
            return
        if path.startswith("/dashboard/api/"):
            self.dashboard_post(path)
            return
        if path.startswith("/v1/orion-synthexis/memory/"):
            self.account_memory_post(path)
            return
        if path == "/v1/chat/completions":
            self.chat_completion()
            return
        self.send_json(404, {"error": "not found"})

    def account_memory_post(self, path: str):
        api_user = self.authenticate_api_key()
        if not api_user:
            return
        try:
            body = self.read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
            return
        user_id = int(api_user["user_id"])
        if path == "/v1/orion-synthexis/memory/notes":
            if set(body) != {"note"}:
                self.send_json(400, {"error": "request must contain only note"})
                return
            with DB_LOCK, connect() as db:
                try:
                    note = account_memory.add_note(db, user_id, body["note"])
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
            self.send_json(201, {"note": note})
        elif path == "/v1/orion-synthexis/memory/notes/delete":
            note_id = body.get("id")
            if set(body) != {"id"} or type(note_id) is not int or note_id < 1:
                self.send_json(400, {"error": "request must contain a positive integer note id"})
                return
            with DB_LOCK, connect() as db:
                deleted = account_memory.delete_note(db, user_id, note_id)
            self.send_json(200 if deleted else 404, {"deleted": bool(deleted)})
        elif path == "/v1/orion-synthexis/memory/settings":
            required = {"enabled", "external_processing_opt_in", "shared_learning_opt_in"}
            if set(body) != required or any(not isinstance(body[key], bool) for key in required):
                self.send_json(400, {"error": "enabled and both opt-in fields must be booleans"})
                return
            with DB_LOCK, connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "UPDATE users SET account_memory_enabled=?,external_memory_processing_enabled=?,account_context_shared_learning_enabled=? WHERE id=?",
                        (int(body["enabled"]), int(body["external_processing_opt_in"]), int(body["shared_learning_opt_in"]), user_id),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
            self.send_json(200, {
                "enabled": body["enabled"],
                "external_processing_opt_in": body["external_processing_opt_in"],
                "shared_learning_opt_in": body["shared_learning_opt_in"],
                "external_processing_disclosure": (
                    "If a BYOK or account-enabled no-key service answers, saved account notes may be included in its prompt. Third-party handling and retention vary."
                    if body["external_processing_opt_in"] else None
                ),
                "shared_learning_disclosure": (
                    "With this opt-in and on-host learning enabled, a note-conditioned answer may update host-shared verified generation memory after successful response flush and affect other accounts. Full checkpoint training and request-triggered session/Chimera updates are disabled in this build; this is not private per-account training."
                    if body["shared_learning_opt_in"] else None
                ),
            })
        elif path == "/v1/orion-synthexis/memory/reset":
            if body:
                self.send_json(400, {"error": "reset request body must be empty"})
                return
            with DB_LOCK, connect() as db:
                deleted = account_memory.reset_notes(db, user_id)
            self.send_json(200, {"reset": True, "deleted_notes": deleted})
        elif path == "/v1/orion-synthexis/memory/delete":
            if body:
                self.send_json(400, {"error": "delete request body must be empty"})
                return
            with DB_LOCK, connect() as db:
                deleted = account_memory.delete_all(db, user_id)
            self.send_json(200, {
                "deleted": True,
                "deleted_notes": deleted,
                "enabled": False,
                "external_processing_opt_in": False,
                "shared_learning_opt_in": False,
            })
        else:
            self.send_json(404, {"error": "not found"})

    def register(self):
        peer = self.client_address[0]
        now = int(time.time())
        with REGISTER_LOCK:
            count, start = REGISTER_COUNTS.get(peer, (0, now))
            if now - start >= 900:
                count, start = 0, now
            count += 1
            REGISTER_COUNTS[peer] = (count, start)
            if count > 10:
                self.send_json(429, {"error": "account creation rate limit exceeded; try again in 15 minutes"})
                return
        try:
            body = self.read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
            return
        if set(body) != {"username", "password"}:
            self.send_json(400, {"error": "request must contain only username and password"})
            return
        username = body["username"]
        password = body["password"]
        if not isinstance(username, str) or not isinstance(password, str):
            self.send_json(400, {"error": "username and password must be strings"})
            return
        username = username.strip()
        if (
            len(username) < 3 or len(username) > 80
            or any(ord(character) < 32 or ord(character) == 127 for character in username)
        ):
            self.send_json(400, {"error": "username must be 3–80 characters without control characters"})
            return
        try:
            password_bytes = password.encode("utf-8")
        except UnicodeEncodeError:
            self.send_json(400, {"error": "password must be valid UTF-8"})
            return
        if len(password) < 16 or len(password_bytes) > 1024:
            self.send_json(400, {"error": "password must be at least 16 characters and at most 1,024 UTF-8 bytes"})
            return

        raw_key = "sk-orion-" + secrets.token_urlsafe(32)
        prefix = raw_key[:16]
        raw_session = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        try:
            with DB_LOCK, connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    cursor = db.execute(
                        "INSERT INTO users(username,password_hash,role,community_contributions_opt_in,on_host_learning_enabled,chimera_memory_enabled,allow_noauth_providers,account_memory_enabled,external_memory_processing_enabled,account_context_shared_learning_enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (username, password_hash(password), "user", 1, 1, 1, 0, 1, 0, 0, now),
                    )
                    user_id = int(cursor.lastrowid)
                    db.execute(
                        "INSERT INTO api_keys(user_id,label,prefix,token_hash,created_at) VALUES(?,?,?,?,?)",
                        (user_id, "initial", prefix, token_digest(raw_key), now),
                    )
                    db.execute(
                        "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,?)",
                        (hashlib.sha256(raw_session.encode()).hexdigest(), user_id, csrf, now + SESSION_SECONDS),
                    )
                    db.execute("COMMIT")
                except Exception:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    raise
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "username already exists"})
            return
        cookie = f"orion_session={raw_session}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
        payload = {
            "account_created": True,
            "username": username,
            "api_key": raw_key,
            "api_key_prefix": prefix,
            "message": "Free account ready. Copy this API key now; it is shown only once.",
        }
        self.send_bytes(
            201, "application/json; charset=utf-8",
            json.dumps(payload).encode("utf-8"),
            extra=[("Set-Cookie", cookie)],
        )

    def login(self):
        peer = self.client_address[0]
        now = int(time.time())
        with LOGIN_LOCK:
            count, start = LOGIN_COUNTS.get(peer, (0, now))
            if now - start >= 900:
                count, start = 0, now
            count += 1
            LOGIN_COUNTS[peer] = (count, start)
            if count > 10:
                self.send_json(429, {"error": "login rate limit exceeded; try again in 15 minutes"})
                return
        try:
            form = urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace"))
        except (ValueError, UnicodeError):
            self.send_json(400, {"error": "invalid login form"})
            return
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]
        with DB_LOCK, connect() as db:
            user = db.execute("SELECT id,password_hash FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            self.send_bytes(401, "text/html; charset=utf-8", (LOGIN_HTML.replace("</form>", "</form><p>Invalid username or password.</p>")).encode())
            return
        with LOGIN_LOCK:
            LOGIN_COUNTS.pop(peer, None)
        raw = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        with DB_LOCK, connect() as db:
            db.execute("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,?)", (digest, user["id"], csrf, now + SESSION_SECONDS))
        cookie = f"orion_session={raw}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
        self.send_response(303)
        self.send_header("Set-Cookie", cookie)
        self.send_header("Location", "/dashboard")
        self.headers_secure()
        self.end_headers()

    def dashboard_post(self, path: str):
        session = self.require_session()
        if not session:
            return
        try:
            body_limit = COMMUNITY_IMPORT_BODY_LIMIT if path == "/dashboard/api/community/import" else BODY_LIMIT
            body = self.read_json(limit=body_limit)
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
            return
        if not hmac.compare_digest(str(session["csrf_token"]), self.headers.get("X-CSRF-Token", "")):
            self.send_json(403, {"error": "invalid CSRF token"})
            return
        if path in ("/dashboard/api/memory/reset", "/dashboard/api/memory/delete"):
            client_session = body.get("session_id")
            if not isinstance(client_session, str) or not client_session.strip():
                self.send_json(400, {"error": "a non-empty client session_id is required"})
                return
            client_session = client_session.strip()
            try:
                if len(client_session.encode("utf-8")) > 512:
                    self.send_json(400, {"error": "session_id must be at most 512 UTF-8 bytes"})
                    return
            except UnicodeEncodeError:
                self.send_json(400, {"error": "session_id must be valid UTF-8"})
                return
            deleting = path == "/dashboard/api/memory/delete"
            succeeded, error = (
                delete_core_session(session["id"], client_session)
                if deleting
                else reset_core_session(session["id"], client_session)
            )
            if not succeeded:
                self.send_json(503, {"error": error})
                return
            if deleting:
                self.send_json(200, {"deleted": True, "message": "The private core unlinked this tenant-scoped session from its live store and persisted session file. A future request can create a new session; the separate host-shared learner/checkpoint and backups are unaffected."})
            else:
                self.send_json(200, {"reset": True, "message": "The private core replaced this tenant-scoped session with an empty state. The empty record remains on disk until you delete it; there is no automatic expiry."})
            return
        with DB_LOCK, connect() as db:
            if path == "/dashboard/api/account/context-memory/settings":
                required = {"enabled", "external_processing_opt_in", "shared_learning_opt_in"}
                if set(body) != required or any(not isinstance(body[key], bool) for key in required):
                    self.send_json(400, {"error": "enabled and both opt-in fields must be booleans"})
                    return
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "UPDATE users SET account_memory_enabled=?,external_memory_processing_enabled=?,account_context_shared_learning_enabled=? WHERE id=?",
                        (int(body["enabled"]), int(body["external_processing_opt_in"]), int(body["shared_learning_opt_in"]), session["id"]),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
                self.send_json(200, {
                    "enabled": body["enabled"],
                    "external_processing_opt_in": body["external_processing_opt_in"],
                    "shared_learning_opt_in": body["shared_learning_opt_in"],
                    "external_processing_disclosure": (
                        "If a BYOK or account-enabled no-key service answers, saved account notes may be included in its prompt. Third-party handling and retention vary."
                        if body["external_processing_opt_in"] else None
                    ),
                    "shared_learning_disclosure": (
                        "With this opt-in and on-host learning enabled, a note-conditioned answer may update host-shared verified generation memory after successful response flush and affect other accounts. Full checkpoint training and request-triggered session/Chimera updates are disabled in this build; this is not private per-account training."
                        if body["shared_learning_opt_in"] else None
                    ),
                })
            elif path == "/dashboard/api/account/context-memory/note":
                if set(body) != {"note"}:
                    self.send_json(400, {"error": "request must contain only note"})
                    return
                try:
                    note = account_memory.add_note(db, session["id"], body["note"])
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(201, {"note": note})
            elif path == "/dashboard/api/account/context-memory/note/delete":
                note_id = body.get("id")
                if set(body) != {"id"} or type(note_id) is not int or note_id < 1:
                    self.send_json(400, {"error": "request must contain a positive integer note id"})
                    return
                deleted = account_memory.delete_note(db, session["id"], note_id)
                self.send_json(200 if deleted else 404, {"deleted": bool(deleted)})
            elif path == "/dashboard/api/account/context-memory/reset":
                if body:
                    self.send_json(400, {"error": "reset request body must be empty"})
                    return
                deleted = account_memory.reset_notes(db, session["id"])
                self.send_json(200, {"reset": True, "deleted_notes": deleted})
            elif path == "/dashboard/api/account/context-memory/delete":
                if body:
                    self.send_json(400, {"error": "delete request body must be empty"})
                    return
                deleted = account_memory.delete_all(db, session["id"])
                self.send_json(200, {
                    "deleted": True, "deleted_notes": deleted,
                    "enabled": False, "external_processing_opt_in": False,
                    "shared_learning_opt_in": False,
                })
            elif path == "/dashboard/api/community/import":
                if not session["community_contributions_opt_in"]:
                    self.send_json(403, {"error": "local community pack review is disabled for this account"})
                    return
                if set(body) != {"pack"}:
                    self.send_json(400, {"error": "request must contain only a pack object"})
                    return
                try:
                    summary = community_packs.import_pack(db, session["id"], body["pack"])
                except (TypeError, ValueError) as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200, summary)
            elif path == "/dashboard/api/community/select":
                if not session["community_contributions_opt_in"]:
                    self.send_json(403, {"error": "local community pack review is disabled for this account"})
                    return
                record_id, selected = body.get("id"), body.get("selected")
                if type(record_id) is not int or record_id < 1 or not isinstance(selected, bool):
                    self.send_json(400, {"error": "record id and boolean selection are required"})
                    return
                try:
                    changed = community_packs.set_selected(db, session["id"], record_id, selected)
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200 if changed else 404, {"selected": selected} if changed else {"error": "record not found"})
            elif path == "/dashboard/api/community/metadata":
                if not session["community_contributions_opt_in"]:
                    self.send_json(403, {"error": "local community pack review is disabled for this account"})
                    return
                record_id = body.get("id")
                if type(record_id) is not int or record_id < 1:
                    self.send_json(400, {"error": "valid record id required"})
                    return
                try:
                    changed = community_packs.update_metadata(
                        db, session["id"], record_id, body.get("provenance"),
                        body.get("evidence"), body.get("caveats"),
                    )
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200 if changed else 404, {"updated": bool(changed)})
            elif path == "/dashboard/api/community/delete":
                if not session["community_contributions_opt_in"]:
                    self.send_json(403, {"error": "local community pack review is disabled for this account"})
                    return
                record_id = body.get("id")
                if type(record_id) is not int or record_id < 1:
                    self.send_json(400, {"error": "valid record id required"})
                    return
                deleted = community_packs.delete_record(db, session["id"], record_id)
                self.send_json(200 if deleted else 404, {"deleted": bool(deleted)})
            elif path == "/dashboard/api/community/export":
                if not session["community_contributions_opt_in"]:
                    self.send_json(403, {"error": "local community pack review is disabled for this account"})
                    return
                try:
                    pack = community_packs.export_selected(db, session["id"])
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200, {"pack": pack})
            elif path == "/dashboard/api/keys":
                label = str(body.get("label", "")).strip()[:60]
                if not label:
                    self.send_json(400, {"error": "key label is required"})
                    return
                active = db.execute("SELECT COUNT(*) FROM api_keys WHERE user_id=? AND revoked_at IS NULL", (session["id"],)).fetchone()[0]
                if active >= 10:
                    self.send_json(429, {"error": "maximum of 10 active keys per account"})
                    return
                raw = "sk-orion-" + secrets.token_urlsafe(32)
                prefix = raw[:16]
                db.execute("INSERT INTO api_keys(user_id,label,prefix,token_hash,created_at) VALUES(?,?,?,?,?)", (session["id"], label, prefix, token_digest(raw), int(time.time())))
                self.send_json(201, {"key": raw, "prefix": prefix, "message": "Copy this key now; it cannot be retrieved later."})
            elif path == "/dashboard/api/keys/revoke":
                try:
                    key_id = int(body.get("id"))
                except (ValueError, TypeError):
                    self.send_json(400, {"error": "valid key id required"})
                    return
                result = db.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL", (int(time.time()), key_id, session["id"]))
                self.send_json(200 if result.rowcount else 404, {"revoked": bool(result.rowcount)})
            elif path == "/dashboard/api/account/community":
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    self.send_json(400, {"error": "enabled must be boolean"})
                    return
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute("UPDATE users SET community_contributions_opt_in=? WHERE id=?", (int(enabled), session["id"]))
                    cleared = 0
                    if not enabled:
                        cleared = db.execute("SELECT COUNT(*) FROM community_knowledge_records WHERE user_id=?", (session["id"],)).fetchone()[0]
                        community_packs.clear_user(db, session["id"])
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
                self.send_json(200, {"community_contributions_opt_in": enabled, "active": COMMUNITY_CONTRIBUTIONS_ACTIVE, "status": "local-only", "cleared_records": cleared})
            elif path == "/dashboard/api/account/on-host-learning":
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    self.send_json(400, {"error": "enabled must be boolean"})
                    return
                db.execute("UPDATE users SET on_host_learning_enabled=? WHERE id=?", (int(enabled), session["id"]))
                self.send_json(200, {"on_host_learning_enabled": enabled})
            elif path == "/dashboard/api/account/memory":
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    self.send_json(400, {"error": "enabled must be boolean"})
                    return
                db.execute("UPDATE users SET chimera_memory_enabled=? WHERE id=?", (int(enabled), session["id"]))
                self.send_json(200, {"chimera_memory_enabled": enabled})
            elif path == "/dashboard/api/account/noauth":
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    self.send_json(400, {"error": "enabled must be boolean"})
                    return
                db.execute("UPDATE users SET allow_noauth_providers=? WHERE id=?", (int(enabled), session["id"]))
                self.send_json(200, {"allow_noauth_providers": enabled})
            elif path == "/dashboard/api/account/provider-terms":
                provider_id = body.get("provider_id")
                terms_version = body.get("terms_version")
                accepted = body.get("accepted")
                if not isinstance(provider_id, str) or not isinstance(terms_version, str) or not isinstance(accepted, bool):
                    self.send_json(400, {"error": "provider terms acceptance is invalid"})
                    return
                try:
                    configured = parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
                    configured += parse_registry("ORION_BYOK_PROVIDERS", require_key=True)
                except RuntimeError:
                    self.send_json(503, {"error": "external routing configuration is invalid"})
                    return
                provider = next((item for item in configured if item["id"] == provider_id), None)
                if (
                    provider is None or not PROVIDER_POLICIES[provider_id].get("terms_required")
                    or provider.get("terms_version") != terms_version
                ):
                    self.send_json(400, {"error": "these terms are not currently configured for acceptance"})
                    return
                if accepted:
                    db.execute(
                        "INSERT INTO provider_terms_acceptances(user_id,provider_id,terms_version,accepted_at) VALUES(?,?,?,?) ON CONFLICT(user_id,provider_id) DO UPDATE SET terms_version=excluded.terms_version,accepted_at=excluded.accepted_at",
                        (session["id"], provider_id, terms_version, int(time.time())),
                    )
                else:
                    db.execute(
                        "DELETE FROM provider_terms_acceptances WHERE user_id=? AND provider_id=?",
                        (session["id"], provider_id),
                    )
                self.send_json(200, {"accepted": accepted, "terms_version": terms_version})
            elif path == "/dashboard/api/account/password":
                current = str(body.get("current_password", ""))
                new = str(body.get("new_password", ""))
                user = db.execute("SELECT password_hash FROM users WHERE id=?", (session["id"],)).fetchone()
                if not user or not verify_password(current, user["password_hash"]):
                    self.send_json(403, {"error": "current password is incorrect"})
                    return
                if len(new) < 16:
                    self.send_json(400, {"error": "new password must be at least 16 characters"})
                    return
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash(new), session["id"]))
                self.send_json(200, {"password_changed": True})
            elif path == "/dashboard/api/users":
                if session["role"] != "admin":
                    self.send_json(403, {"error": "administrator access required"})
                    return
                username = str(body.get("username", "")).strip()
                password = str(body.get("password", ""))
                if len(username) < 3 or len(username) > 80 or len(password) < 16:
                    self.send_json(400, {"error": "username must be 3–80 characters and password at least 16 characters"})
                    return
                try:
                    db.execute("INSERT INTO users(username,password_hash,role,community_contributions_opt_in,on_host_learning_enabled,chimera_memory_enabled,created_at) VALUES(?,?,?,?,?,?,?)", (username, password_hash(password), "user", 1, 1, 1, int(time.time())))
                except sqlite3.IntegrityError:
                    self.send_json(409, {"error": "username already exists"})
                    return
                self.send_json(201, {"created": True, "username": username})
            else:
                self.send_json(404, {"error": "not found"})

    def authenticate_api_key(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            self.send_json(401, {"error": "bearer API key required"})
            return None
        token = header[7:].strip()
        if not token.startswith("sk-orion-"):
            self.send_json(401, {"error": "invalid API key"})
            return None
        digest = token_digest(token)
        with DB_LOCK, connect() as db:
            row = db.execute("SELECT k.id,k.user_id,u.username,u.community_contributions_opt_in,u.on_host_learning_enabled,u.chimera_memory_enabled,u.allow_noauth_providers,u.account_memory_enabled,u.external_memory_processing_enabled,u.account_context_shared_learning_enabled FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.token_hash=? AND k.revoked_at IS NULL", (digest,)).fetchone()
            if not row:
                self.send_json(401, {"error": "invalid or revoked API key"})
                return None
            now = int(time.time())
            minute = now // 60
            day = datetime.now(timezone.utc).date().isoformat()
            db.execute("BEGIN IMMEDIATE")
            minute_total = db.execute("SELECT COALESCE(SUM(b.requests),0) FROM quota_buckets b JOIN api_keys k ON k.id=b.key_id WHERE k.user_id=? AND b.minute_bucket=? AND b.day_bucket=?", (row["user_id"], minute, day)).fetchone()[0]
            day_total = db.execute("SELECT COALESCE(SUM(b.requests),0) FROM quota_buckets b JOIN api_keys k ON k.id=b.key_id WHERE k.user_id=? AND b.day_bucket=?", (row["user_id"], day)).fetchone()[0]
            if minute_total >= RPM_LIMIT or (DAILY_LIMIT > 0 and day_total >= DAILY_LIMIT):
                db.execute("ROLLBACK")
                self.send_json(429, {"error": "per-account service quota exceeded across all API keys", "rpm_limit": RPM_LIMIT, "daily_limit": DAILY_LIMIT})
                return None
            db.execute("INSERT INTO quota_buckets(key_id,minute_bucket,day_bucket,requests) VALUES(?,?,?,1) ON CONFLICT(key_id,minute_bucket,day_bucket) DO UPDATE SET requests=requests+1", (row["id"], minute, day))
            db.execute("UPDATE api_keys SET requests_total=requests_total+1 WHERE id=?", (row["id"],))
            db.execute("DELETE FROM quota_buckets WHERE day_bucket < ?", (day,))
            db.execute("COMMIT")
            return row

    def chat_completion(self):
        api_user = self.authenticate_api_key()
        if not api_user:
            return
        try:
            body = self.read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
            return
        if body.get("model") not in (None, "", "orion-synthexis"):
            self.send_json(400, {"error": "only model id orion-synthexis is available"})
            return
        token_quota_error = consume_token_quota(api_user, body)
        if token_quota_error:
            self.send_json(429, token_quota_error)
            return
        byok_id = self.headers.get("X-Orion-Provider", "").strip()
        byok_key = self.headers.get("X-Orion-Provider-Key", "").strip()
        with DB_LOCK, connect() as db:
            account_notes = account_memory.list_notes(db, api_user["user_id"])
        try:
            status, result = choose_backend(
                body, api_user, byok_id, byok_key,
                account_memory_notes=account_notes,
            )
        except RuntimeError:
            self.send_json(503, {"error": "external routing configuration is invalid"})
            return
        self.send_json(status, result)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.headers_secure()
        self.end_headers()


def main() -> None:
    bind_host, address_family = gateway_bind_target(HOST)
    if not CORE_TOKEN or len(CORE_TOKEN) < 32:
        raise RuntimeError("ORION_CORE_TOKEN must be at least 32 characters")
    key_pepper()
    parse_registry("ORION_BYOK_PROVIDERS", require_key=True)
    parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
    init_db()
    server_class = type(
        "OrionThreadingHTTPServer",
        (ThreadingHTTPServer,),
        {"address_family": address_family},
    )
    server = server_class((bind_host, PORT), Handler)
    server.daemon_threads = True
    display_host = f"[{bind_host}]" if address_family == socket.AF_INET6 else bind_host
    print(
        f"Orion LinuxOne API gateway listening on http://{display_host}:{PORT}; "
        "DNS, TLS, and firewall/ingress controls are external configuration",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
