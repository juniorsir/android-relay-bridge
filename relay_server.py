#!/usr/bin/env python3
"""
Production WebSocket & HTTP Relay Bridge Server for Render Deployment
Connects the AeroShare Android companion app and the send_cmd.py Termux CLI client.

Features:
- Multi-Tenant / Paired Key Routing via environment variables or persisted pairing registry
- Public Health check: GET /health -> {"ok": true, "phoneConnected": <bool>, "cliClients": <int>}
- Android Phone WebSocket: WS /p/<PHONE_KEY>/ws (clean stale socket replacement)
- Termux CLI WebSocket: WS /c/<CLI_KEY>/ws and WS /ws (via Bearer token or ?token=)
- HTTP REST-to-WS Bridge: /c/<CLI_KEY>/api/* with dynamic timeouts (30s / 60s)
- Direct script download: GET /c/<CLI_KEY>/send_cmd.py
- Transparent JSON pass-through with zero token/credential stripping or rewriting
- Request correlation matching (requestId / reqId / id / client_req_id)
- Reconnect resilience: answers surviving CLI reconnects, 60s pending TTL
- Bidirectional Heartbeat: JSON PING/PONG + WebSocket ping_interval=25, max 16 MB payload
- Strict constant-time key validation and probe rate-limiting
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import sys
import time
import uuid
from typing import Optional, Union, Dict, Any, Set, List, Tuple
from urllib.parse import urlparse
from aiohttp import web, WSMsgType

from family_portal import (
    FamilyUserManager,
    ROLE_PRESETS,
    SCOPE_DEFINITIONS,
    build_html_csp,
    normalize_api_endpoint,
    render_admin_family_html,
    render_family_portal_html,
    render_member_login_html,
)

# -----------------------------------------------------------------------------
# Configuration & Constants
# -----------------------------------------------------------------------------
PORT = int(os.environ.get("PORT", 10000))
HOST = "0.0.0.0"
MAX_PAYLOAD_SIZE = 16 * 1024 * 1024       # 16 MB max for screenshots, APKs, files
REQUEST_TIMEOUT_HTTP = 30.0               # Standard timeout for phone HTTP-RPC reply (seconds)
REQUEST_TIMEOUT_LONG = 60.0               # Extended timeout for heavy operations (/shell, /screen, etc.)
REQUEST_TIMEOUT_PENDING = 60.0            # Seconds before stale pending request TTL cleanup
HEARTBEAT_INTERVAL = 25.0                # Seconds between idle keepalive pings
HANDSHAKE_TIMEOUT = 15.0                 # Max seconds to receive first message (Slowloris guard)
IDLE_CLI_TIMEOUT = 180.0                 # Max seconds of inactivity on CLI socket
PROBE_BAN_THRESHOLD = 10                  # Failed probes per minute to trigger ban
PROBE_BAN_DURATION = 300.0                # Ban duration in seconds (5 minutes)
MAX_GLOBAL_PENDING = 64                  # Maximum concurrent requests in memory
WS_MSG_RATE_LIMIT = 40                   # Max WebSocket messages/sec per client
WS_PING_RATE_LIMIT = 5                   # Max WebSocket PING frames/sec per client

PHONE_KEY = os.environ.get("PHONE_KEY", "").strip()
CLI_KEY = os.environ.get("CLI_KEY", "").strip()
PAIRING_REGISTRY_PATH = os.path.expanduser(os.environ.get("PAIRING_REGISTRY_PATH", ".pairing_keys.json"))
FAMILY_STORE_PATH = os.path.expanduser(os.environ.get("FAMILY_STORE_PATH", ".family_users.json"))
MAX_FAMILY_SOCKETS = 16
MAX_DEVICE_CHANNELS = 32
DEVICE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
SERVER_START_TIME = time.time()


def sanitize_device_id(raw_device: Optional[str]) -> Optional[str]:
    """Validates and normalizes a device channel ID (defaulting empty to 'default')."""
    if raw_device is None:
        return "default"
    cleaned = str(raw_device).strip()
    if not cleaned:
        return "default"
    if not DEVICE_ID_RE.match(cleaned):
        return None
    return cleaned.lower()


def validate_key(name: str, key: str) -> None:
    """Enforces minimum length, character safety, and basic entropy."""
    if not key or len(key) < 24:
        sys.stderr.write(f"[FATAL] {name} is missing or shorter than 24 characters. Server exiting.\n")
        sys.exit(1)
    if any(c in key for c in (" ", "\t", "\n", "\r", "/", "\\", "?", "#", "&", "\0")):
        sys.stderr.write(f"[FATAL] {name} contains forbidden whitespace or delimiter characters. Server exiting.\n")
        sys.exit(1)
    if len(set(key)) < 8:
        sys.stderr.write(f"[FATAL] {name} has insufficient entropy (too repetitive). Server exiting.\n")
        sys.exit(1)


def init_keys() -> None:
    """Loads keys from environment or persisted pairing registry; generates if needed in dev."""
    global PHONE_KEY, CLI_KEY
    if not PHONE_KEY or not CLI_KEY:
        if os.path.exists(PAIRING_REGISTRY_PATH):
            try:
                with open(PAIRING_REGISTRY_PATH, "r", encoding="utf-8") as f:
                    reg = json.load(f)
                    if not PHONE_KEY and reg.get("PHONE_KEY"):
                        PHONE_KEY = str(reg["PHONE_KEY"]).strip()
                    if not CLI_KEY and reg.get("CLI_KEY"):
                        CLI_KEY = str(reg["CLI_KEY"]).strip()
            except Exception:
                pass

    if not PHONE_KEY or not CLI_KEY:
        import secrets
        if not PHONE_KEY:
            PHONE_KEY = secrets.token_hex(24)
        if not CLI_KEY:
            CLI_KEY = secrets.token_hex(24)
        try:
            with open(PAIRING_REGISTRY_PATH, "w", encoding="utf-8") as f:
                json.dump({"PHONE_KEY": PHONE_KEY, "CLI_KEY": CLI_KEY}, f, indent=2)
            try:
                os.chmod(PAIRING_REGISTRY_PATH, 0o600)
            except OSError:
                pass
        except Exception:
            pass

    validate_key("PHONE_KEY", PHONE_KEY)
    validate_key("CLI_KEY", CLI_KEY)

    if hmac.compare_digest(PHONE_KEY.encode("utf-8"), CLI_KEY.encode("utf-8")):
        sys.stderr.write("[FATAL] PHONE_KEY and CLI_KEY must be distinct keys. Server exiting.\n")
        sys.exit(1)


init_keys()


def check_phone_key(candidate: str) -> bool:
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), PHONE_KEY.encode("utf-8"))


def check_cli_key(candidate: str) -> bool:
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), CLI_KEY.encode("utf-8"))


# -----------------------------------------------------------------------------
# Zero-Sensitive Logging & Sanitization (CWE-117 Protection)
# -----------------------------------------------------------------------------
def sanitize_log_string(val: Any) -> str:
    """Strips newlines, control characters, and ANSI escape codes to prevent log poisoning."""
    s = str(val)
    s = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', s)
    s = re.sub(r'[\r\n\t\x00-\x1f\x7f-\x9f]', ' ', s)
    if len(s) > 100:
        s = s[:97] + "..."
    return s


class RedactingLogFormatter(logging.Formatter):
    """Sanitizes log messages to ensure secrets/tokens never leak to stdout."""
    def format(self, record: logging.LogRecord) -> str:
        s = super().format(record)
        if PHONE_KEY and PHONE_KEY in s:
            s = s.replace(PHONE_KEY, "[REDACTED_PHONE_KEY]")
        if CLI_KEY and CLI_KEY in s:
            s = s.replace(CLI_KEY, "[REDACTED_CLI_KEY]")
        s = re.sub(r"fam_[0-9a-fA-F]{24,}", "[REDACTED_FAMILY_KEY]", s)
        s = re.sub(r"aura_[a-zA-Z0-9_]{12,}", "[REDACTED_AURA_TOKEN]", s)
        return s


logger = logging.getLogger("private_relay")
logger.setLevel(logging.INFO)
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(RedactingLogFormatter("[%(asctime)s] [%(levelname)s] %(message)s"))
logger.handlers = [_handler]
logger.propagate = False


def get_client_ip(request: web.Request) -> str:
    """Extracts peer IP safely, honoring Render / Cloudflare reverse-proxy headers."""
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip()
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    peername = request.transport.get_extra_info("peername") if request.transport else None
    if peername and isinstance(peername, tuple):
        return str(peername[0])
    return "unknown"


# -----------------------------------------------------------------------------
# Rate Limiting & Probe Shield (Jail Mitigation)
# -----------------------------------------------------------------------------
class SlidingRateLimiter:
    """In-memory rate limiter using sliding timestamp window."""
    def __init__(self, limit: int, window: float = 1.0):
        self.limit = limit
        self.window = window
        self.timestamps: List[float] = []

    def allow(self, now: float) -> bool:
        cutoff = now - self.window
        self.timestamps = [t for t in self.timestamps if t > cutoff]
        if len(self.timestamps) >= self.limit:
            return False
        self.timestamps.append(now)
        return True


class ProbeShield:
    """Tracks failed authorization probes, auth throttling, and bans abusive IPs."""
    def __init__(self):
        self.failures: Dict[str, List[float]] = {}
        self.banned_ips: Dict[str, float] = {}
        self.health_limiters: Dict[str, SlidingRateLimiter] = {}
        self.auth_limiters: Dict[str, SlidingRateLimiter] = {}

    def is_banned(self, ip: str) -> bool:
        if ip == "unknown":
            return False
        now = time.time()
        expiry = self.banned_ips.get(ip)
        if expiry:
            if now < expiry:
                return True
            del self.banned_ips[ip]
        return False

    def record_failure(self, ip: str) -> None:
        if ip == "unknown":
            return
        now = time.time()
        cutoff = now - 60.0
        history = [t for t in self.failures.get(ip, []) if t > cutoff]
        history.append(now)
        if len(self.failures) > 4096:
            self.failures.clear()
        self.failures[ip] = history
        if len(history) >= PROBE_BAN_THRESHOLD:
            if len(self.banned_ips) > 4096:
                self.banned_ips.clear()
            self.banned_ips[ip] = now + PROBE_BAN_DURATION
            self.failures.pop(ip, None)
            logger.warning("IP %s blocked for 5 minutes due to excessive failed probes", sanitize_log_string(ip))

    def check_health_rate(self, ip: str) -> bool:
        now = time.time()
        if ip not in self.health_limiters:
            if len(self.health_limiters) > 1000:
                self.health_limiters.clear()
            self.health_limiters[ip] = SlidingRateLimiter(limit=30, window=1.0)
        return self.health_limiters[ip].allow(now)

    def check_auth_rate(self, ip: str) -> bool:
        now = time.time()
        if ip not in self.auth_limiters:
            if len(self.auth_limiters) > 1000:
                self.auth_limiters.clear()
            self.auth_limiters[ip] = SlidingRateLimiter(limit=8, window=60.0)
        return self.auth_limiters[ip].allow(now)

    def cleanup(self, now: float) -> None:
        cutoff = now - 60.0
        for ip in list(self.failures.keys()):
            self.failures[ip] = [t for t in self.failures[ip] if t > cutoff]
            if not self.failures[ip]:
                self.failures.pop(ip, None)
        for ip, expiry in list(self.banned_ips.items()):
            if now >= expiry:
                self.banned_ips.pop(ip, None)
        if len(self.health_limiters) > 500:
            self.health_limiters.clear()
        if len(self.auth_limiters) > 500:
            self.auth_limiters.clear()


# -----------------------------------------------------------------------------
# State Management & Request Correlator
# -----------------------------------------------------------------------------
class PendingRequest:
    __slots__ = ("request_id", "alt_id", "requester", "created_at")

    def __init__(
        self,
        request_id: str,
        alt_id: Optional[str],
        requester: Union[web.WebSocketResponse, asyncio.Future]
    ):
        self.request_id = request_id
        self.alt_id = alt_id
        self.requester = requester
        self.created_at = time.time()


class DeviceChannel:
    """Isolated relay state for a single logical device channel ('default', 'remot1', etc.)."""

    def __init__(self, device_id: str = "default"):
        self.device_id = device_id
        self.phone_ws: Optional[web.WebSocketResponse] = None
        self.last_phone_activity: float = 0.0
        self.active_cli_sockets: Set[web.WebSocketResponse] = set()
        self.active_family_sockets: Set[web.WebSocketResponse] = set()
        self.pending_requests: Dict[str, PendingRequest] = {}

    def is_phone_online(self) -> bool:
        return bool(self.phone_ws is not None and not self.phone_ws.closed)

    def cli_count(self) -> int:
        return len([w for w in self.active_cli_sockets if not w.closed])

    def family_count(self) -> int:
        return len([w for w in self.active_family_sockets if not w.closed])

    def is_idle(self) -> bool:
        return (
            self.device_id != "default"
            and not self.is_phone_online()
            and self.cli_count() == 0
            and self.family_count() == 0
            and len(self.pending_requests) == 0
        )

    async def register_phone(self, ws: web.WebSocketResponse) -> None:
        """Registers the channel phone socket, cleanly replacing any stale connection."""
        old_ws = self.phone_ws
        self.phone_ws = ws
        self.last_phone_activity = time.time()
        logger.info("Phone connected [device=%s]", self.device_id)
        if old_ws is not None and old_ws is not ws and not old_ws.closed:
            try:
                await old_ws.close(code=1000, message=b"Replaced by new phone connection")
            except Exception:
                pass

    def unregister_phone(self, ws: web.WebSocketResponse) -> None:
        if self.phone_ws is ws:
            self.phone_ws = None
            logger.info("Phone disconnected [device=%s]", self.device_id)

    def register_cli_precheck(self) -> bool:
        """Allows up to 2 concurrent CLI sockets per device channel."""
        return self.cli_count() < 2

    def unregister_cli(self, ws: web.WebSocketResponse) -> None:
        self.active_cli_sockets.discard(ws)
        logger.info("CLI client disconnected [device=%s]", self.device_id)

    def register_family_precheck(self) -> bool:
        """Caps concurrent scoped family viewer sockets independently from owner CLI sockets."""
        return self.family_count() < MAX_FAMILY_SOCKETS

    def unregister_family(self, ws: web.WebSocketResponse) -> None:
        self.active_family_sockets.discard(ws)
        logger.info("Family client disconnected [device=%s]", self.device_id)

    def register_request(
        self,
        request_id: str,
        requester: Union[web.WebSocketResponse, asyncio.Future],
        alt_id: Optional[str] = None
    ) -> bool:
        """Enforces maximum queue capacity (64) to prevent memory exhaustion."""
        if len(self.pending_requests) >= MAX_GLOBAL_PENDING:
            return False
        entry = PendingRequest(request_id, alt_id, requester)
        self.pending_requests[request_id] = entry
        if alt_id and alt_id != request_id:
            self.pending_requests[alt_id] = entry
        return True

    def pop_pending(self, request_id: Optional[str], alt_id: Optional[str] = None) -> Optional[PendingRequest]:
        for k in (request_id, alt_id):
            if k and k in self.pending_requests:
                entry = self.pending_requests.pop(k)
                if entry.alt_id and entry.alt_id in self.pending_requests:
                    self.pending_requests.pop(entry.alt_id, None)
                if entry.request_id and entry.request_id in self.pending_requests:
                    self.pending_requests.pop(entry.request_id, None)
                return entry
        return None

    async def deliver_phone_response(self, data: Dict[str, Any], raw_text: str) -> None:
        cands = [
            data.get("reqId"),
            data.get("requestId"),
            data.get("id"),
            data.get("client_req_id"),
        ]
        entry = None
        for c in cands:
            if c:
                entry = self.pop_pending(str(c))
                if entry:
                    break

        if not entry:
            for cli in list(self.active_cli_sockets):
                if not cli.closed:
                    try:
                        await cli.send_str(raw_text)
                    except Exception:
                        pass
            return

        requester = entry.requester
        if isinstance(requester, asyncio.Future):
            if not requester.done():
                requester.set_result(data)
        elif isinstance(requester, web.WebSocketResponse):
            target_ws = requester if not requester.closed else None
            if not target_ws:
                for cli in list(self.active_cli_sockets):
                    if not cli.closed:
                        target_ws = cli
                        break
            if target_ws and not target_ws.closed:
                try:
                    await target_ws.send_str(raw_text)
                except Exception:
                    pass


class PrivateRelay:
    """Manages isolated multi-device relay channels ('default', 'remot1', ...), heartbeats, and cleanup."""

    def __init__(self, shield: ProbeShield):
        self.shield = shield
        self.channels: Dict[str, DeviceChannel] = {"default": DeviceChannel("default")}
        self.heartbeat_task: Optional[asyncio.Task] = None
        self.cleanup_task: Optional[asyncio.Task] = None

    @property
    def default_channel(self) -> DeviceChannel:
        return self.channels["default"]

    # Backward-compatible forwarding properties to default channel
    @property
    def phone_ws(self) -> Optional[web.WebSocketResponse]:
        return self.default_channel.phone_ws

    @phone_ws.setter
    def phone_ws(self, ws: Optional[web.WebSocketResponse]) -> None:
        self.default_channel.phone_ws = ws

    @property
    def last_phone_activity(self) -> float:
        return self.default_channel.last_phone_activity

    @last_phone_activity.setter
    def last_phone_activity(self, val: float) -> None:
        self.default_channel.last_phone_activity = val

    @property
    def active_cli_sockets(self) -> Set[web.WebSocketResponse]:
        return self.default_channel.active_cli_sockets

    @property
    def active_family_sockets(self) -> Set[web.WebSocketResponse]:
        return self.default_channel.active_family_sockets

    @property
    def pending_requests(self) -> Dict[str, PendingRequest]:
        return self.default_channel.pending_requests

    def get_channel(self, device_id: str = "default", create: bool = True) -> Optional[DeviceChannel]:
        did = device_id or "default"
        ch = self.channels.get(did)
        if ch is not None or not create:
            return ch
        if len(self.channels) >= MAX_DEVICE_CHANNELS:
            for k in [k for k, v in list(self.channels.items()) if v.is_idle()]:
                self.channels.pop(k, None)
                if len(self.channels) < MAX_DEVICE_CHANNELS:
                    break
        if len(self.channels) >= MAX_DEVICE_CHANNELS:
            return None
        ch = DeviceChannel(did)
        self.channels[did] = ch
        return ch

    def list_devices_status(self) -> List[Dict[str, Any]]:
        now = time.time()
        items: List[Dict[str, Any]] = []
        for did, ch in self.channels.items():
            last_seen = round(now - ch.last_phone_activity, 1) if ch.last_phone_activity > 0 else None
            items.append({
                "deviceId": did,
                "phoneConnected": ch.is_phone_online(),
                "cliClients": ch.cli_count(),
                "familyClients": ch.family_count(),
                "pendingRequests": len(ch.pending_requests),
                "phoneLastSeenSec": last_seen,
            })
        return items

    async def register_phone(self, ws: web.WebSocketResponse, device_id: str = "default") -> None:
        ch = self.get_channel(device_id, create=True)
        if ch is not None:
            await ch.register_phone(ws)

    def unregister_phone(self, ws: web.WebSocketResponse, device_id: str = "default") -> None:
        ch = self.get_channel(device_id, create=False)
        if ch is not None:
            ch.unregister_phone(ws)

    def register_cli_precheck(self, device_id: str = "default") -> bool:
        ch = self.get_channel(device_id, create=True)
        return ch.register_cli_precheck() if ch is not None else False

    def unregister_cli(self, ws: web.WebSocketResponse, device_id: str = "default") -> None:
        ch = self.get_channel(device_id, create=False)
        if ch is not None:
            ch.unregister_cli(ws)

    def register_family_precheck(self, device_id: str = "default") -> bool:
        ch = self.get_channel(device_id, create=True)
        return ch.register_family_precheck() if ch is not None else False

    def unregister_family(self, ws: web.WebSocketResponse, device_id: str = "default") -> None:
        ch = self.get_channel(device_id, create=False)
        if ch is not None:
            ch.unregister_family(ws)

    def register_request(
        self,
        request_id: str,
        requester: Union[web.WebSocketResponse, asyncio.Future],
        alt_id: Optional[str] = None
    ) -> bool:
        return self.default_channel.register_request(request_id, requester, alt_id=alt_id)

    def pop_pending(self, request_id: Optional[str], alt_id: Optional[str] = None) -> Optional[PendingRequest]:
        return self.default_channel.pop_pending(request_id, alt_id=alt_id)

    async def deliver_phone_response(self, data: Dict[str, Any], raw_text: str) -> None:
        await self.default_channel.deliver_phone_response(data, raw_text)

    async def start_tasks(self) -> None:
        self.heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        self.cleanup_task = asyncio.create_task(self._cleanup_loop())

    async def stop_tasks(self) -> None:
        for t in (self.heartbeat_task, self.cleanup_task):
            if t and not t.done():
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass

    async def _heartbeat_loop(self) -> None:
        """Sends keepalive every 25s on idle phone sockets so Render proxy doesn't drop connections."""
        while True:
            try:
                await asyncio.sleep(5.0)
                now = time.time()
                for ch in list(self.channels.values()):
                    if ch.is_phone_online() and ch.phone_ws is not None:
                        if (now - ch.last_phone_activity) >= HEARTBEAT_INTERVAL:
                            ping_pkt = {
                                "type": "PING",
                                "pingId": f"hb_{uuid.uuid4().hex[:6]}",
                                "sessionId": "relay_hb",
                                "timestamp": int(now * 1000)
                            }
                            try:
                                await ch.phone_ws.send_str(json.dumps(ping_pkt))
                                ch.last_phone_activity = now
                            except Exception:
                                pass
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _cleanup_loop(self) -> None:
        """Cleans up stale requests older than 60s and expired bans across all channels."""
        while True:
            try:
                await asyncio.sleep(5.0)
                now = time.time()
                for ch in list(self.channels.values()):
                    stale = [
                        k for k, v in list(ch.pending_requests.items())
                        if now - v.created_at > REQUEST_TIMEOUT_PENDING
                    ]
                    for k in stale:
                        entry = ch.pending_requests.pop(k, None)
                        if entry and isinstance(entry.requester, asyncio.Future) and not entry.requester.done():
                            entry.requester.set_exception(asyncio.TimeoutError("Pending request timed out"))
                self.shield.cleanup(now)
            except asyncio.CancelledError:
                break
            except Exception:
                pass


def _resolve_channel(
    request: web.Request,
    create: bool = True,
) -> Tuple[Optional[DeviceChannel], Optional[web.Response]]:
    raw_dev = request.match_info.get("device")
    if raw_dev is None:
        raw_dev = request.query.get("device")
    dev_id = sanitize_device_id(raw_dev)
    if dev_id is None:
        return None, web.json_response({"success": False, "error": "Invalid device ID"}, status=400)
    relay: PrivateRelay = request.app["relay"]
    ch = relay.get_channel(dev_id, create=create)
    if ch is None:
        if not create:
            return DeviceChannel(dev_id), None
        return None, web.Response(status=429, text="Too Many Requests: Device channel limit reached")
    return ch, None


# -----------------------------------------------------------------------------
# Middleware: Brute-Force Ban & Anti-Sniff Headers
# -----------------------------------------------------------------------------
@web.middleware
async def single_owner_middleware(request: web.Request, handler) -> web.StreamResponse:
    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if shield.is_banned(ip):
        return web.Response(status=404, text="Not Found")

    response = await handler(request)

    if not response.prepared:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if "Content-Security-Policy" not in response.headers:
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Server"] = "Relay"

    return response


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------
async def handle_health(request: web.Request) -> web.Response:
    """Public health probe: 200 OK with ok, phoneConnected, and cliClients."""
    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)
    if not shield.check_health_rate(ip):
        return web.Response(status=429, text="Too Many Requests")

    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    return web.json_response({
        "ok": True,
        "phoneConnected": ch.is_phone_online(),
        "cliClients": ch.cli_count(),
        "status": "UP"
    }, status=200)


async def handle_cli_health(request: web.Request) -> web.Response:
    """Authenticated CLI health probe."""
    key = request.match_info.get("key", "").strip()
    if not key:
        auth_hdr = request.headers.get("Authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            key = auth_hdr[7:].strip()
        elif "X-API-Key" in request.headers:
            key = request.headers["X-API-Key"].strip()
        elif "token" in request.query:
            key = request.query["token"].strip()

    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if not check_cli_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid CLI Key")

    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    relay: PrivateRelay = request.app["relay"]
    now = time.time()
    phone_online = ch.is_phone_online()
    phone_last_seen = round(now - ch.last_phone_activity, 1) if ch.last_phone_activity > 0 else None
    cli_count = ch.cli_count()

    return web.json_response(
        {
            "ok": True,
            "status": "UP",
            "role": "cli",
            "deviceId": ch.device_id,
            "phoneConnected": phone_online,
            "phone_connected": phone_online,
            "phone_last_seen_sec": phone_last_seen,
            "cliClients": cli_count,
            "active_cli_count": cli_count,
            "uptime_sec": int(now - SERVER_START_TIME),
            "pending_requests_count": len(ch.pending_requests),
            "devices": relay.list_devices_status(),
            "timestamp": now,
        },
        status=200
    )


async def handle_cli_devices(request: web.Request) -> web.Response:
    """Authenticated multi-device channel summary & connection URL helper."""
    err = _verify_admin_key(request)
    if err is not None:
        return err
    relay: PrivateRelay = request.app["relay"]
    base = _base_origin(request)
    ws_base = base.replace("https://", "wss://").replace("http://", "ws://") if base else ""
    return web.json_response({
        "success": True,
        "devices": relay.list_devices_status(),
        "urlPattern": {
            "phoneWs": f"{ws_base}/d/<deviceId>/p/<PHONE_KEY>/ws" if ws_base else "/d/<deviceId>/p/<PHONE_KEY>/ws",
            "cliBase": f"{base}/d/<deviceId>/c/<CLI_KEY>" if base else "/d/<deviceId>/c/<CLI_KEY>",
            "familyPortal": f"{base}/d/<deviceId>/u/<USER_KEY>" if base else "/d/<deviceId>/u/<USER_KEY>",
        },
    })


async def handle_phone_health(request: web.Request) -> web.Response:
    """Authenticated Phone health probe."""
    key = request.match_info.get("key", "").strip()
    if not key:
        auth_hdr = request.headers.get("Authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            key = auth_hdr[7:].strip()
        elif "X-API-Key" in request.headers:
            key = request.headers["X-API-Key"].strip()
        elif "token" in request.query:
            key = request.query["token"].strip()

    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if not check_phone_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid Phone Key")

    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    now = time.time()
    return web.json_response(
        {
            "ok": True,
            "status": "UP",
            "role": "phone",
            "deviceId": ch.device_id,
            "uptime_sec": int(now - SERVER_START_TIME),
            "timestamp": now,
        },
        status=200
    )


async def handle_phone_ws(request: web.Request) -> web.WebSocketResponse:
    """
    Dedicated Phone-Only WebSocket: /p/{PHONE_KEY}/ws or /d/{device}/p/{PHONE_KEY}/ws
    Replaces older stale phone connections on that channel without dropping CLI requests.
    """
    key = request.match_info.get("key", "").strip()
    if not key:
        auth_hdr = request.headers.get("Authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            key = auth_hdr[7:].strip()
        elif "X-API-Key" in request.headers:
            key = request.headers["X-API-Key"].strip()
        elif "token" in request.query:
            key = request.query["token"].strip()

    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if not check_phone_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid Phone Key")

    ch, dev_err = _resolve_channel(request, create=True)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    ws = web.WebSocketResponse(
        max_msg_size=MAX_PAYLOAD_SIZE,
        heartbeat=HEARTBEAT_INTERVAL,
        autoping=True
    )
    await ws.prepare(request)
    await ch.register_phone(ws)

    msg_limiter = SlidingRateLimiter(limit=WS_MSG_RATE_LIMIT, window=1.0)
    ping_limiter = SlidingRateLimiter(limit=WS_PING_RATE_LIMIT, window=1.0)
    has_received_first = False

    try:
        while True:
            # Slowloris guard on initial message
            if not has_received_first:
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=HANDSHAKE_TIMEOUT)
                except asyncio.TimeoutError:
                    logger.warning("Phone socket timed out waiting for initial message (slowloris mitigation)")
                    await ws.close(code=1008, message=b"Handshake timeout")
                    break
                has_received_first = True
            else:
                msg = await ws.receive()

            now = time.time()

            if not msg_limiter.allow(now):
                logger.warning("Message flood detected from phone socket. Dropping.")
                await ws.close(code=1008, message=b"Policy Violation: Message rate limit exceeded")
                break

            if msg.type == WSMsgType.TEXT:
                try:
                    data = json.loads(msg.data)
                    if not isinstance(data, dict):
                        continue
                except (json.JSONDecodeError, RecursionError, ValueError, Exception):
                    continue

                msg_type = str(data.get("type", ""))
                ch.last_phone_activity = now

                # PING / HEARTBEAT -> immediate PONG
                if msg_type in ("PING", "HEARTBEAT"):
                    if not ping_limiter.allow(now):
                        logger.warning("Ping flood detected on phone socket. Dropping.")
                        await ws.close(code=1008, message=b"Policy Violation: Ping flood")
                        break

                    now_ms = int(now * 1000)
                    ping_id = data.get("pingId") or data.get("id") or "hb"
                    pong = {
                        "type": "PONG",
                        "timestamp": now_ms,
                        "sessionId": sanitize_log_string(data.get("sessionId", "")),
                        "pingId": sanitize_log_string(ping_id),
                        "requestTimestamp": data.get("timestamp", now_ms)
                    }
                    await ws.send_str(json.dumps(pong))
                    continue

                if msg_type in ("PONG", "HELLO"):
                    continue

                # Response packets from phone
                is_response = (
                    msg_type.endswith("_RESULT")
                    or msg_type in (
                        "AUTH_REQUIRED",
                        "AUTH_SUCCESS",
                        "AUTH_FAILED",
                        "REGISTER_SUCCESS",
                        "REGISTER_FAILED",
                    )
                )

                if is_response:
                    await ch.deliver_phone_response(data, msg.data)
                elif msg_type == "ACCESSIBILITY_SCREEN_UPDATE":
                    # Never broadcast unsolicited screen updates
                    pass
                else:
                    # Unsolicited alerts / telemetry: forward to active CLI sockets on this channel
                    for cli in list(ch.active_cli_sockets):
                        if not cli.closed:
                            try:
                                await cli.send_str(msg.data)
                            except Exception:
                                pass

            elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                break

    except Exception:
        pass
    finally:
        ch.unregister_phone(ws)

    return ws


async def handle_cli_ws(request: web.Request) -> web.WebSocketResponse:
    """
    Dedicated CLI WebSocket: /c/{CLI_KEY}/ws, /c/{CLI_KEY}, and /ws with Bearer token.
    Max 2 concurrent sockets; cannot impersonate phone_ws.
    """
    key = request.match_info.get("key", "").strip()
    if not key:
        auth_hdr = request.headers.get("Authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            key = auth_hdr[7:].strip()
        elif "X-API-Key" in request.headers:
            key = request.headers["X-API-Key"].strip()
        elif "token" in request.query:
            key = request.query["token"].strip()
        elif "key" in request.query:
            key = request.query["key"].strip()

    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if not check_cli_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid CLI Key")

    ch, dev_err = _resolve_channel(request, create=True)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    if not ch.register_cli_precheck():
        return web.Response(status=429, text="Too Many Requests: CLI socket limit reached")

    ws = web.WebSocketResponse(
        max_msg_size=MAX_PAYLOAD_SIZE,
        heartbeat=HEARTBEAT_INTERVAL,
        autoping=True
    )
    await ws.prepare(request)
    ch.active_cli_sockets.add(ws)
    logger.info("CLI client connected [device=%s]", ch.device_id)

    msg_limiter = SlidingRateLimiter(limit=WS_MSG_RATE_LIMIT, window=1.0)
    ping_limiter = SlidingRateLimiter(limit=WS_PING_RATE_LIMIT, window=1.0)
    has_received_first = False

    try:
        while True:
            # Slowloris guard on initial message
            if not has_received_first:
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=HANDSHAKE_TIMEOUT)
                except asyncio.TimeoutError:
                    logger.warning("CLI socket timed out waiting for initial message (slowloris mitigation)")
                    await ws.close(code=1008, message=b"Handshake timeout")
                    break
                has_received_first = True
            else:
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=IDLE_CLI_TIMEOUT)
                except asyncio.TimeoutError:
                    logger.info("Reaping inactive CLI socket after timeout")
                    await ws.close(code=1000, message=b"Idle timeout")
                    break

            now = time.time()

            if not msg_limiter.allow(now):
                logger.warning("Message flood detected from CLI socket. Dropping.")
                await ws.close(code=1008, message=b"Policy Violation: Message rate limit exceeded")
                break

            if msg.type == WSMsgType.TEXT:
                try:
                    data = json.loads(msg.data)
                    if not isinstance(data, dict):
                        continue
                except (json.JSONDecodeError, RecursionError, ValueError, Exception):
                    continue

                msg_type = str(data.get("type", ""))

                # PING / HEARTBEAT -> immediate PONG
                if msg_type in ("PING", "HEARTBEAT"):
                    if not ping_limiter.allow(now):
                        logger.warning("Ping flood detected on CLI socket. Dropping.")
                        await ws.close(code=1008, message=b"Policy Violation: Ping flood")
                        break

                    now_ms = int(now * 1000)
                    ping_id = data.get("pingId") or data.get("id") or "hb"
                    pong = {
                        "type": "PONG",
                        "timestamp": now_ms,
                        "sessionId": sanitize_log_string(data.get("sessionId", "")),
                        "pingId": sanitize_log_string(ping_id),
                        "requestTimestamp": data.get("timestamp", now_ms)
                    }
                    await ws.send_str(json.dumps(pong))
                    continue

                # CLI Command Packet
                req_id = data.get("requestId") or data.get("reqId")
                if not req_id:
                    req_id = f"req_{uuid.uuid4().hex[:12]}"
                    data["requestId"] = req_id
                    data["reqId"] = req_id
                    raw_text = json.dumps(data)
                else:
                    raw_text = msg.data

                # Check phone availability
                if not ch.is_phone_online() or ch.phone_ws is None:
                    err_reply = {
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Phone offline or disconnected from relay"
                    }
                    await ws.send_str(json.dumps(err_reply))
                    continue

                alt_id = data.get("reqId") if data.get("requestId") else None
                registered = ch.register_request(req_id, ws, alt_id=alt_id)
                if not registered:
                    err_reply = {
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Server busy"
                    }
                    await ws.send_str(json.dumps(err_reply))
                    continue

                try:
                    await ch.phone_ws.send_str(raw_text)
                    ch.last_phone_activity = now
                except Exception:
                    ch.pop_pending(req_id, alt_id)
                    err_reply = {
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Phone offline or disconnected from relay"
                    }
                    await ws.send_str(json.dumps(err_reply))

            elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                break

    except Exception:
        pass
    finally:
        ch.unregister_cli(ws)

    return ws


async def _forward_http_rpc(
    channel: Union[PrivateRelay, DeviceChannel],
    full_endpoint: str,
    payload: Dict[str, Any],
    rpc_token: str,
) -> Tuple[int, Dict[str, Any]]:
    """Shared HTTP-over-WS RPC forwarding helper for CLI and scoped family routes."""
    ch = channel.default_channel if isinstance(channel, PrivateRelay) else channel
    if not ch.is_phone_online() or ch.phone_ws is None:
        return 503, {
            "success": False,
            "error": "Phone offline or disconnected from relay"
        }

    # Scrub spoofable internal keys from untrusted payloads
    clean_payload = {
        k: v for k, v in payload.items()
        if k not in ("_socketClientIp", "_isMasterTokenAuth", "type", "endpoint", "token")
    }

    rpc_id = f"req_{uuid.uuid4().hex[:12]}"
    client_req_id = clean_payload.get("requestId") or clean_payload.get("reqId")

    loop = asyncio.get_running_loop()
    fut: asyncio.Future[Dict[str, Any]] = loop.create_future()

    if client_req_id:
        registered = ch.register_request(rpc_id, fut, alt_id=str(client_req_id))
    else:
        registered = ch.register_request(rpc_id, fut, alt_id=None)

    if not registered:
        return 429, {"success": False, "error": "Server busy"}

    rpc_msg: Dict[str, Any] = {
        **clean_payload,
        "type": "HTTP_RPC",
        "endpoint": full_endpoint,
        "token": rpc_token,
    }

    is_login_init = full_endpoint in ("/api/auth/login", "/api/security/pair/request", "/api/pair/request")
    if client_req_id:
        rpc_msg["requestId"] = str(client_req_id)
        rpc_msg["reqId"] = rpc_id
    elif is_login_init:
        rpc_msg["reqId"] = rpc_id
    else:
        rpc_msg["requestId"] = rpc_id
        rpc_msg["reqId"] = rpc_id

    long_timeout_patterns = ("/shell", "/screen", "/fs/", "/apk/", "/uninstall", "/snap")
    timeout_sec = REQUEST_TIMEOUT_LONG if any(k in full_endpoint for k in long_timeout_patterns) else REQUEST_TIMEOUT_HTTP

    try:
        await ch.phone_ws.send_str(json.dumps(rpc_msg))
        ch.last_phone_activity = time.time()
    except Exception:
        ch.pop_pending(rpc_id, str(client_req_id) if client_req_id else None)
        return 503, {
            "success": False,
            "error": "Phone offline or disconnected from relay"
        }

    try:
        result = await asyncio.wait_for(fut, timeout=timeout_sec)
    except asyncio.TimeoutError:
        ch.pop_pending(rpc_id, str(client_req_id) if client_req_id else None)
        return 504, {
            "success": False,
            "error": "Gateway Timeout: Phone offline or unresponsive"
        }

    err = str(result.get("error", ""))
    rtype = str(result.get("type", ""))
    action = str(result.get("action", ""))
    if err == "UNAUTHORIZED_DEVICE" or rtype == "AUTH_REQUIRED" or action == "AUTHENTICATION_REQUIRED":
        return 401, result
    return 200, result


def _extract_bearer_or_query_token(request: web.Request) -> str:
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    if "X-API-Key" in request.headers:
        return request.headers["X-API-Key"].strip()
    if "token" in request.query:
        return request.query["token"].strip()
    return ""


async def _parse_request_payload(request: web.Request) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if request.method in ("POST", "PATCH", "PUT"):
        try:
            if request.can_read_body:
                body = await request.json()
                if isinstance(body, dict):
                    payload = body
        except Exception:
            payload = {}
        for k, v in request.query.items():
            if k != "token" and k not in payload:
                payload[k] = v
    else:
        payload = dict(request.query)
        payload.pop("token", None)
    return payload


async def handle_cli_http(request: web.Request) -> web.Response:
    """
    HTTP REST-to-WebSocket Bridge: /c/{CLI_KEY}/api/*
    Extracts headers, query parameters, and body, wraps in HTTP_RPC, and forwards to phone.
    """
    key = request.match_info.get("key", "").strip() or _extract_bearer_or_query_token(request)
    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)

    if not check_cli_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid CLI Key")

    raw_endpoint = request.match_info.get("endpoint", "")

    # Optional /send_cmd.py direct download
    if raw_endpoint == "send_cmd.py" or request.path.endswith("/send_cmd.py"):
        candidate_paths = [
            os.path.join(os.path.dirname(__file__), "send_cmd.py"),
            os.path.join(os.path.dirname(__file__), "..", "downloads", "send_cmd.py"),
            "/data/data/com.termux/files/home/downloads/send_cmd.py",
        ]
        for cp in candidate_paths:
            if os.path.exists(cp):
                try:
                    with open(cp, "rb") as f:
                        return web.Response(body=f.read(), content_type="text/x-python")
                except Exception:
                    pass
        return web.Response(status=404, text="send_cmd.py not found on relay server")

    # Anti-traversal guard
    if "/api" in request.path and ("//" in request.path or "/../" in request.path or request.path.endswith("/..")):
        return web.json_response({"success": False, "error": "Invalid request: directory traversal not allowed"}, status=400)

    full_endpoint = f"/api/{raw_endpoint}".rstrip("/") if raw_endpoint else "/api"
    if ".." in full_endpoint:
        return web.json_response({"success": False, "error": "Invalid request: directory traversal not allowed"}, status=400)

    extracted_token = _extract_bearer_or_query_token(request)
    payload = await _parse_request_payload(request)
    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    status_code, result = await _forward_http_rpc(ch, full_endpoint, payload, extracted_token)

    is_login_init = full_endpoint in ("/api/auth/login", "/api/security/pair/request", "/api/pair/request")
    if status_code == 200 and extracted_token and not is_login_init and result.get("success") is not False:
        family_mgr: FamilyUserManager = request.app["family"]
        family_mgr.maybe_auto_sync_device_token(extracted_token, device_id=ch.device_id)

    return web.json_response(result, status=status_code)


# -----------------------------------------------------------------------------
# Owner Admin Family Management (/c/{CLI_KEY}/family...)
# -----------------------------------------------------------------------------
def _check_same_origin(request: web.Request) -> Optional[web.Response]:
    """Blocks cross-site browser CSRF requests while allowing non-browser CLI callers."""
    sfs = request.headers.get("Sec-Fetch-Site", "").strip().lower()
    if sfs == "cross-site":
        return web.json_response({"success": False, "error": "403 Forbidden: Cross-site request blocked"}, status=403)
    req_host = request.headers.get("X-Forwarded-Host", request.host or "").split(",")[0].strip().lower()
    origin = request.headers.get("Origin", "").strip()
    if origin and origin != "null":
        orig_host = (urlparse(origin).netloc or "").lower()
        if orig_host and req_host and orig_host != req_host:
            return web.json_response({"success": False, "error": "403 Forbidden: Cross-origin request blocked"}, status=403)
    return None


def _html_response(renderer) -> web.Response:
    nonce = secrets.token_urlsafe(16)
    return web.Response(
        text=renderer(nonce),
        content_type="text/html",
        headers={"Content-Security-Policy": build_html_csp(nonce)},
    )


def _verify_admin_key(request: web.Request) -> Optional[web.Response]:
    key = request.match_info.get("key", "").strip() or _extract_bearer_or_query_token(request)
    shield: ProbeShield = request.app["shield"]
    ip = get_client_ip(request)
    if not check_cli_key(key):
        shield.record_failure(ip)
        return web.Response(status=401, text="Unauthorized: Invalid CLI Key")
    if request.method in ("POST", "PATCH", "PUT", "DELETE"):
        csrf_err = _check_same_origin(request)
        if csrf_err is not None:
            return csrf_err
    return None


def _base_origin(request: web.Request) -> str:
    proto = request.headers.get("X-Forwarded-Proto", request.scheme or "https").split(",")[0].strip()
    host = request.headers.get("X-Forwarded-Host", request.host or "").split(",")[0].strip()
    return f"{proto}://{host}" if host else ""


async def handle_family_admin_page(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    if request.query.get("format") == "json":
        family_mgr: FamilyUserManager = request.app["family"]
        base = _base_origin(request)
        return web.json_response({
            "success": True,
            "deviceToken": family_mgr.device_token_status(),
            "users": [family_mgr.serialize_user_for_admin(u, base) for u in family_mgr.users.values()],
        })
    return _html_response(render_admin_family_html)


async def handle_family_scopes(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    return web.json_response({
        "success": True,
        "scopes": SCOPE_DEFINITIONS,
        "presets": ROLE_PRESETS,
    })


async def handle_family_users_list(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    family_mgr: FamilyUserManager = request.app["family"]
    base = _base_origin(request)
    return web.json_response({
        "success": True,
        "deviceToken": family_mgr.device_token_status(),
        "users": [family_mgr.serialize_user_for_admin(u, base) for u in family_mgr.users.values()],
    })


async def handle_family_user_create(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    body = await _parse_request_payload(request)
    family_mgr: FamilyUserManager = request.app["family"]
    rec, err_msg = family_mgr.create_user(body)
    if err_msg or rec is None:
        return web.json_response({"success": False, "error": err_msg or "Failed to create user"}, status=400)

    # Optionally save delegated device token supplied in same Admin call (ignoring relay keys)
    auth_tok = str(body.get("deviceToken") or _extract_bearer_or_query_token(request) or "").strip()
    if auth_tok and not check_cli_key(auth_tok) and not check_phone_key(auth_tok) and not family_mgr.device_token:
        family_mgr.set_device_token(auth_tok, source="admin")

    return web.json_response({
        "success": True,
        "user": family_mgr.serialize_user_for_admin(rec, _base_origin(request)),
    }, status=201)


async def handle_family_user_update(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    uid = request.match_info.get("uid", "").strip()
    body = await _parse_request_payload(request)
    family_mgr: FamilyUserManager = request.app["family"]
    rec, err_msg = family_mgr.update_user(uid, body)
    if err_msg or rec is None:
        status = 404 if err_msg == "Family user not found." else 400
        return web.json_response({"success": False, "error": err_msg}, status=status)
    return web.json_response({
        "success": True,
        "user": family_mgr.serialize_user_for_admin(rec, _base_origin(request)),
    })


async def handle_family_user_rotate(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    uid = request.match_info.get("uid", "").strip()
    family_mgr: FamilyUserManager = request.app["family"]
    rec, err_msg = family_mgr.rotate_user_key(uid)
    if err_msg or rec is None:
        return web.json_response({"success": False, "error": err_msg}, status=404)
    return web.json_response({
        "success": True,
        "user": family_mgr.serialize_user_for_admin(rec, _base_origin(request)),
    })


async def handle_family_user_delete(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    uid = request.match_info.get("uid", "").strip()
    family_mgr: FamilyUserManager = request.app["family"]
    if not family_mgr.delete_user(uid):
        return web.json_response({"success": False, "error": "Family user not found."}, status=404)
    return web.json_response({"success": True, "deleted": uid})


async def handle_family_device_token(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]
    did = ch.device_id
    family_mgr: FamilyUserManager = request.app["family"]
    if request.method == "GET":
        return web.json_response({"success": True, "deviceToken": family_mgr.device_token_status(device_id=did)})

    body = await _parse_request_payload(request)
    if body.get("deviceId"):
        cand_did = sanitize_device_id(str(body.get("deviceId")))
        if cand_did is None:
            return web.json_response({"success": False, "error": "Invalid deviceId"}, status=400)
        did = cand_did
        relay: PrivateRelay = request.app["relay"]
        ch = relay.get_channel(did, create=False) or ch

    tok = str(body.get("deviceToken") if "deviceToken" in body else body.get("token", "")).strip()
    if not tok:
        family_mgr.set_device_token("", source="", device_id=did)
        return web.json_response({"success": True, "verified": False, "deviceToken": family_mgr.device_token_status(device_id=did)})

    verify = bool(body.get("verify", False))
    verified = False
    if verify:
        if ch.is_phone_online():
            st, res = await _forward_http_rpc(ch, "/api/security/status", {}, tok)
            if st == 401 or res.get("error") == "UNAUTHORIZED_DEVICE":
                return web.json_response({
                    "success": False,
                    "verified": False,
                    "error": "Device rejected token (UNAUTHORIZED_DEVICE).",
                }, status=401)
            verified = (st == 200 and bool(res.get("success", True)))

    family_mgr.set_device_token(tok, source="admin", device_id=did)
    return web.json_response({
        "success": True,
        "verified": verified,
        "deviceToken": family_mgr.device_token_status(device_id=did),
    })


async def handle_family_export_env(request: web.Request) -> web.Response:
    err = _verify_admin_key(request)
    if err is not None:
        return err
    family_mgr: FamilyUserManager = request.app["family"]
    return web.json_response({
        "success": True,
        "FAMILY_USERS_JSON": family_mgr.export_env_json(),
    })


# -----------------------------------------------------------------------------
# Scoped Family User Portal, HTTP API & WebSocket (/u/{USER_KEY}... & /f/{USER_KEY}...)
# -----------------------------------------------------------------------------
def _auth_family_request(request: web.Request) -> Tuple[Optional[Dict[str, Any]], Optional[web.Response]]:
    key = request.match_info.get("key", "").strip() or _extract_bearer_or_query_token(request)
    shield: ProbeShield = request.app["shield"]
    family_mgr: FamilyUserManager = request.app["family"]
    ip = get_client_ip(request)

    user, reason = family_mgr.authenticate_key(key)
    if reason == "disabled":
        return None, web.json_response({"success": False, "error": "Access disabled by device owner"}, status=403)
    if reason == "expired":
        return None, web.json_response({"success": False, "error": "Access link has expired"}, status=403)
    if reason == "invalid" or user is None:
        shield.record_failure(ip)
        return None, web.json_response({"success": False, "error": "Unauthorized: Invalid Family Key"}, status=401)
    return user, None


async def handle_root_browser_portal(request: web.Request) -> web.Response:
    accept = request.headers.get("Accept", "").lower()
    if "text/html" in accept:
        return _html_response(render_member_login_html)
    return web.Response(status=404, text="404: Not Found")


async def handle_member_login_page(request: web.Request) -> web.Response:
    return _html_response(render_member_login_html)


async def handle_member_login_auth(request: web.Request) -> web.Response:
    csrf_err = _check_same_origin(request)
    if csrf_err is not None:
        return csrf_err
    shield: ProbeShield = request.app["shield"]
    family_mgr: FamilyUserManager = request.app["family"]
    ip = get_client_ip(request)
    if not shield.check_auth_rate(ip):
        return web.json_response({"success": False, "error": "Too many sign-in attempts. Please wait a minute."}, status=429)
    body = await _parse_request_payload(request)

    raw_key = str(body.get("key") or body.get("userKey") or "").strip()
    if raw_key:
        user, reason = family_mgr.authenticate_key(raw_key)
    else:
        name = str(body.get("name") or "").strip()
        passcode = str(body.get("passcode") or "").strip()
        user, reason = family_mgr.authenticate_member_credentials(name, passcode)

    if reason == "locked":
        shield.record_failure(ip)
        return web.json_response({"success": False, "error": "Account temporarily locked due to repeated failed attempts."}, status=429)
    if reason == "disabled":
        return web.json_response({"success": False, "error": "Access disabled by device owner"}, status=403)
    if reason == "expired":
        return web.json_response({"success": False, "error": "Access link has expired"}, status=403)
    if reason != "ok" or user is None:
        shield.record_failure(ip)
        return web.json_response({"success": False, "error": "Invalid credentials"}, status=401)

    return web.json_response({
        "success": True,
        "name": user["name"],
        "redirect": f"/u/{user['key']}",
    })


async def handle_family_portal_page(request: web.Request) -> web.StreamResponse:
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return await handle_family_ws(request)
    user, err = _auth_family_request(request)
    if err is not None or user is None:
        return err  # type: ignore[return-value]
    if request.query.get("format") == "json":
        ch, dev_err = _resolve_channel(request, create=False)
        if dev_err is not None or ch is None:
            return dev_err  # type: ignore[return-value]
        family_mgr: FamilyUserManager = request.app["family"]
        info = family_mgr.serialize_user_for_member(user, ch.is_phone_online())
        info["deviceId"] = ch.device_id
        return web.json_response(info)
    return _html_response(render_family_portal_html)


async def handle_family_me(request: web.Request) -> web.Response:
    user, err = _auth_family_request(request)
    if err is not None or user is None:
        return err  # type: ignore[return-value]
    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]
    family_mgr: FamilyUserManager = request.app["family"]
    info = family_mgr.serialize_user_for_member(user, ch.is_phone_online())
    info["role"] = "family"
    info["deviceId"] = ch.device_id
    info["ok"] = True
    return web.json_response(info)


async def handle_family_http(request: web.Request) -> web.Response:
    user, err = _auth_family_request(request)
    if err is not None or user is None:
        return err  # type: ignore[return-value]
    if request.method in ("POST", "PATCH", "PUT", "DELETE"):
        csrf_err = _check_same_origin(request)
        if csrf_err is not None:
            return csrf_err

    # Traversal guard matches /c/{CLI_KEY}/api/ (inspect raw_path too)
    low_path = f"{request.raw_path} {request.path}".lower()
    if any(bad in low_path for bad in ("//", "/../", "\\", "%2e", "%5c")) or request.path.endswith("/.."):
        return web.json_response({"success": False, "error": "Invalid request: directory traversal not allowed"}, status=400)

    raw_endpoint = request.match_info.get("endpoint", "")
    full_endpoint = normalize_api_endpoint(f"/api/{raw_endpoint}" if raw_endpoint else "/api")
    if not full_endpoint:
        return web.json_response({"success": False, "error": "Invalid request: directory traversal not allowed"}, status=400)

    payload = await _parse_request_payload(request)
    if "endpoint" in payload and normalize_api_endpoint(str(payload.get("endpoint", ""))) != full_endpoint:
        return web.json_response({"success": False, "error": "Forbidden: mismatched payload endpoint override"}, status=403)

    family_mgr: FamilyUserManager = request.app["family"]
    allowed, reason = family_mgr.authorize_request(user, full_endpoint, method=request.method, payload=payload)
    if not allowed:
        return web.json_response({"success": False, "error": reason}, status=403)

    ch, dev_err = _resolve_channel(request, create=False)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    family_mgr.mark_user_activity(user["id"])
    caller_tok = _extract_bearer_or_query_token(request)
    rpc_token = family_mgr.resolve_phone_token(caller_tok, device_id=ch.device_id)

    status_code, result = await _forward_http_rpc(ch, full_endpoint, payload, rpc_token)
    return web.json_response(result, status=status_code)


async def handle_family_ws(request: web.Request) -> web.WebSocketResponse:
    user, err = _auth_family_request(request)
    if err is not None or user is None:
        return err  # type: ignore[return-value]

    ch, dev_err = _resolve_channel(request, create=True)
    if dev_err is not None or ch is None:
        return dev_err  # type: ignore[return-value]

    if not ch.register_family_precheck():
        return web.Response(status=429, text="Too Many Requests: Family socket limit reached")

    ws = web.WebSocketResponse(
        max_msg_size=MAX_PAYLOAD_SIZE,
        heartbeat=HEARTBEAT_INTERVAL,
        autoping=True,
    )
    await ws.prepare(request)
    ch.active_family_sockets.add(ws)
    logger.info("Family client connected [device=%s]", ch.device_id)

    msg_limiter = SlidingRateLimiter(limit=WS_MSG_RATE_LIMIT, window=1.0)
    ping_limiter = SlidingRateLimiter(limit=WS_PING_RATE_LIMIT, window=1.0)
    has_received_first = False
    family_mgr: FamilyUserManager = request.app["family"]
    user_key = user["key"]

    try:
        while True:
            if not has_received_first:
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=HANDSHAKE_TIMEOUT)
                except asyncio.TimeoutError:
                    await ws.close(code=1008, message=b"Handshake timeout")
                    break
                has_received_first = True
            else:
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=IDLE_CLI_TIMEOUT)
                except asyncio.TimeoutError:
                    await ws.close(code=1000, message=b"Idle timeout")
                    break

            now = time.time()
            if not msg_limiter.allow(now):
                await ws.close(code=1008, message=b"Policy Violation: Message rate limit exceeded")
                break

            if msg.type == WSMsgType.TEXT:
                try:
                    data = json.loads(msg.data)
                    if not isinstance(data, dict):
                        continue
                except Exception:
                    continue

                # Re-verify user hasn't been disabled, rotated, or expired mid-session
                cur_user, status_reason = family_mgr.authenticate_key(user_key)
                if cur_user is None or status_reason != "ok":
                    await ws.close(code=1008, message=b"Access revoked or expired")
                    break

                msg_type = str(data.get("type", "")).upper()
                if msg_type in ("PING", "HEARTBEAT"):
                    if not ping_limiter.allow(now):
                        await ws.close(code=1008, message=b"Policy Violation: Ping flood")
                        break
                    now_ms = int(now * 1000)
                    ping_id = data.get("pingId") or data.get("id") or "hb"
                    await ws.send_str(json.dumps({
                        "type": "PONG",
                        "timestamp": now_ms,
                        "sessionId": sanitize_log_string(data.get("sessionId", "")),
                        "pingId": sanitize_log_string(ping_id),
                        "requestTimestamp": data.get("timestamp", now_ms),
                    }))
                    continue

                req_id = data.get("requestId") or data.get("reqId") or f"req_{uuid.uuid4().hex[:12]}"
                if msg_type != "HTTP_RPC":
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": f"403 Forbidden: Command type '{sanitize_log_string(msg_type)}' not permitted for family access",
                    }))
                    continue

                ep = normalize_api_endpoint(str(data.get("endpoint", "")))
                if not ep:
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "400 Bad Request: Invalid endpoint",
                    }))
                    continue

                allowed, deny_reason = family_mgr.authorize_request(cur_user, ep, method="GET", payload=data)
                if not allowed:
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": deny_reason,
                    }))
                    continue

                if not ch.is_phone_online() or ch.phone_ws is None:
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Phone offline or disconnected from relay",
                    }))
                    continue

                family_mgr.mark_user_activity(cur_user["id"])
                clean_pkt = {
                    k: v for k, v in data.items()
                    if k not in ("_socketClientIp", "_isMasterTokenAuth")
                }
                clean_pkt["type"] = "HTTP_RPC"
                clean_pkt["endpoint"] = ep
                clean_pkt["requestId"] = req_id
                clean_pkt["reqId"] = req_id
                clean_pkt["token"] = family_mgr.resolve_phone_token(str(data.get("token", "")), device_id=ch.device_id)

                alt_id = data.get("reqId") if data.get("requestId") else None
                if not ch.register_request(req_id, ws, alt_id=alt_id):
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Server busy",
                    }))
                    continue

                try:
                    await ch.phone_ws.send_str(json.dumps(clean_pkt))
                    ch.last_phone_activity = now
                except Exception:
                    ch.pop_pending(req_id, alt_id)
                    await ws.send_str(json.dumps({
                        "type": "HTTP_RPC_RESULT",
                        "requestId": req_id,
                        "reqId": req_id,
                        "success": False,
                        "error": "Phone offline or disconnected from relay",
                    }))

            elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                break
    except Exception:
        pass
    finally:
        ch.unregister_family(ws)

    return ws


# -----------------------------------------------------------------------------
# Application Setup & Entrypoint
# -----------------------------------------------------------------------------
async def on_startup(app: web.Application) -> None:
    relay: PrivateRelay = app["relay"]
    await relay.start_tasks()
    logger.info("Server started on port %d", PORT)


async def on_cleanup(app: web.Application) -> None:
    relay: PrivateRelay = app["relay"]
    await relay.stop_tasks()
    for ch in list(relay.channels.values()):
        if ch.phone_ws and not ch.phone_ws.closed:
            try:
                await ch.phone_ws.close(code=1001)
            except Exception:
                pass


def _register_channel_routes(app: web.Application, pfx: str = "") -> None:
    """Registers all phone, CLI, and scoped family routes at root or `/d/{device}` prefix."""
    app.router.add_get(f"{pfx}/health", handle_health)
    app.router.add_get(f"{pfx}/health/", handle_health)
    app.router.add_head(f"{pfx}/health", handle_health)
    app.router.add_get(f"{pfx}/healthz", handle_health)
    app.router.add_get(f"{pfx}/healthz/", handle_health)
    app.router.add_get(f"{pfx}/ping", handle_health)
    app.router.add_get(f"{pfx}/ping/", handle_health)

    app.router.add_get(rf"{pfx}/c/{{key}}/health", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/health/", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/status", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/status/", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/ping", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/ping/", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/api/health", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/api/health/", handle_cli_health)
    app.router.add_get(rf"{pfx}/c/{{key}}/devices", handle_cli_devices)

    app.router.add_get(rf"{pfx}/c/{{key}}/family", handle_family_admin_page)
    app.router.add_get(rf"{pfx}/c/{{key}}/family/", handle_family_admin_page)
    app.router.add_get(rf"{pfx}/c/{{key}}/admin", handle_family_admin_page)
    app.router.add_get(rf"{pfx}/c/{{key}}/family/scopes", handle_family_scopes)
    app.router.add_get(rf"{pfx}/c/{{key}}/family/users", handle_family_users_list)
    app.router.add_post(rf"{pfx}/c/{{key}}/family/users", handle_family_user_create)
    app.router.add_patch(rf"{pfx}/c/{{key}}/family/users/{{uid}}", handle_family_user_update)
    app.router.add_post(rf"{pfx}/c/{{key}}/family/users/{{uid}}/update", handle_family_user_update)
    app.router.add_post(rf"{pfx}/c/{{key}}/family/users/{{uid}}/rotate", handle_family_user_rotate)
    app.router.add_delete(rf"{pfx}/c/{{key}}/family/users/{{uid}}", handle_family_user_delete)
    app.router.add_post(rf"{pfx}/c/{{key}}/family/users/{{uid}}/delete", handle_family_user_delete)
    app.router.add_get(rf"{pfx}/c/{{key}}/family/device-token", handle_family_device_token)
    app.router.add_post(rf"{pfx}/c/{{key}}/family/device-token", handle_family_device_token)
    app.router.add_get(rf"{pfx}/c/{{key}}/family/export-env", handle_family_export_env)

    app.router.add_get(rf"{pfx}/p/{{key}}/health", handle_phone_health)
    app.router.add_get(rf"{pfx}/p/{{key}}/health/", handle_phone_health)
    app.router.add_get(rf"{pfx}/p/{{key}}/ping", handle_phone_health)
    app.router.add_get(rf"{pfx}/p/{{key}}/ping/", handle_phone_health)
    app.router.add_get(rf"{pfx}/p/{{key}}/status", handle_phone_health)
    app.router.add_get(rf"{pfx}/p/{{key}}/status/", handle_phone_health)

    app.router.add_get(rf"{pfx}/p/{{key}}/ws", handle_phone_ws)
    app.router.add_get(rf"{pfx}/p/{{key}}/ws/", handle_phone_ws)
    app.router.add_get(rf"{pfx}/p/{{key}}", handle_phone_ws)
    app.router.add_get(rf"{pfx}/p/{{key}}/", handle_phone_ws)

    app.router.add_get(rf"{pfx}/c/{{key}}/ws", handle_cli_ws)
    app.router.add_get(rf"{pfx}/c/{{key}}/ws/", handle_cli_ws)
    app.router.add_get(rf"{pfx}/c/{{key}}", handle_cli_ws)
    app.router.add_get(rf"{pfx}/c/{{key}}/", handle_cli_ws)
    app.router.add_get(f"{pfx}/ws", handle_cli_ws)
    app.router.add_get(f"{pfx}/ws/", handle_cli_ws)

    app.router.add_get(rf"{pfx}/c/{{key}}/send_cmd.py", handle_cli_http)

    app.router.add_get(rf"{pfx}/c/{{key}}/api/{{endpoint:.*}}", handle_cli_http)
    app.router.add_post(rf"{pfx}/c/{{key}}/api/{{endpoint:.*}}", handle_cli_http)
    app.router.add_get(rf"{pfx}/c/{{key}}/api", handle_cli_http)
    app.router.add_post(rf"{pfx}/c/{{key}}/api", handle_cli_http)

    for scope_pfx in ("u", "f"):
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}", handle_family_portal_page)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/", handle_family_portal_page)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/me", handle_family_me)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/profile", handle_family_me)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/status", handle_family_me)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/health", handle_family_me)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/ping", handle_family_me)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/ws", handle_family_ws)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/ws/", handle_family_ws)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/api/{{endpoint:.*}}", handle_family_http)
        app.router.add_post(rf"{pfx}/{scope_pfx}/{{key}}/api/{{endpoint:.*}}", handle_family_http)
        app.router.add_get(rf"{pfx}/{scope_pfx}/{{key}}/api", handle_family_http)
        app.router.add_post(rf"{pfx}/{scope_pfx}/{{key}}/api", handle_family_http)


def create_app() -> web.Application:
    shield = ProbeShield()
    relay = PrivateRelay(shield)
    family_mgr = FamilyUserManager(
        store_path=FAMILY_STORE_PATH,
        reserved_key_checker=lambda k: check_phone_key(k) or check_cli_key(k),
    )

    app = web.Application(
        client_max_size=MAX_PAYLOAD_SIZE,
        middlewares=[single_owner_middleware]
    )
    app["shield"] = shield
    app["relay"] = relay
    app["family"] = family_mgr
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    # Register default channel routes and isolated multi-device `/d/{device}/...` routes
    _register_channel_routes(app, "")
    _register_channel_routes(app, r"/d/{device}")

    # Browser Root & Member Sign-In UI
    app.router.add_get("/", handle_root_browser_portal)
    for login_path in ("/members", "/members/", "/member", "/member/", "/portal", "/portal/"):
        app.router.add_get(login_path, handle_member_login_page)
    app.router.add_post("/members/auth", handle_member_login_auth)
    app.router.add_post("/portal/auth", handle_member_login_auth)

    return app


def main() -> None:
    app = create_app()
    web.run_app(
        app,
        host=HOST,
        port=PORT,
        access_log=None
    )


if __name__ == "__main__":
    main()
