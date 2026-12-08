#!/usr/bin/env python3
"""
Family User Access Control, Scoped RBAC & Web Viewer Portal for Render Relay Bridge.

Provides:
- Granular capability scopes & presets (including read-only 'network_traffic_view')
- Constant-time key authentication, expiry, enable/disable, key rotation & custom endpoint filters
- Persistence via runtime JSON store (.family_users.json) + optional FAMILY_USERS_JSON env var
- Self-contained, XSS-hardened HTML Admin Manager (/c/{CLI_KEY}/family)
- Self-contained, XSS-hardened Scoped Family Viewer Portal (/u/{USER_KEY})
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

# -----------------------------------------------------------------------------
# Scopes, Endpoints & Presets
# -----------------------------------------------------------------------------

# Read-only endpoints where query parameters may legitimately be sent via POST
READ_ONLY_POST_ALLOWED: Set[str] = {
    "/api/network/app/inspect",
    "/api/network/app",
    "/api/network/apps",
    "/api/network/per-app",
    "/api/network/browsing",
    "/api/network/connections",
    "/api/network/moderation/inspect-site",
    "/api/network/inspect-site",
    "/api/network/moderation/logs",
    "/api/network/moderation/analytics",
    "/api/network/diag/ping",
    "/api/network/diag/dns",
    "/api/network/diag/port",
    "/api/apps/usage",
    "/api/apps/usage/stats",
    "/api/apps/guard/info",
    "/api/apps/info",
    "/api/ui/tree",
}

MAX_PASSCODE_FAILURES = 5
PASSCODE_LOCKOUT_SEC = 900.0
_DUMMY_SALT = "0" * 32
_DUMMY_HASH = "0" * 64

# Mutating endpoints blocked unconditionally whenever user.read_only is True,
# even if custom allowed_endpoints are edited manually.
MUTATING_ENDPOINTS: Set[str] = {
    "/api/network/moderation/block",
    "/api/network/moderation/unblock",
    "/api/network/moderation/service",
    "/api/network/moderation/category",
    "/api/network/moderation/private-dns",
    "/api/network/private-dns",
    "/api/network/moderation/block-screen",
    "/api/network/block-screen",
    "/api/network/app/block",
    "/api/network/app/unblock",
    "/api/adult-shield/policy",
    "/api/adult-shield/config",
    "/api/adult-shield/unlock",
    "/api/adult-shield/pin",
    "/api/adult-shield/scan",
    "/api/apps/guard/block",
    "/api/apps/block",
    "/api/apps/guard/unblock",
    "/api/apps/unblock",
    "/api/apps/guard/uninstall",
    "/api/apps/uninstall",
    "/api/apps/guard/force-stop",
    "/api/apps/force-stop",
    "/api/apps/kill",
    "/api/apps/guard/policy",
    "/api/apps/policy",
    "/api/apps/guard/settings",
    "/api/apps/settings",
    "/api/apps/guard/events/clear",
    "/api/apps/events/clear",
    "/api/apps/usage/limit/set",
    "/api/apps/usage/limit",
    "/api/apps/usage/limit/remove",
    "/api/apps/apk/install",
    "/api/apps/apk/backup",
    "/api/app/launch",
    "/api/app/hide",
    "/api/app/unhide",
    "/api/app/show",
    "/api/shell",
    "/api/shell/exec",
    "/api/fs/write",
    "/api/fs/delete",
    "/api/ui/action",
    "/api/accessibility/tap",
    "/api/accessibility/swipe",
    "/api/accessibility/key",
    "/api/accessibility/text",
    "/api/clipboard/set",
    "/api/system/toggle",
    "/api/system/action",
    "/api/security/lockdown",
    "/api/security/revoke",
    "/api/security/mode",
    "/api/security/pair/approve",
    "/api/security/pair/deny",
    "/api/security/pair/register",
    "/api/pair/register",
    "/api/media/control",
    "/api/toast",
    "/api/tts",
    "/api/volume",
    "/api/audio/volume",
    "/api/audio/ringer_mode",
    "/api/audio/play",
    "/api/audio/stop",
    "/api/audio/play_file",
    "/api/hud/state",
    "/api/hud/patch",
    "/api/hud/approval",
    "/api/hud/hide",
    "/api/hud/reset",
    "/api/hud/pointer",
    "/api/hud/window/action",
    "/api/automation/rules/add",
    "/api/automation/rules/remove",
    "/api/automation/rules/toggle",
    "/api/automation/rules/test",
    "/api/automation/rules/run",
}

SCOPE_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "network_traffic_view": {
        "id": "network_traffic_view",
        "label": "Network Traffic (View Only)",
        "category": "Network",
        "read_only": True,
        "description": (
            "View live bandwidth, per-app network traffic, browsing destinations, "
            "firewall status, domain analytics, rules, and blocked logs (read-only)."
        ),
        "endpoints": (
            "/api/network",
            "/api/network/status",
            "/api/network/speed",
            "/api/network/bandwidth",
            "/api/network/apps",
            "/api/network/per-app",
            "/api/network/app",
            "/api/network/app/inspect",
            "/api/network/browsing",
            "/api/network/connections",
            "/api/network/moderation/status",
            "/api/network/moderation/rules",
            "/api/network/moderation/logs",
            "/api/network/moderation/categories",
            "/api/network/moderation/analytics",
            "/api/network/moderation/inspect-site",
            "/api/network/inspect-site",
            "/api/network/moderation/export",
            "/api/network/export",
            "/api/network/logs/export",
        ),
    },
    "network_diag": {
        "id": "network_diag",
        "label": "Network Diagnostics (Read-Only)",
        "category": "Network",
        "read_only": True,
        "description": "Run non-destructive ping, DNS lookup, and port reachability checks.",
        "endpoints": (
            "/api/network/diag/ping",
            "/api/network/diag/dns",
            "/api/network/diag/port",
        ),
    },
    "network_control": {
        "id": "network_control",
        "label": "Network & Firewall Control",
        "category": "Network (Control)",
        "read_only": False,
        "description": "Block/unblock domains, IPs, and app internet access; toggle DNS filter & categories.",
        "endpoints": (
            "/api/network/moderation/block",
            "/api/network/moderation/unblock",
            "/api/network/moderation/service",
            "/api/network/moderation/category",
            "/api/network/moderation/private-dns",
            "/api/network/private-dns",
            "/api/network/moderation/block-screen",
            "/api/network/block-screen",
            "/api/network/app/block",
            "/api/network/app/unblock",
        ),
    },
    "device_status_view": {
        "id": "device_status_view",
        "label": "Device Health & Battery (View Only)",
        "category": "Device",
        "read_only": True,
        "description": "View battery level, thermal/device status, sensors, and display info.",
        "endpoints": (
            "/api/health",
            "/api/device",
            "/api/battery",
            "/api/battery/status",
            "/api/sensors",
            "/api/display",
            "/api/system/status",
        ),
    },
    "location_view": {
        "id": "location_view",
        "label": "Location Tracker (View Only)",
        "category": "Safety",
        "read_only": True,
        "description": "View device GPS coordinates and timeline location history.",
        "endpoints": (
            "/api/location",
            "/api/gps",
            "/api/location/get",
            "/api/location/live",
            "/api/location/track",
            "/api/gps/live",
            "/api/vault/location",
            "/api/timeline/location",
        ),
    },
    "apps_view": {
        "id": "apps_view",
        "label": "Installed Apps & Usage (View Only)",
        "category": "Apps",
        "read_only": True,
        "description": "View installed apps, AppGuard status/events, and daily usage stats.",
        "endpoints": (
            "/api/app/list",
            "/api/apps/guard",
            "/api/apps/guard/status",
            "/api/apps/guard/info",
            "/api/apps/info",
            "/api/apps/guard/events",
            "/api/apps/events",
            "/api/apps/usage",
            "/api/apps/usage/stats",
        ),
    },
    "apps_control": {
        "id": "apps_control",
        "label": "AppGuard & Usage Limits Control",
        "category": "Apps (Control)",
        "read_only": False,
        "description": "Block/unblock apps, set usage limits, force-stop, or launch apps.",
        "endpoints": (
            "/api/apps/guard/block",
            "/api/apps/block",
            "/api/apps/guard/unblock",
            "/api/apps/unblock",
            "/api/apps/guard/force-stop",
            "/api/apps/force-stop",
            "/api/apps/guard/policy",
            "/api/apps/policy",
            "/api/apps/usage/limit",
            "/api/apps/usage/limit/set",
            "/api/apps/usage/limit/remove",
            "/api/app/launch",
        ),
    },
    "security_view": {
        "id": "security_view",
        "label": "Security & Adult Shield (View Only)",
        "category": "Safety",
        "read_only": True,
        "description": "View security shield status, Adult Shield status/logs, and unlock alerts.",
        "endpoints": (
            "/api/security/status",
            "/api/adult-shield",
            "/api/adult-shield/status",
            "/api/network/moderation/adult-shield",
            "/api/adult-shield/logs",
            "/api/adult-shield/violations",
            "/api/security/unlock/status",
            "/api/security/unlock/logs",
            "/api/security/intruder/status",
        ),
    },
    "screen_view": {
        "id": "screen_view",
        "label": "Screen & UI Tree (View Only)",
        "category": "Visual",
        "read_only": True,
        "description": "Capture screen snapshots or read UI hierarchy without performing taps.",
        "endpoints": (
            "/api/screen/capture",
            "/api/screenshot",
            "/api/ui/tree",
            "/api/accessibility/inspect",
        ),
    },
    "media_control": {
        "id": "media_control",
        "label": "Media, Volume & Toast Control",
        "category": "Control",
        "read_only": False,
        "description": "Send toast notifications, TTS announcements, media play/pause, and volume changes.",
        "endpoints": (
            "/api/toast",
            "/api/tts",
            "/api/media/control",
            "/api/volume",
            "/api/audio/volume",
            "/api/audio/stop",
        ),
    },
    "hud_view": {
        "id": "hud_view",
        "label": "Agy HUD Status (View Only)",
        "category": "HUD",
        "read_only": True,
        "description": "Poll HUD status and open windows read-only.",
        "endpoints": (
            "/api/hud/poll",
            "/api/hud/windows",
            "/api/hud/apps",
        ),
    },
}

ROLE_PRESETS: Dict[str, Dict[str, Any]] = {
    "network_traffic_view": {
        "id": "network_traffic_view",
        "label": "Network Traffic (View Only)",
        "description": "Restricted solely to viewing network speed, per-app traffic, browsing activity, and firewall logs.",
        "scopes": ["network_traffic_view"],
        "read_only": True,
    },
    "network_observer": {
        "id": "network_observer",
        "label": "Network Observer + Diagnostics (View Only)",
        "description": "View network traffic/logs plus ping, DNS, and port diagnostics.",
        "scopes": ["network_traffic_view", "network_diag"],
        "read_only": True,
    },
    "network_admin": {
        "id": "network_admin",
        "label": "Network & Firewall Manager",
        "description": "View network traffic AND block/unblock domains, apps, and DNS filter categories.",
        "scopes": ["network_traffic_view", "network_diag", "network_control"],
        "read_only": False,
    },
    "location_viewer": {
        "id": "location_viewer",
        "label": "Location Tracker (View Only)",
        "description": "Restricted solely to checking device GPS & timeline location.",
        "scopes": ["location_view"],
        "read_only": True,
    },
    "device_health_viewer": {
        "id": "device_health_viewer",
        "label": "Device & Apps Health (View Only)",
        "description": "View battery, device health, installed apps, and app usage time.",
        "scopes": ["device_status_view", "apps_view"],
        "read_only": True,
    },
    "family_safety_viewer": {
        "id": "family_safety_viewer",
        "label": "Family Safety Dashboard (View Only)",
        "description": "View network traffic, device location, device health, and security/shield logs.",
        "scopes": ["network_traffic_view", "location_view", "device_status_view", "security_view"],
        "read_only": True,
    },
}


def validate_secret_key_format(key: str) -> Optional[str]:
    """Validates key length, forbidden URL chars, and entropy. Returns error text or None."""
    if not key or len(key) < 24:
        return "Key must be at least 24 characters long."
    if len(key) > 128:
        return "Key must be at most 128 characters long."
    if any(c in key for c in (" ", "\t", "\n", "\r", "/", "\\", "?", "#", "&", "%", "\0")):
        return "Key contains forbidden whitespace or URL delimiter characters."
    if len(set(key)) < 8:
        return "Key has insufficient entropy (at least 8 distinct characters required)."
    return None


def normalize_api_endpoint(raw_endpoint: str) -> Optional[str]:
    """
    Strictly normalizes and sanitizes a KaVach API endpoint path.
    Returns normalized '/api/...' lowercase path, or None if invalid/traversal attempt.
    """
    if not isinstance(raw_endpoint, str):
        return None
    ep = raw_endpoint.strip()
    if not ep:
        return None
    low = ep.lower()
    if any(bad in low for bad in ("..", "//", "\\", "\0", "?", "#", "%2e", "%2f", "%5c")):
        return None
    if not low.startswith("/"):
        low = "/" + low
    if not (low == "/api" or low.startswith("/api/")):
        return None
    return low.rstrip("/") or "/api"


# -----------------------------------------------------------------------------
# Family User Store & Authorization Engine
# -----------------------------------------------------------------------------

class FamilyUserManager:
    """Thread-safe / asyncio-safe in-memory + disk/env manager for scoped family users."""

    def __init__(
        self,
        store_path: str,
        reserved_key_checker: Callable[[str], bool],
    ):
        self.store_path = os.path.expanduser(store_path)
        self._is_reserved_key = reserved_key_checker
        self.users: Dict[str, Dict[str, Any]] = {}
        self.device_token: str = os.environ.get("DEVICE_TOKEN", "").strip()
        self.device_token_source: str = "env" if self.device_token else ""
        self.device_tokens: Dict[str, str] = {"default": self.device_token} if self.device_token else {}
        self.device_token_sources: Dict[str, str] = {"default": "env"} if self.device_token else {}
        self.auto_sync_device_token: bool = os.environ.get("AUTO_SYNC_DEVICE_TOKEN", "1").strip().lower() not in (
            "0", "false", "no", "off"
        )
        self._load_initial_state()

    def _load_initial_state(self) -> None:
        # 1. Disk store (persists during container lifecycle or Render persistent disk)
        if self.store_path and os.path.exists(self.store_path):
            try:
                with open(self.store_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    if not self.device_token and isinstance(raw.get("device_token"), str):
                        tok = raw["device_token"].strip()
                        if tok:
                            self.device_token = tok
                            self.device_token_source = "store"
                            self.device_tokens["default"] = tok
                            self.device_token_sources["default"] = "store"
                    raw_dev_toks = raw.get("device_tokens")
                    if isinstance(raw_dev_toks, dict):
                        for did, dtok in raw_dev_toks.items():
                            clean_did = str(did or "").strip().lower()
                            clean_dtok = str(dtok or "").strip()
                            if clean_did and clean_dtok and clean_did not in self.device_tokens:
                                self.device_tokens[clean_did] = clean_dtok
                                self.device_token_sources[clean_did] = "store"
                    raw_users = raw.get("users")
                    if isinstance(raw_users, list):
                        for item in raw_users:
                            self._ingest_user_record(item)
                    elif isinstance(raw_users, dict):
                        for item in raw_users.values():
                            self._ingest_user_record(item)
            except Exception:
                pass

        # 2. Optional FAMILY_USERS_JSON env var overrides/seeds across Render redeploys
        env_json = os.environ.get("FAMILY_USERS_JSON", "").strip()
        if env_json:
            try:
                parsed = json.loads(env_json)
                items = parsed.values() if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
                for item in items:
                    self._ingest_user_record(item)
            except Exception:
                pass

    def _ingest_user_record(self, item: Any) -> None:
        if not isinstance(item, dict):
            return
        user_key = str(item.get("key") or item.get("user_key") or "").strip()
        if validate_secret_key_format(user_key) is not None:
            return
        if self._is_reserved_key(user_key):
            return
        uid = str(item.get("id") or f"usr_{secrets.token_hex(6)}").strip()
        if any(u["id"] == uid for u in self.users.values()):
            return
        scopes = self._sanitize_scopes(item.get("scopes") or [])
        allowed_eps = self._sanitize_endpoint_list(item.get("allowed_endpoints") or [])
        denied_eps = self._sanitize_endpoint_list(item.get("denied_endpoints") or [])
        if not scopes and not allowed_eps:
            scopes = ["network_traffic_view"]
        read_only = self._resolve_read_only(scopes, item.get("read_only", item.get("readOnly")))
        now = time.time()
        self.users[uid] = {
            "id": uid,
            "name": self._sanitize_name(item.get("name") or "Family Member"),
            "key": user_key,
            "preset": str(item.get("preset") or ""),
            "scopes": scopes,
            "allowed_endpoints": allowed_eps,
            "denied_endpoints": denied_eps,
            "read_only": read_only,
            "enabled": bool(item.get("enabled", True)),
            "passcode_salt": str(item.get("passcode_salt") or ""),
            "passcode_hash": str(item.get("passcode_hash") or ""),
            "created_at": float(item.get("created_at", now)),
            "expires_at": float(item["expires_at"]) if item.get("expires_at") else None,
            "last_seen": float(item["last_seen"]) if item.get("last_seen") else None,
            "request_count": int(item.get("request_count", 0)),
        }

    def _save_state(self) -> None:
        if not self.store_path:
            return
        try:
            parent = os.path.dirname(self.store_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "device_token": self.device_token,
                "device_tokens": dict(self.device_tokens),
                "users": list(self.users.values()),
            }
            tmp_path = f"{self.store_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.store_path)
        except Exception:
            pass

    @staticmethod
    def _sanitize_name(raw: Any) -> str:
        text = str(raw or "").strip()
        text = "".join(ch for ch in text if ch.isprintable() and ch not in "\r\n\t")
        return text[:64] or "Family Member"

    @staticmethod
    def _sanitize_scopes(raw_scopes: Any) -> List[str]:
        if isinstance(raw_scopes, str):
            raw_list = [s.strip() for s in raw_scopes.split(",") if s.strip()]
        elif isinstance(raw_scopes, (list, tuple, set)):
            raw_list = [str(s).strip() for s in raw_scopes if str(s).strip()]
        else:
            raw_list = []
        valid: List[str] = []
        for s in raw_list:
            if s in SCOPE_DEFINITIONS and s not in valid:
                valid.append(s)
        return valid

    @staticmethod
    def _sanitize_endpoint_list(raw_eps: Any) -> List[str]:
        if isinstance(raw_eps, str):
            raw_list = [s.strip() for s in raw_eps.split(",") if s.strip()]
        elif isinstance(raw_eps, (list, tuple, set)):
            raw_list = [str(s).strip() for s in raw_eps if str(s).strip()]
        else:
            raw_list = []
        out: List[str] = []
        for item in raw_list:
            norm = normalize_api_endpoint(item)
            if norm and norm not in out:
                out.append(norm)
        return out

    @staticmethod
    def _resolve_read_only(scopes: List[str], requested: Any = None) -> bool:
        has_write_scope = any(not SCOPE_DEFINITIONS[s]["read_only"] for s in scopes if s in SCOPE_DEFINITIONS)
        if requested is not None:
            if bool(requested):
                return True
            return not has_write_scope
        return not has_write_scope

    @staticmethod
    def _hash_passcode(passcode: str, salt: Optional[str] = None) -> Tuple[str, str]:
        clean = str(passcode or "").strip()
        if not clean:
            return "", ""
        use_salt = salt or secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac("sha256", clean.encode("utf-8"), use_salt.encode("utf-8"), 100_000).hex()
        return use_salt, digest

    @staticmethod
    def _verify_passcode(passcode: str, salt: str, expected_hash: str) -> bool:
        if not passcode or not salt or not expected_hash:
            return False
        _, cand_hash = FamilyUserManager._hash_passcode(passcode, salt)
        return hmac.compare_digest(cand_hash.encode("utf-8"), expected_hash.encode("utf-8"))

    def authenticate_member_credentials(self, name: str, passcode: str) -> Tuple[Optional[Dict[str, Any]], str]:
        """
        Authenticates a member by Name + Passcode with timing normalization
        and per-account brute-force lockout (5 failures -> 15 min lock).
        """
        clean_name = self._sanitize_name(name).lower()
        clean_pass = str(passcode or "").strip()
        if not clean_name or not clean_pass:
            return None, "invalid"

        now = time.time()
        matched: Optional[Dict[str, Any]] = None
        name_matched_user: Optional[Dict[str, Any]] = None

        for u in list(self.users.values()):
            u_salt = str(u.get("passcode_salt") or "") or _DUMMY_SALT
            u_hash = str(u.get("passcode_hash") or "") or _DUMMY_HASH
            name_ok = hmac.compare_digest(clean_name.encode("utf-8"), u["name"].strip().lower().encode("utf-8"))
            if name_ok:
                name_matched_user = u
            # Always perform PBKDF2 work regardless of whether user has passcode to blunt timing leaks
            pass_ok = self._verify_passcode(clean_pass, u_salt, u_hash)
            if name_ok and pass_ok and u.get("passcode_hash"):
                matched = u

        if not self.users:
            self._verify_passcode(clean_pass, _DUMMY_SALT, _DUMMY_HASH)

        # Check lockout on name-matched account before revealing result
        if name_matched_user is not None:
            locked_until = float(name_matched_user.get("locked_until") or 0.0)
            if now < locked_until:
                return None, "locked"

        if matched is None:
            if name_matched_user is not None:
                fails = int(name_matched_user.get("auth_failures", 0)) + 1
                name_matched_user["auth_failures"] = fails
                if fails >= MAX_PASSCODE_FAILURES:
                    name_matched_user["locked_until"] = now + PASSCODE_LOCKOUT_SEC
                    name_matched_user["auth_failures"] = 0
            return None, "invalid"

        matched["auth_failures"] = 0
        matched["locked_until"] = 0.0
        if not matched.get("enabled", True):
            return None, "disabled"
        exp = matched.get("expires_at")
        if exp is not None and now > float(exp):
            return None, "expired"
        return matched, "ok"

    def _generate_unique_key(self) -> str:
        for _ in range(16):
            cand = f"fam_{secrets.token_hex(20)}"
            if self._is_reserved_key(cand):
                continue
            if any(hmac.compare_digest(cand.encode("utf-8"), u["key"].encode("utf-8")) for u in self.users.values()):
                continue
            return cand
        raise RuntimeError("Failed to generate unique family key")

    def authenticate_key(self, candidate: str) -> Tuple[Optional[Dict[str, Any]], str]:
        """
        Constant-time scan across all family users.
        Returns (user_dict_or_None, reason_code).
        reason_code is one of: 'ok', 'invalid', 'disabled', 'expired'.
        """
        if not candidate or len(candidate) < 24:
            return None, "invalid"
        cand_bytes = candidate.encode("utf-8")
        matched: Optional[Dict[str, Any]] = None
        for u in list(self.users.values()):
            if hmac.compare_digest(cand_bytes, u["key"].encode("utf-8")):
                matched = u
        if matched is None:
            return None, "invalid"
        if not matched.get("enabled", True):
            return None, "disabled"
        exp = matched.get("expires_at")
        if exp is not None and time.time() > float(exp):
            return None, "expired"
        return matched, "ok"

    def effective_allowed_endpoints(self, user: Dict[str, Any]) -> Set[str]:
        allowed: Set[str] = set()
        for scope_id in user.get("scopes", []):
            sdef = SCOPE_DEFINITIONS.get(scope_id)
            if sdef:
                allowed.update(sdef["endpoints"])
        for ep in user.get("allowed_endpoints", []):
            norm = normalize_api_endpoint(ep)
            if norm:
                allowed.add(norm)
        for denied in user.get("denied_endpoints", []):
            allowed.discard(denied)
        if user.get("read_only", True):
            allowed.difference_update(MUTATING_ENDPOINTS)
        return allowed

    def authorize_request(
        self,
        user: Dict[str, Any],
        endpoint: str,
        method: str = "GET",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        """Enforces endpoint allowlist, read-only guards, and anti-mutation checks."""
        norm = normalize_api_endpoint(endpoint)
        if not norm:
            return False, "Invalid API endpoint"

        allowed = self.effective_allowed_endpoints(user)
        if user.get("read_only", True):
            if norm in MUTATING_ENDPOINTS:
                return False, f"403 Forbidden: Read-only access — '{norm}' is a restricted control endpoint."
            upper_method = method.upper()
            if upper_method == "POST" and norm not in READ_ONLY_POST_ALLOWED:
                return False, f"403 Forbidden: Read-only access — POST is not allowed on '{norm}' (use GET)."
            if upper_method not in ("GET", "POST"):
                return False, f"403 Forbidden: Read-only access — HTTP method {method} is not allowed."
            # Prevent query/payload action overrides on dual-purpose paths
            if isinstance(payload, dict):
                act = str(payload.get("action", "")).strip().lower()
                if act in ("block", "unblock", "clear", "delete", "remove", "reset", "start", "stop", "enable", "disable"):
                    return False, f"403 Forbidden: Read-only access — action '{act}' is forbidden."

        if norm not in allowed:
            scopes_str = ", ".join(user.get("scopes", [])) or "none"
            return False, f"Forbidden: endpoint '{norm}' is outside granted scopes ({scopes_str})."

        return True, "ok"

    def mark_user_activity(self, user_id: str) -> None:
        u = self.users.get(user_id)
        if u is not None:
            u["last_seen"] = time.time()
            u["request_count"] = int(u.get("request_count", 0)) + 1

    def create_user(self, body: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if len(self.users) >= 64:
            return None, "Maximum family user limit (64) reached."

        name = self._sanitize_name(body.get("name") or "Family Member")
        preset_id = str(body.get("preset") or "").strip()
        scopes = self._sanitize_scopes(body.get("scopes") or [])
        allowed_eps = self._sanitize_endpoint_list(body.get("allowed_endpoints") or body.get("allowedEndpoints") or [])
        denied_eps = self._sanitize_endpoint_list(body.get("denied_endpoints") or body.get("deniedEndpoints") or [])

        if preset_id:
            if preset_id not in ROLE_PRESETS:
                return None, f"Unknown preset '{preset_id}'."
            preset = ROLE_PRESETS[preset_id]
            for s in preset["scopes"]:
                if s not in scopes:
                    scopes.append(s)

        if not scopes and not allowed_eps:
            preset_id = preset_id or "network_traffic_view"
            scopes = ["network_traffic_view"]

        custom_key = str(body.get("key") or body.get("user_key") or "").strip()
        if custom_key:
            err = validate_secret_key_format(custom_key)
            if err:
                return None, err
            if self._is_reserved_key(custom_key):
                return None, "Family key cannot match PHONE_KEY or CLI_KEY."
            if any(hmac.compare_digest(custom_key.encode("utf-8"), u["key"].encode("utf-8")) for u in self.users.values()):
                return None, "A user with this key already exists."
            user_key = custom_key
        else:
            user_key = self._generate_unique_key()

        req_ro = body.get("read_only") if "read_only" in body else body.get("readOnly")
        if preset_id in ROLE_PRESETS and req_ro is None and not scopes:
            req_ro = ROLE_PRESETS[preset_id]["read_only"]
        read_only = self._resolve_read_only(scopes, req_ro)

        exp_hours_raw = body.get("expires_in_hours") if "expires_in_hours" in body else body.get("expiresInHours")
        expires_at: Optional[float] = None
        if exp_hours_raw not in (None, "", 0, "0"):
            try:
                hrs = float(exp_hours_raw)
                if hrs <= 0:
                    return None, "expires_in_hours must be positive."
                expires_at = time.time() + (hrs * 3600.0)
            except (TypeError, ValueError):
                return None, "Invalid expires_in_hours value."

        passcode_raw = str(body.get("passcode") or "").strip()
        if passcode_raw and len(passcode_raw) < 4:
            return None, "Passcode must be at least 4 characters (or leave blank)."
        p_salt, p_hash = self._hash_passcode(passcode_raw) if passcode_raw else ("", "")

        uid = f"usr_{secrets.token_hex(6)}"
        now = time.time()
        record = {
            "id": uid,
            "name": name,
            "key": user_key,
            "preset": preset_id,
            "scopes": scopes,
            "allowed_endpoints": allowed_eps,
            "denied_endpoints": denied_eps,
            "read_only": read_only,
            "enabled": bool(body.get("enabled", True)),
            "passcode_salt": p_salt,
            "passcode_hash": p_hash,
            "created_at": now,
            "expires_at": expires_at,
            "last_seen": None,
            "request_count": 0,
        }
        self.users[uid] = record
        self._save_state()
        return copy.deepcopy(record), None

    def update_user(self, uid: str, body: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        rec = self.users.get(uid)
        if rec is None:
            return None, "Family user not found."

        if "name" in body:
            rec["name"] = self._sanitize_name(body.get("name"))
        if "enabled" in body:
            rec["enabled"] = bool(body.get("enabled"))
        if "preset" in body and body["preset"]:
            pid = str(body["preset"]).strip()
            if pid not in ROLE_PRESETS:
                return None, f"Unknown preset '{pid}'."
            rec["preset"] = pid
            if "scopes" not in body:
                rec["scopes"] = list(ROLE_PRESETS[pid]["scopes"])
        if "scopes" in body:
            rec["scopes"] = self._sanitize_scopes(body.get("scopes"))
        if "allowed_endpoints" in body or "allowedEndpoints" in body:
            raw_a = body.get("allowed_endpoints") if "allowed_endpoints" in body else body.get("allowedEndpoints")
            rec["allowed_endpoints"] = self._sanitize_endpoint_list(raw_a)
        if "denied_endpoints" in body or "deniedEndpoints" in body:
            raw_d = body.get("denied_endpoints") if "denied_endpoints" in body else body.get("deniedEndpoints")
            rec["denied_endpoints"] = self._sanitize_endpoint_list(raw_d)

        if not rec["scopes"] and not rec["allowed_endpoints"]:
            return None, "User must have at least one scope or allowed endpoint."

        req_ro = body.get("read_only") if "read_only" in body else body.get("readOnly")
        rec["read_only"] = self._resolve_read_only(
            rec["scopes"],
            req_ro if ("read_only" in body or "readOnly" in body) else rec.get("read_only"),
        )

        if "expires_in_hours" in body or "expiresInHours" in body:
            exp_raw = body.get("expires_in_hours") if "expires_in_hours" in body else body.get("expiresInHours")
            if exp_raw in (None, "", 0, "0"):
                rec["expires_at"] = None
            else:
                try:
                    hrs = float(exp_raw)
                    if hrs <= 0:
                        return None, "expires_in_hours must be positive."
                    rec["expires_at"] = time.time() + (hrs * 3600.0)
                except (TypeError, ValueError):
                    return None, "Invalid expires_in_hours value."

        if "passcode" in body:
            p_raw = str(body.get("passcode") or "").strip()
            if p_raw:
                if len(p_raw) < 4:
                    return None, "Passcode must be at least 4 characters."
                p_salt, p_hash = self._hash_passcode(p_raw)
                rec["passcode_salt"] = p_salt
                rec["passcode_hash"] = p_hash
            else:
                rec["passcode_salt"] = ""
                rec["passcode_hash"] = ""

        self._save_state()
        return copy.deepcopy(rec), None

    def rotate_user_key(self, uid: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        rec = self.users.get(uid)
        if rec is None:
            return None, "Family user not found."
        rec["key"] = self._generate_unique_key()
        self._save_state()
        return copy.deepcopy(rec), None

    def delete_user(self, uid: str) -> bool:
        if uid not in self.users:
            return False
        del self.users[uid]
        self._save_state()
        return True

    def set_device_token(self, token: str, source: str = "admin", device_id: str = "default") -> None:
        clean = str(token or "").strip()
        did = str(device_id or "default").strip().lower() or "default"
        if clean:
            self.device_tokens[did] = clean
            self.device_token_sources[did] = source
        else:
            self.device_tokens.pop(did, None)
            self.device_token_sources.pop(did, None)
        if did == "default":
            self.device_token = clean
            self.device_token_source = source if clean else ""
        self._save_state()

    def maybe_auto_sync_device_token(self, token: str, device_id: str = "default") -> None:
        clean = str(token or "").strip()
        if not self.auto_sync_device_token or not clean:
            return
        did = str(device_id or "default").strip().lower() or "default"
        cur_tok = self.device_tokens.get(did, "")
        cur_src = self.device_token_sources.get(did, "")
        # Never silently overwrite an env-pinned or explicit admin-pinned token
        if clean != cur_tok and cur_src in ("", "auto_sync"):
            self.device_tokens[did] = clean
            self.device_token_sources[did] = "auto_sync"
            if did == "default":
                self.device_token = clean
                self.device_token_source = "auto_sync"
            self._save_state()

    def resolve_phone_token(self, caller_token: str = "", device_id: str = "default") -> str:
        clean = str(caller_token or "").strip()
        if clean:
            return clean
        did = str(device_id or "default").strip().lower() or "default"
        return self.device_tokens.get(did) or self.device_token

    def device_token_status(self, device_id: str = "default") -> Dict[str, Any]:
        did = str(device_id or "default").strip().lower() or "default"
        tok = self.device_tokens.get(did) or (self.device_token if did == "default" else "")
        src = self.device_token_sources.get(did) or (self.device_token_source if did == "default" else "")
        masked = f"{tok[:10]}...{tok[-4:]}" if len(tok) > 16 else ("(set)" if tok else "")
        return {
            "configured": bool(tok),
            "source": src or "none",
            "autoSync": self.auto_sync_device_token,
            "masked": masked,
            "deviceId": did,
        }

    def serialize_user_for_admin(self, rec: Dict[str, Any], base_url: str = "") -> Dict[str, Any]:
        allowed = sorted(self.effective_allowed_endpoints(rec))
        portal_path = f"/u/{rec['key']}"
        api_path = f"/u/{rec['key']}/api"
        expired = bool(rec.get("expires_at") is not None and time.time() > float(rec["expires_at"]))
        return {
            "id": rec["id"],
            "name": rec["name"],
            "key": rec["key"],
            "preset": rec.get("preset", ""),
            "scopes": list(rec.get("scopes", [])),
            "allowedEndpoints": list(rec.get("allowed_endpoints", [])),
            "deniedEndpoints": list(rec.get("denied_endpoints", [])),
            "effectiveEndpointsCount": len(allowed),
            "effectiveEndpoints": allowed,
            "readOnly": bool(rec.get("read_only", True)),
            "enabled": bool(rec.get("enabled", True)),
            "hasPasscode": bool(rec.get("passcode_hash")),
            "expired": expired,
            "createdAt": rec.get("created_at"),
            "expiresAt": rec.get("expires_at"),
            "lastSeen": rec.get("last_seen"),
            "requestCount": rec.get("request_count", 0),
            "portalPath": portal_path,
            "apiPath": api_path,
            "portalUrl": f"{base_url}{portal_path}" if base_url else portal_path,
            "apiUrl": f"{base_url}{api_path}" if base_url else api_path,
        }

    def serialize_user_for_member(self, rec: Dict[str, Any], phone_online: bool) -> Dict[str, Any]:
        allowed = sorted(self.effective_allowed_endpoints(rec))
        return {
            "success": True,
            "id": rec["id"],
            "name": rec["name"],
            "scopes": list(rec.get("scopes", [])),
            "scopeLabels": [
                SCOPE_DEFINITIONS[s]["label"] for s in rec.get("scopes", []) if s in SCOPE_DEFINITIONS
            ],
            "readOnly": bool(rec.get("read_only", True)),
            "allowedEndpoints": allowed,
            "expiresAt": rec.get("expires_at"),
            "phoneConnected": phone_online,
            "deviceTokenConfigured": bool(self.device_token),
        }

    def export_env_json(self) -> str:
        compact = []
        for u in self.users.values():
            compact.append({
                "id": u["id"],
                "name": u["name"],
                "key": u["key"],
                "preset": u.get("preset", ""),
                "scopes": u.get("scopes", []),
                "allowed_endpoints": u.get("allowed_endpoints", []),
                "denied_endpoints": u.get("denied_endpoints", []),
                "read_only": u.get("read_only", True),
                "enabled": u.get("enabled", True),
                "passcode_salt": u.get("passcode_salt", ""),
                "passcode_hash": u.get("passcode_hash", ""),
                "expires_at": u.get("expires_at"),
            })
        return json.dumps(compact, separators=(",", ":"))


# -----------------------------------------------------------------------------
# HTML Dashboards (Zero external dependencies, strict XSS escaping)
# -----------------------------------------------------------------------------

def build_html_csp(nonce: str) -> str:
    """Strict nonced Content-Security-Policy blocking any injected inline scripts."""
    return (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        "style-src 'unsafe-inline'; "
        "connect-src 'self' wss: ws:; "
        "img-src 'self' data:; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )


def render_admin_family_html(nonce: str = "") -> str:
    """Renders the Owner Admin Family & Scoped Access Manager (/c/{CLI_KEY}/family)."""
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>KaVach Render Relay — Family Access Manager</title>
<style>
  :root {
    --bg:#050914; --card:rgba(15,24,44,.58); --card2:rgba(24,37,66,.52); --border:rgba(255,255,255,.12);
    --text:#eef4ff; --muted:#9bb0d3; --accent:#38bdf8; --accent2:#818cf8; --ok:#22c55e;
    --warn:#f59e0b; --danger:#ef4444; --chip:rgba(255,255,255,.07);
    --glass:blur(18px) saturate(150%);
    --shadow:inset 0 1px 0 rgba(255,255,255,.11),0 14px 36px rgba(0,0,0,.42);
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{
    margin:0;min-height:100vh;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--text);line-height:1.45;
    background:
      radial-gradient(640px 420px at 8% -5%,rgba(56,189,248,.18),transparent 65%),
      radial-gradient(560px 400px at 95% 10%,rgba(129,140,248,.18),transparent 65%),
      radial-gradient(500px 420px at 50% 100%,rgba(16,185,129,.1),transparent 65%),
      var(--bg);
    background-attachment:fixed;
  }
  .wrap{max-width:1100px;margin:0 auto;padding:18px 16px 36px}
  header{
    display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;
    background:var(--card);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
    border:1px solid var(--border);border-radius:18px;padding:16px;box-shadow:var(--shadow);
  }
  h1{font-size:1.25rem;margin:0;display:flex;align-items:center;gap:10px;letter-spacing:-.01em}
  .sub{color:var(--muted);font-size:0.84rem;margin-top:4px}
  .pills{display:flex;flex-wrap:wrap;gap:8px}
  .pill{padding:6px 12px;border-radius:999px;font-size:0.77rem;font-weight:600;background:rgba(255,255,255,.06);border:1px solid var(--border);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
  .pill.ok{border-color:rgba(34,197,94,.45);background:rgba(34,197,94,.12);color:#86efac}
  .pill.bad{border-color:rgba(239,68,68,.45);background:rgba(239,68,68,.12);color:#fca5a5}
  .pill.warn{border-color:rgba(245,158,11,.45);background:rgba(245,158,11,.12);color:#fde68a}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
  .card{
    background:var(--card);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
    border:1px solid var(--border);border-radius:18px;padding:16px;margin-bottom:16px;box-shadow:var(--shadow);
  }
  .card h2{margin:0 0 10px 0;font-size:1.03rem}
  label{display:block;font-size:0.81rem;color:var(--muted);margin:10px 0 4px}
  input[type=text],input[type=number],input[type=password],select,textarea{
    width:100%;padding:10px 12px;border-radius:11px;border:1px solid var(--border);
    background:rgba(7,12,24,.58);color:var(--text);font-size:0.9rem;outline:none;transition:border-color .18s,box-shadow .18s
  }
  input:focus,select:focus,textarea:focus{border-color:rgba(56,189,248,.65);box-shadow:0 0 0 3px rgba(56,189,248,.14)}
  .scopes{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px;margin-top:8px}
  .scope-item{background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:12px;padding:10px;display:flex;gap:8px;align-items:flex-start;cursor:pointer;transition:background .15s,border-color .15s}
  .scope-item:hover{background:rgba(255,255,255,.08);border-color:rgba(56,189,248,.35)}
  .scope-item input{margin-top:3px;accent-color:var(--accent);width:16px;height:16px;flex-shrink:0}
  .scope-title{font-size:0.84rem;font-weight:600}
  .scope-desc{font-size:0.74rem;color:var(--muted)}
  .row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  button{
    border:0;border-radius:11px;padding:9px 14px;min-height:38px;font-weight:600;font-size:0.85rem;cursor:pointer;
    background:linear-gradient(135deg,var(--accent),#60a5fa);color:#041222;box-shadow:0 4px 14px rgba(56,189,248,.25);
    transition:transform .12s,opacity .15s
  }
  button:active{transform:scale(.97)}
  button.sec{background:rgba(255,255,255,.07);color:var(--text);border:1px solid var(--border);box-shadow:none}
  button.warn{background:rgba(245,158,11,.16);color:#fde68a;border:1px solid rgba(245,158,11,.4);box-shadow:none}
  button.danger{background:rgba(239,68,68,.16);color:#fca5a5;border:1px solid rgba(239,68,68,.4);box-shadow:none}
  button.sm{padding:6px 11px;min-height:32px;font-size:0.78rem}
  .user-card{background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:15px;padding:14px;margin-bottom:10px}
  .user-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px}
  .user-name{font-weight:700;font-size:1rem}
  .chips{display:flex;flex-wrap:wrap;gap:6px;margin:9px 0}
  .chip{font-size:0.74rem;padding:3px 9px;border-radius:999px;background:var(--chip);border:1px solid var(--border);color:#dbeafe}
  .chip.ro{border-color:rgba(56,189,248,.45);background:rgba(56,189,248,.12);color:#7dd3fc}
  .linkbox{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:rgba(6,11,22,.62);border:1px solid var(--border);border-radius:10px;padding:8px 10px;margin-top:8px;font-family:monospace;font-size:0.77rem;word-break:break-all}
  .toast{position:fixed;right:16px;bottom:16px;background:rgba(15,24,44,.86);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);border:1px solid rgba(56,189,248,.55);color:var(--text);padding:11px 15px;border-radius:12px;font-size:0.85rem;display:none;z-index:70;box-shadow:var(--shadow)}
  .mono{font-family:monospace;font-size:0.8rem}
  @media(max-width:860px){.grid{grid-template-columns:1fr}}
  @media(max-width:640px){
    .wrap{padding:12px 12px 28px}
    header,.card{border-radius:15px;padding:13px}
    h1{font-size:1.1rem}
    input[type=text],input[type=number],input[type=password],select,textarea{font-size:16px;min-height:42px}
    button:not(.sm){min-height:42px;width:100%}
    .user-head .row{width:100%}
    .user-head .row button,.user-head .row a{flex:1}
    .scopes{grid-template-columns:1fr}
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>KaVach Render Relay — Family Access Control</h1>
      <div class="sub">Create scoped links for family members (e.g. View-Only Network Traffic) without sharing your CLI or Phone keys.</div>
    </div>
    <div class="pills">
      <a href="/members" target="_blank" rel="noopener" class="pill" style="text-decoration:none;color:#7dd3fc">Member Sign-In UI (/members) &nearr;</a>
      <span id="phonePill" class="pill">Checking phone...</span>
      <span id="tokPill" class="pill">Checking device token...</span>
    </div>
  </header>

  <div class="grid">
    <section class="card">
      <h2>1. Create Family User</h2>
      <div class="row" style="margin-bottom:10px">
        <button id="quickNetBtn" type="button" class="sm">Quick: Network Viewer (Auto PIN)</button>
        <button id="quickLocBtn" type="button" class="sec sm">Quick: Location Viewer</button>
        <button id="quickSafeBtn" type="button" class="sec sm">Quick: Family Safety</button>
      </div>
      <label for="uName">Display Name</label>
      <input id="uName" type="text" placeholder="e.g. Mom, Brother, Network Guest" maxlength="64">

      <label for="uPreset">Access Preset</label>
      <select id="uPreset">
        <option value="network_traffic_view">Network Traffic (View Only) — Recommended</option>
        <option value="network_observer">Network Observer + Diagnostics (View Only)</option>
        <option value="family_safety_viewer">Family Safety Dashboard (View Only)</option>
        <option value="location_viewer">Location Tracker (View Only)</option>
        <option value="device_health_viewer">Device &amp; Apps Health (View Only)</option>
        <option value="network_admin">Network &amp; Firewall Manager (Read + Control)</option>
        <option value="">Custom Scopes</option>
      </select>

      <label>Granted Scopes</label>
      <div id="scopeList" class="scopes"></div>

      <div class="row" style="margin-top:10px">
        <div style="flex:1;min-width:170px">
          <label for="uPasscode" style="margin-top:0">Member Sign-In Passcode (optional)</label>
          <input id="uPasscode" type="text" placeholder="e.g. 482910 (min 4 chars)" maxlength="32">
        </div>
        <div style="flex:1;min-width:170px">
          <label for="uExpiry" style="margin-top:0">Auto-Expire (hours, optional)</label>
          <input id="uExpiry" type="number" min="1" step="1" placeholder="Never">
        </div>
      </div>

      <div class="row" style="margin-top:12px">
        <label style="margin:0;display:flex;align-items:center;gap:6px;cursor:pointer;color:var(--text)">
          <input id="uReadOnly" type="checkbox" checked> Enforce Read-Only Guard
        </label>
      </div>

      <label for="uCustomEps">Extra Allowed Endpoints (optional, comma-separated)</label>
      <input id="uCustomEps" type="text" placeholder="/api/network/status, /api/network/apps">

      <div class="row" style="margin-top:14px">
        <button id="createBtn" type="button">Create Family User &amp; Generate Link</button>
      </div>
    </section>

    <section class="card">
      <h2>2. Delegated Phone Auth Token</h2>
      <div class="sub">
        When Strict Auth is enabled on your phone, family viewer browsers need the relay to attach a paired KaVach token on the server-side tunnel (never exposed to family browsers).
        It also auto-syncs automatically whenever you run any authenticated <code>send_cmd.py</code> request through this Render URL.
      </div>
      <label for="devToken">KaVach Device Token (from <code>~/.aura_token</code>)</label>
      <input id="devToken" type="password" placeholder="aura_cli_...">
      <div class="row" style="margin-top:10px">
        <button id="saveTokBtn" type="button">Save &amp; Verify Token</button>
        <button id="clearTokBtn" type="button" class="sec">Clear Stored Token</button>
      </div>
      <div id="tokInfo" class="sub" style="margin-top:8px"></div>

      <hr style="border:0;border-top:1px solid var(--border);margin:16px 0">
      <h2>3. Render Free-Tier Persistence Export</h2>
      <div class="sub">Copy <code>FAMILY_USERS_JSON</code> to Render Dashboard &rarr; Environment if you want created users to persist across container sleep/redeploys.</div>
      <div class="row" style="margin-top:10px">
        <button id="exportBtn" type="button" class="sec">Load Export Env JSON</button>
        <button id="copyExportBtn" type="button" class="sec">Copy JSON</button>
      </div>
      <textarea id="exportBox" class="mono" rows="3" readonly placeholder="Click Load Export Env JSON..."></textarea>
    </section>
  </div>

  <section class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h2 style="margin:0">Active Family Users (<span id="userCount">0</span>)</h2>
      <button id="refreshBtn" type="button" class="sec sm">Refresh</button>
    </div>
    <div id="usersList"></div>
  </section>
</div>
<div id="toast" class="toast"></div>

<script nonce="__CSP_NONCE__">
(() => {
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  })[c]);
  const pathParts = window.location.pathname.replace(/\\/+$/, '').split('/');
  const familyIdx = pathParts.indexOf('family');
  const baseCli = familyIdx >= 0 ? pathParts.slice(0, familyIdx).join('/') : pathParts.slice(0, -1).join('/');
  const api = (p) => `${baseCli}/family${p}`;

  let presets = {};
  let scopes = {};
  let cachedUsers = [];

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(window.__t);
    window.__t = setTimeout(() => { el.style.display = 'none'; }, 2800);
  }

  async function req(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && !data.error) throw new Error(`HTTP ${res.status}`);
    if (data.success === false && data.error) throw new Error(data.error);
    return data;
  }

  function applyPresetToCheckboxes(presetId) {
    const p = presets[presetId];
    if (!p) return;
    const set = new Set(p.scopes || []);
    document.querySelectorAll('.scope-cb').forEach((cb) => {
      cb.checked = set.has(cb.value);
    });
    document.getElementById('uReadOnly').checked = !!p.read_only;
  }

  function renderScopeBoxes() {
    const box = document.getElementById('scopeList');
    box.innerHTML = Object.values(scopes).map((s) => `
      <label class="scope-item">
        <input class="scope-cb" type="checkbox" value="${esc(s.id)}">
        <div>
          <div class="scope-title">${esc(s.label)}</div>
          <div class="scope-desc">${esc(s.description)}</div>
        </div>
      </label>
    `).join('');
    applyPresetToCheckboxes(document.getElementById('uPreset').value);
  }

  function renderUsers(users) {
    cachedUsers = users || [];
    document.getElementById('userCount').textContent = users.length;
    const list = document.getElementById('usersList');
    if (!users.length) {
      list.innerHTML = '<div class="sub">No family users created yet. Use the form above to generate a restricted viewer link.</div>';
      return;
    }
    const origin = window.location.origin;
    list.innerHTML = users.map((u) => {
      const portalFull = origin + u.portalPath;
      const apiFull = origin + u.apiPath;
      const statusChip = !u.enabled
        ? '<span class="chip" style="color:#fca5a5">Paused</span>'
        : (u.expired ? '<span class="chip" style="color:#fde68a">Expired</span>'
        : '<span class="chip" style="color:#86efac">Active</span>');
      const roChip = u.readOnly ? '<span class="chip ro">VIEW ONLY</span>' : '<span class="chip" style="color:#fde68a">CONTROL ENABLED</span>';
      const passChip = u.hasPasscode ? '<span class="chip" style="color:#a5b4fc">PASSCODE LOGIN</span>' : '';
      const scopeChips = (u.scopes || []).map((s) => `<span class="chip">${esc(s)}</span>`).join('');
      const meta = `Requests: ${esc(u.requestCount || 0)} | Endpoints: ${esc(u.effectiveEndpointsCount || 0)}`;
      return `
        <div class="user-card" data-id="${esc(u.id)}">
          <div class="user-head">
            <div>
              <span class="user-name">${esc(u.name)}</span>
              <span class="sub" style="margin-left:8px">${meta}</span>
            </div>
            <div class="row">
              <a href="${esc(u.portalPath)}" target="_blank" rel="noopener"><button type="button" class="sm">Open UI</button></a>
              <button type="button" class="sec sm copy-btn" data-copy="${esc(portalFull)}">Copy Link</button>
              <button type="button" class="sec sm edit-btn" data-id="${esc(u.id)}">Edit</button>
              <button type="button" class="sec sm toggle-btn" data-id="${esc(u.id)}" data-enabled="${u.enabled ? '1' : '0'}">${u.enabled ? 'Disable' : 'Enable'}</button>
              <button type="button" class="warn sm rotate-btn" data-id="${esc(u.id)}">Rotate Key</button>
              <button type="button" class="danger sm del-btn" data-id="${esc(u.id)}">Delete</button>
            </div>
          </div>
          <div class="chips">${statusChip}${roChip}${passChip}${scopeChips}</div>
          <div class="linkbox">
            <span style="color:var(--muted)">Portal:</span>
            <a href="${esc(u.portalPath)}" target="_blank" rel="noopener" style="color:#7dd3fc">${esc(portalFull)}</a>
          </div>
          <div class="linkbox">
            <span style="color:var(--muted)">CLI/API:</span>
            <span>${esc(apiFull)}</span>
          </div>
        </div>
      `;
    }).join('');
  }

  async function refreshAll() {
    try {
      const [scData, usrData, healthData] = await Promise.all([
        req(api('/scopes')),
        req(api('/users')),
        req(`${baseCli}/health`),
      ]);
      presets = scData.presets || {};
      scopes = scData.scopes || {};
      if (!document.querySelector('.scope-cb')) renderScopeBoxes();
      renderUsers(usrData.users || []);
      const phonePill = document.getElementById('phonePill');
      if (healthData.phoneConnected) {
        phonePill.textContent = 'Phone Online';
        phonePill.className = 'pill ok';
      } else {
        phonePill.textContent = 'Phone Offline';
        phonePill.className = 'pill bad';
      }
      const tokPill = document.getElementById('tokPill');
      const dt = usrData.deviceToken || {};
      if (dt.configured) {
        tokPill.textContent = `Device Token Ready (${dt.source})`;
        tokPill.className = 'pill ok';
        document.getElementById('tokInfo').textContent = `Configured (${dt.source}): ${dt.masked}`;
      } else {
        tokPill.textContent = 'No Device Token Bound';
        tokPill.className = 'pill warn';
        document.getElementById('tokInfo').textContent = 'No device token stored yet. Paste ~/.aura_token or run send_cmd.py once.';
      }
    } catch (e) {
      toast('Error: ' + e.message);
    }
  }

  document.getElementById('uPreset').addEventListener('change', (e) => applyPresetToCheckboxes(e.target.value));
  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  document.getElementById('createBtn').addEventListener('click', async () => {
    try {
      const name = document.getElementById('uName').value.trim() || 'Family Member';
      const preset = document.getElementById('uPreset').value;
      const selectedScopes = [...document.querySelectorAll('.scope-cb:checked')].map((c) => c.value);
      const readOnly = document.getElementById('uReadOnly').checked;
      const exp = document.getElementById('uExpiry').value.trim();
      const passcode = document.getElementById('uPasscode').value.trim();
      const customEps = document.getElementById('uCustomEps').value.trim();
      const body = { name, preset, scopes: selectedScopes, read_only: readOnly };
      if (exp) body.expires_in_hours = Number(exp);
      if (passcode) body.passcode = passcode;
      if (customEps) body.allowed_endpoints = customEps;
      const res = await req(api('/users'), { method: 'POST', body: JSON.stringify(body) });
      document.getElementById('uName').value = '';
      document.getElementById('uPasscode').value = '';
      toast(`Created "${res.user.name}"`);
      await refreshAll();
    } catch (e) {
      toast('Create failed: ' + e.message);
    }
  });

  document.getElementById('saveTokBtn').addEventListener('click', async () => {
    try {
      const deviceToken = document.getElementById('devToken').value.trim();
      if (!deviceToken) return toast('Enter a device token first');
      const res = await req(api('/device-token'), {
        method: 'POST',
        body: JSON.stringify({ deviceToken, verify: true }),
      });
      document.getElementById('devToken').value = '';
      toast(res.verified ? 'Device token verified & saved!' : 'Device token saved (phone offline, skipped live verify)');
      await refreshAll();
    } catch (e) {
      toast('Token save failed: ' + e.message);
    }
  });

  document.getElementById('clearTokBtn').addEventListener('click', async () => {
    try {
      await req(api('/device-token'), { method: 'POST', body: JSON.stringify({ deviceToken: '' }) });
      toast('Stored device token cleared');
      await refreshAll();
    } catch (e) {
      toast('Error: ' + e.message);
    }
  });

  document.getElementById('exportBtn').addEventListener('click', async () => {
    try {
      const res = await req(api('/export-env'));
      document.getElementById('exportBox').value = res.FAMILY_USERS_JSON || '[]';
      toast('Exported FAMILY_USERS_JSON');
    } catch (e) {
      toast('Export failed: ' + e.message);
    }
  });

  document.getElementById('copyExportBtn').addEventListener('click', async () => {
    const val = document.getElementById('exportBox').value;
    if (!val) return;
    try { await navigator.clipboard.writeText(val); toast('Copied FAMILY_USERS_JSON'); } catch { toast('Copy failed'); }
  });

  async function quickCreate(namePrefix, presetId) {
    try {
      const pin = String(Math.floor(100000 + Math.random() * 900000));
      const res = await req(api('/users'), {
        method: 'POST',
        body: JSON.stringify({ name: namePrefix, preset: presetId, passcode: pin }),
      });
      const portalFull = window.location.origin + res.user.portalPath;
      const note = `Member: ${res.user.name}\nPortal: ${portalFull}\nSign-In: ${window.location.origin}/members (Passcode: ${pin})`;
      try { await navigator.clipboard.writeText(note); } catch {}
      toast(`Created "${res.user.name}" (PIN: ${pin}) — Invite copied!`);
      await refreshAll();
    } catch (e) {
      toast('Quick create failed: ' + e.message);
    }
  }

  document.getElementById('quickNetBtn').addEventListener('click', () => quickCreate('Network Viewer', 'network_traffic_view'));
  document.getElementById('quickLocBtn').addEventListener('click', () => quickCreate('Location Viewer', 'location_viewer'));
  document.getElementById('quickSafeBtn').addEventListener('click', () => quickCreate('Family Safety', 'family_safety_viewer'));

  document.getElementById('editCloseBtn').addEventListener('click', () => {
    document.getElementById('editBg').style.display = 'none';
  });

  document.getElementById('saveEditBtn').addEventListener('click', async () => {
    try {
      const id = document.getElementById('eId').value;
      const body = {
        name: document.getElementById('eName').value.trim(),
        scopes: [...document.querySelectorAll('.escope-cb:checked')].map((c) => c.value),
        read_only: document.getElementById('eReadOnly').checked,
      };
      const pass = document.getElementById('ePasscode').value.trim();
      if (pass) body.passcode = pass;
      const exp = document.getElementById('eExpiry').value.trim();
      if (exp !== '') body.expires_in_hours = Number(exp);
      await req(api(`/users/${id}/update`), { method: 'POST', body: JSON.stringify(body) });
      document.getElementById('editBg').style.display = 'none';
      toast('Member access updated');
      await refreshAll();
    } catch (e) {
      toast('Update failed: ' + e.message);
    }
  });

  document.getElementById('usersList').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button');
    if (!btn) return;
    const id = btn.getAttribute('data-id');
    try {
      if (btn.classList.contains('copy-btn')) {
        await navigator.clipboard.writeText(btn.getAttribute('data-copy'));
        return toast('Viewer link copied!');
      }
      if (btn.classList.contains('edit-btn')) {
        const u = cachedUsers.find((x) => x.id === id);
        if (!u) return;
        document.getElementById('eId').value = u.id;
        document.getElementById('eName').value = u.name;
        document.getElementById('ePasscode').value = '';
        document.getElementById('eExpiry').value = '';
        document.getElementById('eReadOnly').checked = !!u.readOnly;
        const uset = new Set(u.scopes || []);
        document.getElementById('editScopes').innerHTML = Object.values(scopes).map((s) => `
          <label class="scope-item">
            <input class="escope-cb" type="checkbox" value="${esc(s.id)}" ${uset.has(s.id) ? 'checked' : ''}>
            <div><div class="scope-title">${esc(s.label)}</div></div>
          </label>
        `).join('');
        document.getElementById('editBg').style.display = 'flex';
        return;
      }
      if (btn.classList.contains('toggle-btn')) {
        const enabled = btn.getAttribute('data-enabled') !== '1';
        await req(api(`/users/${id}/update`), { method: 'POST', body: JSON.stringify({ enabled }) });
        toast(enabled ? 'User enabled' : 'User paused');
        return await refreshAll();
      }
      if (btn.classList.contains('rotate-btn')) {
        await req(api(`/users/${id}/rotate`), { method: 'POST', body: '{}' });
        toast('Key rotated (old link revoked)');
        return await refreshAll();
      }
      if (btn.classList.contains('del-btn')) {
        await req(api(`/users/${id}/delete`), { method: 'POST', body: '{}' });
        toast('User deleted');
        return await refreshAll();
      }
    } catch (e) {
      toast('Action failed: ' + e.message);
    }
  });

  refreshAll();
})();
</script>
</body>
</html>"""
    return html.replace("__CSP_NONCE__", nonce)


def render_member_login_html(nonce: str = "") -> str:
    """Renders the Member Sign-In UI (/members) supporting Access Key or Name + Passcode."""
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>KaVach Family Members — Sign In</title>
<style>
  :root {
    --bg:#050914; --card:rgba(15,24,44,.62); --card2:rgba(255,255,255,.07); --border:rgba(255,255,255,.13);
    --text:#eef4ff; --muted:#9bb0d3; --accent:#38bdf8; --accent2:#818cf8; --ok:#22c55e; --bad:#ef4444;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{
    margin:0;min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:18px;
    font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--text);
    background:
      radial-gradient(540px 380px at 15% 10%,rgba(56,189,248,.22),transparent 65%),
      radial-gradient(520px 380px at 85% 90%,rgba(129,140,248,.22),transparent 65%),
      var(--bg);
  }
  .box{
    width:100%;max-width:440px;background:var(--card);backdrop-filter:blur(22px) saturate(155%);-webkit-backdrop-filter:blur(22px) saturate(155%);
    border:1px solid var(--border);border-radius:22px;padding:24px;
    box-shadow:inset 0 1px 0 rgba(255,255,255,.14),0 24px 60px rgba(0,0,0,.52);
  }
  h1{margin:0;font-size:1.34rem;letter-spacing:-.01em}
  .sub{color:var(--muted);font-size:0.85rem;margin-top:4px;margin-bottom:16px}
  .mode-tabs{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-bottom:16px;padding:4px;border-radius:13px;background:rgba(7,12,24,.55);border:1px solid var(--border)}
  .mtab{padding:9px 6px;border-radius:10px;border:0;background:transparent;color:var(--muted);font-weight:600;font-size:0.8rem;cursor:pointer;transition:background .15s,color .15s}
  .mtab.active{background:linear-gradient(135deg,var(--accent),#60a5fa);color:#041222;box-shadow:0 3px 10px rgba(56,189,248,.28)}
  label{display:block;font-size:0.82rem;color:var(--muted);margin:10px 0 4px}
  input{width:100%;padding:11px 12px;min-height:44px;border-radius:12px;border:1px solid var(--border);background:rgba(7,12,24,.6);color:var(--text);font-size:16px;outline:none}
  input:focus{border-color:rgba(56,189,248,.65);box-shadow:0 0 0 3px rgba(56,189,248,.16)}
  button.primary{
    width:100%;margin-top:16px;padding:12px;min-height:46px;border:0;border-radius:12px;
    background:linear-gradient(135deg,var(--accent),var(--accent2));color:#041222;font-weight:700;font-size:0.95rem;cursor:pointer;
    box-shadow:0 8px 22px rgba(56,189,248,.28)
  }
  .err{margin-top:12px;padding:10px 12px;border-radius:11px;background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.42);color:#fca5a5;font-size:0.83rem;display:none}
  .note{margin-top:14px;font-size:0.78rem;color:var(--muted);text-align:center}
  @media(max-width:480px){.box{padding:18px;border-radius:18px}}
</style>
</head>
<body>
<div class="box">
  <h1>KaVach Web Portal</h1>
  <div class="sub">Members: sign in to view your permitted dashboard. Owners: manage family access.</div>

  <div id="savedBox" style="display:none;margin-bottom:14px;padding:10px 12px;border-radius:10px;background:rgba(56,189,248,.12);border:1px solid rgba(56,189,248,.38)">
    <div style="font-size:0.8rem;color:#bae6fd;margin-bottom:6px">Saved Member Session</div>
    <div style="display:flex;gap:8px;align-items:center">
      <button id="resumeBtn" type="button" style="flex:1;padding:8px 10px;border:0;border-radius:8px;background:var(--accent);color:#06121f;font-weight:700;cursor:pointer">Continue</button>
      <button id="forgetBtn" type="button" style="padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--card2);color:var(--muted);cursor:pointer">Forget</button>
    </div>
  </div>

  <div class="mode-tabs">
    <button id="tabCreds" type="button" class="mtab active">Name &amp; PIN</button>
    <button id="tabKey" type="button" class="mtab">Member Key</button>
    <button id="tabOwner" type="button" class="mtab">Owner Admin</button>
  </div>

  <form id="loginForm">
    <div id="credsFields">
      <label for="mName">Member Name</label>
      <input id="mName" type="text" autocomplete="username" placeholder="e.g. Mom, Brother">
      <label for="mPass">Passcode</label>
      <input id="mPass" type="password" autocomplete="current-password" placeholder="Enter your passcode">
    </div>
    <div id="keyFields" style="display:none">
      <label for="mKey">Access Key or Viewer URL</label>
      <input id="mKey" type="password" placeholder="fam_... or https://.../u/fam_...">
    </div>
    <div id="ownerFields" style="display:none">
      <label for="oCliKey">Owner CLI_KEY</label>
      <input id="oCliKey" type="password" placeholder="Your Render CLI_KEY">
    </div>
    <label id="remWrap" style="display:flex;align-items:center;gap:8px;margin-top:12px;cursor:pointer;color:var(--text)">
      <input id="rememberMe" type="checkbox" checked style="width:auto;accent-color:var(--accent)"> Remember this member on this browser
    </label>
    <button id="subBtn" type="submit" class="primary">Open Dashboard</button>
  </form>

  <div id="errBox" class="err"></div>
  <div class="note">Access is strictly scoped by the device owner. Only permitted sections will be shown.</div>
</div>

<script nonce="__CSP_NONCE__">
(() => {
  let mode = 'creds';
  const tabCreds = document.getElementById('tabCreds');
  const tabKey = document.getElementById('tabKey');
  const tabOwner = document.getElementById('tabOwner');
  const credsFields = document.getElementById('credsFields');
  const keyFields = document.getElementById('keyFields');
  const ownerFields = document.getElementById('ownerFields');
  const errBox = document.getElementById('errBox');
  const remWrap = document.getElementById('remWrap');
  const SAVE_KEY = 'kavach_member_saved';

  try {
    const saved = JSON.parse(localStorage.getItem(SAVE_KEY) || 'null');
    if (saved && saved.redirect && saved.name) {
      document.getElementById('resumeBtn').textContent = `Continue as ${saved.name} ->`;
      document.getElementById('resumeBtn').onclick = () => window.location.assign(saved.redirect);
      document.getElementById('forgetBtn').onclick = () => {
        localStorage.removeItem(SAVE_KEY);
        document.getElementById('savedBox').style.display = 'none';
      };
      document.getElementById('savedBox').style.display = 'block';
    }
  } catch {}

  function setMode(next) {
    mode = next;
    tabCreds.classList.toggle('active', mode === 'creds');
    tabKey.classList.toggle('active', mode === 'key');
    tabOwner.classList.toggle('active', mode === 'owner');
    credsFields.style.display = mode === 'creds' ? 'block' : 'none';
    keyFields.style.display = mode === 'key' ? 'block' : 'none';
    ownerFields.style.display = mode === 'owner' ? 'block' : 'none';
    remWrap.style.display = mode === 'owner' ? 'none' : 'flex';
    errBox.style.display = 'none';
  }

  tabCreds.addEventListener('click', () => setMode('creds'));
  tabKey.addEventListener('click', () => setMode('key'));
  tabOwner.addEventListener('click', () => setMode('owner'));

  function extractKey(raw, prefixRegex) {
    const s = String(raw || '').trim();
    const m = s.match(prefixRegex);
    return m ? m[1] : s;
  }

  document.getElementById('loginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    errBox.style.display = 'none';
    try {
      if (mode === 'owner') {
        const cliKey = extractKey(document.getElementById('oCliKey').value, /\\/c\\/([^/?#\\s]+)/);
        if (!cliKey) throw new Error('Enter your Render CLI_KEY');
        const h = await fetch(`/c/${encodeURIComponent(cliKey)}/health`);
        if (!h.ok) throw new Error(`Invalid CLI_KEY (HTTP ${h.status})`);
        window.location.assign(`/c/${encodeURIComponent(cliKey)}/family`);
        return;
      }
      const body = mode === 'creds'
        ? { name: document.getElementById('mName').value.trim(), passcode: document.getElementById('mPass').value.trim() }
        : { key: extractKey(document.getElementById('mKey').value, /\\/(?:u|f)\\/([^/?#\\s]+)/) };
      const res = await fetch('/members/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success || !data.redirect) {
        throw new Error(data.error || `Sign-in failed (HTTP ${res.status})`);
      }
      if (document.getElementById('rememberMe').checked) {
        try { localStorage.setItem(SAVE_KEY, JSON.stringify({ name: data.name || 'Member', redirect: data.redirect })); } catch {}
      }
      window.location.assign(data.redirect);
    } catch (e) {
      errBox.textContent = e.message;
      errBox.style.display = 'block';
    }
  });
})();
</script>
</body>
</html>"""
    return html.replace("__CSP_NONCE__", nonce)


def render_family_portal_html(nonce: str = "") -> str:
    """
    Renders the Scoped Family Member Console (/u/{USER_KEY}).
    Fetches /me dynamically so ONLY panels & actions matching granted scopes render.
    """
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>KaVach Member Dashboard</title>
<style>
  :root {
    --bg:#050914; --card:rgba(14,22,41,.58); --card2:rgba(255,255,255,.07); --border:rgba(255,255,255,.12);
    --text:#eef4ff; --muted:#9bb0d3; --accent:#38bdf8; --accent2:#818cf8;
    --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444;
    --glass:blur(18px) saturate(150%);
    --shadow:inset 0 1px 0 rgba(255,255,255,.11),0 14px 36px rgba(0,0,0,.4);
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{
    margin:0;min-height:100dvh;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--text);line-height:1.45;
    background:
      radial-gradient(660px 440px at 6% -6%,rgba(56,189,248,.19),transparent 65%),
      radial-gradient(600px 420px at 94% 6%,rgba(129,140,248,.19),transparent 65%),
      radial-gradient(520px 420px at 50% 102%,rgba(14,165,233,.1),transparent 65%),
      var(--bg);
    background-attachment:fixed;
  }
  .wrap{max-width:1160px;margin:0 auto;padding:16px 14px calc(26px + env(safe-area-inset-bottom))}
  header{
    display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;
    background:var(--card);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
    border:1px solid var(--border);border-radius:18px;padding:14px 16px;margin-bottom:14px;box-shadow:var(--shadow)
  }
  .brand{display:flex;align-items:center;gap:12px;min-width:0}
  .avatar{
    width:42px;height:42px;border-radius:13px;background:linear-gradient(135deg,var(--accent),var(--accent2));
    color:#041222;font-weight:800;display:flex;align-items:center;justify-content:center;font-size:1.1rem;flex-shrink:0;
    box-shadow:0 6px 18px rgba(56,189,248,.28)
  }
  h1{font-size:1.14rem;margin:0;letter-spacing:-.01em;overflow:hidden;text-overflow:ellipsis}
  .sub{color:var(--muted);font-size:0.81rem}
  .badges{display:flex;flex-wrap:wrap;gap:7px;align-items:center}
  .badge{padding:5px 10px;border-radius:999px;font-size:0.75rem;font-weight:600;background:var(--card2);border:1px solid var(--border);text-decoration:none;color:var(--text);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
  .badge.ro{border-color:rgba(56,189,248,.5);background:rgba(56,189,248,.12);color:#7dd3fc}
  .badge.ctrl{border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.12);color:#fde68a}
  .badge.ok{border-color:rgba(34,197,94,.5);background:rgba(34,197,94,.12);color:#86efac}
  .badge.bad{border-color:rgba(239,68,68,.5);background:rgba(239,68,68,.12);color:#fca5a5}
  .toolbar{
    display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;
    background:rgba(14,22,41,.46);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
    border:1px solid var(--border);border-radius:16px;padding:10px;
  }
  .tabs{display:flex;flex-wrap:wrap;gap:6px;flex:1;min-width:0}
  .tabs::-webkit-scrollbar{display:none}
  .tab{
    padding:8px 13px;border-radius:10px;background:rgba(255,255,255,.05);border:1px solid var(--border);
    color:var(--muted);cursor:pointer;font-size:0.82rem;font-weight:600;white-space:nowrap;flex-shrink:0;transition:all .15s
  }
  .tab.active{background:linear-gradient(135deg,var(--accent),#60a5fa);color:#041222;border-color:transparent;box-shadow:0 4px 12px rgba(56,189,248,.25)}
  select,input{padding:8px 11px;min-height:38px;border-radius:10px;border:1px solid var(--border);background:rgba(7,12,24,.6);color:var(--text);font-size:0.85rem;outline:none}
  input:focus,select:focus{border-color:rgba(56,189,248,.65)}
  button{
    padding:8px 13px;min-height:38px;border-radius:10px;border:0;
    background:linear-gradient(135deg,var(--accent),#60a5fa);color:#041222;font-weight:600;font-size:0.83rem;cursor:pointer;
    box-shadow:0 4px 12px rgba(56,189,248,.22);transition:transform .12s
  }
  button:active{transform:scale(.97)}
  button.sec{background:rgba(255,255,255,.07);color:var(--text);border:1px solid var(--border);box-shadow:none}
  button.warn{background:rgba(245,158,11,.16);color:#fde68a;border:1px solid rgba(245,158,11,.4);box-shadow:none}
  button.danger{background:rgba(239,68,68,.16);color:#fca5a5;border:1px solid rgba(239,68,68,.4);box-shadow:none}
  button.sm{padding:5px 10px;min-height:30px;font-size:0.76rem}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-bottom:14px}
  .stat{
    background:var(--card);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
    border:1px solid var(--border);border-radius:15px;padding:12px 13px;box-shadow:var(--shadow)
  }
  .stat-k{font-size:0.74rem;color:var(--muted)}
  .stat-v{font-size:1.1rem;font-weight:700;margin-top:3px;word-break:break-word}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  .card{
    background:var(--card);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
    border:1px solid var(--border);border-radius:17px;padding:15px;margin-bottom:14px;box-shadow:var(--shadow)
  }
  .card h2{margin:0 0 10px 0;font-size:0.98rem;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .spark{display:flex;align-items:flex-end;gap:4px;height:72px;padding:8px;background:rgba(6,11,22,.6);border:1px solid var(--border);border-radius:12px}
  .spark-col{flex:1;min-width:6px;display:flex;flex-direction:column;justify-content:flex-end;gap:2px;height:100%}
  .bar-rx{background:linear-gradient(180deg,#7dd3fc,var(--accent));border-radius:3px 3px 0 0;min-height:2px}
  .bar-tx{background:var(--accent2);border-radius:0 0 2px 2px;min-height:1px;opacity:.88}
  .prog{height:7px;background:rgba(6,11,22,.65);border-radius:999px;overflow:hidden;border:1px solid var(--border);margin-top:4px}
  .prog-fill{height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2))}
  table{width:100%;border-collapse:collapse;font-size:0.82rem}
  th,td{padding:9px 7px;border-bottom:1px solid rgba(255,255,255,.07);text-align:left;vertical-align:middle}
  th{color:var(--muted);font-weight:600;font-size:0.73rem;text-transform:uppercase;letter-spacing:.03em}
  tr.clickable{cursor:pointer;transition:background .12s}
  tr.clickable:hover{background:rgba(56,189,248,.09)}
  .banner{padding:11px 14px;border-radius:13px;margin-bottom:14px;background:rgba(245,158,11,.14);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border:1px solid rgba(245,158,11,.42);color:#fde68a;display:none}
  .mono{font-family:monospace;font-size:0.77rem;word-break:break-all}
  .tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
  .modal-bg{position:fixed;inset:0;background:rgba(3,7,18,.72);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);display:none;align-items:center;justify-content:center;padding:14px;z-index:60}
  .modal{width:100%;max-width:680px;max-height:88dvh;overflow-y:auto;background:rgba(13,21,40,.88);backdrop-filter:blur(24px) saturate(160%);-webkit-backdrop-filter:blur(24px) saturate(160%);border:1px solid var(--border);border-radius:20px;padding:18px;box-shadow:0 24px 60px rgba(0,0,0,.55)}
  .toast{position:fixed;right:16px;bottom:16px;background:rgba(15,24,44,.88);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);border:1px solid rgba(56,189,248,.55);color:var(--text);padding:10px 14px;border-radius:12px;font-size:0.84rem;display:none;z-index:70;box-shadow:var(--shadow)}
  .shot{max-width:100%;max-height:70vh;border-radius:12px;border:1px solid var(--border);display:block;margin:0 auto}
  .row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .app-cell{display:flex;align-items:center;gap:10px;min-width:145px}
  .app-ico{width:34px;height:34px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;border:1px solid rgba(255,255,255,.16);box-shadow:0 3px 10px rgba(0,0,0,.35)}
  .app-ico svg{width:21px;height:21px;display:block}
  .app-ico img{width:100%;height:100%;object-fit:cover;display:block}
  .info-note{padding:10px 12px;border-radius:12px;background:rgba(56,189,248,.1);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border:1px solid rgba(56,189,248,.35);color:#bae6fd;font-size:0.81rem;margin-bottom:12px}
  @media(max-width:860px){.grid2{grid-template-columns:1fr}}
  @media(max-width:640px){
    .wrap{padding:10px 10px calc(24px + env(safe-area-inset-bottom))}
    header{padding:12px;border-radius:16px;gap:10px}
    .badges{width:100%}
    .toolbar{padding:8px;border-radius:14px;gap:7px}
    .tabs{flex-basis:100%;flex-wrap:nowrap;overflow-x:auto;padding-bottom:2px}
    #filterInput{flex:1 1 100%;font-size:16px;min-height:40px}
    #autoRefresh,#refreshBtn{flex:1;min-height:40px}
    .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
    .stat{padding:10px 11px;border-radius:13px}
    .stat-v{font-size:1rem}
    .card{padding:12px;border-radius:15px}
    th,td{padding:7px 5px;font-size:0.78rem}
    .modal-bg{align-items:flex-end;padding:0}
    .modal{border-radius:20px 20px 0 0;max-height:86dvh}
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div id="avatar" class="avatar">M</div>
      <div>
        <h1 id="title">Member Portal</h1>
        <div id="scopeDesc" class="sub">Loading permissions...</div>
      </div>
    </div>
    <div class="badges">
      <span id="roBadge" class="badge ro">VIEW ONLY</span>
      <span id="expBadge" class="badge" style="display:none"></span>
      <span id="phoneBadge" class="badge">Connecting...</span>
      <button id="permBtn" type="button" class="sec sm">My Access</button>
      <a href="/members" class="badge">Switch Member</a>
    </div>
  </header>

  <div id="warnBanner" class="banner"></div>

  <div class="toolbar">
    <div id="tabs" class="tabs"></div>
    <input id="filterInput" type="text" placeholder="Filter app or domain...">
    <select id="autoRefresh">
      <option value="0">Auto-Refresh: Off</option>
      <option value="5000" selected>Every 5s</option>
      <option value="15000">Every 15s</option>
    </select>
    <button id="refreshBtn" type="button">Refresh</button>
  </div>

  <div id="content"></div>
</div>

<div id="modalBg" class="modal-bg">
  <div class="modal">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <strong id="modalTitle">Details</strong>
      <button id="modalClose" type="button" class="sec sm">Close</button>
    </div>
    <div id="modalBody"></div>
  </div>
</div>
<div id="toast" class="toast"></div>

<script nonce="__CSP_NONCE__">
(() => {
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  })[c]);
  const fmtBytes = (n) => {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1048576) return `${(v/1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v/1048576).toFixed(2)} MB`;
    return `${(v/1073741824).toFixed(2)} GB`;
  };
  const baseUser = window.location.pathname.replace(/\\/+$/, '');
  const uUrl = (p) => `${baseUser}${p}`;

  let profile = null;
  let activeTab = '';
  let timer = null;
  let appFilterMode = 'user';
  let lastReqs = [];
  const speedHistory = [];

  function appIconHtml(appName, pkg, iconData) {
    const rawIcon = String(iconData || '').trim();
    if (rawIcon.startsWith('data:image/')) {
      return `<span class="app-ico"><img src="${esc(rawIcon)}" alt=""></span>`;
    }
    if (rawIcon && /^[A-Za-z0-9+/=]{20,}$/.test(rawIcon)) {
      return `<span class="app-ico"><img src="data:image/png;base64,${esc(rawIcon)}" alt=""></span>`;
    }
    const id = `${pkg || ''} ${appName || ''}`.toLowerCase();
    let bg = '';
    let svg = '';
    if (id.includes('youtube')) {
      bg = 'linear-gradient(135deg,#dc2626,#ef4444)';
      svg = '<svg viewBox="0 0 24 24" fill="#fff"><path d="M10 15.5l6-3.5-6-3.5v7zM21.5 7.2a2.8 2.8 0 00-2-2C17.8 4.7 12 4.7 12 4.7s-5.8 0-7.5.5a2.8 2.8 0 00-2 2C2 9 2 12 2 12s0 3 .5 4.8a2.8 2.8 0 002 2c1.7.5 7.5.5 7.5.5s5.8 0 7.5-.5a2.8 2.8 0 002-2C22 15 22 12 22 12s0-3-.5-4.8z" opacity=".25"/><path d="M9.75 8.5v7l6.25-3.5-6.25-3.5z"/></svg>';
    } else if (id.includes('instagram')) {
      bg = 'linear-gradient(135deg,#f59e0b,#ec4899 55%,#7c3aed)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><rect x="3.5" y="3.5" width="17" height="17" rx="5"/><circle cx="12" cy="12" r="3.8"/><circle cx="17.2" cy="6.8" r="1" fill="#fff" stroke="none"/></svg>';
    } else if (id.includes('whatsapp')) {
      bg = 'linear-gradient(135deg,#16a34a,#22c55e)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 3.5a8.5 8.5 0 00-7.4 12.7L3.5 20.5l4.4-1.1A8.5 8.5 0 1012 3.5z"/><path d="M9.2 9.4c.3-.5.7-.5 1 0l.8 1.4c.2.3.1.6-.1.9l-.4.5c.5.9 1.3 1.7 2.2 2.2l.5-.4c.3-.2.6-.3.9-.1l1.4.8c.5.3.5.7 0 1-.8.7-2 .9-3.4.3-1.8-.8-3.6-2.6-4.4-4.4-.6-1.4-.4-2.6.5-3.2z" fill="#fff" stroke="none"/></svg>';
    } else if (id.includes('brave')) {
      bg = 'linear-gradient(135deg,#ea580c,#fb923c)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 3l7 3v5c0 4.7-3 8.5-7 10-4-1.5-7-5.3-7-10V6l7-3z"/><path d="M9 10l3 2 3-2M9.5 14.5L12 16l2.5-1.5"/></svg>';
    } else if (id.includes('chrome')) {
      bg = 'linear-gradient(135deg,#2563eb,#16a34a 55%,#eab308)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3.4" fill="#fff" stroke="none"/><path d="M12 8.6h7.8M8.9 13.7L5 7M15.1 13.7L11.2 20.4"/></svg>';
    } else if (id.includes('telegram')) {
      bg = 'linear-gradient(135deg,#0284c7,#38bdf8)';
      svg = '<svg viewBox="0 0 24 24" fill="#fff"><path d="M20.6 4.4L3.2 11.2c-1 .4-.9 1.8.1 2.1l4.3 1.4 1.7 5.2c.3.9 1.4 1.1 2 .4l2.4-2.6 4.4 3.2c.8.6 1.9.1 2.1-.8l2.5-14c.2-1.1-.9-2.1-2.1-1.7z"/></svg>';
    } else if (id.includes('kavach')) {
      bg = 'linear-gradient(135deg,#0ea5e9,#6366f1)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 3l7.5 3.2v5.4c0 4.8-3.2 8.7-7.5 10.2C7.7 20.3 4.5 16.4 4.5 11.6V6.2L12 3z"/><path d="M9.5 12.2l1.8 1.8 3.6-4"/></svg>';
    } else if (id.includes('termux')) {
      bg = 'linear-gradient(135deg,#0f172a,#334155)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><path d="M5 7l5 5-5 5M12 17h7"/></svg>';
    } else if (id.includes('spotify')) {
      bg = 'linear-gradient(135deg,#15803d,#22c55e)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.1" stroke-linecap="round"><path d="M6.5 9.2c3.8-1 8-.7 11.2.9M7.5 12.6c3.1-.8 6.5-.5 9.2.8M8.5 15.8c2.4-.6 5-.4 7 .6"/></svg>';
    } else if (id.includes('facebook') || id.includes('katana')) {
      bg = 'linear-gradient(135deg,#1d4ed8,#3b82f6)';
      svg = '<svg viewBox="0 0 24 24" fill="#fff"><path d="M13.5 21v-7.5H16l.4-3h-2.9V8.6c0-.9.3-1.5 1.5-1.5h1.5V4.4c-.3 0-1.2-.1-2.3-.1-2.3 0-3.8 1.4-3.8 4v2.2H8v3h2.4V21h3.1z"/></svg>';
    } else if (id.includes('twitter') || id === 'x') {
      bg = 'linear-gradient(135deg,#111827,#374151)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M5 4l14 16M19 4L5 20"/></svg>';
    } else if (id.includes('discord')) {
      bg = 'linear-gradient(135deg,#4f46e5,#6366f1)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.9"><rect x="4" y="6" width="16" height="11" rx="4"/><circle cx="9.5" cy="11.5" r="1.2" fill="#fff"/><circle cx="14.5" cy="11.5" r="1.2" fill="#fff"/></svg>';
    } else if (id.includes('gmail') || id.includes('mail')) {
      bg = 'linear-gradient(135deg,#dc2626,#f97316)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><rect x="3.5" y="5.5" width="17" height="13" rx="2"/><path d="M4 7l8 6 8-6"/></svg>';
    } else if (id.includes('maps')) {
      bg = 'linear-gradient(135deg,#059669,#38bdf8)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 20s6-5.6 6-10.5a6 6 0 10-12 0C6 14.4 12 20 12 20z"/><circle cx="12" cy="9.5" r="2" fill="#fff"/></svg>';
    } else if (id.includes('vending') || id.includes('play store')) {
      bg = 'linear-gradient(135deg,#0284c7,#22c55e)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M6 4.5l13 7.5-13 7.5V4.5z"/></svg>';
    } else if (id.includes('settings')) {
      bg = 'linear-gradient(135deg,#475569,#64748b)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 4v2m0 12v2M4 12h2m12 0h2m-2.3-5.7l-1.4 1.4m-8.6 8.6l-1.4 1.4m0-11.4l1.4 1.4m8.6 8.6l1.4 1.4"/></svg>';
    } else if (id.includes('netflix')) {
      bg = 'linear-gradient(135deg,#991b1b,#dc2626)';
      svg = '<svg viewBox="0 0 24 24" fill="#fff"><path d="M7 4h3l4 10.5V4h3v16h-3L10 9.5V20H7V4z"/></svg>';
    } else if (id.includes('github')) {
      bg = 'linear-gradient(135deg,#1e293b,#475569)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><circle cx="12" cy="12" r="8"/><path d="M9.5 16.5c-2 .5-2.5-1-3.5-1.2m6 3.2v-2.8a2.5 2.5 0 00-.7-1.9c2.2-.2 4.5-1.1 4.5-4.8 0-1-.4-1.9-1-2.6.1-.3.4-1.3-.1-2.6 0 0-.8-.3-2.7 1a9.2 9.2 0 00-4.8 0c-1.9-1.3-2.7-1-2.7-1-.5 1.3-.2 2.3-.1 2.6-.6.7-1 1.6-1 2.6 0 3.7 2.3 4.6 4.5 4.8a2.2 2.2 0 00-.6 1.7v3"/></svg>';
    } else if (id.includes('snapchat')) {
      bg = 'linear-gradient(135deg,#eab308,#facc15)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2"><path d="M12 4.5c2.8 0 4.5 2 4.5 5 0 1.4.4 2.8 1.5 3.6.7.5.2 1.4-.6 1.6-.9.2-1.4.8-1.4 1.6 0 .8-1.2 1.2-2.1 1-1-.2-1.3.7-1.9.7s-.9-.9-1.9-.7c-.9.2-2.1-.2-2.1-1 0-.8-.5-1.4-1.4-1.6-.8-.2-1.3-1.1-.6-1.6 1.1-.8 1.5-2.2 1.5-3.6 0-3 1.7-5 4.5-5z"/></svg>';
    } else if (id.includes('reddit')) {
      bg = 'linear-gradient(135deg,#ea580c,#f97316)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.9"><circle cx="12" cy="13" r="6"/><circle cx="10" cy="12.5" r="1" fill="#fff"/><circle cx="14" cy="12.5" r="1" fill="#fff"/><path d="M9.8 15.2c1.2.9 3.2.9 4.4 0M12 7l1.5-3 3 .7"/></svg>';
    } else if (id.includes('amazon')) {
      bg = 'linear-gradient(135deg,#0f172a,#f59e0b)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.1"><path d="M6 15.5c3.5 2.5 8.5 2.5 12 0M16 14l2.5 1.3-1.2 2.4"/></svg>';
    } else if (id.includes('openai') || id.includes('chatgpt') || id.includes('gemini') || id.includes('bard') || id.includes('claude')) {
      bg = 'linear-gradient(135deg,#0d9488,#38bdf8)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 3l2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2L12 3z"/></svg>';
    } else if (id.includes('photos') || id.includes('gallery')) {
      bg = 'linear-gradient(135deg,#0284c7,#a855f7)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><circle cx="9" cy="10" r="1.5" fill="#fff"/><path d="M4.5 17l5-5 4 4 3-3 3.5 4"/></svg>';
    } else if (id.includes('camera')) {
      bg = 'linear-gradient(135deg,#334155,#0ea5e9)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><rect x="3.5" y="6.5" width="17" height="13" rx="2.5"/><circle cx="12" cy="13" r="3.2"/><path d="M8.5 6.5l1.2-2h4.6l1.2 2"/></svg>';
    } else if (id.includes('dialer') || id.includes('telecom') || id.includes('phone')) {
      bg = 'linear-gradient(135deg,#16a34a,#0ea5e9)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M6.5 4.5h3l1.5 4-2 1.5a11 11 0 005 5l1.5-2 4 1.5v3a2 2 0 01-2.2 2A15.5 15.5 0 014.5 6.7a2 2 0 012-2.2z"/></svg>';
    } else if (id.includes('messaging') || id.includes('sms') || id.includes('orca')) {
      bg = 'linear-gradient(135deg,#2563eb,#06b6d4)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M4 5.5h16v11H8.5L4 20V5.5z"/></svg>';
    } else if (id.includes('music') || id.includes('audio') || id.includes('player')) {
      bg = 'linear-gradient(135deg,#7c3aed,#ec4899)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M9 17V6l10-2v11"/><circle cx="7" cy="17.5" r="2.2"/><circle cx="17" cy="15.5" r="2.2"/></svg>';
    } else if (id.includes('browser') || id.includes('firefox') || id.includes('opera') || id.includes('duckduckgo')) {
      bg = 'linear-gradient(135deg,#0284c7,#2563eb)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><circle cx="12" cy="12" r="8.5"/><ellipse cx="12" cy="12" rx="3.8" ry="8.5"/><path d="M3.8 12h16.4"/></svg>';
    } else if (id === 'android' || id.includes('com.android.') || id.includes('google.android.gms')) {
      bg = 'linear-gradient(135deg,#1e293b,#334155)';
      svg = '<svg viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2"><rect x="6" y="7" width="12" height="10" rx="2.5"/><path d="M9 7l-1.5-2.5M15 7l1.5-2.5M9.5 11.5h.01M14.5 11.5h.01"/></svg>';
    } else {
      const palette = [
        'linear-gradient(135deg,#2563eb,#38bdf8)',
        'linear-gradient(135deg,#7c3aed,#a855f7)',
        'linear-gradient(135deg,#059669,#10b981)',
        'linear-gradient(135deg,#d97706,#f59e0b)',
        'linear-gradient(135deg,#e11d48,#fb7185)',
        'linear-gradient(135deg,#0891b2,#22d3ee)',
      ];
      let h = 0;
      for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
      bg = palette[h % palette.length];
      const label = (appName || pkg || '?').trim();
      const letters = label.split(/\\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase() || label.slice(0, 2).toUpperCase();
      svg = `<svg viewBox="0 0 24 24"><text x="12" y="16" text-anchor="middle" fill="#fff" font-size="11" font-weight="700" font-family="system-ui,sans-serif">${esc(letters)}</text></svg>`;
    }
    return `<span class="app-ico" style="background:${bg}">${svg}</span>`;
  }

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(window.__t);
    window.__t = setTimeout(() => { el.style.display = 'none'; }, 2800);
  }

  function showModal(title, html) {
    document.getElementById('modalTitle').textContent = title;
    document.getElementById('modalBody').innerHTML = html;
    document.getElementById('modalBg').style.display = 'flex';
  }
  document.getElementById('modalClose').addEventListener('click', () => {
    document.getElementById('modalBg').style.display = 'none';
  });
  document.getElementById('modalBg').addEventListener('click', (ev) => {
    if (ev.target.id === 'modalBg') ev.target.style.display = 'none';
  });

  async function apiGet(ep) {
    const res = await fetch(uUrl(ep), { headers: { 'Accept': 'application/json' } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function apiPost(ep, body = {}) {
    const res = await fetch(uUrl(ep), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function setWarn(msg) {
    const el = document.getElementById('warnBanner');
    if (!msg) { el.style.display = 'none'; return; }
    el.textContent = msg;
    el.style.display = 'block';
  }

  function hasScope(name) {
    return (profile?.scopes || []).includes(name);
  }
  function hasEp(ep) {
    return (profile?.allowedEndpoints || []).includes(ep);
  }

  function availableTabs() {
    const out = [];
    if (hasScope('network_traffic_view') || hasScope('network_control') || hasEp('/api/network/status')) {
      out.push({ id: 'net_overview', label: 'Network & Speed' });
      if (hasEp('/api/network/apps')) out.push({ id: 'net_apps', label: 'Per-App Traffic' });
      if (hasEp('/api/network/browsing') || hasEp('/api/network/moderation/analytics')) {
        out.push({ id: 'net_browsing', label: 'Browsing & Domains' });
      }
      if (hasEp('/api/network/moderation/logs') || hasEp('/api/network/moderation/rules')) {
        out.push({ id: 'net_logs', label: 'Traffic & Filter Logs' });
      }
    }
    if (hasScope('network_control') && !profile.readOnly) {
      out.push({ id: 'net_ctrl', label: 'Firewall Controls' });
    }
    if (hasScope('network_diag') || hasEp('/api/network/diag/ping')) {
      out.push({ id: 'net_diag', label: 'Diagnostics' });
    }
    if (hasScope('location_view') || hasEp('/api/location')) {
      out.push({ id: 'location', label: 'Location' });
    }
    if (hasScope('device_status_view') || hasScope('apps_view') || hasScope('apps_control')) {
      out.push({ id: 'device', label: 'Device & Apps' });
    }
    if (hasScope('security_view')) out.push({ id: 'security', label: 'Security & Shield' });
    if (hasScope('screen_view')) out.push({ id: 'screen', label: 'Screen View' });
    if ((hasScope('media_control') && !profile.readOnly) || hasScope('hud_view')) {
      out.push({ id: 'hud_media', label: 'Media & HUD' });
    }
    if (!out.length) out.push({ id: 'custom', label: 'Allowed Endpoints' });
    return out;
  }

  function renderTabs() {
    const tabs = availableTabs();
    if (!tabs.some((t) => t.id === activeTab)) activeTab = tabs[0].id;
    document.getElementById('tabs').innerHTML = tabs.map((t) =>
      `<button type="button" class="tab ${t.id === activeTab ? 'active' : ''}" data-tab="${esc(t.id)}">${esc(t.label)}</button>`
    ).join('');
  }

  function renderSparkline() {
    const maxVal = Math.max(1, ...speedHistory.map((x) => x.rx + x.tx));
    return speedHistory.map((pt) => {
      const hRx = Math.max(4, Math.round((pt.rx / maxVal) * 46));
      const hTx = Math.max(2, Math.round((pt.tx / maxVal) * 20));
      return `<div class="spark-col" title="RX ${fmtBytes(pt.rx)}/s | TX ${fmtBytes(pt.tx)}/s">
        <div class="bar-rx" style="height:${hRx}px"></div>
        <div class="bar-tx" style="height:${hTx}px"></div>
      </div>`;
    }).join('');
  }

  async function inspectApp(pkg) {
    try {
      const res = await apiPost('/api/network/app/inspect', { target: pkg, limit: 35 });
      const conns = res.connections || res.activeSockets || res.visitedDomains || res.recentDomains || res.domains || [];
      const dlText = res.rxFormatted || (res.totalRxMB != null ? `${res.totalRxMB} MB (${res.downloadKBps || 0} KB/s)` : fmtBytes(res.rxBytes || 0));
      const ulText = res.txFormatted || (res.totalTxMB != null ? `${res.totalTxMB} MB (${res.uploadKBps || 0} KB/s)` : fmtBytes(res.txBytes || 0));
      showModal(`App Traffic — ${res.appName || pkg}`, `
        <div class="app-cell" style="margin-bottom:10px">
          ${appIconHtml(res.appName || pkg, res.packageName || pkg, res.iconBase64 || res.iconDataUrl)}
          <div><strong>${esc(res.appName || pkg)}</strong><div class="mono sub">${esc(res.packageName || pkg)}</div></div>
        </div>
        <div class="stats">
          <div class="stat"><div class="stat-k">Download</div><div class="stat-v">${esc(dlText)}</div></div>
          <div class="stat"><div class="stat-k">Upload</div><div class="stat-v">${esc(ulText)}</div></div>
        </div>
        ${conns.length ? `<div class="tbl-wrap"><table><thead><tr><th>Destination</th><th>Details</th></tr></thead><tbody>
          ${conns.map((c) => `<tr><td class="mono">${esc(c.domainOrUrl || c.resolvedDomain || c.domain || c.host || c.remoteEndpoint || c.remoteIp || JSON.stringify(c))}</td><td>${esc(c.action || c.state || c.remoteService || c.source || '')}</td></tr>`).join('')}
        </tbody></table></div>` : `<pre class="mono">${esc(JSON.stringify(res, null, 2))}</pre>`}
      `);
    } catch (e) {
      toast('Inspect failed: ' + e.message);
    }
  }

  async function inspectRequest(req) {
    if (!req) return;
    const dom = req.domainOrUrl || req.domain || req.resolvedDomain || req.host || req.url || req.remoteEndpoint || req.remoteIp || '';
    const pkg = req.packageName || '';
    const appN = req.appName || pkg || 'Unknown App';
    const tsMs = req.timestampMs || req.timestamp || 0;
    const when = req.formattedTime || (tsMs ? new Date(Number(tsMs)).toLocaleString() : '—');
    const act = req.action || req.status || req.state || 'LOG';
    const src = req.source || req.queryType || req.protocol || 'DNS_QUERY';

    showModal('Network Request Detail', `
      <div class="app-cell" style="margin-bottom:10px">
        ${appIconHtml(appN, pkg)}
        <div><strong>${esc(appN)}</strong><div class="mono sub">${esc(pkg || 'Unknown package')}</div></div>
      </div>
      <div class="tbl-wrap" style="margin-bottom:10px"><table><tbody>
        <tr><th>Target / Domain</th><td class="mono">${esc(dom || '—')}</td></tr>
        <tr><th>Time</th><td>${esc(when)}</td></tr>
        <tr><th>Source / Protocol</th><td>${esc(src)}</td></tr>
        <tr><th>Action / Reason</th><td>${esc(act)} ${req.reason ? `(${esc(req.reason)})` : ''}</td></tr>
        ${req.pageTitle ? `<tr><th>Page Title</th><td>${esc(req.pageTitle)}</td></tr>` : ''}
        ${req.remoteIp ? `<tr><th>Remote Endpoint</th><td class="mono">${esc(req.remoteIp)}:${esc(req.remotePort || '')} (${esc(req.remoteService || '')})</td></tr>` : ''}
      </tbody></table></div>
      <div id="reqSiteMeta" class="info-note">Loading live site metadata &amp; app context...</div>
      <details><summary class="sub" style="cursor:pointer">Raw Request Metadata JSON</summary><pre class="mono" style="margin-top:8px">${esc(JSON.stringify(req, null, 2))}</pre></details>
      <div class="sub" style="margin-top:8px">Note: HTTPS/TLS request payloads, HTTP headers &amp; response bodies are encrypted by Android/TLS and are not decrypted.</div>
    `);

    const box = document.getElementById('reqSiteMeta');
    if (!box) return;
    try {
      const tasks = [];
      if (dom && !/^\\d+\\.\\d+\\.\\d+\\.\\d+/.test(dom) && hasEp('/api/network/moderation/inspect-site')) {
        tasks.push(apiPost('/api/network/moderation/inspect-site', { target: dom }).catch(() => null));
      } else {
        tasks.push(Promise.resolve(null));
      }
      if (pkg && hasEp('/api/network/app/inspect')) {
        tasks.push(apiPost('/api/network/app/inspect', { target: pkg, limit: 15 }).catch(() => null));
      } else {
        tasks.push(Promise.resolve(null));
      }
      const [siteInfo, appInfo] = await Promise.all(tasks);
      const parts = [];
      if (siteInfo && siteInfo.success) {
        parts.push(`<div><strong>Site Metadata (${esc(siteInfo.rootDomain || dom)}):</strong> ${esc(siteInfo.pageTitle || 'No title')} — verdict: <strong>${esc(siteInfo.triggerSource || 'CLEAN')}</strong> (score ${esc(siteInfo.confidenceScore ?? 0)}%)</div>`);
        if (siteInfo.metaDescription) parts.push(`<div class="sub" style="margin-top:4px">${esc(siteInfo.metaDescription)}</div>`);
      }
      if (appInfo && appInfo.success) {
        parts.push(`<div style="margin-top:6px"><strong>App Context (UID ${esc(appInfo.uid ?? '—')}):</strong> Live ${esc(appInfo.downloadKBps ?? 0)}/${esc(appInfo.uploadKBps ?? 0)} KB/s, Total ${esc(appInfo.totalRxMB ?? 0)}/${esc(appInfo.totalTxMB ?? 0)} MB, Visited domains cached: ${esc(appInfo.visitedDomainsCount ?? 0)}</div>`);
      }
      box.innerHTML = parts.length ? parts.join('') : 'No extra site metadata returned for this target.';
    } catch (e) {
      box.textContent = 'Metadata lookup error: ' + e.message;
    }
  }

  async function loadTab() {
    if (!profile) return;
    if (!profile.phoneConnected) {
      setWarn('Phone is currently offline from the Render bridge. Waiting for device reconnect...');
    } else if (!profile.deviceTokenConfigured) {
      setWarn('Phone connected, waiting for owner to bind a delegated device token in /c/<CLI_KEY>/family.');
    } else {
      setWarn('');
    }

    const q = document.getElementById('filterInput').value.trim().toLowerCase();
    const el = document.getElementById('content');
    try {
      if (activeTab === 'net_overview') {
        const [net, spd, mod, appsPreview, brPreview] = await Promise.all([
          apiGet('/api/network/status'),
          apiGet('/api/network/speed').catch(() => ({})),
          apiGet('/api/network/moderation/status').catch(() => ({})),
          hasEp('/api/network/apps') ? apiGet('/api/network/apps?top=25&all=true').catch(() => ({})) : Promise.resolve({}),
          hasEp('/api/network/browsing') ? apiGet('/api/network/browsing?limit=15').catch(() => ({})) : Promise.resolve({}),
        ]);
        const wifi = net.wifi || {};
        const cell = net.cellular || {};
        const rxRate = Number(spd.downloadBytesPerSec ?? spd.rxBytesPerSec ?? spd.downloadBps ?? 0);
        const txRate = Number(spd.uploadBytesPerSec ?? spd.txBytesPerSec ?? spd.uploadBps ?? 0);
        const dlText = spd.downloadFormatted || (spd.downloadKBps != null ? `${spd.downloadKBps} KB/s` : `${fmtBytes(rxRate)}/s`);
        const ulText = spd.uploadFormatted || (spd.uploadKBps != null ? `${spd.uploadKBps} KB/s` : `${fmtBytes(txRate)}/s`);
        const totRx = Number(spd.totalBootRxBytes ?? spd.totalRxBytes ?? net.totalRxBytes ?? 0);
        const totTx = Number(spd.totalBootTxBytes ?? spd.totalTxBytes ?? net.totalTxBytes ?? 0);
        speedHistory.push({ rx: rxRate, tx: txRate });
        if (speedHistory.length > 28) speedHistory.shift();

        const appsList = appsPreview.apps || appsPreview.topApps || [];
        const userApps = appsList.filter((a) => !a.isSystemApp);
        const topApps = (userApps.length ? userApps : appsList).slice(0, 6);
        const fgPkg = brPreview.foregroundPackage || appsPreview.foregroundPackage || '';
        const fgName = brPreview.foregroundAppName || appsPreview.foregroundAppName || 'None';
        const fgUrl = brPreview.foregroundActiveUrl || '';
        const topConsumer = appsList.slice().sort((a, b) => Number(b.totalBytes || 0) - Number(a.totalBytes || 0))[0];
        const feedPreview = (brPreview.browsingFeed || []).slice(0, 8);
        const socksPreview = (brPreview.activeRemoteSockets || []).slice(0, 6);
        lastReqs = feedPreview.slice();

        el.innerHTML = `
          ${fgName !== 'None' ? `
          <div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px">
            <div class="app-cell">
              ${appIconHtml(fgName, fgPkg)}
              <div>
                <div class="sub">Currently Open on Device</div>
                <strong style="font-size:1.05rem">${esc(fgName)}</strong>
                <div class="mono sub">${esc(fgUrl || fgPkg)}</div>
              </div>
            </div>
            <div class="row">
              <span class="badge ok">Foreground</span>
              ${topConsumer && Number(topConsumer.totalBytes || 0) > 0 ? `<span class="badge">Top Data: ${esc(topConsumer.appName)} (${esc(topConsumer.totalRxMB ?? 0)} MB)</span>` : ''}
            </div>
          </div>` : ''}
          <div class="stats">
            <div class="stat"><div class="stat-k">Connection</div><div class="stat-v">${esc(net.activeTransport || net.transport || net.networkType || (net.isWifi ? 'Wi-Fi' : 'Active'))}</div></div>
            <div class="stat"><div class="stat-k">Live Download / Upload</div><div class="stat-v">${esc(dlText)} / ${esc(ulText)}</div></div>
            <div class="stat"><div class="stat-k">DNS Monitor</div><div class="stat-v">${mod.isVpnActive ? 'ACTIVE' : 'Standby'}</div></div>
            <div class="stat"><div class="stat-k">Intercepted / Blocked</div><div class="stat-v">${esc(mod.totalIntercepted ?? 0)} / ${esc(mod.totalBlocked ?? 0)}</div></div>
            <div class="stat"><div class="stat-k">Total Boot RX / TX</div><div class="stat-v">${fmtBytes(totRx)} / ${fmtBytes(totTx)}</div></div>
          </div>
          <div class="card">
            <h2>Live Throughput History <span class="sub">Blue = RX | Purple = TX</span></h2>
            <div class="spark">${renderSparkline()}</div>
          </div>
          <div class="grid2">
            <div class="card">
              <h2>Top Active Apps ${hasEp('/api/network/apps') ? `<button id="jumpAppsBtn" type="button" class="sec sm">View All &rarr;</button>` : ''}</h2>
              <div class="tbl-wrap"><table><tbody>
                ${topApps.map((a) => `<tr class="clickable app-row" data-pkg="${esc(a.packageName || a.appName)}">
                  <td><div class="app-cell">${appIconHtml(a.appName, a.packageName, a.iconBase64 || a.iconDataUrl)}<div><strong>${esc(a.appName)}</strong><div class="sub mono">${esc(a.latestDomainOrUrl || a.packageName)}</div></div></div></td>
                  <td>${esc(a.downloadKBps ?? 0)}/${esc(a.uploadKBps ?? 0)} KB/s</td>
                  <td>${esc(a.totalRxMB ?? 0)} MB</td>
                </tr>`).join('') || '<tr><td colspan="3" class="sub">No app traffic data yet.</td></tr>'}
              </tbody></table></div>
            </div>
            <div class="card">
              <h2>Latest Network Requests ${hasEp('/api/network/browsing') ? `<button id="jumpReqBtn" type="button" class="sec sm">All Requests &rarr;</button>` : ''}</h2>
              <div class="tbl-wrap"><table><tbody>
                <tr><th>Wi-Fi / Carrier</th><td>${esc(wifi.ssid || cell.carrierName || '—')} (${esc(wifi.ipAddress || '—')})</td></tr>
                <tr><th>Signal / Link</th><td>${esc(wifi.rssiDbm != null ? wifi.rssiDbm + ' dBm' : '—')} / ${esc(wifi.linkSpeedMbps ?? '—')} Mbps</td></tr>
                ${feedPreview.map((f, idx) => `<tr class="clickable req-row" data-reqidx="${idx}">
                  <td><div class="app-cell">${appIconHtml(f.appName, f.packageName)}<div><strong>${esc(f.appName || f.packageName)}</strong><div class="sub">${esc(f.formattedTime || '')} · ${esc(f.source || 'DNS')}</div></div></div></td>
                  <td class="mono">${esc(f.domainOrUrl || f.domain || '—')}</td>
                </tr>`).join('') || `<tr><td colspan="2" class="sub">Active Feed / Sockets: ${feedPreview.length} events, ${socksPreview.length} sockets</td></tr>`}
              </tbody></table></div>
            </div>
          </div>`;
      } else if (activeTab === 'net_apps') {
        const data = await apiGet('/api/network/apps?top=80&all=true');
        const appsAll = data.apps || data.topApps || [];
        const appMetric = (a) => Number(a.totalBytes || 0) || ((Number(a.rxBytes || 0) + Number(a.txBytes || 0))) || ((Number(a.totalRxMB || 0) + Number(a.totalTxMB || 0)) * 1048576) || ((Number(a.downloadKBps || 0) + Number(a.uploadKBps || 0)) * 1024);
        const maxAppBytes = Math.max(1, ...appsAll.map(appMetric));
        const apps = appsAll.filter((a) => {
          if (appFilterMode === 'user' && a.isSystemApp && !a.isForeground && appMetric(a) <= 0) return false;
          if (appFilterMode === 'active' && appMetric(a) <= 0 && !a.isForeground && !a.latestDomainOrUrl && !(a.activeSocketsCount > 0)) return false;
          return !q || JSON.stringify(a).toLowerCase().includes(q);
        });
        el.innerHTML = `
          ${!data.isVpnFirewallActive ? '<div class="info-note">Per-app DNS request logging requires KaVach VPN Monitor ON; Android also restricts byte counters for background apps unless Usage Access or VPN monitor is active.</div>' : ''}
          <div class="card">
            <h2>
              <span>Per-App Network Traffic (${apps.length} / ${appsAll.length})</span>
              <span class="row">
                <button data-appfilter="user" type="button" class="${appFilterMode === 'user' ? '' : 'sec'} sm">User Apps</button>
                <button data-appfilter="active" type="button" class="${appFilterMode === 'active' ? '' : 'sec'} sm">Active Only</button>
                <button data-appfilter="all" type="button" class="${appFilterMode === 'all' ? '' : 'sec'} sm">All (Inc. System)</button>
              </span>
            </h2>
            <div class="tbl-wrap"><table>
              <thead><tr><th>App</th><th>Share</th><th>Live DL / UL</th><th>Total RX / TX</th><th>Latest Request / Domain</th><th>Status</th></tr></thead>
              <tbody>
                ${apps.map((a) => {
                  const tot = appMetric(a);
                  const pct = tot > 0 ? Math.max(3, Math.min(100, Math.round((tot / maxAppBytes) * 100))) : 0;
                  const pkg = a.packageName || a.appName || '';
                  const rxTxt = a.rxFormatted || (a.totalRxMB != null ? `${a.totalRxMB} MB` : fmtBytes(a.rxBytes || a.receivedBytes || 0));
                  const txTxt = a.txFormatted || (a.totalTxMB != null ? `${a.totalTxMB} MB` : fmtBytes(a.txBytes || a.transmittedBytes || 0));
                  const liveTxt = `${a.downloadKBps ?? 0} / ${a.uploadKBps ?? 0} KB/s`;
                  const blocked = !!(a.isNetworkBlocked || a.isBlocked);
                  const dom = a.latestDomainOrUrl || (a.activeSocketsCount ? `${a.activeSocketsCount} active socket(s)` : '—');
                  return `<tr class="clickable app-row" data-pkg="${esc(pkg)}">
                    <td>
                      <div class="app-cell">
                        ${appIconHtml(a.appName || a.name, pkg, a.iconBase64 || a.iconDataUrl)}
                        <div><strong>${esc(a.appName || a.name || 'Unknown')}</strong><div class="mono sub">${esc(a.packageName || '')}</div></div>
                      </div>
                    </td>
                    <td style="min-width:95px"><div class="prog"><div class="prog-fill" style="width:${pct}%"></div></div></td>
                    <td>${esc(liveTxt)}</td>
                    <td>${esc(rxTxt)} / ${esc(txTxt)}</td>
                    <td class="mono">${esc(dom)}</td>
                    <td>${blocked ? '<span class="badge bad">Blocked</span>' : (a.isForeground ? '<span class="badge ok">Foreground</span>' : '<span class="badge">Monitored</span>')}</td>
                  </tr>`;
                }).join('') || '<tr><td colspan="6" class="sub">No matching apps reported.</td></tr>'}
              </tbody>
            </table></div>
          </div>`;
      } else if (activeTab === 'net_browsing') {
        const [br, ana] = await Promise.all([
          apiGet('/api/network/browsing?limit=60').catch(() => ({})),
          apiGet('/api/network/moderation/analytics?top=30').catch(() => ({})),
        ]);
        const tabs = br.activeBrowserTabs || [];
        const feed = (br.browsingFeed || br.recentDomains || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
        const sockets = (br.activeRemoteSockets || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
        const topQ = (ana.topQueriedDomains || ana.topDomains || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
        const topB = (ana.topBlockedDomains || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
        lastReqs = [...feed, ...sockets];
        el.innerHTML = `
          ${!br.isVpnDnsMonitorActive ? '<div class="info-note">Device DNS Monitor is currently <strong>Standby</strong>. Start the Network Monitor VPN in KaVach to capture every DNS query &amp; domain request across all apps in real time.</div>' : ''}
          ${hasEp('/api/network/moderation/inspect-site') ? `
          <div class="card">
            <h2>Site Safety &amp; Metadata Check</h2>
            <div class="row">
              <input id="siteCheckInput" type="text" placeholder="Enter domain or URL (e.g. example.com)" style="flex:1;min-width:220px">
              <button id="siteCheckBtn" type="button">Inspect Site</button>
            </div>
            <div id="siteCheckOut" class="mono sub" style="margin-top:8px"></div>
          </div>` : ''}
          ${tabs.length ? `
          <div class="card">
            <h2>Active Browser Tabs (${tabs.length})</h2>
            <div class="tbl-wrap"><table>
              <thead><tr><th>App</th><th>URL</th></tr></thead>
              <tbody>${tabs.map((t) => `<tr><td><div class="app-cell">${appIconHtml(t.appName, t.packageName)}<span>${esc(t.appName || t.packageName)}</span></div></td><td class="mono">${esc(t.activeUrl || '')}</td></tr>`).join('')}</tbody>
            </table></div>
          </div>` : ''}
          <div class="card">
            <h2>Live App &amp; DNS Network Requests (${feed.length}) <span class="sub">Tap any row for request details</span></h2>
            <div class="sub" style="margin-bottom:8px">Foreground: ${esc(br.foregroundAppName || 'None')} ${br.foregroundActiveUrl ? ' — ' + esc(br.foregroundActiveUrl) : ''}</div>
            <div class="tbl-wrap"><table>
              <thead><tr><th>Time</th><th>App</th><th>Domain / URL</th><th>Source</th><th>Action</th></tr></thead>
              <tbody>
                ${feed.map((f, idx) => `<tr class="clickable req-row" data-reqidx="${idx}">
                  <td>${esc(f.formattedTime || f.time || '—')}</td>
                  <td><div class="app-cell">${appIconHtml(f.appName, f.packageName)}<span>${esc(f.appName || f.packageName || '—')}</span></div></td>
                  <td class="mono">${esc(f.domainOrUrl || f.domain || f.host || f.url || f.remoteIp || '—')}</td>
                  <td>${esc(f.source || '—')}</td>
                  <td>${esc(f.status || f.action || (f.blocked ? 'BLOCKED' : 'ALLOWED'))}</td>
                </tr>`).join('') || '<tr><td colspan="5" class="sub">No DNS/domain requests recorded yet while monitor is standby.</td></tr>'}
              </tbody>
            </table></div>
          </div>
          <div class="card">
            <h2>Active Remote Sockets (${sockets.length})</h2>
            <div class="tbl-wrap"><table>
              <thead><tr><th>App</th><th>Protocol</th><th>Destination</th><th>Service / State</th></tr></thead>
              <tbody>
                ${sockets.map((s, idx) => `<tr class="clickable req-row" data-reqidx="${feed.length + idx}">
                  <td><div class="app-cell">${appIconHtml(s.appName, s.packageName)}<span>${esc(s.appName || s.packageName || '—')}</span></div></td>
                  <td>${esc(s.protocol || 'TCP')}</td>
                  <td class="mono">${esc(s.resolvedDomain || s.remoteEndpoint || `${s.remoteIp || ''}:${s.remotePort || ''}`)}</td>
                  <td>${esc(s.remoteService || '')} ${esc(s.state || '')}</td>
                </tr>`).join('') || '<tr><td colspan="4" class="sub">No active remote sockets exposed by Android OS.</td></tr>'}
              </tbody>
            </table></div>
          </div>
          <div class="grid2">
            <div class="card">
              <h2>Top Queried Domains (${topQ.length})</h2>
              <div class="tbl-wrap"><table>
                <thead><tr><th>Domain</th><th>Hits</th></tr></thead>
                <tbody>
                  ${topQ.map((d) => `<tr><td class="mono">${esc(d.domain || d.host)}</td><td>${esc(d.hits ?? d.count ?? d.queries ?? 0)}</td></tr>`).join('') || '<tr><td colspan="2" class="sub">No queried domains yet.</td></tr>'}
                </tbody>
              </table></div>
            </div>
            <div class="card">
              <h2>Top Blocked Domains (${topB.length})</h2>
              <div class="tbl-wrap"><table>
                <thead><tr><th>Domain</th><th>Blocked</th></tr></thead>
                <tbody>
                  ${topB.map((d) => `<tr><td class="mono">${esc(d.domain || d.host)}</td><td>${esc(d.hits ?? d.blockedCount ?? d.count ?? 0)}</td></tr>`).join('') || '<tr><td colspan="2" class="sub">No blocked domains yet.</td></tr>'}
                </tbody>
              </table></div>
            </div>
          </div>`;
      } else if (activeTab === 'net_logs') {
        const [logsRes, rulesRes, catsRes] = await Promise.all([
          apiGet('/api/network/moderation/logs?limit=50').catch(() => ({})),
          apiGet('/api/network/moderation/rules').catch(() => ({})),
          apiGet('/api/network/moderation/categories').catch(() => ({})),
        ]);
        const logs = (logsRes.logs || logsRes.events || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
        const domains = (rulesRes.domains || []).filter((x) => !q || String(x).toLowerCase().includes(q));
        const cats = catsRes.categories || [];
        lastReqs = logs.slice();
        el.innerHTML = `
          <div class="card">
            <h2>DNS Filter Categories</h2>
            <div class="row">${cats.map((c) => `<span class="badge ${c.enabled ? 'ok' : ''}">${esc(c.category)}: ${c.enabled ? 'ON' : 'OFF'} (${esc(c.domainCount || 0)})</span>`).join('') || '<span class="sub">Unavailable</span>'}</div>
          </div>
          <div class="card">
            <h2>Recent Moderation &amp; Traffic Logs (${logs.length}) <span class="sub">Tap any row for details</span></h2>
            <div class="tbl-wrap"><table>
              <thead><tr><th>Time</th><th>App</th><th>Target</th><th>Result / Reason</th></tr></thead>
              <tbody>
                ${logs.map((l, idx) => {
                  const tStr = l.formattedTime || l.time || (l.timestamp ? new Date(Number(l.timestamp)).toLocaleTimeString() : '—');
                  const pkg = l.packageName || '';
                  const appN = l.appName || pkg || 'System';
                  return `<tr class="clickable req-row" data-reqidx="${idx}">
                    <td>${esc(tStr)}</td>
                    <td><div class="app-cell">${appIconHtml(appN, pkg)}<span>${esc(appN)}</span></div></td>
                    <td class="mono">${esc(l.domain || l.target || l.host || '—')}</td>
                    <td>${esc(l.action || 'LOG')} ${l.reason ? `(${esc(l.reason)})` : ''}</td>
                  </tr>`;
                }).join('') || '<tr><td colspan="4" class="sub">No moderation logs recorded yet.</td></tr>'}
              </tbody>
            </table></div>
          </div>
          <div class="card">
            <h2>Blocked Rules (${domains.length} domains)</h2>
            <div class="mono">${domains.map(esc).join(', ') || 'None'}</div>
          </div>`;
      } else if (activeTab === 'net_ctrl') {
        el.innerHTML = `
          <div class="grid2">
            <div class="card">
              <h2>Domain / Site Firewall</h2>
              <div class="row">
                <input id="ctrlDomain" type="text" placeholder="domain.com or IP" style="flex:1">
                <button id="blkDomBtn" type="button" class="danger">Block</button>
                <button id="unblkDomBtn" type="button" class="sec">Unblock</button>
              </div>
            </div>
            <div class="card">
              <h2>Per-App Internet Access</h2>
              <div class="row">
                <input id="ctrlApp" type="text" placeholder="App name or package" style="flex:1">
                <button id="blkAppBtn" type="button" class="danger">Block App Net</button>
                <button id="unblkAppBtn" type="button" class="sec">Unblock</button>
              </div>
            </div>
          </div>`;
      } else if (activeTab === 'net_diag') {
        el.innerHTML = `
          <div class="card">
            <h2>Network Diagnostics (Read-Only)</h2>
            <div class="row">
              <input id="diagTarget" type="text" value="8.8.8.8" placeholder="Host or domain" style="flex:1;min-width:180px">
              <button id="pingBtn" type="button">Ping</button>
              <button id="dnsBtn" type="button" class="sec">DNS Lookup</button>
              <input id="diagPort" type="number" value="443" style="width:90px">
              <button id="portBtn" type="button" class="sec">Port Check</button>
            </div>
            <pre id="diagOut" class="mono" style="margin-top:10px;white-space:pre-wrap"></pre>
          </div>`;
      } else if (activeTab === 'location') {
        const loc = await apiGet('/api/location');
        const lat = loc.latitude ?? loc.lat;
        const lon = loc.longitude ?? loc.lon ?? loc.lng;
        el.innerHTML = `
          <div class="card">
            <h2>Device Location (Read-Only)</h2>
            <div class="tbl-wrap"><table><tbody>
              <tr><th>Latitude</th><td>${esc(lat ?? '—')}</td></tr>
              <tr><th>Longitude</th><td>${esc(lon ?? '—')}</td></tr>
              <tr><th>Accuracy</th><td>${esc(loc.accuracyMeters ?? loc.accuracy ?? '—')} m</td></tr>
              <tr><th>Provider</th><td>${esc(loc.provider || '—')}</td></tr>
            </tbody></table></div>
            ${(lat != null && lon != null) ? `<div style="margin-top:10px"><a class="badge ro" href="https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=16/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}" target="_blank" rel="noopener noreferrer">Open in OpenStreetMap &nearr;</a></div>` : ''}
          </div>`;
      } else if (activeTab === 'device') {
        const [bat, apps] = await Promise.all([
          hasEp('/api/battery') ? apiGet('/api/battery').catch(() => null) : Promise.resolve(null),
          hasEp('/api/apps/usage') ? apiGet('/api/apps/usage').catch(() => null) : Promise.resolve(null),
        ]);
        const usageList = apps ? (apps.apps || apps.usageStats || []).slice(0, 30) : [];
        el.innerHTML = `
          ${bat ? `<div class="card"><h2>Battery &amp; Device Health</h2><pre class="mono">${esc(JSON.stringify(bat, null, 2))}</pre></div>` : ''}
          ${apps ? `<div class="card"><h2>App Usage Summary</h2><div class="tbl-wrap"><table>
            <thead><tr><th>App</th><th>Usage</th></tr></thead>
            <tbody>${usageList.map((u) => `<tr><td><div class="app-cell">${appIconHtml(u.appName, u.packageName, u.iconBase64 || u.iconDataUrl)}<span>${esc(u.appName || u.packageName)}</span></div></td><td>${esc(u.totalTimeFormatted || u.usageMinutes || u.totalTimeMs || '—')}</td></tr>`).join('') || '<tr><td colspan="2" class="sub">No usage data</td></tr>'}</tbody>
          </table></div></div>` : ''}`;
      } else if (activeTab === 'security') {
        const [sec, shield] = await Promise.all([
          apiGet('/api/security/status').catch(() => ({})),
          apiGet('/api/adult-shield/status').catch(() => ({})),
        ]);
        el.innerHTML = `<div class="card"><h2>Security &amp; Shield Status (View Only)</h2>
          <pre class="mono">${esc(JSON.stringify({ security: sec, adultShield: shield }, null, 2))}</pre></div>`;
      } else if (activeTab === 'screen') {
        const cap = await apiGet('/api/screen/capture');
        const b64 = cap.imageBase64 || cap.base64 || cap.screenshot || '';
        el.innerHTML = `
          <div class="card">
            <h2>Screen Snapshot (View Only) <button id="capAgainBtn" type="button" class="sm">Capture Now</button></h2>
            ${b64 ? `<img class="shot" src="data:image/jpeg;base64,${esc(b64)}" alt="Device Screen">` : `<pre class="mono">${esc(JSON.stringify(cap, null, 2))}</pre>`}
          </div>`;
      } else if (activeTab === 'hud_media') {
        const hud = hasScope('hud_view') ? await apiGet('/api/hud/windows').catch(() => ({})) : {};
        el.innerHTML = `
          ${hasScope('media_control') && !profile.readOnly ? `
          <div class="card">
            <h2>Send Toast &amp; Media Control</h2>
            <div class="row">
              <input id="toastMsg" type="text" placeholder="Message for phone screen" style="flex:1">
              <button id="sendToastBtn" type="button">Send Toast</button>
              <button id="mediaPlayBtn" type="button" class="sec">Play/Pause</button>
            </div>
          </div>` : ''}
          ${hasScope('hud_view') ? `<div class="card"><h2>Agy HUD Windows</h2><pre class="mono">${esc(JSON.stringify(hud, null, 2))}</pre></div>` : ''}`;
      } else {
        el.innerHTML = `<div class="card"><h2>Permitted Endpoints</h2>
          <div class="mono">${(profile.allowedEndpoints || []).map(esc).join('<br>')}</div></div>`;
      }
    } catch (e) {
      el.innerHTML = `<div class="card"><div style="color:#fca5a5">${esc(e.message)}</div></div>`;
    }
  }

  async function init() {
    try {
      profile = await apiGet('/me');
      document.getElementById('title').textContent = `${profile.name} — Member Portal`;
      document.getElementById('avatar').textContent = (profile.name || 'M').slice(0, 1).toUpperCase();
      document.getElementById('scopeDesc').textContent = 'Access: ' + ((profile.scopeLabels || []).join(', ') || 'Custom');
      const roEl = document.getElementById('roBadge');
      roEl.textContent = profile.readOnly ? 'VIEW ONLY' : 'SCOPED CONTROL';
      roEl.className = 'badge ' + (profile.readOnly ? 'ro' : 'ctrl');
      if (profile.expiresAt) {
        const expEl = document.getElementById('expBadge');
        expEl.style.display = 'inline-block';
        expEl.textContent = 'Expires: ' + new Date(profile.expiresAt * 1000).toLocaleString();
      }
      const pb = document.getElementById('phoneBadge');
      pb.textContent = profile.phoneConnected ? 'Phone Online' : 'Phone Offline';
      pb.className = 'badge ' + (profile.phoneConnected ? 'ok' : 'bad');
      renderTabs();
      await loadTab();
      resetTimer();
    } catch (e) {
      setWarn('Access Error: ' + e.message);
    }
  }

  function resetTimer() {
    clearInterval(timer);
    const rawMs = Number(document.getElementById('autoRefresh').value || 0);
    const ms = (rawMs > 0 && profile && !profile.phoneConnected) ? Math.max(rawMs, 10000) : rawMs;
    if (ms > 0) timer = setInterval(async () => {
      if (document.visibilityState === 'hidden') return;
      try {
        profile = await apiGet('/me');
        const pb = document.getElementById('phoneBadge');
        pb.textContent = profile.phoneConnected ? 'Phone Online' : 'Phone Offline';
        pb.className = 'badge ' + (profile.phoneConnected ? 'ok' : 'bad');
      } catch {}
      await loadTab();
    }, ms);
  }
  document.addEventListener('visibilitychange', async () => {
    if (document.visibilityState === 'visible' && profile) {
      try { profile = await apiGet('/me'); } catch {}
      await loadTab();
    }
  });

  document.getElementById('permBtn').addEventListener('click', () => {
    if (!profile) return;
    showModal('Your Granted Access & Scopes', `
      <div class="sub" style="margin-bottom:8px">Mode: <strong>${profile.readOnly ? 'Strict View Only (Mutations Blocked)' : 'Scoped Control Enabled'}</strong></div>
      <div style="margin-bottom:10px"><strong>Scopes:</strong> ${(profile.scopeLabels || []).map((s) => `<span class="badge ro">${esc(s)}</span>`).join(' ') || 'Custom'}</div>
      <div><strong>Permitted API Endpoints (${(profile.allowedEndpoints || []).length}):</strong></div>
      <div class="mono" style="margin-top:6px;line-height:1.6">${(profile.allowedEndpoints || []).map(esc).join('<br>')}</div>
    `);
  });

  document.getElementById('tabs').addEventListener('click', (ev) => {
    const b = ev.target.closest('.tab');
    if (!b) return;
    activeTab = b.getAttribute('data-tab');
    renderTabs();
    loadTab();
  });
  document.getElementById('refreshBtn').addEventListener('click', async () => {
    try { profile = await apiGet('/me'); } catch {}
    await loadTab();
  });
  document.getElementById('autoRefresh').addEventListener('change', resetTimer);
  document.getElementById('filterInput').addEventListener('input', () => loadTab());

  document.getElementById('content').addEventListener('click', async (ev) => {
    const filterBtn = ev.target.closest('[data-appfilter]');
    if (filterBtn) {
      appFilterMode = filterBtn.getAttribute('data-appfilter') || 'user';
      return loadTab();
    }
    const reqRow = ev.target.closest('.req-row');
    if (reqRow) {
      const idx = Number(reqRow.getAttribute('data-reqidx'));
      return inspectRequest(lastReqs[idx]);
    }
    const appRow = ev.target.closest('.app-row');
    if (appRow) return inspectApp(appRow.getAttribute('data-pkg'));
    const id = ev.target?.id;
    try {
      if (id === 'jumpAppsBtn') {
        activeTab = 'net_apps'; renderTabs(); await loadTab();
      } else if (id === 'jumpReqBtn') {
        activeTab = 'net_browsing'; renderTabs(); await loadTab();
      } else if (id === 'siteCheckBtn') {
        const tgt = document.getElementById('siteCheckInput').value.trim();
        if (!tgt) return;
        const r = await apiPost('/api/network/moderation/inspect-site', { target: tgt });
        document.getElementById('siteCheckOut').textContent = JSON.stringify(r, null, 2);
      } else if (id === 'blkDomBtn' || id === 'unblkDomBtn') {
        const d = document.getElementById('ctrlDomain').value.trim();
        if (!d) return toast('Enter a domain or IP');
        const ep = id === 'blkDomBtn' ? '/api/network/moderation/block' : '/api/network/moderation/unblock';
        await apiPost(ep, { domain: d });
        toast(id === 'blkDomBtn' ? `Blocked ${d}` : `Unblocked ${d}`);
      } else if (id === 'blkAppBtn' || id === 'unblkAppBtn') {
        const a = document.getElementById('ctrlApp').value.trim();
        if (!a) return toast('Enter an app name or package');
        const ep = id === 'blkAppBtn' ? '/api/network/app/block' : '/api/network/app/unblock';
        await apiPost(ep, { target: a });
        toast(id === 'blkAppBtn' ? `App blocked: ${a}` : `App unblocked: ${a}`);
      } else if (id === 'pingBtn' || id === 'dnsBtn' || id === 'portBtn') {
        const host = document.getElementById('diagTarget').value.trim();
        const port = Number(document.getElementById('diagPort').value || 443);
        const ep = id === 'pingBtn' ? '/api/network/diag/ping' : (id === 'dnsBtn' ? '/api/network/diag/dns' : '/api/network/diag/port');
        const body = id === 'dnsBtn' ? { domain: host } : (id === 'portBtn' ? { host, port } : { host, count: 3 });
        const r = await apiPost(ep, body);
        document.getElementById('diagOut').textContent = JSON.stringify(r, null, 2);
      } else if (id === 'capAgainBtn') {
        await loadTab();
      } else if (id === 'sendToastBtn') {
        const msg = document.getElementById('toastMsg').value.trim();
        if (!msg) return;
        await apiPost('/api/toast', { message: msg });
        toast('Toast sent to device');
      } else if (id === 'mediaPlayBtn') {
        await apiPost('/api/media/control', { action: 'play_pause' });
        toast('Media toggle sent');
      }
    } catch (e) {
      toast('Error: ' + e.message);
    }
  });

  init();
})();
</script>
</body>
</html>"""
    return html.replace("__CSP_NONCE__", nonce)
