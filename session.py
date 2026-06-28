#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
session.py — shared authenticated-session loader for the bughunting framework.

Tools that support authenticated scanning accept --session <path> and load a
JSON document written by auth_setup.py. Consumers should use:

    from session import add_session_arg, load_session_from_args, apply_to_headers

and call apply_to_headers(session, url, existing_headers) before every request.

All public helpers are pure stdlib.
"""

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

SESSION_FILE_VERSION = 1


# ---------------------------------------------------------------------------
# Path helper — tools in subdirs need to import this module from parent
# ---------------------------------------------------------------------------
def add_framework_root_to_path() -> None:
    """Add the framework root to sys.path so tools in subdirs can import
    session/findings_db. No-op if already present."""
    root = Path(__file__).resolve().parent
    root_s = str(root)
    if root_s not in sys.path:
        sys.path.insert(0, root_s)


# ---------------------------------------------------------------------------
# Session object
# ---------------------------------------------------------------------------
@dataclass
class Session:
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    host_overrides: dict = field(default_factory=dict)  # host -> {"headers": {...}, "cookies": {...}}
    canary_url: Optional[str] = None
    canary_must_contain: Optional[str] = None
    source_path: Optional[str] = None

    # ------------------------------------------------------------------
    # Merge helpers
    # ------------------------------------------------------------------
    def for_url(self, url: str) -> tuple[dict, dict]:
        """Return (headers, cookies) merged with any per-host override."""
        headers = dict(self.headers)
        cookies = dict(self.cookies)
        try:
            host = (urlparse(url).netloc or "").lower()
        except ValueError:
            host = ""
        override = self.host_overrides.get(host) if host else None
        if override:
            headers.update(override.get("headers", {}) or {})
            cookies.update(override.get("cookies", {}) or {})
        return headers, cookies

    def cookie_header_value(self, url: str) -> Optional[str]:
        _, cookies = self.for_url(url)
        if not cookies:
            return None
        return "; ".join(f"{k}={v}" for k, v in cookies.items())

    def request_headers(self, url: str, base: Optional[dict] = None) -> dict:
        """Merge session auth into (optional) base headers. Caller-supplied
        base values take precedence (the tool's existing headers win over
        session defaults), but the session's Cookie header is always applied
        since tools usually do not set their own."""
        headers, _ = self.for_url(url)
        out = dict(headers)
        if base:
            out.update(base)
        ch = self.cookie_header_value(url)
        if ch:
            # Merge with any caller-supplied Cookie
            existing = out.get("Cookie") or out.get("cookie")
            if existing:
                out["Cookie"] = existing + "; " + ch
            else:
                out["Cookie"] = ch
        return out

    def as_curl_flags(self, url: Optional[str] = None) -> list[str]:
        """Return a -H/-H/... flag list usable with curl, nuclei, kiterunner,
        feroxbuster, arjun."""
        headers, cookies = (self.for_url(url) if url else (self.headers, self.cookies))
        flags: list[str] = []
        for k, v in headers.items():
            flags += ["-H", f"{k}: {v}"]
        if cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
            flags += ["-H", f"Cookie: {cookie_str}"]
        return flags

    def has_creds(self) -> bool:
        return bool(self.headers or self.cookies or self.host_overrides)

    def summary(self) -> str:
        parts = []
        if self.headers:
            parts.append(f"{len(self.headers)} header(s)")
        if self.cookies:
            parts.append(f"{len(self.cookies)} cookie(s)")
        if self.host_overrides:
            parts.append(f"{len(self.host_overrides)} host override(s)")
        if self.canary_url:
            parts.append(f"canary={self.canary_url}")
        return ", ".join(parts) or "(empty)"


# ---------------------------------------------------------------------------
# Load / save
# ---------------------------------------------------------------------------
def load_session(path) -> Session:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"session file not found: {p}")
    raw = json.loads(p.read_text())
    default = raw.get("default", {}) or {}
    return Session(
        headers=dict(default.get("headers", {}) or {}),
        cookies=dict(default.get("cookies", {}) or {}),
        host_overrides=dict(raw.get("hosts", {}) or {}),
        canary_url=raw.get("canary_url") or None,
        canary_must_contain=raw.get("canary_must_contain") or None,
        source_path=str(p),
    )


def write_session_file(
    headers: dict,
    cookies: dict,
    path: Path,
    host_overrides: Optional[dict] = None,
    canary_url: Optional[str] = None,
    canary_must_contain: Optional[str] = None,
) -> None:
    data = {
        "version": SESSION_FILE_VERSION,
        "default": {
            "headers": headers or {},
            "cookies": cookies or {},
        },
        "hosts": host_overrides or {},
        "canary_url": canary_url,
        "canary_must_contain": canary_must_contain,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))
    try:
        path.chmod(0o600)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Argparse integration — every tool imports these two helpers
# ---------------------------------------------------------------------------
def add_session_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--session",
        default=None,
        metavar="PATH",
        help="Path to session.json for authenticated scanning (see auth_setup.py).",
    )


def load_session_from_args(args) -> Optional[Session]:
    path = getattr(args, "session", None)
    if not path:
        return None
    try:
        return load_session(path)
    except Exception as e:
        print(f"[!] Failed to load session from {path}: {e}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# Canary
# ---------------------------------------------------------------------------
def canary_check(session: Session, timeout: int = 10) -> tuple[bool, str]:
    """Return (is_fresh, reason). is_fresh=True means session looks valid."""
    if not session.canary_url:
        return True, "no canary configured"
    url = session.canary_url
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(url, headers=session.request_headers(url), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            status = r.status
            final_url = r.geturl()
            body = r.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status = e.code
        final_url = url
        try:
            body = e.read(65536).decode("utf-8", errors="replace")
        except Exception:
            body = ""
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return False, f"canary request failed: {e}"

    if status in (401, 403):
        return False, f"canary returned {status} — session likely expired"
    final_path = (urlparse(final_url).path or "").lower()
    if any(s in final_path for s in ("login", "signin", "sign-in", "/auth/")):
        return False, f"canary redirected to login-like path: {final_url}"
    if session.canary_must_contain and session.canary_must_contain not in body:
        return False, f"canary body missing marker: {session.canary_must_contain!r}"
    return True, f"canary OK (status={status})"
