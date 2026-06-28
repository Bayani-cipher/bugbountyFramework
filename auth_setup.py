#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
auth_setup.py — interactive credential collector for authenticated scans.

Prompts the user once for the credentials to use across the whole pentest,
then writes a session.json file consumed by every tool that supports
--session (orchestrate.py, corsFang, redirect_fang, hostheader_fang,
graphql_fang, ...).

Sensitive values are read with getpass so they do not appear on-screen or
in shell history. The resulting file is written mode 0600.

Usage:
    python3 auth_setup.py                       # → ~/.bugbounty_session.json
    python3 auth_setup.py -o ./my_session.json
    python3 auth_setup.py --test ./session.json # only run a canary check
"""

import argparse
import base64
import getpass
import json
import sys
from pathlib import Path

from session import (
    Session,
    canary_check,
    load_session,
    write_session_file,
)

try:
    from rich.console import Console
    from rich.panel  import Panel
    _RICH = True
    _console = Console()
except ImportError:
    _RICH = False
    _console = None


# ---------------------------------------------------------------------------
# Prompt helpers (work with or without rich)
# ---------------------------------------------------------------------------
def _info(msg: str) -> None:
    if _RICH:
        _console.print(msg)
    else:
        print(msg)


def _header(title: str) -> None:
    if _RICH:
        _console.print(Panel(title, style="bold cyan", expand=False))
    else:
        line = "=" * (len(title) + 4)
        print(f"\n{line}\n  {title}\n{line}")


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        r = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return r or default


def _ask_secret(prompt: str) -> str:
    try:
        return getpass.getpass(f"{prompt}: ").strip()
    except EOFError:
        return ""


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    marker = "Y/n" if default else "y/N"
    r = _ask(f"{prompt} [{marker}]").lower()
    if not r:
        return default
    return r in ("y", "yes")


# ---------------------------------------------------------------------------
# Individual credential collectors
# ---------------------------------------------------------------------------
def _collect_bearer(headers: dict) -> None:
    tok = _ask_secret("Bearer token value (paste and press Enter; hidden)")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
        _info(f"  ✓ Authorization: Bearer ****{tok[-4:] if len(tok) > 4 else '****'}")


def _collect_cookies(cookies: dict) -> None:
    _info("Enter session cookies, one per line as  name=value")
    _info("Paste a whole 'Cookie:' header value and it will be split automatically.")
    _info("Blank line to finish.")
    while True:
        try:
            ln = input("  cookie: ").strip()
        except EOFError:
            break
        if not ln:
            break
        # Accept a whole Cookie: header blob
        if ln.lower().startswith("cookie:"):
            ln = ln.split(":", 1)[1].strip()
        pieces = [p.strip() for p in ln.split(";") if p.strip()]
        added = 0
        for piece in pieces:
            if "=" not in piece:
                _info(f"    (skipped '{piece}' — no = sign)")
                continue
            k, v = piece.split("=", 1)
            cookies[k.strip()] = v.strip()
            added += 1
        if added:
            _info(f"  ✓ {added} cookie(s) captured ({len(cookies)} total)")


def _collect_custom_headers(headers: dict) -> None:
    _info("Enter custom headers, one per line as  Name: value")
    _info("Blank line to finish. (Authorization and Cookie are handled separately.)")
    while True:
        try:
            ln = input("  header: ").strip()
        except EOFError:
            break
        if not ln:
            break
        if ":" not in ln:
            _info("    (no ':' — skipped)")
            continue
        k, v = ln.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k.lower() in ("authorization", "cookie"):
            _info(f"    (skipped {k} — use the dedicated option)")
            continue
        headers[k] = v
        _info(f"  ✓ {k}: {'*' * min(len(v), 6)}...")


def _collect_basic_auth(headers: dict) -> None:
    user = _ask("Username")
    pw = _ask_secret("Password (hidden)")
    if not user or not pw:
        _info("  (skipped — empty)")
        return
    blob = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
    headers["Authorization"] = f"Basic {blob}"
    _info(f"  ✓ Authorization: Basic <{user}:****>")


# ---------------------------------------------------------------------------
# Main interactive flow
# ---------------------------------------------------------------------------
def interactive_setup() -> dict:
    _header("Authenticated scan setup")
    _info(
        "Provide credentials once. They will be used by every tool that "
        "supports authenticated scanning. Sensitive values are hidden as you type."
    )
    _info("")

    headers: dict = {}
    cookies: dict = {}

    _info("Auth methods (pick any combination):")
    _info("  1) Bearer token      (Authorization: Bearer ...)")
    _info("  2) Session cookies   (Cookie: name=value; ...)")
    _info("  3) Custom header(s)  (e.g. X-API-Key, X-Auth-Token)")
    _info("  4) Basic Auth        (username + password)")
    _info("")

    if _ask_yes_no("Use a Bearer token?", default=True):
        _collect_bearer(headers)
        _info("")

    if _ask_yes_no("Use session cookies?", default=False):
        _collect_cookies(cookies)
        _info("")

    if _ask_yes_no("Add custom header(s)?", default=False):
        _collect_custom_headers(headers)
        _info("")

    if _ask_yes_no("Add Basic Auth?", default=False):
        _collect_basic_auth(headers)
        _info("")

    # Canary
    canary_url = None
    canary_marker = None
    _info("A canary URL lets the orchestrator detect a stale/expired session")
    _info("before wasting scanner time. Usually an authenticated-only page")
    _info("such as /account, /dashboard, /me.")
    if _ask_yes_no("Configure a canary URL?", default=True):
        canary_url = _ask("Canary URL").strip() or None
        if canary_url:
            if _ask_yes_no("Require a specific string in the response body to confirm logged-in?",
                           default=False):
                canary_marker = _ask("Marker string (e.g. 'Logout', your email)").strip() or None

    return {
        "headers": headers,
        "cookies": cookies,
        "canary_url": canary_url,
        "canary_must_contain": canary_marker,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _run_canary_test(path: Path) -> int:
    sess = load_session(path)
    _info(f"Loaded session: {sess.summary()}")
    ok, reason = canary_check(sess)
    if ok:
        _info(f"✓ {reason}")
        return 0
    _info(f"✗ {reason}")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="auth_setup.py",
        description="Interactively collect credentials and write session.json.",
    )
    ap.add_argument(
        "-o", "--output",
        type=Path,
        default=Path.home() / ".bugbounty_session.json",
        help="Where to write the session file (default: ~/.bugbounty_session.json)",
    )
    ap.add_argument(
        "--test",
        metavar="PATH",
        default=None,
        help="Skip the prompt; just canary-test an existing session file and exit.",
    )
    args = ap.parse_args()

    if args.test:
        return _run_canary_test(Path(args.test))

    data = interactive_setup()
    if not data["headers"] and not data["cookies"]:
        print("\nNo credentials entered — aborting (nothing to write).", file=sys.stderr)
        return 1

    write_session_file(
        headers=data["headers"],
        cookies=data["cookies"],
        path=args.output,
        canary_url=data["canary_url"],
        canary_must_contain=data["canary_must_contain"],
    )

    _info("")
    _info(f"✓ Session written to: {args.output}  (mode 0600)")
    _info(f"  Headers : {len(data['headers'])}")
    _info(f"  Cookies : {len(data['cookies'])}")
    if data["canary_url"]:
        _info(f"  Canary  : {data['canary_url']}")
        # Optionally run the canary immediately
        if _ask_yes_no("Run canary check now?", default=True):
            sess = load_session(args.output)
            ok, reason = canary_check(sess)
            _info(f"  {'✓' if ok else '✗'} {reason}")

    _info("")
    _info("Use it:")
    _info(f"  python3 orchestrate.py <domain> -r <url> --session {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
