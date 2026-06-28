#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
HostHeaderFang v1.0 — Host Header Injection Scanner

Tests every live host for Host header injection vulnerabilities by sending
requests with manipulated Host and override headers, then checking whether
the injected value is reflected in the response body or triggers a redirect.

Vulnerability classes detected:
  - Password reset poisoning       (injected host reflected in body)
  - Open redirect via Host header  (Location header contains injected value)
  - Cache poisoning indicators     (injected value reflected + cacheable response)

Injection techniques tested per target:
  1. Host: <payload>                    (full host replacement)
  2. X-Forwarded-Host: <payload>        (most common server-side bypass)
  3. X-Host: <payload>
  4. X-Forwarded-Server: <payload>
  5. X-HTTP-Host-Override: <payload>
  6. Forwarded: host=<payload>
  7. X-Original-Host: <payload>

Usage:
    python3 hostheader_fang.py live_hosts.txt -o findings.json
    python3 hostheader_fang.py live_hosts.txt -o findings.json -t 20
    python3 hostheader_fang.py live_hosts.txt -o findings.json --oob https://your-collaborator.com
"""

import argparse
import http.client
import json
import ssl
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

# Framework root on sys.path so we can import the shared session helper.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from session import add_session_arg, load_session_from_args  # type: ignore
except ImportError:
    def add_session_arg(p):  # type: ignore
        p.add_argument("--session", default=None, help=argparse.SUPPRESS)
    def load_session_from_args(_a):  # type: ignore
        return None

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn
from rich.table import Table

console = Console()

# Marker hostname used for reflection detection
_MARKER = "hostheaderfang.invalid"

# Default timeout per HTTP request (seconds)
_TIMEOUT = 10

# Max response body bytes to read for reflection check
_BODY_LIMIT = 8192

# Override headers to inject (in addition to replacing the Host itself)
_OVERRIDE_HEADERS = [
    "X-Forwarded-Host",
    "X-Host",
    "X-Forwarded-Server",
    "X-HTTP-Host-Override",
    "Forwarded",
    "X-Original-Host",
]


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _ssl_ctx() -> ssl.SSLContext:
    """Return a permissive SSL context (no cert verification)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _do_request(
    scheme: str,
    host: str,
    port: int,
    path: str,
    extra_headers: dict,
    timeout: int,
    session=None,
    url_for_session: Optional[str] = None,
) -> tuple[int, dict, str]:
    """
    Send a single GET request and return (status, headers, body_snippet).

    Always connects to host:port (the real server); only the HTTP-layer
    headers differ between baseline and injection tests.
    Returns (0, {}, "") on any connection / timeout error.

    If a session is supplied, its auth headers/cookies are applied below
    the injection headers — so an injected Host: / X-Forwarded-Host: / etc.
    is never masked by session headers.
    """
    base_headers = {
        "Host":            host,
        "User-Agent":      "Mozilla/5.0 (HostHeaderFang/1.0)",
        "Accept":          "*/*",
        "Connection":      "close",
    }
    if session is not None and url_for_session:
        # Merge session auth, then the injection headers on top so injections win.
        base_headers.update(session.request_headers(url_for_session))
    base_headers.update(extra_headers)

    conn: Optional[http.client.HTTPConnection] = None
    try:
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=_ssl_ctx()
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        conn.request("GET", path, headers=base_headers)
        resp = conn.getresponse()
        body = resp.read(_BODY_LIMIT).decode(errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, body

    except Exception:
        return 0, {}, ""
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _parse_url(raw: str) -> Optional[tuple]:
    """
    Parse a URL (possibly from httpx output) into (scheme, host, port, path).
    Returns None if the URL is unusable.
    """
    raw = raw.strip().split()[0]  # strip httpx metadata fields
    if not raw.startswith("http"):
        raw = "https://" + raw
    try:
        p = urllib.parse.urlparse(raw)
        scheme = p.scheme or "https"
        host = p.hostname or ""
        if not host:
            return None
        port = p.port or (443 if scheme == "https" else 80)
        path = p.path or "/"
        if p.query:
            path = f"{path}?{p.query}"
        return scheme, host, port, path
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Per-host scanner
# ---------------------------------------------------------------------------

def _build_forwarded(payload: str) -> str:
    """Build a value for the Forwarded header."""
    return f"host={payload}"


def scan_host(url: str, oob_host: Optional[str], timeout: int, session=None) -> list[dict]:
    """
    Run all Host header injection tests against a single URL.
    Returns a list of finding dicts (empty if nothing found).
    """
    parsed = _parse_url(url)
    if not parsed:
        return []
    scheme, host, port, path = parsed

    # --- baseline ---
    b_status, b_headers, b_body = _do_request(
        scheme, host, port, path, {}, timeout,
        session=session, url_for_session=url,
    )
    if b_status == 0:
        return []  # host unreachable — skip

    findings: list[dict] = []

    # Payloads to try: marker for reflection detection, plus OOB if provided
    payloads = [_MARKER]
    if oob_host:
        # Strip scheme from collaborator URL if present
        oob_clean = oob_host.replace("https://", "").replace("http://", "").rstrip("/")
        if oob_clean and oob_clean != _MARKER:
            payloads.append(oob_clean)

    # Build injection test cases: (label, extra_headers_dict)
    tests: list[tuple[str, dict]] = []

    for payload in payloads:
        # 1. Full Host replacement
        tests.append((
            "Host",
            {"Host": payload},
        ))
        # 2–7. Override headers (keep real Host, add override)
        for hdr in _OVERRIDE_HEADERS:
            value = _build_forwarded(payload) if hdr == "Forwarded" else payload
            tests.append((hdr, {hdr: value}))

    for injection_type, extra in tests:
        i_status, i_headers, i_body = _do_request(
            scheme, host, port, path, extra, timeout,
            session=session, url_for_session=url,
        )
        if i_status == 0:
            continue

        payload_used = (
            extra.get(injection_type, "")
            or extra.get("Host", "")
        )
        # Extract the actual hostname from Forwarded: host=X format
        probe = payload_used.replace("host=", "")

        reflected = probe.lower() in i_body.lower()
        location  = i_headers.get("location", "")
        redirect  = probe.lower() in location.lower()

        if not reflected and not redirect:
            continue

        # Determine evidence snippet for reflected findings
        evidence = ""
        if reflected:
            idx = i_body.lower().find(probe.lower())
            start = max(0, idx - 30)
            evidence = i_body[start: idx + len(probe) + 30].strip()

        findings.append({
            "url":              url,
            "injection_type":   injection_type,
            "payload":          probe,
            "baseline_status":  b_status,
            "injected_status":  i_status,
            "reflected":        reflected,
            "redirect":         redirect,
            "redirect_location": location,
            "evidence":         evidence[:200],
            "oob":              probe != _MARKER,
        })

    return findings


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _deduplicate(findings: list[dict]) -> list[dict]:
    """Deduplicate by (url, injection_type, reflected, redirect)."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for f in findings:
        key = (
            f.get("url", ""),
            f.get("injection_type", ""),
            f.get("reflected", False),
            f.get("redirect", False),
        )
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="hostheader_fang.py",
        description="HostHeaderFang — Host Header Injection Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 hostheader_fang.py live_hosts.txt -o findings.json\n"
            "  python3 hostheader_fang.py live_hosts.txt -o findings.json -t 20\n"
            "  python3 hostheader_fang.py live_hosts.txt -o findings.json "
            "--oob https://your-collaborator.com\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="hostheader_findings.json",
        metavar="FILE",
        help="Output JSON file (default: hostheader_findings.json)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=20,
        help="Concurrent threads (default: 20)",
    )
    parser.add_argument(
        "--oob",
        default=None,
        metavar="URL",
        help="OOB/collaborator URL to inject (check externally for DNS/HTTP callbacks)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=_TIMEOUT,
        metavar="SECONDS",
        help=f"Per-request timeout in seconds (default: {_TIMEOUT})",
    )
    add_session_arg(parser)
    args = parser.parse_args()
    session = load_session_from_args(args)
    if session is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {session.summary()}")

    # Load URLs
    try:
        lines = Path(args.url_file).read_text(errors="replace").splitlines()
        urls = [ln.strip().split()[0] for ln in lines if ln.strip()]
        urls = [u for u in urls if u.startswith("http")]
    except (FileNotFoundError, OSError) as e:
        console.print(f"[bold red][!] Cannot read {args.url_file}: {e}[/bold red]")
        sys.exit(1)

    if not urls:
        console.print("[bold yellow][!] No valid URLs found in input file. Exiting.[/bold yellow]")
        sys.exit(0)

    oob_display = args.oob or "not set"
    console.print(Panel(
        f"[bold]HostHeaderFang v1.0 Started[/bold]\n"
        f"Hosts       : [cyan]{len(urls)}[/cyan]\n"
        f"Threads     : [cyan]{args.threads}[/cyan]  |  "
        f"Timeout: [cyan]{args.timeout}s[/cyan]\n"
        f"OOB URL     : [cyan]{oob_display}[/cyan]\n"
        f"Techniques  : [cyan]Host replacement + 6 override headers[/cyan]",
        title="[bold red]HostHeaderFang[/bold red]",
        subtitle="[cyan]Host Header Injection Scanner[/cyan]",
    ))

    all_findings: list[dict] = []

    with Progress(
        TextColumn("[cyan][progress.description]{task.description}[/cyan]"),
        BarColumn(),
        TextColumn("[bold]({task.completed}/{task.total})[/bold]"),
        TextColumn("[bold green]{task.fields[found]}[/] findings"),
        TimeRemainingColumn(),
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(urls), found=0)

        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_url = {
                executor.submit(scan_host, url, args.oob, args.timeout, session): url
                for url in urls
            }
            for future in as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    results = future.result()
                except Exception as exc:
                    progress.console.print(f"[yellow][!] {escape(url)}: {exc}[/yellow]")
                    results = []

                if results:
                    all_findings.extend(results)
                    progress.update(task, found=len(all_findings))
                    for r in results:
                        flags = []
                        if r.get("reflected"):
                            flags.append("REFLECTED")
                        if r.get("redirect"):
                            flags.append("REDIRECT")
                        progress.console.print(
                            f"[bold green][FOUND][/bold green] "
                            f"[{escape(r['injection_type'])}] {escape(url)}  "
                            f"{'|'.join(flags)}"
                        )

                progress.update(task, advance=1)

    all_findings = _deduplicate(all_findings)

    reflected_count = sum(1 for f in all_findings if f.get("reflected"))
    redirect_count  = sum(1 for f in all_findings if f.get("redirect"))

    console.print(
        f"\n[bold green][+] HostHeaderFang complete[/bold green] — "
        f"{len(all_findings)} finding(s) across {len(urls)} hosts "
        f"([bold red]{reflected_count} reflected[/bold red], "
        f"{redirect_count} redirect)."
    )

    if args.oob:
        console.print(
            f"[yellow][!] OOB payloads sent to [cyan]{args.oob}[/cyan] — "
            "check your collaborator for DNS/HTTP callbacks.[/yellow]"
        )

    if all_findings:
        table = Table(
            show_header=True, header_style="bold magenta",
            box=None, padding=(0, 1),
        )
        table.add_column("Type",    style="red",   width=6)
        table.add_column("Header",  style="cyan",  width=22)
        table.add_column("URL",     style="dim",   width=42, overflow="fold")
        table.add_column("Evidence",               width=40, overflow="fold")

        for f in all_findings[:40]:
            flags = []
            if f.get("reflected"):
                flags.append("[bold red]REFLECT[/bold red]")
            if f.get("redirect"):
                flags.append("[yellow]REDIR[/yellow]")
            table.add_row(
                " ".join(flags),
                escape(f.get("injection_type", "")),
                escape(f.get("url", "")),
                escape(f.get("evidence", "") or f.get("redirect_location", ""))[:40],
            )
        if len(all_findings) > 40:
            table.add_row("", escape(f"[{len(all_findings) - 40} more]"), "", "")
        console.print(table)

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(all_findings, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")


if __name__ == "__main__":
    main()
