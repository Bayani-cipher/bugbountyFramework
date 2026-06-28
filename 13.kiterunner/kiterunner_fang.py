#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
KiterunnerFang v1.0 — API Route Discovery

Uses kiterunner (kr) to brute-force API routes against all live hosts using
the Assetnote API routes wordlist — the most comprehensive source for API path
discovery (364K routes derived from real-world HTTP Archive data).

Unlike feroxbuster (which brute-forces generic directories), kiterunner is
purpose-built for APIs: it understands OpenAPI/kitebuilder schema formats,
performs smart two-phase scanning, and detects wildcard hosts automatically.

Requires: kiterunner (kr)
  Build:   git clone https://github.com/assetnote/kiterunner && \\
           cd kiterunner && go build -o ~/go/bin/kr ./cmd/kiterunner/

Wordlist (auto-downloaded on first run via -A flag):
  Default: apiroutes-260227  (~364K routes from HTTP Archive)
  Override: -w /path/to/wordlist.kite  (local .kite or .txt file)

Usage:
    python3 kiterunner_fang.py live_hosts.txt -o findings.json
    python3 kiterunner_fang.py live_hosts.txt -o findings.json -t 10
    python3 kiterunner_fang.py live_hosts.txt -o findings.json -w routes.kite
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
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
from rich.table import Table

console = Console()

# Assetnote wordlist alias — downloaded and cached automatically on first use
_DEFAULT_WORDLIST_ALIAS = "apiroutes-260227"

# Status codes worth keeping
_INTERESTING_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500, 503}

# Status codes that represent high-value findings
_HIGH_VALUE_CODES = {200, 201, 204, 401, 405}

# Local wordlist candidate paths (checked if -w is not provided and -A download fails)
_LOCAL_WORDLIST_CANDIDATES = [
    Path.home() / "wordlists" / "routes-large.kite",
    Path.home() / "wordlists" / "apiroutes.kite",
    Path.home() / ".cache" / "kiterunner" / f"{_DEFAULT_WORDLIST_ALIAS}.kite",
]


# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------

def check_kiterunner() -> Optional[str]:
    """Return version string if kr is in PATH, else None."""
    if not shutil.which("kr"):
        return None
    try:
        r = subprocess.run(
            ["kr", "version"],
            capture_output=True, text=True, timeout=5,
        )
        lines = (r.stdout + r.stderr).strip().splitlines()
        return lines[0] if lines else "unknown version"
    except Exception:
        return "unknown version"


# ---------------------------------------------------------------------------
# Output parsing
# ---------------------------------------------------------------------------

def _parse_jsonl(output: str) -> list[dict]:
    """
    Parse kiterunner JSON output into normalised finding dicts.

    kiterunner with -o json emits one JSON object per line:
      {"method":"GET","target":"https://host","path":"/api/v1/users",
       "responses":[{"uri":null,"sc":200,"len":1234}]}

    The "responses" array contains the primary response first, followed by
    any redirect chain entries. We use the first response for status/length.
    """
    findings: list[dict] = []

    for line in output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        method   = record.get("method", "GET")
        target   = record.get("target", "")
        path     = record.get("path", "")

        responses = record.get("responses", [])
        if not responses or not isinstance(responses, list):
            continue

        first = responses[0] if isinstance(responses[0], dict) else {}
        status = first.get("sc", 0)
        length = first.get("len", 0)

        if status not in _INTERESTING_CODES:
            continue

        # Reconstruct full URL — kiterunner keeps target and path separate
        if target.endswith("/") and path.startswith("/"):
            url = target.rstrip("/") + path
        else:
            url = target + path

        findings.append({
            "url":            url,
            "method":         method,
            "status":         status,
            "content_length": length,
            "target":         target,
            "path":           path,
            "high_value":     status in _HIGH_VALUE_CODES,
        })

    return findings


# ---------------------------------------------------------------------------
# Core scan
# ---------------------------------------------------------------------------

def run_kiterunner(
    hosts_file: Path,
    wordlist: Optional[str],
    wordlist_alias: str,
    parallel_hosts: int,
    timeout_s: int,
    wall_timeout: Optional[int],
    session=None,
) -> tuple[list[dict], str]:
    """
    Run kiterunner against the hosts file and return (findings, error_msg).

    The -o flag is a global flag and must appear BEFORE the 'scan' subcommand.
    When a Session is supplied, its default headers/cookies are added after
    the scan subcommand via repeatable -H flags. Per-host overrides cannot
    be applied here because kiterunner scans many hosts in a single process.
    """
    # Build base command: global flags first, then subcommand
    cmd = [
        "kr",
        "-o", "json",       # global flag — must precede 'scan'
        "-q",               # suppress banner/progress to keep stdout clean
        "scan", str(hosts_file),
        "-j", str(parallel_hosts),          # max parallel hosts
        "-x", "3",                           # connections per host
        "-t", f"{timeout_s}s",              # request timeout (duration format)
        "--kitebuilder-full-scan",           # skip phase-1 precheck for full coverage
        "--fail-status-codes", "404",        # ignore 404s globally
        "--quarantine-threshold", "10",      # wildcard host detection
    ]

    if wordlist:
        cmd += ["-w", wordlist]
    else:
        cmd += ["-A", wordlist_alias]

    if session is not None:
        # kr accepts -H "Name: Value" repeatedly on the scan subcommand.
        # Session defaults only — no per-URL override since kr is one-shot
        # across all hosts.
        cmd += session.as_curl_flags()

    wall = wall_timeout if wall_timeout else 7200  # default 2h wall clock

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=wall,
            errors="replace",
        )
        findings = _parse_jsonl(proc.stdout)
        return findings, ""
    except subprocess.TimeoutExpired:
        return [], f"Timed out after {wall}s."
    except Exception as e:
        return [], str(e)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="kiterunner_fang.py",
        description="KiterunnerFang — API Route Discovery via kiterunner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 kiterunner_fang.py live_hosts.txt -o findings.json\n"
            "  python3 kiterunner_fang.py live_hosts.txt -o findings.json -t 10\n"
            "  python3 kiterunner_fang.py live_hosts.txt -o findings.json "
            "-w /path/to/routes.kite\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="kiterunner_findings.json",
        metavar="FILE",
        help="Output JSON file (default: kiterunner_findings.json)",
    )
    parser.add_argument(
        "-w", "--wordlist",
        default=None,
        metavar="FILE",
        help=(
            f"Local .kite or .txt wordlist (default: auto-download "
            f"{_DEFAULT_WORDLIST_ALIAS} via assetnote)"
        ),
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=5,
        metavar="N",
        help="Max parallel hosts to scan concurrently (default: 5)",
    )
    parser.add_argument(
        "--req-timeout",
        type=int, default=3,
        metavar="SECONDS",
        help="Per-request timeout in seconds (default: 3)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=None,
        metavar="SECONDS",
        help="Total wall-clock timeout for the scan (default: none)",
    )
    add_session_arg(parser)
    args = parser.parse_args()

    session = load_session_from_args(args)
    if session is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {session.summary()}")

    # Dependency check
    kr_ver = check_kiterunner()
    if kr_ver is None:
        console.print(
            "[bold red][!] kiterunner (kr) not found.[/bold red]\n"
            "    Build: git clone https://github.com/assetnote/kiterunner\n"
            "           cd kiterunner && go build -o ~/go/bin/kr ./cmd/kiterunner/"
        )
        sys.exit(1)

    # Wordlist resolution
    wordlist: Optional[str] = None
    if args.wordlist:
        if not Path(args.wordlist).exists():
            console.print(f"[bold red][!] Wordlist not found: {args.wordlist}[/bold red]")
            sys.exit(1)
        wordlist = args.wordlist
    else:
        # Check if a local cached copy already exists
        for candidate in _LOCAL_WORDLIST_CANDIDATES:
            if candidate.exists():
                wordlist = str(candidate)
                console.print(f"[dim][*] Using cached wordlist: {wordlist}[/dim]")
                break
        # If no local copy, -A flag will download it automatically

    # Load and clean the URL file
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

    # Write a clean hosts file (URLs only, no httpx metadata)
    with tempfile.NamedTemporaryFile(
        suffix=".txt", delete=False, mode="w", encoding="utf-8"
    ) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write("\n".join(urls) + "\n")

    wordlist_display = wordlist or f"assetnote:{_DEFAULT_WORDLIST_ALIAS} (auto-download)"
    console.print(Panel(
        f"[bold]KiterunnerFang v1.0 Started[/bold]\n"
        f"kiterunner  : [cyan]{kr_ver}[/cyan]\n"
        f"Hosts       : [cyan]{len(urls)}[/cyan]\n"
        f"Wordlist    : [cyan]{wordlist_display}[/cyan]\n"
        f"Parallel    : [cyan]{args.threads}[/cyan] hosts  |  "
        f"Req timeout: [cyan]{args.req_timeout}s[/cyan]",
        title="[bold red]KiterunnerFang[/bold red]",
        subtitle="[cyan]API Route Discovery[/cyan]",
    ))

    if wordlist is None:
        console.print(
            f"[yellow][*] No local wordlist found — downloading "
            f"[cyan]{_DEFAULT_WORDLIST_ALIAS}[/cyan] from wordlist.assetnote.io "
            f"on first run (cached for future runs).[/yellow]"
        )

    console.print(
        f"[*] Running kiterunner against [cyan]{len(urls)}[/cyan] hosts "
        f"(this may take a while for large scopes)..."
    )

    try:
        findings, error = run_kiterunner(
            hosts_file=tmp_path,
            wordlist=wordlist,
            wordlist_alias=_DEFAULT_WORDLIST_ALIAS,
            parallel_hosts=args.threads,
            timeout_s=args.req_timeout,
            wall_timeout=args.timeout,
            session=session,
        )
    finally:
        tmp_path.unlink(missing_ok=True)

    if error:
        console.print(f"[yellow][!] {error}[/yellow]")

    high_value = [f for f in findings if f.get("high_value")]

    console.print(
        f"\n[bold green][+] KiterunnerFang complete[/bold green] — "
        f"{len(findings)} API route(s) found "
        f"([bold red]{len(high_value)} high-value[/bold red])."
    )

    if findings:
        table = Table(
            show_header=True, header_style="bold magenta",
            box=None, padding=(0, 1),
        )
        table.add_column("HV",     width=2)
        table.add_column("Status", style="cyan",   width=6)
        table.add_column("Method", style="dim",    width=7)
        table.add_column("Length", style="dim",    width=8)
        table.add_column("URL",    style="yellow", overflow="fold")

        for f in findings[:50]:
            hv_flag = "[bold red]★[/bold red]" if f.get("high_value") else ""
            table.add_row(
                hv_flag,
                str(f.get("status", "")),
                escape(f.get("method", "")),
                str(f.get("content_length", "")),
                escape(f.get("url", "")),
            )
        if len(findings) > 50:
            table.add_row("", str(len(findings) - 50) + " more", "", "", "")
        console.print(table)

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(findings, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")


if __name__ == "__main__":
    main()
