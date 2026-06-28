#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
FeroxFang v1.0 — Directory & Endpoint Bruteforcer

Wraps feroxbuster to brute-force hidden directories and endpoints against
all live hosts. Surfaces admin panels, API routes, backup files, and
unauthenticated functionality that passive crawling cannot find.

Usage:
    python3 feroxbuster_fang.py live_hosts.txt -o findings.json
    python3 feroxbuster_fang.py live_hosts.txt -o findings.json -w /path/to/wordlist.txt -x php,html,js
    python3 feroxbuster_fang.py live_hosts.txt -o findings.json --workers 5 -t 30
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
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
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn

console = Console()

# Candidate wordlist locations — first found is used
_WORDLIST_CANDIDATES = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]

# Status codes worth keeping in the report
_INTERESTING_CODES = {200, 204, 301, 302, 307, 308, 401, 403, 405, 500, 503}

# Status codes most likely to represent actionable findings
_HIGH_VALUE_CODES = {200, 204, 401, 405}


def find_wordlist(override: Optional[str]) -> Optional[str]:
    if override:
        if Path(override).exists():
            return override
        console.print(f"[bold red]Error:[/bold red] Wordlist not found: {override}")
        return None
    for candidate in _WORDLIST_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    return None


def check_feroxbuster() -> bool:
    return shutil.which("feroxbuster") is not None


def extract_url(line: str) -> str:
    """Extract clean URL from a line (handles raw URLs and httpx output lines)."""
    parts = line.strip().split()
    return parts[0] if parts else ""


def run_feroxbuster(
    url: str,
    wordlist: str,
    threads: int,
    timeout: int,
    extensions: str,
    session=None,
) -> dict:
    """Run feroxbuster against a single URL and return parsed findings.

    If a Session is supplied, its merged headers (with Cookie folded in)
    are passed to feroxbuster via repeated -H flags so the brute-force
    runs behind auth.
    """
    result: dict = {
        "url": url,
        "findings": [],
        "error": "",
        "total_found": 0,
    }

    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            "feroxbuster",
            "-u", url,
            "-w", wordlist,
            "--json",
            "--output", str(tmp_path),
            "-t", str(threads),
            "--timeout", str(timeout),
            "--silent",
            "--no-recursion",
            "--auto-tune",
            "-s", ",".join(str(c) for c in sorted(_INTERESTING_CODES)),
        ]
        if extensions:
            cmd += ["-x", extensions]
        if session is not None:
            # as_curl_flags() returns ['-H', 'Name: Value', '-H', ...]
            # which feroxbuster accepts natively (repeatable -H flag).
            cmd += session.as_curl_flags(url)

        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout * 300,  # generous wall-clock per host
            errors="replace",
        )

        if tmp_path.exists() and tmp_path.stat().st_size > 0:
            for line in tmp_path.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    if record.get("type") != "response":
                        continue
                    status = record.get("status", 0)
                    if status not in _INTERESTING_CODES:
                        continue
                    result["findings"].append({
                        "url":            record.get("url", ""),
                        "status":         status,
                        "content_length": record.get("content_length", 0),
                        "words":          record.get("words", 0),
                        "lines":          record.get("lines", 0),
                        "method":         record.get("method", "GET"),
                        "high_value":     status in _HIGH_VALUE_CODES,
                    })
                except (json.JSONDecodeError, KeyError):
                    continue

        result["total_found"] = len(result["findings"])

    except subprocess.TimeoutExpired:
        result["error"] = "Timed out"
    except Exception as e:
        result["error"] = str(e)
    finally:
        tmp_path.unlink(missing_ok=True)

    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="feroxbuster_fang.py",
        description="FeroxFang — Directory & Endpoint Bruteforcer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 feroxbuster_fang.py live_hosts.txt -o findings.json\n"
            "  python3 feroxbuster_fang.py live_hosts.txt -o findings.json -w /path/to/wordlist.txt\n"
            "  python3 feroxbuster_fang.py live_hosts.txt -o findings.json -x php,html,js --workers 5\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="feroxbuster_findings.json",
        metavar="FILE",
        help="Output JSON file (default: feroxbuster_findings.json)",
    )
    parser.add_argument(
        "-w", "--wordlist",
        default=None,
        metavar="FILE",
        help="Wordlist path (default: auto-detect from common seclists locations)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=50,
        help="Feroxbuster threads per host (default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=10,
        help="HTTP request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--workers",
        type=int, default=3,
        metavar="N",
        help="Concurrent hosts to scan in parallel (default: 3 — feroxbuster is connection-heavy)",
    )
    parser.add_argument(
        "-x", "--extensions",
        default="",
        metavar="EXT",
        help="Comma-separated file extensions to probe (e.g. php,html,js)",
    )
    add_session_arg(parser)
    args = parser.parse_args()

    session = load_session_from_args(args)
    if session is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {session.summary()}")

    if not check_feroxbuster():
        console.print(
            "[bold red][!] feroxbuster not found.[/bold red]\n"
            "    Install: https://github.com/epi052/feroxbuster\n"
            "    Quick:   curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash"
        )
        sys.exit(1)

    wordlist = find_wordlist(args.wordlist)
    if not wordlist:
        console.print(
            "[bold red][!] No wordlist found.[/bold red]\n"
            "    Install seclists:  apt install seclists\n"
            "    Or specify with:   -w /path/to/wordlist.txt"
        )
        sys.exit(1)

    try:
        lines = Path(args.url_file).read_text(errors="replace").splitlines()
        urls = [extract_url(ln) for ln in lines if ln.strip()]
        urls = [u for u in urls if u.startswith("http")]
    except (FileNotFoundError, OSError) as e:
        console.print(f"[bold red][!] Cannot read {args.url_file}: {e}[/bold red]")
        sys.exit(1)

    if not urls:
        console.print("[bold yellow][!] No valid URLs found in input file. Exiting.[/bold yellow]")
        sys.exit(0)

    console.print(Panel(
        f"[bold]FeroxFang v1.0 Started[/bold]\n"
        f"Hosts     : [cyan]{len(urls)}[/cyan]\n"
        f"Wordlist  : [cyan]{wordlist}[/cyan]\n"
        f"Workers   : [cyan]{args.workers}[/cyan]  |  Threads/host: [cyan]{args.threads}[/cyan]"
        + (f"\n Extensions: [cyan]{args.extensions}[/cyan]" if args.extensions else ""),
        title="[bold red]FeroxFang[/bold red]",
        subtitle="[cyan]Directory & Endpoint Bruteforcer[/cyan]",
    ))

    all_findings: list = []

    with Progress(
        TextColumn("[cyan][progress.description]{task.description}[/cyan]"),
        BarColumn(),
        TextColumn("[bold]({task.completed}/{task.total})[/bold]"),
        TextColumn("[bold green]{task.fields[found]}[/] paths found"),
        TimeRemainingColumn(),
        transient=True,
    ) as progress:
        task = progress.add_task("Bruteforcing...", total=len(urls), found=0)

        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            future_to_url = {
                executor.submit(
                    run_feroxbuster, url, wordlist,
                    args.threads, args.timeout, args.extensions, session,
                ): url
                for url in urls
            }
            for future in as_completed(future_to_url):
                res = future.result()

                if res["findings"]:
                    all_findings.append(res)
                    total_found = sum(r["total_found"] for r in all_findings)
                    progress.update(task, found=total_found)
                    high_val = [f for f in res["findings"] if f["high_value"]]
                    if high_val:
                        console.print(
                            f"[bold green][FOUND][/bold green] {res['url']} — "
                            f"{len(res['findings'])} paths "
                            f"([bold]{len(high_val)} high-value[/bold])"
                        )
                    else:
                        console.print(
                            f"[green][FOUND][/green] {res['url']} — "
                            f"{len(res['findings'])} paths"
                        )

                if res["error"]:
                    console.print(
                        f"[yellow][!] {future_to_url[future]}: {res['error']}[/yellow]"
                    )

                progress.update(task, advance=1)

    total_paths = sum(r["total_found"] for r in all_findings)
    total_high = sum(
        sum(1 for f in r["findings"] if f["high_value"])
        for r in all_findings
    )

    console.print(
        f"\n[bold green][+] FeroxFang complete[/bold green] — "
        f"{total_paths} paths found across {len(all_findings)} hosts "
        f"([bold]{total_high} high-value[/bold])."
    )

    Path(args.output).write_text(json.dumps(all_findings, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")


if __name__ == "__main__":
    main()
