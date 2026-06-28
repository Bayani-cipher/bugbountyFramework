#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ScreenshotFang v1.0 — Visual Recon via gowitness

Takes screenshots of all live hosts for AI-assisted visual analysis.
Produces a JSON manifest linking each host to its screenshot file path,
title, and HTTP status — ready to feed into Claude or Gemini for
visual attack surface identification.

Requires: gowitness (v2.x recommended)
  Install: go install github.com/sensepost/gowitness@latest

Usage:
    python3 screenshot_fang.py live_hosts.txt -o manifest.json
    python3 screenshot_fang.py live_hosts.txt -o manifest.json -t 8 --page-timeout 15
    python3 screenshot_fang.py live_hosts.txt -o manifest.json -d /custom/screenshots/
"""

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

# gowitness creates a DB file — it may use either name depending on version
_DB_CANDIDATES = ["gowitness.sqlite3", "gowitness.db"]


# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------

def check_gowitness() -> Optional[str]:
    """Return version string if gowitness is in PATH, else None."""
    if not shutil.which("gowitness"):
        return None
    try:
        r = subprocess.run(
            ["gowitness", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        lines = (r.stdout + r.stderr).strip().splitlines()
        return lines[0] if lines else "unknown version"
    except Exception:
        return "unknown version"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def extract_url(line: str) -> str:
    """Extract clean URL from a line (handles raw URLs and httpx output lines)."""
    parts = line.strip().split()
    return parts[0] if parts else ""


def find_db(search_dir: Path) -> Optional[Path]:
    """Locate the gowitness SQLite database in search_dir."""
    for name in _DB_CANDIDATES:
        p = search_dir / name
        if p.exists():
            return p
    return None


# ---------------------------------------------------------------------------
# DB parsing — handles gowitness v2 and v3 schema differences
# ---------------------------------------------------------------------------

def parse_db(db_path: Path, screenshots_dir: Path) -> list[dict]:
    """
    Parse the gowitness SQLite DB into a list of result dicts.

    gowitness v2 schema: table 'urls',  columns: url, filename, title, response_code
    gowitness v3 schema: table 'results', columns: url, file, title, response_code
    Probes available tables and columns dynamically to handle both.
    """
    results = []
    conn = None
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Discover tables
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        # Prefer known table names in order
        target_table = next(
            (t for t in ("urls", "results", "scans") if t in tables), None
        )
        if target_table is None:
            return results

        # Discover columns in that table
        cols = {
            row[1]
            for row in cur.execute(
                f"PRAGMA table_info({target_table})"
            ).fetchall()
        }

        # Map to known column names across versions
        url_col    = "url"   if "url"   in cols else None
        file_col   = next((c for c in ("filename", "file", "screenshot_file") if c in cols), None)
        title_col  = "title" if "title" in cols else None
        status_col = next((c for c in ("response_code", "status_code", "status") if c in cols), None)

        if not url_col or not file_col:
            return results

        select_cols = ", ".join(c for c in [url_col, file_col, title_col, status_col] if c)
        rows = cur.execute(f"SELECT {select_cols} FROM {target_table}").fetchall()

        for row in rows:
            row = dict(row)
            filename = row.get(file_col, "") or ""
            screenshot_path = screenshots_dir / filename if filename else None
            results.append({
                "url":         row.get(url_col, ""),
                "title":       (row.get(title_col, "") or "") if title_col else "",
                "status_code": (row.get(status_col, 0) or 0) if status_col else 0,
                "screenshot":  str(screenshot_path) if (screenshot_path and screenshot_path.exists()) else None,
                "filename":    filename,
            })

    except Exception as e:
        console.print(f"[yellow][!] DB parse warning: {e}[/yellow]")
    finally:
        if conn is not None:
            conn.close()

    return results


# ---------------------------------------------------------------------------
# Core scan
# ---------------------------------------------------------------------------

def run_gowitness_scan(
    urls: list[str],
    work_dir: Path,
    screenshots_dir: Path,
    threads: int,
    page_timeout: int,
    wall_timeout: Optional[int],
) -> tuple[list[dict], str]:
    """
    Run gowitness against a URL list.

    work_dir      — gowitness working directory; DB lands here
    screenshots_dir — where .png files are saved
    Returns (manifest, error_msg).
    """
    url_file = work_dir / "urls_for_gowitness.txt"
    url_file.write_text("\n".join(urls) + "\n", encoding="utf-8")

    cmd = [
        "gowitness", "file",
        "-f", str(url_file),
        "-P", str(screenshots_dir),
        "--threads", str(threads),
        "--timeout", str(page_timeout),
    ]

    # Generous wall-clock: page_timeout × url_count + 60s buffer, optionally capped
    computed = page_timeout * len(urls) + 60
    effective_timeout = min(computed, wall_timeout) if wall_timeout else computed

    error_msg = ""
    try:
        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            errors="replace",
            cwd=str(work_dir),  # DB is written to CWD
        )
    except subprocess.TimeoutExpired:
        error_msg = f"Timed out after {effective_timeout}s — partial results may exist."
    except Exception as e:
        error_msg = str(e)
        return [], error_msg

    # Parse gowitness DB
    db_path = find_db(work_dir)
    manifest = []
    if db_path:
        manifest = parse_db(db_path, screenshots_dir)

    # Fallback: if DB parse yielded nothing, enumerate PNG files directly
    if not manifest:
        for png in sorted(screenshots_dir.glob("*.png")):
            manifest.append({
                "url":         "",
                "title":       "",
                "status_code": 0,
                "screenshot":  str(png),
                "filename":    png.name,
            })

    return manifest, error_msg


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="screenshot_fang.py",
        description="ScreenshotFang — Visual Recon via gowitness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 screenshot_fang.py live_hosts.txt -o manifest.json\n"
            "  python3 screenshot_fang.py live_hosts.txt -o manifest.json -t 8 --page-timeout 15\n"
            "  python3 screenshot_fang.py live_hosts.txt -o manifest.json -d /custom/screenshots/\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="screenshot_manifest.json",
        metavar="FILE",
        help="Output JSON manifest file (default: screenshot_manifest.json)",
    )
    parser.add_argument(
        "-d", "--screenshots-dir",
        default=None,
        metavar="DIR",
        help="Directory to store screenshots (default: <manifest_dir>/screenshots/)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=6,
        help="gowitness concurrent threads (default: 6)",
    )
    parser.add_argument(
        "--page-timeout",
        type=int, default=15,
        metavar="SECONDS",
        help="Per-page screenshot timeout in seconds (default: 15)",
    )
    parser.add_argument(
        "--wall-timeout",
        type=int, default=None,
        metavar="SECONDS",
        help="Total wall-clock timeout for the entire scan (default: auto-computed)",
    )
    args = parser.parse_args()

    version = check_gowitness()
    if version is None:
        console.print(
            "[bold red][!] gowitness not found.[/bold red]\n"
            "    Install: go install github.com/sensepost/gowitness@latest\n"
            "    Or:      apt install gowitness"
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

    # Resolve output paths
    manifest_path = Path(args.output)
    work_dir = manifest_path.parent
    work_dir.mkdir(parents=True, exist_ok=True)

    screenshots_dir = (
        Path(args.screenshots_dir)
        if args.screenshots_dir
        else work_dir / "screenshots"
    )
    screenshots_dir.mkdir(parents=True, exist_ok=True)

    console.print(Panel(
        f"[bold]ScreenshotFang v1.0 Started[/bold]\n"
        f"gowitness   : [cyan]{version}[/cyan]\n"
        f"Hosts       : [cyan]{len(urls)}[/cyan]\n"
        f"Threads     : [cyan]{args.threads}[/cyan]  |  Page timeout: [cyan]{args.page_timeout}s[/cyan]\n"
        f"Screenshots : [cyan]{screenshots_dir}[/cyan]",
        title="[bold red]ScreenshotFang[/bold red]",
        subtitle="[cyan]Visual Recon[/cyan]",
    ))

    console.print(f"[*] Running gowitness against [cyan]{len(urls)}[/cyan] hosts...")

    manifest, error = run_gowitness_scan(
        urls=urls,
        work_dir=work_dir,
        screenshots_dir=screenshots_dir,
        threads=args.threads,
        page_timeout=args.page_timeout,
        wall_timeout=args.wall_timeout,
    )

    if error:
        console.print(f"[yellow][!] {error}[/yellow]")

    taken  = sum(1 for e in manifest if e.get("screenshot"))
    failed = len(urls) - taken

    console.print(
        f"\n[bold green][+] ScreenshotFang complete[/bold green] — "
        f"{taken}/{len(urls)} screenshots taken, {failed} failed/skipped."
    )

    if manifest:
        table = Table(show_header=True, header_style="bold magenta", box=None, padding=(0, 1))
        table.add_column("Status", style="cyan",  width=6)
        table.add_column("URL",    style="dim",   width=48, overflow="fold")
        table.add_column("Title",                 width=30, overflow="fold")
        table.add_column("File",   style="green", overflow="fold")

        preview = manifest[:30]
        for entry in preview:
            table.add_row(
                str(entry.get("status_code", "") or ""),
                entry.get("url", ""),
                entry.get("title", ""),
                entry.get("filename", ""),
            )
        if len(manifest) > 30:
            table.add_row("...", f"[{len(manifest) - 30} more entries]", "", "")
        console.print(table)

    manifest_path.write_text(json.dumps(manifest, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Manifest saved to:[/] {manifest_path}")
    console.print(f"[bold green]✓ Screenshots in:  [/] {screenshots_dir}")


if __name__ == "__main__":
    main()
