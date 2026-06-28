#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TakeoverFang v1.0 — Subdomain Takeover Scanner

Checks all discovered subdomains for takeover vulnerabilities using two
complementary engines:

  1. nuclei   — community takeover templates (primary; broadest coverage,
                actively maintained fingerprint library for 50+ services)
  2. subjack  — CNAME-based dangling record detection (secondary; if installed)

Both tools are run against the same subdomain list and results are merged and
deduplicated before writing the final JSON output.

Requires: nuclei (with community templates)
  Install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  Templates auto-update on first run.

Optional: subjack
  Install: go install github.com/haccer/subjack@latest

Usage:
    python3 takeover_fang.py subdomains.txt -o findings.json
    python3 takeover_fang.py subdomains.txt -o findings.json -t 40
    python3 takeover_fang.py subdomains.txt -o findings.json --no-subjack
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

console = Console()


# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------

def check_nuclei() -> Optional[str]:
    """Return version string if nuclei is in PATH, else None."""
    if not shutil.which("nuclei"):
        return None
    try:
        r = subprocess.run(
            ["nuclei", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        lines = (r.stdout + r.stderr).strip().splitlines()
        return lines[0] if lines else "unknown version"
    except Exception:
        return "unknown version"


def check_subjack() -> bool:
    return shutil.which("subjack") is not None


# ---------------------------------------------------------------------------
# nuclei scan
# ---------------------------------------------------------------------------

def run_nuclei_takeover(
    subdomains_file: Path,
    threads: int,
    timeout: Optional[int],
) -> list[dict]:
    """
    Run nuclei with takeover templates against the subdomain list.
    Returns a list of normalised finding dicts.
    """
    findings: list[dict] = []

    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False, mode="w") as tmp:
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            "nuclei",
            "-l", str(subdomains_file),
            "-t", "takeovers/",
            "-json",            # JSONL output — one JSON object per line
            "-o", str(tmp_path),
            "-c", str(threads),
            "-silent",
            "-nc",              # no-color (short form; universally supported across nuclei versions)
        ]
        wall = timeout if timeout else 3600
        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=wall,
            errors="replace",
        )

        if tmp_path.exists() and tmp_path.stat().st_size > 0:
            for line in tmp_path.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                info = record.get("info", {})
                matched = record.get("matched-at", "")
                extracted = record.get("extracted-results", [])
                cname = extracted[0] if extracted else ""

                findings.append({
                    "subdomain": matched,
                    "service":   info.get("name", record.get("template-id", "Unknown")),
                    "severity":  info.get("severity", "unknown"),
                    "cname":     cname,
                    "tool":      "nuclei",
                    "template":  record.get("template-id", ""),
                    "details":   info.get("description", ""),
                })

    except subprocess.TimeoutExpired:
        console.print(f"[yellow][!] nuclei timed out after {timeout}s — partial results may exist.[/yellow]")
    except Exception as e:
        console.print(f"[yellow][!] nuclei scan error: {e}[/yellow]")
    finally:
        tmp_path.unlink(missing_ok=True)

    return findings


# ---------------------------------------------------------------------------
# subjack scan
# ---------------------------------------------------------------------------

def run_subjack(
    subdomains_file: Path,
    threads: int,
    timeout: Optional[int],
) -> list[dict]:
    """
    Run subjack against the subdomain list.
    Returns a list of normalised finding dicts.
    """
    findings: list[dict] = []

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tmp:
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            "subjack",
            "-w", str(subdomains_file),
            "-t", str(threads),
            "-timeout", "30",
            "-ssl",
            "-o", str(tmp_path),  # .json extension triggers JSON output automatically
        ]
        wall = timeout if timeout else 3600
        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=wall,
            errors="replace",
        )

        if tmp_path.exists() and tmp_path.stat().st_size > 0:
            try:
                data = json.loads(tmp_path.read_text(errors="replace"))
                if not isinstance(data, list):
                    data = [data]
            except (json.JSONDecodeError, OSError):
                data = []

            for record in data:
                if not isinstance(record, dict):
                    continue
                # subjack writes all checked hosts when using -m; without -m only
                # vulnerable ones appear. Explicitly skip confirmed non-vulnerable entries.
                if record.get("vulnerable") is False:
                    continue
                findings.append({
                    "subdomain": record.get("subdomain", ""),
                    "service":   record.get("service", "Unknown"),
                    "severity":  "high",
                    "cname":     record.get("cname", ""),
                    "tool":      "subjack",
                    "template":  "",
                    "details":   "",
                })

    except subprocess.TimeoutExpired:
        console.print(f"[yellow][!] subjack timed out after {timeout}s — partial results may exist.[/yellow]")
    except Exception as e:
        console.print(f"[yellow][!] subjack scan error: {e}[/yellow]")
    finally:
        tmp_path.unlink(missing_ok=True)

    return findings


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _deduplicate(findings: list[dict]) -> list[dict]:
    """Deduplicate by (subdomain, service) — keep the first occurrence."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for f in findings:
        key = (f.get("subdomain", "").lower(), f.get("service", "").lower())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="takeover_fang.py",
        description="TakeoverFang — Subdomain Takeover Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 takeover_fang.py subdomains.txt -o findings.json\n"
            "  python3 takeover_fang.py subdomains.txt -o findings.json -t 40\n"
            "  python3 takeover_fang.py subdomains.txt -o findings.json --no-subjack\n"
        ),
    )
    parser.add_argument(
        "subdomains_file",
        help="File of subdomains to check (one per line)",
    )
    parser.add_argument(
        "-o", "--output",
        default="takeover_findings.json",
        metavar="FILE",
        help="Output JSON file (default: takeover_findings.json)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=25,
        help="Concurrent threads for scanning (default: 25)",
    )
    parser.add_argument(
        "--no-subjack",
        action="store_true",
        help="Skip subjack even if installed",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=None,
        metavar="SECONDS",
        help="Wall-clock timeout per tool in seconds (default: none)",
    )
    args = parser.parse_args()

    # Dependency checks
    nuclei_ver = check_nuclei()
    if nuclei_ver is None:
        console.print(
            "[bold red][!] nuclei not found.[/bold red]\n"
            "    Install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        )
        sys.exit(1)

    has_subjack = check_subjack() and not args.no_subjack

    # Load subdomains
    try:
        lines = Path(args.subdomains_file).read_text(errors="replace").splitlines()
        subdomains = [ln.strip() for ln in lines if ln.strip()]
    except (FileNotFoundError, OSError) as e:
        console.print(f"[bold red][!] Cannot read {args.subdomains_file}: {e}[/bold red]")
        sys.exit(1)

    if not subdomains:
        console.print("[bold yellow][!] No subdomains found in input file. Exiting.[/bold yellow]")
        sys.exit(0)

    # Write a clean subdomains file (strip any metadata / httpx fields)
    clean_subs = [s.split()[0] for s in subdomains]
    # Remove scheme if present — nuclei and subjack expect bare hostnames
    clean_subs = [
        s.replace("https://", "").replace("http://", "").rstrip("/")
        for s in clean_subs
    ]
    clean_subs = list(dict.fromkeys(filter(None, clean_subs)))  # deduplicate order-preserving

    with tempfile.NamedTemporaryFile(
        suffix=".txt", delete=False, mode="w", encoding="utf-8"
    ) as tmp_subs:
        tmp_subs_path = Path(tmp_subs.name)
        tmp_subs.write("\n".join(clean_subs) + "\n")

    try:
        console.print(Panel(
            f"[bold]TakeoverFang v1.0 Started[/bold]\n"
            f"nuclei      : [cyan]{nuclei_ver}[/cyan]\n"
            f"subjack     : [cyan]{'found' if has_subjack else 'not found / disabled'}[/cyan]\n"
            f"Subdomains  : [cyan]{len(clean_subs)}[/cyan]\n"
            f"Threads     : [cyan]{args.threads}[/cyan]",
            title="[bold red]TakeoverFang[/bold red]",
            subtitle="[cyan]Subdomain Takeover Scanner[/cyan]",
        ))

        all_findings: list[dict] = []

        # nuclei
        console.print(f"[*] Running nuclei takeover templates against [cyan]{len(clean_subs)}[/cyan] subdomains...")
        nuclei_findings = run_nuclei_takeover(tmp_subs_path, args.threads, args.timeout)
        console.print(
            f"[bold green][+][/bold green] nuclei: [cyan]{len(nuclei_findings)}[/cyan] finding(s)"
        )
        all_findings.extend(nuclei_findings)

        # subjack
        if has_subjack:
            console.print(f"[*] Running subjack against [cyan]{len(clean_subs)}[/cyan] subdomains...")
            subjack_findings = run_subjack(tmp_subs_path, args.threads, args.timeout)
            console.print(
                f"[bold green][+][/bold green] subjack: [cyan]{len(subjack_findings)}[/cyan] finding(s)"
            )
            all_findings.extend(subjack_findings)
        else:
            console.print("[dim][*] subjack not available — skipping.[/dim]")

        # Deduplicate
        all_findings = _deduplicate(all_findings)

        high   = [f for f in all_findings if f.get("severity") in ("critical", "high")]
        medium = [f for f in all_findings if f.get("severity") == "medium"]
        low    = [f for f in all_findings if f.get("severity") not in ("critical", "high", "medium")]

        console.print(
            f"\n[bold green][+] TakeoverFang complete[/bold green] — "
            f"{len(all_findings)} subdomain(s) vulnerable "
            f"([bold red]{len(high)} high/critical[/bold red], "
            f"{len(medium)} medium, {len(low)} low/info)."
        )

        if all_findings:
            table = Table(
                show_header=True, header_style="bold magenta",
                box=None, padding=(0, 1),
            )
            table.add_column("Severity",  style="red",   width=10)
            table.add_column("Tool",      style="dim",   width=8)
            table.add_column("Subdomain", style="cyan",  width=40, overflow="fold")
            table.add_column("Service",                  width=22, overflow="fold")
            table.add_column("CNAME",     style="yellow", width=30, overflow="fold")

            for f in all_findings[:50]:
                sev = f.get("severity", "?")
                sev_fmt = (
                    f"[bold red]{sev}[/bold red]"
                    if sev in ("critical", "high")
                    else f"[yellow]{sev}[/yellow]"
                )
                table.add_row(
                    sev_fmt,
                    escape(f.get("tool", "")),
                    escape(f.get("subdomain", "")),
                    escape(f.get("service", "")),
                    escape(f.get("cname", "")[:30]),
                )
            if len(all_findings) > 50:
                table.add_row("", f"[{len(all_findings) - 50} more]", "", "", "")
            console.print(table)

        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(json.dumps(all_findings, indent=4), encoding="utf-8")
        console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")

    finally:
        tmp_subs_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
