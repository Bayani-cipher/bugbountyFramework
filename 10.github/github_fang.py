#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
GithubFang v1.0 — GitHub Secret Exposure Scanner

Discovers GitHub organizations and repositories associated with a target
domain, then runs trufflehog v3 to scan them for exposed secrets: API keys,
tokens, private keys, passwords, and credentials committed to public repos.

Requires: trufflehog v3
  Install: curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin

Optional: GITHUB_TOKEN env var or --token flag
  Without a token, GitHub API rate limits (60 req/h) may stall large org scans.

Usage:
    python3 github_fang.py example.com -o findings.json
    python3 github_fang.py example.com -g myorg --token ghp_xxx -o findings.json
    python3 github_fang.py example.com --repos https://github.com/org/repo1 https://github.com/org/repo2
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

console = Console()

_GITHUB_API = "https://api.github.com"


# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------

def check_trufflehog() -> Optional[str]:
    """Return version string if trufflehog is in PATH, else None."""
    if not shutil.which("trufflehog"):
        return None
    try:
        r = subprocess.run(
            ["trufflehog", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        lines = (r.stdout + r.stderr).strip().splitlines()
        return lines[0] if lines else "unknown version"
    except Exception:
        return "unknown version"


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------

def _api_get(path: str, token: Optional[str]) -> Optional[Any]:
    """
    Make an authenticated GitHub API GET request.
    Returns parsed JSON (dict or list) or None on error.
    """
    req = urllib.request.Request(f"{_GITHUB_API}{path}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code not in (404, 403):
            console.print(f"[yellow][!] GitHub API {e.code}: {path}[/yellow]")
        return None
    except Exception as e:
        console.print(f"[yellow][!] GitHub API request failed ({path}): {e}[/yellow]")
        return None


def discover_repos(org: str, token: Optional[str]) -> list[str]:
    """
    List all public repo clone URLs for a GitHub org or user.
    Tries org endpoint first, falls back to user endpoint.
    Returns list of HTTPS clone URLs.
    """
    repos: list[str] = []

    for endpoint in (f"/orgs/{org}/repos", f"/users/{org}/repos"):
        page = 1
        while True:
            data = _api_get(
                f"{endpoint}?type=public&per_page=100&page={page}", token
            )
            if not isinstance(data, list) or not data:
                break
            for repo in data:
                if isinstance(repo, dict):
                    url = repo.get("clone_url") or repo.get("html_url", "")
                    if url:
                        repos.append(url)
            if len(data) < 100:
                break
            page += 1

        if repos:
            break  # found results from org endpoint, don't try user endpoint

    return repos


# ---------------------------------------------------------------------------
# trufflehog runners
# ---------------------------------------------------------------------------

def _run_trufflehog(cmd: list[str], timeout: Optional[int]) -> tuple[list[dict], str]:
    """Execute a trufflehog command and parse its JSONL stdout."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        findings = _parse_jsonl(proc.stdout)
        # trufflehog also writes some findings to stderr in certain modes
        if not findings:
            findings = _parse_jsonl(proc.stderr)
        return findings, ""
    except subprocess.TimeoutExpired:
        return [], f"Timed out after {timeout}s — partial results not recoverable."
    except Exception as e:
        return [], str(e)


def scan_org(org: str, token: Optional[str], timeout: Optional[int]) -> tuple[list[dict], str]:
    """Run trufflehog against an entire GitHub org in one pass."""
    cmd = [
        "trufflehog", "github",
        f"--org={org}",
        "--json",
        "--no-update",
        "--concurrency=4",
    ]
    if token:
        cmd.append(f"--token={token}")
    return _run_trufflehog(cmd, timeout)


def scan_repos(
    repo_urls: list[str],
    token: Optional[str],
    timeout: Optional[int],
) -> tuple[list[dict], str]:
    """Run trufflehog against individual repo URLs one at a time."""
    all_findings: list[dict] = []
    for url in repo_urls:
        cmd = [
            "trufflehog", "git",
            url,
            "--json",
            "--no-update",
        ]
        # Note: --token is not a valid flag for 'trufflehog git'; it only applies
        # to 'trufflehog github'. Authenticated cloning can be done by embedding
        # credentials in the URL if needed, but for public repos no token is required.
        findings, err = _run_trufflehog(cmd, timeout)
        all_findings.extend(findings)
        if err:
            console.print(f"[yellow][!] {escape(url)}: {err}[/yellow]")
    return all_findings, ""


# ---------------------------------------------------------------------------
# JSONL parsing
# ---------------------------------------------------------------------------

def _parse_jsonl(output: str) -> list[dict]:
    """
    Parse trufflehog v3 JSONL output into normalised finding dicts.

    trufflehog emits one JSON object per line. Each object has:
      - DetectorName   : type of secret (AWS, GitHub, Stripe, etc.)
      - Verified       : bool — whether the credential was confirmed live
      - SourceMetadata : nested object containing repo/file/line/commit info
      - Raw / Redacted : the raw or redacted secret value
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

        # SourceMetadata.Data may contain "Github", "Git", "Filesystem", etc.
        source_data: dict = (
            record.get("SourceMetadata", {})
                  .get("Data", {})
        )
        loc: dict = (
            source_data.get("Github")
            or source_data.get("Git")
            or {}
        )

        # Prefer the redacted form; fall back to a truncated raw value
        raw_val = record.get("Redacted") or ""
        if not raw_val:
            raw_val = str(record.get("Raw", ""))[:120]

        findings.append({
            "detector":   record.get("DetectorName", "Unknown"),
            "verified":   bool(record.get("Verified", False)),
            "repository": loc.get("repository", ""),
            "file":       loc.get("file", ""),
            "line":       loc.get("line", 0),
            "link":       loc.get("link", ""),
            "commit":     loc.get("commit", ""),
            "email":      loc.get("email", ""),
            "raw":        raw_val,
        })
    return findings


def _deduplicate(findings: list[dict]) -> list[dict]:
    """Remove duplicate findings by (repository, file, line, detector)."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for f in findings:
        key = (f["repository"], f["file"], f["line"], f["detector"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="github_fang.py",
        description="GithubFang — GitHub Secret Exposure Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 github_fang.py example.com -o findings.json\n"
            "  python3 github_fang.py example.com -g myorg --token ghp_xxx -o findings.json\n"
            "  python3 github_fang.py example.com --repos https://github.com/org/repo1\n"
        ),
    )
    parser.add_argument(
        "domain",
        help="Target root domain (e.g. example.com)",
    )
    parser.add_argument(
        "-g", "--github-org",
        default=None,
        metavar="ORG",
        help="GitHub organization/user name (default: derived from domain stem)",
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        metavar="URL",
        default=None,
        help="Scan specific repo URLs instead of auto-discovering from the org",
    )
    parser.add_argument(
        "--token",
        default=None,
        metavar="TOKEN",
        help="GitHub personal access token (or set GITHUB_TOKEN env var)",
    )
    parser.add_argument(
        "-o", "--output",
        default="github_findings.json",
        metavar="FILE",
        help="Output JSON file (default: github_findings.json)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=None,
        metavar="SECONDS",
        help="Wall-clock timeout for the trufflehog scan (default: none)",
    )
    args = parser.parse_args()

    # Resolve GitHub token — flag takes priority over env var
    token: Optional[str] = args.token or os.environ.get("GITHUB_TOKEN")
    if not token:
        console.print(
            "[yellow][!] No GitHub token provided.[/yellow]\n"
            "    GitHub API rate limit: 60 req/h unauthenticated.\n"
            "    Set via --token or export GITHUB_TOKEN=ghp_xxx"
        )

    # Check trufflehog is installed
    version = check_trufflehog()
    if version is None:
        console.print(
            "[bold red][!] trufflehog not found.[/bold red]\n"
            "    Install: curl -sSfL https://raw.githubusercontent.com/trufflesecurity/"
            "trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin"
        )
        sys.exit(1)

    # Derive org name from domain stem if not explicitly provided
    org: str = args.github_org or args.domain.split(".")[0]

    console.print(Panel(
        f"[bold]GithubFang v1.0 Started[/bold]\n"
        f"trufflehog  : [cyan]{version}[/cyan]\n"
        f"Target      : [cyan]{args.domain}[/cyan]\n"
        f"GitHub org  : [cyan]{org}[/cyan]\n"
        f"Token       : [cyan]{'set' if token else 'NOT SET — rate limits apply'}[/cyan]",
        title="[bold red]GithubFang[/bold red]",
        subtitle="[cyan]GitHub Secret Exposure Scanner[/cyan]",
    ))

    findings: list[dict] = []

    if args.repos:
        # User supplied explicit repo URLs — scan each one with trufflehog git
        console.print(
            f"[*] Scanning [cyan]{len(args.repos)}[/cyan] user-supplied repo(s)..."
        )
        findings, err = scan_repos(args.repos, token, args.timeout)
        if err:
            console.print(f"[yellow][!] {err}[/yellow]")
    else:
        # Auto-discover repos via GitHub API, then scan the entire org in one pass
        console.print(
            f"[*] Discovering public repos for org [cyan]{org}[/cyan] via GitHub API..."
        )
        repos = discover_repos(org, token)
        if repos:
            console.print(
                f"[bold green][+][/bold green] Found [cyan]{len(repos)}[/cyan] public repos."
            )
        else:
            console.print(
                f"[yellow][!] No repos found for org '{org}' via API.[/yellow]\n"
                "    trufflehog will still attempt the org scan directly.\n"
                "    If results are empty, verify the org name with -g <orgname>."
            )

        console.print(
            f"[*] Running trufflehog against GitHub org [cyan]{org}[/cyan]..."
        )
        findings, err = scan_org(org, token, args.timeout)
        if err:
            console.print(f"[yellow][!] {err}[/yellow]")

    # Deduplicate
    findings = _deduplicate(findings)

    verified   = [f for f in findings if f.get("verified")]
    unverified = [f for f in findings if not f.get("verified")]

    console.print(
        f"\n[bold green][+] GithubFang complete[/bold green] — "
        f"{len(findings)} secret(s) found "
        f"([bold red]{len(verified)} verified[/bold red], "
        f"{len(unverified)} unverified)."
    )

    if findings:
        table = Table(
            show_header=True, header_style="bold magenta",
            box=None, padding=(0, 1),
        )
        table.add_column("V",         width=1)
        table.add_column("Detector",  style="cyan",   width=20)
        table.add_column("Repo",      style="dim",    width=28, overflow="fold")
        table.add_column("File:Line",                 width=30, overflow="fold")
        table.add_column("Secret",    style="yellow", width=38, overflow="fold")

        for f in findings[:40]:
            v_flag   = "[bold red]✓[/bold red]" if f.get("verified") else "[dim]-[/dim]"
            repo     = f.get("repository", "").replace("https://github.com/", "")
            fileline = f"{f.get('file', '')}:{f.get('line', '')}"
            table.add_row(
                v_flag,
                escape(f.get("detector", "")),
                escape(repo),
                escape(fileline),
                escape(str(f.get("raw", ""))[:38]),
            )
        if len(findings) > 40:
            table.add_row("", f"[{len(findings) - 40} more]", "", "", "")
        console.print(table)

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(findings, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")


if __name__ == "__main__":
    main()
