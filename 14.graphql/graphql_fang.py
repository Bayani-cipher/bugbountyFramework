#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
GraphQLFang v1.0 — GraphQL Endpoint Discovery & Security Scanner

Discovers GraphQL endpoints across all live hosts and tests each one for
common security misconfigurations:

  INTROSPECTION_ENABLED  — Full schema exposed (High). Reveals every type,
                           field, mutation, and subscription available.
  SUGGESTIONS_ENABLED    — Field name hints leak schema when introspection
                           is disabled (Medium). Allows schema reconstruction.
  BATCHING_ENABLED       — Server accepts query arrays (Low). Can amplify
                           brute-force and rate-limit bypass attacks.
  CSRF_VULNERABLE        — Accepts application/x-www-form-urlencoded (Medium).
                           Allows cross-origin mutation execution.
  NO_DEPTH_LIMIT         — Deeply nested queries are not rejected (Low).
                           Potential for resource exhaustion / DoS.

No external tools required — pure Python stdlib.

Usage:
    python3 graphql_fang.py live_hosts.txt -o findings.json
    python3 graphql_fang.py live_hosts.txt -o findings.json -t 20
    python3 graphql_fang.py live_hosts.txt -o findings.json --paths /extra/path
"""

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

# Framework root on sys.path so we can import the shared session helper.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from session import add_session_arg, load_session_from_args  # type: ignore
except ImportError:
    def add_session_arg(p):  # type: ignore
        p.add_argument("--session", default=None, help=argparse.SUPPRESS)
    def load_session_from_args(_a):  # type: ignore
        return None

# Populated once in main(); consulted inside _post(). Read-only from worker
# threads so no locking needed.
_SESSION = None

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn
from rich.table import Table

console = Console()

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Common GraphQL endpoint paths to probe
_GRAPHQL_PATHS = [
    "/graphql",
    "/graphiql",
    "/graphql/console",
    "/playground",
    "/explorer",
    "/api/graphql",
    "/api/v1/graphql",
    "/api/v2/graphql",
    "/v1/graphql",
    "/v2/graphql",
    "/query",
    "/gql",
    "/graph",
    "/graphql/v1",
    "/graphql/v2",
]

# Probe: confirm an endpoint is GraphQL (checks for data/errors keys)
_TYPENAME_QUERY     = json.dumps({"query": "{__typename}"})

# Full introspection query (lightweight — types, fields, kinds only)
_INTROSPECTION_QUERY = json.dumps({
    "query": (
        "query{__schema{queryType{name}mutationType{name}"
        "types{name kind fields(includeDeprecated:true)"
        "{name type{name kind ofType{name kind}}}}}}"
    )
})

# Suggestions probe: send a misspelled field close to real GraphQL internals
_SUGGESTIONS_QUERY  = json.dumps({"query": "{__tyyypename}"})

# Batching probe: JSON array of two queries
_BATCH_QUERY        = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}])

# Depth probe: 12 levels of __schema nesting
_DEPTH_QUERY        = json.dumps({
    "query": (
        "{__schema{queryType{fields{type{fields{type{fields{type{"
        "fields{type{fields{type{fields{type{name}}}}}}}}}}}}}}}"
    )
})

# CSRF probe: same introspection but sent as form-urlencoded
_CSRF_FORM_BODY     = "query=%7B__typename%7D"  # URL-encoded {__typename}

_REQUEST_TIMEOUT    = 10   # seconds per HTTP request


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _post(url: str, body: str, content_type: str, timeout: int) -> tuple[int, str]:
    """
    Send a POST request and return (status_code, response_body).
    Returns (0, "") on any network / timeout error.
    If a module-level _SESSION is loaded, its auth headers/cookies are
    applied so introspection etc. are tested against the authenticated
    GraphQL surface.
    """
    data = body.encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", content_type)
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "Mozilla/5.0 (GraphQLFang/1.0)")
    if _SESSION is not None:
        for k, v in _SESSION.request_headers(url).items():
            # Content-Type / Accept / UA above are the scan protocol — keep them.
            if k.lower() in ("content-type", "accept", "user-agent"):
                continue
            req.add_header(k, v)
    try:
        handler = urllib.request.HTTPSHandler(context=_ssl_ctx())
        opener  = urllib.request.build_opener(handler)
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(32768).decode(errors="replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(32768).decode(errors="replace")
        except Exception:
            return e.code, ""
    except Exception:
        return 0, ""


def _is_graphql_response(body: str) -> bool:
    """True if the body looks like a GraphQL JSON response."""
    if not body:
        return False
    try:
        parsed = json.loads(body)
        return isinstance(parsed, dict) and ("data" in parsed or "errors" in parsed)
    except (json.JSONDecodeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Per-endpoint tests
# ---------------------------------------------------------------------------

def _test_introspection(endpoint: str, timeout: int) -> tuple[bool, dict]:
    """
    Returns (introspection_enabled, schema_info).
    schema_info: {types_count, mutations, sample_types}
    """
    status, body = _post(endpoint, _INTROSPECTION_QUERY, "application/json", timeout)
    if status == 0 or not body:
        return False, {}
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return False, {}

    schema = data.get("data", {}).get("__schema", {})
    if not schema:
        return False, {}

    all_types   = schema.get("types", [])
    user_types  = [t for t in all_types if t.get("kind") not in ("SCALAR", "INTROSPECTION")
                   and not (t.get("name") or "").startswith("__")]
    mutation_t  = schema.get("mutationType")
    mutation_name = mutation_t.get("name") if isinstance(mutation_t, dict) else None

    # Find mutation fields by matching the mutation type name in types list
    mutations = []
    if mutation_name:
        for t in all_types:
            if t.get("name") == mutation_name:
                mutations = [f.get("name") for f in (t.get("fields") or []) if f.get("name")]
                break

    sample = [t.get("name") for t in user_types[:10] if t.get("name")]

    return True, {
        "types_count":    len(user_types),
        "mutations_count": len(mutations),
        "sample_mutations": mutations[:10],
        "sample_types":   sample,
    }


def _test_suggestions(endpoint: str, timeout: int) -> bool:
    """Returns True if the server hints at field names via 'Did you mean'."""
    status, body = _post(endpoint, _SUGGESTIONS_QUERY, "application/json", timeout)
    if status == 0 or not body:
        return False
    return "did you mean" in body.lower()


def _test_batching(endpoint: str, timeout: int) -> bool:
    """Returns True if the server accepts and responds to query arrays."""
    status, body = _post(endpoint, _BATCH_QUERY, "application/json", timeout)
    if status == 0 or not body:
        return False
    try:
        parsed = json.loads(body)
        return isinstance(parsed, list) and len(parsed) >= 2
    except (json.JSONDecodeError, ValueError):
        return False


def _test_csrf(endpoint: str, timeout: int) -> bool:
    """
    Returns True if GraphQL accepts form-urlencoded requests.
    This allows cross-origin mutations without a preflight.
    """
    status, body = _post(endpoint, _CSRF_FORM_BODY,
                         "application/x-www-form-urlencoded", timeout)
    if status == 0 or not body:
        return False
    return _is_graphql_response(body)


def _test_depth_limit(endpoint: str, timeout: int) -> bool:
    """
    Returns True if the server executes a 12-level deep query without error.
    Requires introspection; if introspection is off this will return False.
    """
    status, body = _post(endpoint, _DEPTH_QUERY, "application/json", timeout)
    if status == 0 or not body:
        return False
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return False
    # If response has data (not just errors), depth is unrestricted
    return isinstance(parsed, dict) and bool(parsed.get("data"))


# ---------------------------------------------------------------------------
# Per-host scanner
# ---------------------------------------------------------------------------

def _base_url(raw: str) -> Optional[str]:
    """Extract scheme+host+port from a URL string."""
    raw = raw.strip().split()[0]
    if not raw.startswith("http"):
        raw = "https://" + raw
    try:
        p = urlparse(raw)
        if not p.hostname:
            return None
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{p.hostname}{port}"
    except Exception:
        return None


def scan_host(base: str, extra_paths: list, timeout: int) -> list[dict]:
    """
    Discover and test GraphQL endpoints on a single host.
    Returns a list of finding dicts (one per confirmed endpoint).
    """
    findings: list[dict] = []
    paths = _GRAPHQL_PATHS + [p for p in extra_paths if p not in _GRAPHQL_PATHS]

    for path in paths:
        endpoint = base.rstrip("/") + path

        # Step 1: confirm endpoint is GraphQL
        status, body = _post(endpoint, _TYPENAME_QUERY, "application/json", timeout)
        if status == 0 or not _is_graphql_response(body):
            continue

        # Step 2: run all security tests
        introspection, schema_info = _test_introspection(endpoint, timeout)
        suggestions  = _test_suggestions(endpoint, timeout)
        batching     = _test_batching(endpoint, timeout)
        csrf         = _test_csrf(endpoint, timeout)
        no_depth     = _test_depth_limit(endpoint, timeout) if introspection else False

        # Build findings list
        vuln_flags: list[str] = []
        if introspection:
            vuln_flags.append("INTROSPECTION_ENABLED")
        if suggestions:
            vuln_flags.append("SUGGESTIONS_ENABLED")
        if batching:
            vuln_flags.append("BATCHING_ENABLED")
        if csrf:
            vuln_flags.append("CSRF_VULNERABLE")
        if no_depth:
            vuln_flags.append("NO_DEPTH_LIMIT")

        # Severity: high if introspection, medium if suggestions/csrf, low otherwise
        if introspection:
            severity = "high"
        elif suggestions or csrf:
            severity = "medium"
        elif batching or no_depth:
            severity = "low"
        else:
            severity = "info"

        findings.append({
            "endpoint":          endpoint,
            "host":              base,
            "status_code":       status,
            "severity":          severity,
            "findings":          vuln_flags,
            "introspection":     introspection,
            "suggestions":       suggestions,
            "batching":          batching,
            "csrf_vulnerable":   csrf,
            "no_depth_limit":    no_depth,
            "types_count":       schema_info.get("types_count", 0),
            "mutations_count":   schema_info.get("mutations_count", 0),
            "sample_types":      schema_info.get("sample_types", []),
            "sample_mutations":  schema_info.get("sample_mutations", []),
        })

    return findings


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="graphql_fang.py",
        description="GraphQLFang — GraphQL Endpoint Discovery & Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 graphql_fang.py live_hosts.txt -o findings.json\n"
            "  python3 graphql_fang.py live_hosts.txt -o findings.json -t 20\n"
            "  python3 graphql_fang.py live_hosts.txt -o findings.json "
            "--paths /internal/graphql /legacy/query\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="graphql_findings.json",
        metavar="FILE",
        help="Output JSON file (default: graphql_findings.json)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=15,
        help="Concurrent threads (default: 15)",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        metavar="PATH",
        default=[],
        help="Additional GraphQL paths to probe (e.g. /internal/graphql)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=_REQUEST_TIMEOUT,
        metavar="SECONDS",
        help=f"Per-request timeout in seconds (default: {_REQUEST_TIMEOUT})",
    )
    add_session_arg(parser)
    args = parser.parse_args()

    global _SESSION
    _SESSION = load_session_from_args(args)
    if _SESSION is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {_SESSION.summary()}")

    # Load and deduplicate base URLs
    try:
        lines = Path(args.url_file).read_text(errors="replace").splitlines()
        raw_urls = [ln.strip().split()[0] for ln in lines if ln.strip()]
        raw_urls = [u for u in raw_urls if u.startswith("http")]
    except (FileNotFoundError, OSError) as e:
        console.print(f"[bold red][!] Cannot read {args.url_file}: {e}[/bold red]")
        sys.exit(1)

    # Deduplicate to base URLs (scheme+host+port) to avoid scanning the same
    # host multiple times when httpx outputs parameterized URLs
    seen: set[str] = set()
    base_urls: list[str] = []
    for u in raw_urls:
        b = _base_url(u)
        if b and b not in seen:
            seen.add(b)
            base_urls.append(b)

    if not base_urls:
        console.print("[bold yellow][!] No valid URLs found in input file. Exiting.[/bold yellow]")
        sys.exit(0)

    total_paths = len(_GRAPHQL_PATHS) + len(args.paths)
    console.print(Panel(
        f"[bold]GraphQLFang v1.0 Started[/bold]\n"
        f"Hosts       : [cyan]{len(base_urls)}[/cyan]\n"
        f"Paths/host  : [cyan]{total_paths}[/cyan]  |  "
        f"Threads: [cyan]{args.threads}[/cyan]  |  "
        f"Timeout: [cyan]{args.timeout}s[/cyan]\n"
        f"Tests       : [cyan]introspection, suggestions, batching, CSRF, depth limit[/cyan]",
        title="[bold red]GraphQLFang[/bold red]",
        subtitle="[cyan]GraphQL Security Scanner[/cyan]",
    ))

    all_findings: list[dict] = []

    with Progress(
        TextColumn("[cyan][progress.description]{task.description}[/cyan]"),
        BarColumn(),
        TextColumn("[bold]({task.completed}/{task.total})[/bold]"),
        TextColumn("[bold green]{task.fields[found]}[/] endpoints found"),
        TimeRemainingColumn(),
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(base_urls), found=0)

        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_host = {
                executor.submit(scan_host, base, args.paths, args.timeout): base
                for base in base_urls
            }
            for future in as_completed(future_to_host):
                host = future_to_host[future]
                try:
                    results = future.result()
                except Exception as exc:
                    progress.console.print(f"[yellow][!] {escape(host)}: {exc}[/yellow]")
                    results = []

                if results:
                    all_findings.extend(results)
                    progress.update(task, found=len(all_findings))
                    for r in results:
                        flags = ", ".join(r.get("findings", [])) or "found (no issues)"
                        sev   = r.get("severity", "info")
                        color = "bold red" if sev == "high" else (
                            "yellow" if sev == "medium" else "green"
                        )
                        progress.console.print(
                            f"[{color}][{sev.upper()}][/{color}] "
                            f"{escape(r['endpoint'])}  {escape(flags)}"
                        )

                progress.update(task, advance=1)

    high   = sum(1 for f in all_findings if f.get("severity") == "high")
    medium = sum(1 for f in all_findings if f.get("severity") == "medium")
    low    = sum(1 for f in all_findings if f.get("severity") not in ("high", "medium"))

    console.print(
        f"\n[bold green][+] GraphQLFang complete[/bold green] — "
        f"{len(all_findings)} GraphQL endpoint(s) found across {len(base_urls)} hosts "
        f"([bold red]{high} high[/bold red], {medium} medium, {low} low/info)."
    )

    if all_findings:
        table = Table(
            show_header=True, header_style="bold magenta",
            box=None, padding=(0, 1),
        )
        table.add_column("Sev",      width=6)
        table.add_column("Endpoint", style="cyan", width=50, overflow="fold")
        table.add_column("Findings",              width=50, overflow="fold")

        for f in all_findings[:40]:
            sev = f.get("severity", "info")
            sev_fmt = (
                "[bold red]HIGH[/bold red]"   if sev == "high"   else
                "[yellow]MED[/yellow]"         if sev == "medium" else
                "[dim]LOW[/dim]"
            )
            flags = ", ".join(f.get("findings", [])) or "endpoint found"
            table.add_row(sev_fmt, escape(f.get("endpoint", "")), escape(flags))

        if len(all_findings) > 40:
            table.add_row("", escape(f"... {len(all_findings) - 40} more endpoints"), "")
        console.print(table)

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(all_findings, indent=4), encoding="utf-8")
    console.print(f"[bold green]✓ Findings saved to:[/] {args.output}")


if __name__ == "__main__":
    main()
