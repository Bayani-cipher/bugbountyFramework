#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Redirect Fang - An Open Redirection Vulnerability Scanner

This script tests a list of URLs for open redirection vulnerabilities,
emphasizing speed, accuracy, and user-friendly output.
"""

import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
import json
import os
from pathlib import Path

# Framework root on sys.path so we can import the shared session helper.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from session import add_session_arg, load_session_from_args  # type: ignore
except ImportError:
    def add_session_arg(p):  # type: ignore
        p.add_argument("--session", default=None, help=argparse.SUPPRESS)
    def load_session_from_args(_a):  # type: ignore
        return None

# --- Rich Library Imports for Enhanced UI ---
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn
from rich.table import Table
from rich.markup import escape

# Suppress insecure request warnings (for verify=False)
requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)

# Initialize Rich Console for beautiful output
console = Console()

# Unique path marker appended to the redirect target so verification is precise
_REDIRECT_MARKER = "/open_redirect_test_marker"

# Common parameter names often used for redirection
COMMON_REDIRECT_PARAMS = [
    "url", "next", "redirect", "dest", "destination", "path", "return", "return_to",
    "checkout", "continue", "u", "r", "goto", "callback", "redirect_uri", "service",
    "login_url", "target", "ret"
]

# --- Helper Functions ---

def generate_payloads(redirect_url: str) -> list[str]:
    """
    Generates a list of various payloads to test for open redirection.
    redirect_url must be an attacker-controlled URL ending with _REDIRECT_MARKER.
    """
    parsed = urlparse(redirect_url)
    netloc = parsed.netloc
    marker = _REDIRECT_MARKER
    return [
        redirect_url,                                               # bare URL
        f"//{netloc}{marker}",                                      # protocol-relative
        f"{redirect_url}/",                                         # trailing slash
        f"https://{netloc}{marker}",                                # HTTPS variant
        redirect_url.replace(':', '%3a').replace('/', '%2f'),       # single encoded
        redirect_url.replace(':', '%253a').replace('/', '%252f'),   # double encoded
        f"////{netloc}{marker}",                                    # quad-slash
        f"\\\\/{netloc}{marker}",                                    # backslash bypass
        f"https://///{netloc}{marker}",                             # extra slashes
        f"https://{netloc}@{netloc}{marker}",                       # @ bypass (trusted@evil)
    ]

def test_single_url(original_url: str, redirect_url: str, verbose: bool = False,
                    session=None) -> list[dict]:
    """
    Tests a single original URL for open redirection vulnerabilities.
    Returns a list of found vulnerabilities.
    """
    found_redirects = []
    redirect_base = redirect_url[: redirect_url.index(_REDIRECT_MARKER)]

    try:
        parsed_original_url = urlparse(original_url)
    except ValueError:
        if verbose:
            console.print(f"[yellow]Warning[/yellow]: Could not parse URL: {original_url}")
        return []

    original_query_params = parse_qs(parsed_original_url.query, keep_blank_values=True)
    param_names_to_test = set(original_query_params.keys()) | set(COMMON_REDIRECT_PARAMS)
    payloads = generate_payloads(redirect_url)

    for param_name in sorted(param_names_to_test):
        for payload in payloads:
            modified_query_params = original_query_params.copy()
            modified_query_params[param_name] = [payload]
            new_query_string = urlencode(modified_query_params, doseq=True)
            crafted_url = urlunparse((
                parsed_original_url.scheme,
                parsed_original_url.netloc,
                parsed_original_url.path,
                parsed_original_url.params,
                new_query_string,
                parsed_original_url.fragment,
            ))

            try:
                req_headers = session.request_headers(crafted_url) if session is not None else None
                response = requests.get(crafted_url, allow_redirects=True, timeout=5,
                                        verify=False, headers=req_headers)

                # Confirm actual redirect to attacker-controlled domain
                if (response.url
                        and response.url.startswith(redirect_base)
                        and _REDIRECT_MARKER in response.url
                        and response.history
                        and any(300 <= r.status_code < 400 for r in response.history)):

                    found_redirects.append({
                        "original_url": original_url,
                        "crafted_url": crafted_url,
                        "parameter": param_name,
                        "payload": payload,
                        "final_url": response.url,
                    })
            except requests.exceptions.RequestException as e:
                if verbose:
                    console.print(f"[yellow]Warning[/yellow]: Request failed for {escape(crafted_url)} ({escape(str(e))})")

    return found_redirects

def main():
    """
    Main function to parse arguments and orchestrate the scanning process.
    """
    parser = argparse.ArgumentParser(
        description="Tests URLs for Open Redirection vulnerabilities.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "url_or_file",
        help="A single URL or a path to a file containing URLs (one per line).",
    )
    parser.add_argument(
        "-r", "--redirect-url",
        required=True,
        metavar="URL",
        help="Attacker-controlled URL used as the redirect target (e.g. https://yourdomain.com).\n"
             "Must be a domain you own so you can confirm actual redirect.",
    )
    parser.add_argument("-o", "--output", default=None, metavar="FILE",
                        help="Save findings to this JSON file (default: no file output).")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Number of concurrent threads (default: 10).")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable verbose output for debugging.")
    add_session_arg(parser)

    args = parser.parse_args()
    session = load_session_from_args(args)
    if session is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {session.summary()}")

    # Build the full redirect URL with the unique marker appended
    redirect_base = args.redirect_url.rstrip("/")
    redirect_url = f"{redirect_base}{_REDIRECT_MARKER}"

    # Resolve input: single URL or file
    urls_to_test: list[str] = []
    if os.path.isfile(args.url_or_file):
        try:
            with open(args.url_or_file, "r") as f:
                urls_to_test = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            console.print(f"[bold red]Error[/bold]: File '{escape(args.url_or_file)}' not found.")
            sys.exit(1)
        target_label = f"File: [cyan]{escape(args.url_or_file)}[/cyan]"
    else:
        raw = args.url_or_file
        if not raw.startswith(("http://", "https://")):
            raw = "https://" + raw
        parsed = urlparse(raw)
        if not parsed.netloc:
            console.print(f"[bold red]Error[/bold]: '{escape(args.url_or_file)}' is neither a valid URL nor a readable file.")
            sys.exit(1)
        urls_to_test = [raw]
        target_label = f"URL: [cyan]{escape(raw)}[/cyan]"

    if not urls_to_test:
        console.print("[yellow]No URLs found. Exiting.[/yellow]")
        sys.exit(0)

    console.print(Panel(
        f"[bold]Redirect Fang Started[/bold]\n"
        f"Target {target_label}\n"
        f"Redirect target: [yellow]{escape(redirect_url)}[/yellow]",
        title="[bold red]Redirect Fang[/bold red]",
        subtitle="[cyan]by Bayani-Cipher[/cyan]",
    ))

    console.print(
        f"[*] Scanning [cyan]{len(urls_to_test)}[/cyan] URL(s) with "
        f"[cyan]{args.threads}[/cyan] threads..."
    )

    all_found_redirects: list[dict] = []

    with Progress(
        TextColumn("[cyan][progress.description]{task.description}[/cyan]"),
        BarColumn(),
        TextColumn("[bold]({task.completed}/{task.total})[/bold]"),
        transient=True,
    ) as progress:
        scan_task = progress.add_task("Scanning URLs...", total=len(urls_to_test))
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_url = {
                executor.submit(test_single_url, url, redirect_url, args.verbose, session): url
                for url in urls_to_test
            }
            for future in as_completed(future_to_url):
                try:
                    found_for_url = future.result()
                    if found_for_url:
                        all_found_redirects.extend(found_for_url)
                        for f in found_for_url:
                            console.print(
                                f"[bold red]FOUND![/bold red] "
                                f"[green]{escape(f['original_url'])}[/green] "
                                f"— param: [cyan]{escape(f['parameter'])}[/cyan]"
                            )
                except Exception as exc:
                    original_url = future_to_url[future]
                    console.print(
                        f"[bold red]Error[/bold]: Unexpected exception for "
                        f"'{escape(original_url)}': {escape(str(exc))}"
                    )
                finally:
                    progress.update(scan_task, advance=1)

    # --- Results table ---
    console.print("\n" + "=" * 50)
    if all_found_redirects:
        console.print(f"[bold green]{len(all_found_redirects)} open redirect(s) found.[/bold green]")
        table = Table(show_header=True, header_style="bold magenta", box=None, padding=(0, 1))
        table.add_column("Original URL", style="dim", width=40, overflow="fold")
        table.add_column("Param", style="cyan")
        table.add_column("Payload", style="yellow", overflow="fold")
        table.add_column("Final URL", style="green", overflow="fold")
        for res in all_found_redirects:
            table.add_row(
                res["original_url"], res["parameter"],
                res["payload"], res["final_url"],
            )
        console.print(table)

        if args.output:
            with open(args.output, "w") as f:
                json.dump(all_found_redirects, f, indent=2)
            console.print(f"[bold green]✓ Findings saved to:[/] {escape(args.output)}")
    else:
        console.print("[bold green]Scan complete. No open redirect vulnerabilities found.[/bold green]")

    console.print("\n[bold]Scan finished.[/bold]")


if __name__ == "__main__":
    main()
