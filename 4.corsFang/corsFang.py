#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
CorsyFang v1.0 - An Advanced CORS Misconfiguration Scanner

This script tests a list of URLs for a wide range of CORS vulnerabilities,
including origin reflection, allowlist bypasses, and null origin.
"""

import requests
from urllib.parse import urlparse, urlunparse
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
import os
import json
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
from rich.markup import escape
import re
from pathlib import Path
from typing import List, Dict, Optional

# Framework root on sys.path so we can import the shared session helper.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from session import add_session_arg, load_session_from_args  # type: ignore
except ImportError:  # session module optional — tool still works standalone
    def add_session_arg(p):  # type: ignore
        p.add_argument("--session", default=None, help=argparse.SUPPRESS)
    def load_session_from_args(_a):  # type: ignore
        return None

# Suppress insecure request warnings (for verify=False)
requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)

# Initialize Rich Console for beautiful output
console = Console()

# Global list to store vulnerable URLs
vulnerable_urls: List[Dict] = []

# --- Helper Functions ---

def is_valid_url(url: str) -> bool:
    """
    Checks if a string is a valid URL.
    """
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except ValueError:
        return False

def generate_fuzzing_origins(trusted_domain: Optional[str], evil_domain: str) -> List[str]:
    """
    Generates fuzzed origins covering a wide range of CORS bypass techniques:
      - Basic evil domain (https + http)
      - Null origin
      - Subdomain/superdomain confusion (when trusted domain known)
      - Prefix-match bypass: trusteddomainevil.com  (no dot separator)
      - Suffix-match bypass: eviltrusted.com        (no dot separator)
      - HTTP downgrade of trusted domain
      - Special-character insertion after trusted domain
    """
    origins = [
        f"https://{evil_domain}",
        f"http://{evil_domain}",
        "null",
    ]
    if trusted_domain:
        origins += [
            # Subdomain of evil: trusted.evil.com  (prefix/subdomain confusion)
            f"https://{trusted_domain}.{evil_domain}",
            # Evil as subdomain of trusted: evil.trusted.com
            f"https://{evil_domain}.{trusted_domain}",
            # Prefix-match bypass: server checks startsWith without requiring dot
            f"https://{trusted_domain}{evil_domain}",
            # Suffix-match bypass: server checks endsWith without requiring dot
            f"https://{evil_domain}{trusted_domain}",
            # HTTP downgrade of the trusted domain itself
            f"http://{trusted_domain}",
            # Special-char insertion: backtick breaks naive string matching
            f"https://{trusted_domain}%60.{evil_domain}",
            # Underscore separator variant
            f"https://{trusted_domain}_.{evil_domain}",
        ]
    return origins


# Methods to probe in order. OPTIONS is the preflight check; GET and POST catch
# servers that only set CORS headers on actual requests (common in practice).
_PROBE_METHODS = [
    ("OPTIONS", {"Access-Control-Request-Method": "GET"}),
    ("GET",     {}),
    ("POST",    {"Content-Type": "application/x-www-form-urlencoded"}),
]

def test_cors_vulnerability(url: str, origins_to_test: List[str], verbose: bool = False,
                            session=None) -> Optional[Dict]:
    """
    Probes each origin with OPTIONS, GET, and POST to catch servers that only
    set CORS headers on actual requests rather than preflight.

    If a Session is supplied, its headers/cookies are merged into every probe
    so authenticated-only CORS misconfigs are discoverable. The Origin header
    set by this function always wins over anything in the session.
    """
    findings: List[Dict] = []

    # Pre-compute session contribution for this URL (host-override aware).
    if session is not None:
        session_headers = session.request_headers(url)
    else:
        session_headers = {}

    for origin_header in origins_to_test:
        for method, extra_headers in _PROBE_METHODS:
            try:
                # Session auth first, then the CORS probe headers on top so
                # they cannot be accidentally shadowed by the session.
                headers = {**session_headers, "Origin": origin_header, **extra_headers}
                response = requests.request(
                    method, url, headers=headers,
                    timeout=15, verify=False, allow_redirects=False
                )

                allow_origin = response.headers.get('Access-Control-Allow-Origin')
                allow_credentials = response.headers.get('Access-Control-Allow-Credentials')

                if not allow_origin:
                    continue

                # Case 1: Reflected Origin with Credentials (critical)
                if allow_origin == origin_header and allow_credentials and allow_credentials.lower() == 'true':
                    poc = f"""<html>
  <script>
    var xhr = new XMLHttpRequest();
    xhr.withCredentials = true;
    xhr.open("{method}", "{url}", true);
    xhr.onload = function() {{ console.log("Stolen Data: ", xhr.responseText); }};
    xhr.send();
  </script>
</html>"""
                    findings.append({
                        "vulnerable_url": url,
                        "vulnerability_type": "Reflected Origin with Credentials",
                        "triggered_by_method": method,
                        "reflected_origin": allow_origin,
                        "allow_credentials": allow_credentials,
                        "description": "Server reflects the provided Origin header and allows credentials. An attacker can perform authenticated actions or steal sensitive data.",
                        "proof_of_concept": poc,
                    })
                    break  # no need to try more methods for this origin

                # Case 2: Wildcard Origin with Credentials
                if allow_origin == '*' and allow_credentials and allow_credentials.lower() == 'true':
                    findings.append({
                        "vulnerable_url": url,
                        "vulnerability_type": "Wildcard Origin with Credentials",
                        "triggered_by_method": method,
                        "reflected_origin": allow_origin,
                        "allow_credentials": allow_credentials,
                        "description": "The server allows all origins with credentials. Severe misconfiguration — modern browsers block this combination, but it may indicate bypassable server-side logic.",
                        "proof_of_concept": "Inspect server-side logic for bypass; standard browsers reject wildcard+credentials.",
                    })
                    break

                # Case 3: Null Origin Reflection
                if origin_header.lower() == 'null' and allow_origin.lower() == 'null':
                    findings.append({
                        "vulnerable_url": url,
                        "vulnerability_type": "Null Origin Reflection",
                        "triggered_by_method": method,
                        "reflected_origin": allow_origin,
                        "description": "The server allows a null origin. Exploitable from local files or sandboxed iframes.",
                        "proof_of_concept": "Craft a local HTML file or sandboxed iframe with the payload to steal data.",
                    })
                    break

                # Case 4: Reflected Origin without Credentials (medium severity)
                # Server echoes the origin but doesn't set ACAC: true.
                # Still allows cross-origin reads of unauthenticated responses —
                # relevant for APIs that return sensitive data without session cookies.
                if allow_origin == origin_header:
                    poc = f"""<html>
  <script>
    var xhr = new XMLHttpRequest();
    xhr.open("{method}", "{url}", true);
    xhr.onload = function() {{ console.log("Response: ", xhr.responseText); }};
    xhr.send();
  </script>
</html>"""
                    findings.append({
                        "vulnerable_url": url,
                        "vulnerability_type": "Reflected Origin (No Credentials)",
                        "triggered_by_method": method,
                        "reflected_origin": allow_origin,
                        "allow_credentials": allow_credentials or "false",
                        "description": "Server reflects the Origin header without credentials. Allows cross-origin reads of unauthenticated responses. Severity depends on the sensitivity of the endpoint's response body.",
                        "proof_of_concept": poc,
                    })
                    break

            except requests.exceptions.RequestException as e:
                if verbose:
                    console.print(
                        f"[yellow]Warning[/yellow]: {method} failed for "
                        f"{escape(url)} with Origin {origin_header} ({escape(str(e))})"
                    )

        # Stop testing further origins once a critical finding is confirmed
        if findings and findings[-1]["vulnerability_type"] == "Reflected Origin with Credentials":
            break

    return {"url": url, "findings": findings} if findings else None

def main():
    """Main function to parse arguments and orchestrate the scanning process."""
    parser = argparse.ArgumentParser(
        description="Tests URLs for a wide range of CORS vulnerabilities.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("url_or_file", help="A single URL or a path to a file containing a list of URLs.")
    parser.add_argument("-o", "--output", default="corsyfang_findings.json", help="File to save the vulnerable URLs to (default: corsyfang_findings.json).")
    parser.add_argument("-t", "--threads", type=int, default=25, help="Number of concurrent threads (default: 25).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output for debugging.")
    parser.add_argument("-d", "--domain", default="evil-attacker.com", help="The fuzzed domain to use for reflection checks (default: evil-attacker.com).")
    parser.add_argument("-td", "--trusted-domain", help="A known trusted domain for subdomain bypasses (e.g., example.com).")
    add_session_arg(parser)

    args = parser.parse_args()
    session = load_session_from_args(args)
    if session is not None:
        console.print(f"[cyan][*][/cyan] Authenticated scan enabled: {session.summary()}")

    urls_to_test: List[str] = []
    
    if os.path.exists(args.url_or_file):
        try:
            with open(args.url_or_file, 'r') as f:
                urls_to_test = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            console.print(f"[bold red]Error[/bold]: File [yellow]{escape(args.url_or_file)}[/] not found.")
            sys.exit(1)
        
        console.print(Panel(
            f"[bold]CorsyFang Started[/bold]\nTarget File: [cyan]{escape(args.url_or_file)}[/cyan]\nFuzzed Domain: [yellow]{escape(args.domain)}[/yellow]",
            title="[bold red]CorsyFang[/bold red]",
            subtitle="[cyan]by Bayani-Cipher[/cyan]"
        ))

    elif is_valid_url(args.url_or_file):
        original_url = args.url_or_file
        if not original_url.startswith(('http://', 'https://')):
            original_url = 'https://' + original_url
        urls_to_test.append(original_url)

        console.print(Panel(
            f"[bold]CorsyFang Started[/bold]\nTarget URL: [cyan]{escape(args.url_or_file)}[/cyan]\nFuzzed Domain: [yellow]{escape(args.domain)}[/yellow]",
            title="[bold red]CorsyFang[/bold red]",
            subtitle="[cyan]by Bayani-Cipher[/cyan]"
        ))

    else:
        console.print(f"[bold red]Error[/bold]: The provided argument [yellow]{escape(args.url_or_file)}[/] is neither a valid URL nor a readable file.")
        sys.exit(1)

    if not urls_to_test:
        console.print("[yellow]No URLs found or provided. Exiting.[/yellow]")
        sys.exit(0)

    # Prepare fuzzed origins for the scan
    origins_to_test = generate_fuzzing_origins(args.trusted_domain, args.domain)
    
    console.print(f"[*] Starting scan on [cyan]{len(urls_to_test)}[/cyan] URLs with [cyan]{args.threads}[/cyan] threads.")

    with Progress(
        TextColumn("[cyan][progress.description]{task.description}[/cyan]"),
        BarColumn(),
        TextColumn("[bold]({task.completed}/{task.total})[/bold]"),
        TextColumn("[bold green]{task.fields[finding_count]}[/] findings"),
        TimeRemainingColumn(),
        transient=True
    ) as progress:
        scan_task = progress.add_task("Scanning URLs...", total=len(urls_to_test), finding_count=0)
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_url = {executor.submit(test_cors_vulnerability, url, origins_to_test, args.verbose, session): url for url in urls_to_test}

            for future in as_completed(future_to_url):
                try:
                    result = future.result()
                    if result:
                        vulnerable_urls.append(result)
                        progress.update(scan_task, finding_count=len(vulnerable_urls))
                        console.print(f"[bold red]VULNERABILITY FOUND![/bold red] [green]{escape(result['url'])}[/] is vulnerable to CORS misconfiguration.")
                except Exception as exc:
                    if args.verbose:
                        console.print(f"[bold red]Error[/bold]: An unexpected exception occurred: {escape(str(exc))}")
                finally:
                    progress.update(scan_task, advance=1)

    if vulnerable_urls:
        console.print(f"\n[bold green]Scan finished. {len(vulnerable_urls)} vulnerabilities found.[/bold green]")
        
        with open(args.output, 'w') as f:
            json.dump(vulnerable_urls, f, indent=4, ensure_ascii=False)
        console.print(f"[bold green]✓ Detailed findings saved to:[/] {escape(args.output)}")

    else:
        console.print("\n[bold green]Scan finished. No CORS vulnerabilities found.[/bold green]")

if __name__ == "__main__":
    main()