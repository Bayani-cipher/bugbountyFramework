#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
SmugglerFang v1.0 — HTTP Request Smuggling Scanner

Wraps defparam/smuggler to test live hosts for CL.TE, TE.CL, and TE.TE
HTTP request smuggling vulnerabilities.

Usage:
    python3 smuggler_fang.py live_hosts.txt -o findings.json
    python3 smuggler_fang.py live_hosts.txt -o findings.json -t 10 --timeout 90
"""

import argparse
import json
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

SMUGGLER_SCRIPT = Path(__file__).resolve().parent / "smuggler.py"
SMUGGLER_URL    = "https://raw.githubusercontent.com/defparam/smuggler/master/smuggler.py"

# Keywords that indicate a finding in smuggler output
FINDING_KEYWORDS = ["found", "vulnerable", "issue", "cl.te", "te.cl", "te.te", "desync"]


def ensure_smuggler() -> bool:
    """Download smuggler.py from defparam/smuggler if not already present."""
    if SMUGGLER_SCRIPT.exists():
        return True
    print("[*] smuggler.py not found — downloading from defparam/smuggler...")
    try:
        urllib.request.urlretrieve(SMUGGLER_URL, SMUGGLER_SCRIPT)
        print("[+] smuggler.py downloaded successfully.")
        return True
    except Exception as e:
        print(f"[!] Failed to download smuggler.py: {e}")
        return False


def extract_url(line: str) -> str:
    """Extract clean URL from a line (handles raw URLs and httpx output lines)."""
    parts = line.strip().split()
    return parts[0] if parts else ""


def run_smuggler(url: str, timeout: int) -> dict:
    """Run smuggler.py against a single URL and parse findings."""
    result = {"url": url, "vulnerable": False, "issues": [], "error": ""}
    try:
        parsed = urlparse(url)
        ssl_flag = ["--ssl"] if parsed.scheme == "https" else []
        cmd = ["python3", str(SMUGGLER_SCRIPT), "-u", url, "-q"] + ssl_flag

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        output = (proc.stdout + proc.stderr).strip()

        issues = [
            ln.strip() for ln in output.splitlines()
            if any(kw in ln.lower() for kw in FINDING_KEYWORDS)
        ]
        if issues:
            result["vulnerable"] = True
            result["issues"]     = issues
            result["raw_output"] = output[:3000]

    except subprocess.TimeoutExpired:
        result["error"] = f"Timed out after {timeout}s"
    except Exception as e:
        result["error"] = str(e)

    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="smuggler_fang.py",
        description="SmugglerFang — HTTP Request Smuggling Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 smuggler_fang.py live_hosts.txt -o findings.json\n"
            "  python3 smuggler_fang.py live_hosts.txt -o findings.json -t 5 --timeout 90\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File containing live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="smuggler_findings.json",
        metavar="FILE",
        help="Output JSON file (default: smuggler_findings.json)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=10,
        help="Concurrent threads (default: 10 — keep low; smuggler is connection-heavy)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=60,
        help="Per-host timeout in seconds (default: 60)",
    )
    args = parser.parse_args()

    if not ensure_smuggler():
        sys.exit(1)

    try:
        lines = Path(args.url_file).read_text(errors="replace").splitlines()
        urls  = [extract_url(ln) for ln in lines if ln.strip()]
        urls  = [u for u in urls if u.startswith("http")]
    except (FileNotFoundError, OSError) as e:
        print(f"[!] Cannot read {args.url_file}: {e}")
        sys.exit(1)

    if not urls:
        print("[!] No valid URLs found in input file. Exiting.")
        sys.exit(0)

    print(f"[*] SmugglerFang — testing {len(urls)} host(s) for HTTP request smuggling...")
    print(f"[*] Threads: {args.threads}  |  Per-host timeout: {args.timeout}s")

    findings: list  = []
    completed:  int = 0

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_url = {executor.submit(run_smuggler, url, args.timeout): url for url in urls}
        for future in as_completed(future_to_url):
            completed += 1
            res = future.result()
            print(f"  [{completed}/{len(urls)}] {future_to_url[future]}", end="\r", flush=True)
            if res["vulnerable"]:
                findings.append(res)
                print(f"\n[VULN] {res['url']}")
                for issue in res["issues"]:
                    print(f"       {issue}")

    print(f"\n[+] SmugglerFang complete — {len(findings)}/{len(urls)} hosts vulnerable.")

    Path(args.output).write_text(json.dumps(findings, indent=4), encoding="utf-8")
    print(f"[+] Findings saved to: {args.output}")


if __name__ == "__main__":
    main()
