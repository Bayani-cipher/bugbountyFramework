#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ArjunFang v1.0 — Hidden Parameter Discovery

Wraps Arjun to brute-force hidden/undocumented parameters against live hosts.
Runs both GET and POST methods. Combines passive sources (Wayback, CommonCrawl,
OTX) with active wordlist brute-forcing.

Usage:
    python3 arjun_fang.py live_hosts.txt -o findings.json
    python3 arjun_fang.py live_hosts.txt -o findings.json -t 10 --rate-limit 50
"""

import argparse
import json
import subprocess
import sys
import tempfile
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


def _write_arjun_headers_file(headers: dict) -> Path:
    """Write a dict of headers as one 'Name: value' per line for arjun's
    --headers flag (arjun treats the argument as a file path if it exists
    on disk, otherwise as a literal header string)."""
    hf = tempfile.NamedTemporaryFile(
        suffix=".txt", delete=False, mode="w", encoding="utf-8"
    )
    try:
        for k, v in headers.items():
            hf.write(f"{k}: {v}\n")
    finally:
        hf.close()
    return Path(hf.name)


def check_arjun() -> bool:
    """Verify arjun is installed and reachable."""
    try:
        subprocess.run(["arjun", "--help"], capture_output=True, timeout=10)
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def extract_url(line: str) -> str:
    """Extract clean URL from a line (handles raw URLs and httpx output lines)."""
    parts = line.strip().split()
    return parts[0] if parts else ""


def run_arjun(url: str, method: str, threads: int,
              rate_limit: int, timeout: int, session=None) -> dict:
    """Run arjun against a single URL for a given method and return findings.

    When a Session is supplied, its merged headers (including any folded-in
    Cookie) are written to a temp file and passed to arjun via --headers, so
    every brute-force request inherits the authenticated context.
    """
    result = {
        "url":    url,
        "method": method,
        "params": [],
        "error":  "",
    }
    headers_file: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = Path(tmp.name)

        cmd = [
            "arjun",
            "-u", url,
            "-m", method,
            "-t", str(threads),
            "-T", str(timeout),
            "--rate-limit", str(rate_limit),
            "-o", str(tmp_path),
            "-q",
        ]

        if session is not None:
            session_headers = session.request_headers(url)
            if session_headers:
                headers_file = _write_arjun_headers_file(session_headers)
                cmd += ["--headers", str(headers_file)]

        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout * 60,   # generous wall-clock timeout per host
            errors="replace",
        )

        if tmp_path.exists() and tmp_path.stat().st_size > 0:
            try:
                data = json.loads(tmp_path.read_text())
                # Arjun JSON output: {url: [param1, param2, ...]}
                for _url, params in data.items():
                    if isinstance(params, list) and params:
                        result["params"] = params
            except (json.JSONDecodeError, OSError):
                pass
            finally:
                tmp_path.unlink(missing_ok=True)

    except subprocess.TimeoutExpired:
        result["error"] = f"Timed out"
    except Exception as e:
        result["error"] = str(e)
    finally:
        if headers_file is not None:
            try:
                headers_file.unlink(missing_ok=True)
            except OSError:
                pass

    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="arjun_fang.py",
        description="ArjunFang — Hidden HTTP Parameter Discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 arjun_fang.py live_hosts.txt -o findings.json\n"
            "  python3 arjun_fang.py live_hosts.txt -o findings.json -t 10 --rate-limit 30\n"
        ),
    )
    parser.add_argument(
        "url_file",
        help="File of live hosts/URLs (one per line; httpx output format accepted)",
    )
    parser.add_argument(
        "-o", "--output",
        default="arjun_findings.json",
        metavar="FILE",
        help="Output JSON file (default: arjun_findings.json)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=5,
        help="Arjun threads per host (default: 5)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int, default=30,
        metavar="N",
        help="Max requests per second per host (default: 30)",
    )
    parser.add_argument(
        "--timeout",
        type=int, default=15,
        help="HTTP request timeout in seconds (default: 15)",
    )
    parser.add_argument(
        "--workers",
        type=int, default=5,
        metavar="N",
        help="Concurrent hosts to scan in parallel (default: 5)",
    )
    add_session_arg(parser)
    args = parser.parse_args()

    session = load_session_from_args(args)
    if session is not None:
        print(f"[*] Authenticated scan enabled: {session.summary()}")

    if not check_arjun():
        print("[!] arjun not found. Install: pip3 install arjun")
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

    print(f"[*] ArjunFang — scanning {len(urls)} host(s) for hidden parameters...")
    print(f"[*] Methods: GET + POST  |  Workers: {args.workers}  |  Rate limit: {args.rate_limit} req/s")

    # Build task list: each URL × GET and POST
    tasks = [(url, method) for url in urls for method in ("GET", "POST")]

    findings: list = []
    completed = 0

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_task = {
            executor.submit(
                run_arjun, url, method,
                args.threads, args.rate_limit, args.timeout, session
            ): (url, method)
            for url, method in tasks
        }
        for future in as_completed(future_to_task):
            completed += 1
            url, method = future_to_task[future]
            print(f"  [{completed}/{len(tasks)}] {method} {url}        ", end="\r", flush=True)
            res = future.result()
            if res["params"]:
                findings.append(res)
                print(f"\n[FOUND] {method} {url}  →  {res['params']}")

    print(f"\n[+] ArjunFang complete — {len(findings)} host/method combos with hidden params.")

    Path(args.output).write_text(json.dumps(findings, indent=4), encoding="utf-8")
    print(f"[+] Findings saved to: {args.output}")


if __name__ == "__main__":
    main()
