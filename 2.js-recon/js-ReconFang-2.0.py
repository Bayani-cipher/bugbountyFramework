#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
js-reconFang v2.0 - An Automated JavaScript Reconnaissance Tool

Improvements over v1.4:
  1. Shell injection protection via domain regex validation.
  2. run_command returns (returncode, line_count); callers warn on non-zero rc.
  3. Removed 'cat' from required_tools; replaced cat pipes with stdin redirect.
  4. Consistent output capture: stdout -> output file, stderr -> scan.log.
  5. Per-step timeout via process.communicate(timeout=...) with kill on expiry.
  6. --domain flag via argparse with friendly validation error message.
  7. --resume flag: skips steps whose output file already exists and is non-empty.
  8. -v/--verbose flag: streams stdout live; steps 5 & 6 run sequentially in this mode.
  9. -T/--templates flag: nargs='+', default ["http/exposures/","http/leaks/"], passed to nuclei.
 10. Parallel execution of steps 3 & 4 via ThreadPoolExecutor when not verbose.
 11. --json flag: writes {"jsleaks":[...],"nuclei":[...]} to master_report.txt.
 12. Step summary stats printed after each step.
 13. Soft dependency version warnings printed for each tool.
 14. Consolidated scan.log replaces per-step log files; each step gets a timestamped header.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Optional

# --- Rich Library Imports for Enhanced UI ---
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.progress import Progress, SpinnerColumn, TextColumn

# --- Initial Setup ---
console = Console(color_system="auto")

# Thread-safe lock for scan.log writes
_log_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Domain validation
# ---------------------------------------------------------------------------
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def validate_domain(domain: str) -> str:
    """Return domain if valid, otherwise print a friendly error and exit."""
    if not _DOMAIN_RE.match(domain):
        console.print(
            f"[bold red]Error:[/bold red] '{domain}' is not a valid domain name.\n"
            "[dim]Expected format: example.com  /  sub.example.co.uk[/dim]"
        )
        sys.exit(1)
    return domain


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------
def _count_lines(path: Optional[str]) -> int:
    """Count non-empty lines in *path*; returns 0 if the file does not exist."""
    if path is None:
        return 0
    try:
        with open(path, "r") as fh:
            return sum(1 for line in fh if line.strip())
    except FileNotFoundError:
        return 0


def maybe_skip(output_path: Optional[str], step_name: str) -> tuple[bool, int]:
    """
    If *output_path* exists and is non-empty, print a dim skip message and
    return (True, line_count).  Otherwise return (False, 0).
    """
    if output_path and os.path.isfile(output_path):
        lc = _count_lines(output_path)
        if lc > 0:
            console.print(
                f"[dim][~] Skipping {step_name} — output already exists "
                f"({lc} lines in {os.path.basename(output_path)}).[/dim]"
            )
            return True, lc
    return False, 0


def warn_if_failed(rc: int, step: str) -> None:
    """Print a yellow warning if *rc* is non-zero."""
    if rc != 0:
        console.print(
            f"[bold yellow][!] Warning:[/bold yellow] {step} exited with "
            f"return code {rc}. Output may be incomplete."
        )


# ---------------------------------------------------------------------------
# Tool prerequisite check with version info
# ---------------------------------------------------------------------------
_VERSION_FLAGS: dict[str, list[str]] = {
    "subfinder": ["-version"],
    "katana":    ["-version"],
    "nuclei":    ["-version"],
    "httpx":     ["-version"],
    "gau":       ["--version"],
    "jsleaks":   ["--version"],
    "anew":      ["--version"],
}


def check_prerequisites(tools: list[str]) -> None:
    """Check required tools are in PATH and print their versions."""
    console.print("[*] Checking for required tools...")
    missing: list[str] = []
    for tool in tools:
        if not shutil.which(tool):
            missing.append(tool)
        else:
            flags = _VERSION_FLAGS.get(tool, ["--version"])
            try:
                result = subprocess.run(
                    [tool] + flags,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                first_line = (result.stdout or result.stderr or "").strip().splitlines()
                version_str = first_line[0] if first_line else "(version unknown)"
            except Exception:
                version_str = "(version unknown)"
            console.print(f"  [green]✓[/green] [cyan]{tool}[/cyan]: {version_str}")

    if missing:
        console.print(
            "\n[bold red]Error: The following required tools are not in your PATH:[/bold red]"
        )
        for tool in missing:
            console.print(f"  - [cyan]{tool}[/cyan]")
        sys.exit(1)

    console.print("[bold green][+] All required tools are present.[/bold green]")


# ---------------------------------------------------------------------------
# Core command runner
# ---------------------------------------------------------------------------
def run_command(
    command: str,
    description: str,
    log_file: str,
    output_file: Optional[str] = None,
    count_file: Optional[str] = None,
    timeout: Optional[int] = None,
    verbose: bool = False,
    show_progress: bool = True,
) -> tuple[int, int]:
    """
    Run *command* in a shell.

    stdout  → *output_file* if given, else appended to *log_file*
    stderr  → always appended to *log_file*

    Returns (returncode, line_count) where line_count is the number of
    non-empty lines in count_file (preferred) or output_file.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header = f"\n{'='*60}\n[{timestamp}] {description}\nCMD: {command}\n{'='*60}\n"

    with _log_lock:
        with open(log_file, "a") as lf:
            lf.write(header)

    def _communicate(proc: subprocess.Popen) -> tuple[int, bytes, bytes]:
        """Call communicate with timeout; kill on expiry. Returns (rc, out, err)."""
        try:
            out_bytes, err_bytes = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out_bytes, err_bytes = proc.communicate()
            with _log_lock:
                with open(log_file, "a") as lf:
                    lf.write(
                        f"\n[TIMEOUT] {description} exceeded {timeout}s — process killed.\n"
                    )
            return -1, out_bytes or b"", err_bytes or b""
        return proc.returncode, out_bytes or b"", err_bytes or b""

    def _log_output(out_bytes: bytes, err_bytes: bytes, wrote_to_file: bool) -> None:
        """Append captured output to scan.log."""
        with _log_lock:
            with open(log_file, "a") as lf:
                if not wrote_to_file and out_bytes:
                    lf.write(out_bytes.decode("utf-8", errors="replace"))
                if err_bytes:
                    lf.write(err_bytes.decode("utf-8", errors="replace"))

    rc = -1  # safe default; overwritten in every branch

    if verbose:
        # Stream stdout live to terminal AND write to output_file when provided.
        # stderr is drained in a background thread to prevent pipe deadlock.
        # out_f and t are both opened/started inside the try so the finally block
        # always has valid references to close/join them.
        stderr_chunks: list[bytes] = []

        def _drain_stderr(pipe: "IO[bytes]") -> None:
            for chunk in iter(lambda: pipe.read(4096), b""):
                stderr_chunks.append(chunk)

        proc = subprocess.Popen(
            command,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
        )
        out_f = open(output_file, "wb") if output_file else None
        t = threading.Thread(target=_drain_stderr, args=(proc.stderr,), daemon=True)
        t.start()
        try:
            for chunk in iter(lambda: proc.stdout.read(4096), b""):
                text_chunk = chunk.decode("utf-8", errors="replace")
                console.print(text_chunk, end="", markup=False, highlight=False)
                if out_f:
                    out_f.write(chunk)
            try:
                proc.wait(timeout=timeout)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                rc = -1
                with _log_lock:
                    with open(log_file, "a") as lf:
                        lf.write(
                            f"\n[TIMEOUT] {description} exceeded {timeout}s — process killed.\n"
                        )
        finally:
            if out_f:
                out_f.close()
            t.join()

        with _log_lock:
            with open(log_file, "a") as lf:
                lf.write(b"".join(stderr_chunks).decode("utf-8", errors="replace"))

    elif show_progress:
        out_dest = open(output_file, "wb") if output_file else subprocess.PIPE
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=out_dest,
                stderr=subprocess.PIPE,
                text=False,
            )
            with Progress(
                SpinnerColumn(),
                TextColumn(f"[progress.description]{description}"),
                transient=True,
                console=console,
            ) as progress:
                progress.add_task(description="Running...", total=None)
                rc, out_bytes, err_bytes = _communicate(proc)
        finally:
            if output_file and hasattr(out_dest, "close"):
                out_dest.close()
        _log_output(out_bytes, err_bytes, wrote_to_file=bool(output_file))

    else:
        # Called from a thread — no spinner, no live output
        out_dest = open(output_file, "wb") if output_file else subprocess.PIPE
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=out_dest,
                stderr=subprocess.PIPE,
                text=False,
            )
            rc, out_bytes, err_bytes = _communicate(proc)
        finally:
            if output_file and hasattr(out_dest, "close"):
                out_dest.close()
        _log_output(out_bytes, err_bytes, wrote_to_file=bool(output_file))

    tally_path = count_file or output_file
    line_count = _count_lines(tally_path)
    with _log_lock:
        with open(log_file, "a") as lf:
            lf.write(f"[Exit: {rc} | Lines: {line_count}]\n")
    return rc, line_count


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------
def generate_and_display_report(
    report_file_path: str,
    jsleaks_path: str,
    nuclei_path: str,
    as_json: bool = False,
) -> None:
    """Parse tool output, print to screen, and write to master_report.txt."""
    console.print(
        Rule(
            title="[bold bright_magenta]Scan Results[/bold bright_magenta]",
            style="magenta",
        )
    )

    def _read_lines(path: str) -> Optional[list[str]]:
        """Return list of non-empty lines, or None if the file does not exist."""
        try:
            with open(path, "r") as fh:
                return [ln.rstrip() for ln in fh if ln.strip()]
        except FileNotFoundError:
            return None

    jsleaks_lines = _read_lines(jsleaks_path)
    nuclei_lines = _read_lines(nuclei_path)

    if as_json:
        # None → [] so JSON stays clean; caller can infer missing file from 0 results
        report_data = {
            "jsleaks": jsleaks_lines if jsleaks_lines is not None else [],
            "nuclei":  nuclei_lines  if nuclei_lines  is not None else [],
        }
        with open(report_file_path, "w") as rf:
            json.dump(report_data, rf, indent=2)
        console.print_json(json.dumps(report_data, indent=2))
    else:
        sections = [
            ("jsleaks", jsleaks_lines, "--- JSLeaks Findings (Secrets & Links) ---"),
            ("nuclei",  nuclei_lines,  "--- Nuclei Findings (Known Vulnerabilities & Exposures) ---"),
        ]
        with open(report_file_path, "w") as rf:
            for _key, lines, header in sections:
                console.print(f"\n[bold cyan]{header}[/bold cyan]")
                rf.write(f"{header}\n")
                if lines is None:
                    msg = "Output file not found (scan may have been interrupted or failed)."
                    console.print(f"[dim]{msg}[/dim]")
                    rf.write(f"{msg}\n\n")
                elif lines:
                    content = "\n".join(lines)
                    console.print(content, markup=False, highlight=False)
                    rf.write(f"{content}\n\n")
                else:
                    console.print("[dim]No findings.[/dim]")
                    rf.write("No findings.\n\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="js-reconFang v2.0 - An Automated JavaScript Reconnaissance Tool.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "domain",
        nargs="?",
        help="The target domain name (e.g., example.com).",
    )
    parser.add_argument(
        "--domain",
        dest="domain_flag",
        metavar="DOMAIN",
        help="The target domain name (alternative to positional argument).",
    )
    parser.add_argument(
        "-o", "--output",
        default="recon_results",
        help="Directory to save all output files.",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=30,
        help="Concurrency for Nuclei scanner.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        metavar="SECONDS",
        help="Per-step timeout in seconds (default: no limit).",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Skip steps whose output file already exists and is non-empty.",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Stream stdout live to terminal; run steps 5 & 6 sequentially.",
    )
    parser.add_argument(
        "-T", "--templates",
        nargs="+",
        default=["http/exposures/", "http/leaks/"],
        metavar="TEMPLATE",
        help="Nuclei template paths passed via -t flags.",
    )
    parser.add_argument(
        "-P", "--patterns",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "patterns.yaml"),
        metavar="FILE",
        help="YAML file of regex patterns for jsleaks secret finder.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Write master_report.txt as JSON and display with console.print_json.",
    )

    args = parser.parse_args()

    # Resolve domain from positional or --domain flag
    raw_domain = args.domain_flag or args.domain
    if not raw_domain:
        parser.print_help()
        console.print(
            "\n[bold red]Error:[/bold red] A target domain is required.\n"
            "[dim]Usage: js-ReconFang-2.0.py example.com  "
            "OR  js-ReconFang-2.0.py --domain example.com[/dim]"
        )
        sys.exit(1)

    domain = validate_domain(raw_domain)

    # Build nuclei template flags
    template_flags = " ".join(f"-t {t}" for t in args.templates)

    target_dir = os.path.join(
        args.output,
        domain.replace(".", "_") + f"_{datetime.now().strftime('%Y%m%d%H%M%S')}",
    )

    console.print(
        Panel(
            f"[bold]js-reconFang v2.0 Started[/bold]\nTarget: [cyan]{domain}[/cyan]",
            title="[bold red]js-reconFang[/bold red]",
            subtitle="[cyan]Automated JS Recon[/cyan]",
        )
    )

    # Prepend ~/go/bin so Go-compiled tools (katana, httpx, nuclei, etc.) take
    # priority over any same-named system packages (e.g. Python httpx at /bin/httpx).
    go_bin = os.path.expanduser("~/go/bin")
    if os.path.isdir(go_bin):
        os.environ["PATH"] = go_bin + ":" + os.environ.get("PATH", "")

    # Validate patterns file — without it jsleaks -s matches nothing
    if not os.path.isfile(args.patterns):
        console.print(
            f"[bold red]Error:[/bold red] Patterns file not found: [cyan]{args.patterns}[/cyan]\n"
            "[dim]jsleaks secret finder requires a YAML patterns file (-P). "
            "Expected patterns.yaml alongside this script.[/dim]"
        )
        sys.exit(1)
    console.print(f"[*] Using patterns file: [cyan]{args.patterns}[/cyan]")

    required_tools = ["subfinder", "katana", "gau", "httpx", "jsleaks", "anew", "nuclei"]
    check_prerequisites(required_tools)
    console.print(Rule(style="dim"))

    os.makedirs(target_dir, exist_ok=True)
    console.print(f"[*] Output will be saved in: [cyan]{target_dir}[/cyan]")

    # File paths
    subdomains_file     = os.path.join(target_dir, "00_subdomains.txt")
    subdomain_urls_file = os.path.join(target_dir, "00_subdomain_urls.txt")
    all_js_file      = os.path.join(target_dir, "01_all_js_urls.txt")
    live_js_file     = os.path.join(target_dir, "02_live_js_urls.txt")
    js_only_file     = os.path.join(target_dir, "02b_js_only_urls.txt")
    jsleaks_file     = os.path.join(target_dir, "03_jsleaks_findings.txt")
    nuclei_file      = os.path.join(target_dir, "04_nuclei_findings.txt")
    master_report    = os.path.join(target_dir, "master_report.txt")
    scan_log         = os.path.join(target_dir, "scan.log")

    # Initialise scan.log with a run header
    with open(scan_log, "w") as lf:
        lf.write(
            f"js-reconFang v2.0 — scan started at "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"Target: {domain}\n"
            f"{'='*60}\n"
        )

    # ------------------------------------------------------------------
    # Helper for parallel steps
    # ------------------------------------------------------------------
    def run_step(
        name: str,
        cmd: str,
        out: Optional[str],
        cnt: Optional[str],
    ) -> tuple[str, int, int]:
        rc, lc = run_command(
            cmd,
            f"Running {name}...",
            scan_log,
            output_file=out,
            count_file=cnt,
            timeout=args.timeout,
            verbose=False,
            show_progress=False,
        )
        return name, rc, lc

    # ------------------------------------------------------------------
    try:
        # ----------------------------------------------------------------
        # Step 1 — Subdomain enumeration
        # ----------------------------------------------------------------
        console.print(Rule(style="dim"))
        console.print("[*] [bold yellow]Step 1/6:[/bold yellow] Enumerating subdomains...")

        skipped0, lc0 = False, 0
        if args.resume:
            skipped0, lc0 = maybe_skip(subdomains_file, "Step 1 (subfinder)")

        if not skipped0:
            subfinder_cmd = f"subfinder -d {domain} -silent -o {subdomains_file}"
            rc0, _ = run_command(
                subfinder_cmd,
                "Enumerating subdomains...",
                scan_log,
                output_file=None,
                count_file=subdomains_file,
                timeout=args.timeout,
                verbose=args.verbose,
                show_progress=not args.verbose,
            )
            warn_if_failed(rc0, "Step 1 (subfinder)")
            lc0 = _count_lines(subdomains_file)

        console.print(
            f"[bold green][+] Step 1 complete.[/bold green] "
            f"Found [cyan]{lc0}[/cyan] subdomains."
        )

        # Build https:// URL list from discovered subdomains + apex domain.
        # Always rebuilt (derived file, not scanned), so --resume does not skip it.
        _seen_subs: set[str] = {domain}
        with open(subdomain_urls_file, "w") as _sub_out:
            _sub_out.write(f"https://{domain}\n")
            try:
                with open(subdomains_file, "r") as _sub_in:
                    for _sub in _sub_in:
                        _sub = _sub.strip()
                        if _sub and _sub not in _seen_subs:
                            _seen_subs.add(_sub)
                            _sub_out.write(f"https://{_sub}\n")
            except FileNotFoundError:
                pass
        lc_sub_urls = _count_lines(subdomain_urls_file)
        console.print(f"[dim][+] Built {lc_sub_urls} subdomain seed URLs for crawling.[/dim]")

        # ----------------------------------------------------------------
        # Step 2 — Gather JS URLs
        # ----------------------------------------------------------------
        console.print(Rule(style="dim"))
        console.print("[*] [bold yellow]Step 2/6:[/bold yellow] Gathering JS URLs...")

        skipped1, lc1 = False, 0
        if args.resume:
            skipped1, lc1 = maybe_skip(all_js_file, "Step 2 (gather)")

        if not skipped1:
            gather_cmd = (
                f"(katana -list {subdomain_urls_file} -d 5 -jc -silent"
                f" | grep -iE '\\.js(\\?|$)'; "
                f"gau {domain} --subs | grep -iE '\\.js(\\?|$)') | anew {all_js_file}"
            )
            rc1, _ = run_command(
                gather_cmd,
                "Crawling for JS files...",
                scan_log,
                output_file=None,
                count_file=all_js_file,
                timeout=args.timeout,
                verbose=args.verbose,
                show_progress=not args.verbose,
            )
            warn_if_failed(rc1, "Step 2 (gather)")
            lc1 = _count_lines(all_js_file)

        console.print(
            f"[bold green][+] Step 2 complete.[/bold green] "
            f"Found [cyan]{lc1}[/cyan] JS URLs."
        )

        # ----------------------------------------------------------------
        # Step 3 — Filter live JS files
        # ----------------------------------------------------------------
        console.print(Rule(style="dim"))
        console.print(
            "[*] [bold yellow]Step 3/6:[/bold yellow] Filtering for live JS files..."
        )

        skipped2, lc2 = False, 0
        if args.resume:
            skipped2, lc2 = maybe_skip(live_js_file, "Step 3 (httpx)")

        if not skipped2:
            httpx_cmd = (
                f"httpx -l {all_js_file} -mc 200 -silent -o {live_js_file}"
            )
            rc2, _ = run_command(
                httpx_cmd,
                "Filtering live URLs...",
                scan_log,
                output_file=None,
                count_file=live_js_file,
                timeout=args.timeout,
                verbose=args.verbose,
                show_progress=not args.verbose,
            )
            warn_if_failed(rc2, "Step 3 (httpx)")
            lc2 = _count_lines(live_js_file)

        console.print(
            f"[bold green][+] Step 3 complete.[/bold green] "
            f"Found [cyan]{lc2}[/cyan] live URLs."
        )

        # ----------------------------------------------------------------
        # Step 4 — Filter to confirmed .js URLs only
        # ----------------------------------------------------------------
        console.print(Rule(style="dim"))
        console.print(
            "[*] [bold yellow]Step 4/6:[/bold yellow] Filtering to .js files only..."
        )

        skipped_jsf, lc_jsf = False, 0
        if args.resume:
            skipped_jsf, lc_jsf = maybe_skip(js_only_file, "Step 4 (js-filter)")

        if not skipped_jsf:
            _js_re = re.compile(r'\.js(\?.*)?$', re.IGNORECASE)
            try:
                with open(live_js_file, "r") as _in, open(js_only_file, "w") as _out:
                    for _url in _in:
                        _url = _url.strip()
                        if _url and _js_re.search(_url):
                            _out.write(_url + "\n")
            except FileNotFoundError:
                open(js_only_file, "w").close()
            lc_jsf = _count_lines(js_only_file)
            with _log_lock:
                with open(scan_log, "a") as lf:
                    lf.write(f"\n[Step 4 js-filter] {lc2} live URLs → {lc_jsf} .js URLs\n")

        console.print(
            f"[bold green][+] Step 4 complete.[/bold green] "
            f"[cyan]{lc_jsf}[/cyan] .js files confirmed "
            f"(filtered from [cyan]{lc2}[/cyan] live URLs)."
        )

        # ----------------------------------------------------------------
        # Steps 5 & 6 — jsleaks + nuclei (parallel unless verbose)
        # ----------------------------------------------------------------
        console.print(Rule(style="dim"))
        console.print(
            "[*] [bold yellow]Step 5/6:[/bold yellow] Analyzing with jsleaks & "
            "[bold yellow]Step 6/6:[/bold yellow] Scanning with Nuclei..."
        )

        skipped3, lc3 = False, 0
        skipped4, lc4 = False, 0

        if args.resume:
            skipped3, lc3 = maybe_skip(jsleaks_file, "Step 5 (jsleaks)")
            skipped4, lc4 = maybe_skip(nuclei_file, "Step 6 (nuclei)")

        jsleaks_cmd = f"jsleaks -s -l -t {args.patterns} < {js_only_file}"
        nuclei_cmd = (
            f"nuclei -l {js_only_file} {template_flags} "
            f"-c {args.threads} -o {nuclei_file}"
        )

        results: dict[str, tuple[int, int]] = {}

        if args.verbose:
            # Run sequentially to avoid interleaved output
            if not skipped3:
                console.print(
                    "[*] [bold yellow]Step 5/6:[/bold yellow] Analyzing with jsleaks..."
                )
                rc3, lc3 = run_command(
                    jsleaks_cmd,
                    "Finding secrets and paths...",
                    scan_log,
                    output_file=jsleaks_file,
                    count_file=None,
                    timeout=args.timeout,
                    verbose=True,
                    show_progress=False,
                )
                warn_if_failed(rc3, "Step 5 (jsleaks)")
                lc3 = _count_lines(jsleaks_file)
                results["jsleaks"] = (rc3, lc3)

            if not skipped4:
                console.print(
                    "[*] [bold yellow]Step 6/6:[/bold yellow] Scanning with Nuclei..."
                )
                rc4, lc4 = run_command(
                    nuclei_cmd,
                    "Scanning with Nuclei templates...",
                    scan_log,
                    output_file=None,
                    count_file=nuclei_file,
                    timeout=args.timeout,
                    verbose=True,
                    show_progress=False,
                )
                warn_if_failed(rc4, "Step 6 (nuclei)")
                lc4 = _count_lines(nuclei_file)
                results["nuclei"] = (rc4, lc4)

        else:
            # Build task list for parallel execution
            tasks = []
            if not skipped3:
                tasks.append(("jsleaks", jsleaks_cmd, jsleaks_file, None))
            if not skipped4:
                tasks.append(("nuclei", nuclei_cmd, None, nuclei_file))

            if tasks:
                with ThreadPoolExecutor(max_workers=2) as executor:
                    futures = {
                        executor.submit(run_step, *t): t[0] for t in tasks
                    }
                    for future in as_completed(futures):
                        name, rc, lc = future.result()
                        results[name] = (rc, lc)
                        warn_if_failed(rc, f"Step {'5' if name == 'jsleaks' else '6'} ({name})")

            if not skipped3:
                lc3 = results.get("jsleaks", (0, 0))[1]
                if lc3 == 0:
                    lc3 = _count_lines(jsleaks_file)
            if not skipped4:
                lc4 = results.get("nuclei", (0, 0))[1]
                if lc4 == 0:
                    lc4 = _count_lines(nuclei_file)

        console.print(
            f"[bold green][+] Step 5 complete.[/bold green] "
            f"Found [cyan]{lc3}[/cyan] jsleaks findings."
        )
        console.print(
            f"[bold green][+] Step 6 complete.[/bold green] "
            f"Found [cyan]{lc4}[/cyan] nuclei findings."
        )

        # ----------------------------------------------------------------
        # Deduplicate findings in-place before reporting
        # ----------------------------------------------------------------
        for _dedup_path in (jsleaks_file, nuclei_file):
            try:
                with open(_dedup_path, "r") as _f:
                    _lines = list(dict.fromkeys(ln for ln in _f if ln.strip()))
                with open(_dedup_path, "w") as _f:
                    _f.writelines(_lines)
            except FileNotFoundError:
                pass

        # ----------------------------------------------------------------
        # Report
        # ----------------------------------------------------------------
        generate_and_display_report(
            master_report, jsleaks_file, nuclei_file, as_json=args.json
        )

        console.print(
            Panel(
                f"[bold]Reconnaissance Complete for {domain}[/bold]\n\n"
                f"Consolidated report saved to:\n[cyan]{master_report}[/cyan]\n\n"
                f"Full scan log:\n[cyan]{scan_log}[/cyan]\n\n"
                f"All raw output in:\n[cyan]{target_dir}[/cyan]",
                title="[bold green]Scan Finished[/bold green]",
            )
        )

    except KeyboardInterrupt:
        console.print(
            "\n\n[bold yellow]! KeyboardInterrupt detected.[/bold yellow] "
            "Stopping scan..."
        )
        console.print("[*] Generating report with any results gathered so far...")

        generate_and_display_report(
            master_report, jsleaks_file, nuclei_file, as_json=args.json
        )

        console.print(
            Panel(
                f"[bold]Scan Interrupted by User.[/bold]\n\n"
                f"Partial report saved to:\n[cyan]{master_report}[/cyan]\n\n"
                f"Full scan log:\n[cyan]{scan_log}[/cyan]\n\n"
                f"All raw output in:\n[cyan]{target_dir}[/cyan]",
                title="[bold yellow]Scan Halted[/bold yellow]",
            )
        )
        sys.exit(130)


if __name__ == "__main__":
    main()
