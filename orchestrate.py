#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
orchestrate.py — Bug Bounty Framework Orchestrator v2.6

Runs all 15 framework tools in sequence and produces a consolidated
SUMMARY.txt ready to paste into Claude for attack surface analysis.

Usage:
    python3 orchestrate.py example.com -r https://your-domain.com
    python3 orchestrate.py example.com -r https://your-domain.com --skip 1 3
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
FRAMEWORK_ROOT  = Path(__file__).resolve().parent
TOOL1_SCRIPT    = FRAMEWORK_ROOT / "1.ai_bb.sh"        / "ai_bb_v3.0.sh"
TOOL2_SCRIPT    = FRAMEWORK_ROOT / "2.js-recon"        / "js-ReconFang-2.0.py"
TOOL2_PATTERNS  = FRAMEWORK_ROOT / "2.js-recon"        / "patterns.yaml"
TOOL3_SCRIPT    = FRAMEWORK_ROOT / "3.S3-reconFang"    / "s3-reconFang.py"
TOOL4_SCRIPT    = FRAMEWORK_ROOT / "4.corsFang"        / "corsFang.py"
TOOL5_SCRIPT    = FRAMEWORK_ROOT / "5.OpenRedirectFang" / "redirect_fang.py"
TOOL6_SCRIPT    = FRAMEWORK_ROOT / "6.smuggler"         / "smuggler_fang.py"
TOOL7_SCRIPT    = FRAMEWORK_ROOT / "7.arjun"            / "arjun_fang.py"
TOOL8_SCRIPT    = FRAMEWORK_ROOT / "8.feroxbuster"      / "feroxbuster_fang.py"
TOOL9_SCRIPT    = FRAMEWORK_ROOT / "9.screenshot"       / "screenshot_fang.py"
TOOL10_SCRIPT   = FRAMEWORK_ROOT / "10.github"          / "github_fang.py"
TOOL11_SCRIPT   = FRAMEWORK_ROOT / "11.takeover"        / "takeover_fang.py"
TOOL12_SCRIPT   = FRAMEWORK_ROOT / "12.hostheader"      / "hostheader_fang.py"
TOOL13_SCRIPT   = FRAMEWORK_ROOT / "13.kiterunner"      / "kiterunner_fang.py"
TOOL14_SCRIPT   = FRAMEWORK_ROOT / "14.graphql"         / "graphql_fang.py"
TOOL17_SCRIPT   = FRAMEWORK_ROOT / "17.ssrf_oob"        / "ssrf_oob_fang.py"
ANALYZE_SCRIPT  = FRAMEWORK_ROOT / "15.analyze"         / "analyze.py"
ACT_SCRIPT      = FRAMEWORK_ROOT / "16.act"             / "act.py"
AUTH_SETUP      = FRAMEWORK_ROOT / "auth_setup.py"

# Tools that know how to consume --session <path> (Python tools) or
# --headers-file <path> (Tool 1 bash script).
# Others run unauthenticated regardless of --session (they simply ignore it).
SESSION_AWARE_TOOLS = {1, 4, 5, 7, 8, 12, 13, 14, 17}

TOOL1_FIXED_ROOT    = Path.home() / "bugbounty" / "output"
DEFAULT_BASE_OUTPUT = Path.home() / "bugbounty" / "orchestrated"

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class ToolResult:
    tool_num: int
    name: str
    skipped: bool = False
    returncode: Optional[int] = None
    duration_s: float = 0.0
    output_dir: Optional[Path] = None
    counts: dict = field(default_factory=dict)
    findings_preview: list = field(default_factory=list)
    error_msg: str = ""

    @property
    def status(self) -> str:
        if self.skipped:
            return "SKIPPED"
        if self.returncode is None:
            return "FAILED (no returncode)"
        if self.returncode == 0:
            return "OK"
        return f"PARTIAL (rc={self.returncode})"

# ---------------------------------------------------------------------------
# Environment setup
# ---------------------------------------------------------------------------
def setup_environment() -> None:
    go_bin = os.path.expanduser("~/go/bin")
    if os.path.isdir(go_bin):
        os.environ["PATH"] = go_bin + ":" + os.environ.get("PATH", "")


# Module-level session state — set once in main(). None when no auth configured.
_SESSION_PATH: Optional[str] = None
_SESSION = None  # loaded Session instance, or None


def _session_cli_args() -> list[str]:
    """Return ['--session', path] if a session file is configured, else []."""
    return ["--session", _SESSION_PATH] if _SESSION_PATH else []


def _write_tool1_headers_file(run_dir: Path, domain: str) -> Optional[Path]:
    """Tool 1 is a bash script that speaks --headers-file instead of --session.
    Serialise the session's default headers (merged with host override for the
    target domain) into a plain 'Name: value' per line file and return the path.
    Returns None if no session is active."""
    if _SESSION is None:
        return None
    headers = _SESSION.request_headers(f"https://{domain}/")
    if not headers:
        return None
    path = run_dir / "01_tool1_headers.txt"
    path.write_text(
        "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n",
        encoding="utf-8",
    )
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def build_run_dir(base: Path, domain: str) -> Path:
    ts = datetime.now().strftime("%Y%m%d%H%M%S")
    run_dir = base / f"{domain.replace('.', '_')}_{ts}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def setup_logging(run_dir: Path) -> logging.Logger:
    log = logging.getLogger("orchestrate")
    log.setLevel(logging.DEBUG)
    log.handlers.clear()

    fh = logging.FileHandler(run_dir / "orchestrator.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter("%(message)s"))

    log.addHandler(fh)
    log.addHandler(ch)
    return log

# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------
def count_lines(path: Optional[Path]) -> int:
    if path is None:
        return 0
    try:
        return sum(1 for ln in path.read_text(errors="replace").splitlines() if ln.strip())
    except (FileNotFoundError, OSError):
        return 0


def read_safe(path: Path, max_lines: int = 100) -> list[str]:
    try:
        lines = [ln.rstrip() for ln in path.read_text(errors="replace").splitlines() if ln.strip()]
        if len(lines) > max_lines:
            truncated = len(lines) - max_lines
            lines = lines[:max_lines] + [f"[... {truncated} more lines — see {path}]"]
        return lines
    except (FileNotFoundError, OSError):
        return []


def extract_urls_from_httpx(live_hosts_path: Path, dest: Path) -> None:
    """Extract first whitespace-delimited field from httpx output."""
    try:
        urls = []
        for line in live_hosts_path.read_text(errors="replace").splitlines():
            line = line.strip()
            if line:
                urls.append(line.split()[0])
        dest.write_text("\n".join(urls) + "\n")
    except (FileNotFoundError, OSError):
        dest.write_text("")


def find_latest_subdir(parent: Path) -> Optional[Path]:
    """Return the most recently modified subdirectory of parent."""
    try:
        subdirs = [p for p in parent.iterdir() if p.is_dir()]
        if not subdirs:
            return None
        return max(subdirs, key=lambda p: p.stat().st_mtime)
    except (FileNotFoundError, OSError):
        return None

# ---------------------------------------------------------------------------
# URL file resolution (input for tools 4 & 5)
# ---------------------------------------------------------------------------
def resolve_url_file(domain: str, run_dir: Path) -> tuple[Path, str]:
    # Priority 1: live parameterized URLs from Tool 1
    p1 = TOOL1_FIXED_ROOT / domain / "live_parameterized_urls.txt"
    if p1.exists() and p1.stat().st_size > 0:
        return p1, "live_parameterized_urls.txt (Tool 1)"

    # Priority 2: extract clean URLs from live_hosts.txt
    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if live_hosts.exists() and live_hosts.stat().st_size > 0:
        fallback = run_dir / "fallback_live_urls.txt"
        extract_urls_from_httpx(live_hosts, fallback)
        if fallback.exists() and fallback.stat().st_size > 0:
            return fallback, "URLs extracted from live_hosts.txt (Tool 1 fallback)"

    # Priority 3: root domain only
    root_file = run_dir / "root_domain.txt"
    root_file.write_text(f"https://{domain}\n")
    return root_file, f"root domain only — https://{domain} (last resort)"

# ---------------------------------------------------------------------------
# Core subprocess runner
# ---------------------------------------------------------------------------
def run_tool(
    cmd: list[str],
    label: str,
    log: logging.Logger,
    timeout: Optional[int] = None,
) -> tuple[int, float]:
    log.info(f"\n{'='*60}")
    log.info(f"[{label}] Starting: {' '.join(str(c) for c in cmd)}")
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        try:
            stdout, _ = proc.communicate(timeout=timeout)
            for line in stdout.splitlines():
                log.debug(f"[{label}] {line}")
            elapsed = time.monotonic() - start
            log.info(f"[{label}] Finished in {elapsed:.0f}s — exit code {proc.returncode}")
            return proc.returncode, elapsed
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            elapsed = time.monotonic() - start
            log.warning(f"[{label}] TIMED OUT after {timeout}s")
            return -1, elapsed
    except Exception as e:
        elapsed = time.monotonic() - start
        log.error(f"[{label}] FAILED to launch: {e}")
        return -2, elapsed

# ---------------------------------------------------------------------------
# Per-tool runners
# ---------------------------------------------------------------------------
def run_tool1(domain: str, log: logging.Logger,
              skip: bool, timeout: Optional[int],
              run_dir: Optional[Path] = None) -> ToolResult:
    result = ToolResult(tool_num=1, name="ai_bb_v3.0.sh")
    if skip:
        result.skipped = True
        log.info("[Tool 1] Skipped.")
        return result

    cmd = ["bash", str(TOOL1_SCRIPT), domain]
    if run_dir is not None:
        headers_file = _write_tool1_headers_file(run_dir, domain)
        if headers_file is not None:
            cmd += ["--headers-file", str(headers_file)]
            log.info(f"[Tool 1] Passing session headers to nuclei: {headers_file}")

    log.info("[Tool 1] Running ai_bb.sh (subfinder, dnsx, httpx, nuclei, gau, katana)...")
    rc, elapsed = run_tool(cmd, "Tool1", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    # Parse outputs from the hardcoded location
    base = TOOL1_FIXED_ROOT / domain
    result.counts = {
        "subdomains":              count_lines(base / "all_subdomains.txt"),
        "live_hosts":              count_lines(base / "live_hosts.txt"),
        "passive_urls":            count_lines(base / "passive_urls.txt"),
        "param_urls":              count_lines(base / "parameterized_urls.txt"),
        "live_param_urls":         count_lines(base / "live_parameterized_urls.txt"),
        "nuclei_findings":         count_lines(base / "nuclei_results.txt"),
        "nuclei_params_findings":  count_lines(base / "nuclei_params_results.txt"),
    }
    host_preview = read_safe(base / "nuclei_results.txt")
    param_preview = read_safe(base / "nuclei_params_results.txt")
    result.findings_preview = (
        (["-- Nuclei (hosts) --"] + host_preview if host_preview else []) +
        (["-- Nuclei (params) --"] + param_preview if param_preview else [])
    )
    return result


def run_tool2(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=2, name="js-ReconFang-2.0.py")
    if skip:
        result.skipped = True
        log.info("[Tool 2] Skipped.")
        return result

    out_parent = run_dir / "02_js_recon"
    out_parent.mkdir(exist_ok=True)

    cmd = [
        "python3", str(TOOL2_SCRIPT), domain,
        "-o", str(out_parent),
        "-t", str(threads),
    ]
    if TOOL2_PATTERNS.exists():
        cmd += ["-P", str(TOOL2_PATTERNS)]

    log.info("[Tool 2] Running js-ReconFang (subfinder, katana, gau, httpx, jsleaks, nuclei)...")
    rc, elapsed = run_tool(cmd, "Tool2", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed
    result.output_dir = find_latest_subdir(out_parent)

    d = result.output_dir
    result.counts = {
        "subdomains":       count_lines(d / "00_subdomains.txt") if d else 0,
        "all_js_urls":      count_lines(d / "01_all_js_urls.txt") if d else 0,
        "live_js_urls":     count_lines(d / "02_live_js_urls.txt") if d else 0,
        "js_only_urls":     count_lines(d / "02b_js_only_urls.txt") if d else 0,
        "jsleaks_findings": count_lines(d / "03_jsleaks_findings.txt") if d else 0,
        "nuclei_findings":  count_lines(d / "04_nuclei_findings.txt") if d else 0,
    }
    preview = []
    if d:
        jl = read_safe(d / "03_jsleaks_findings.txt")
        if jl:
            preview += ["-- JSLeaks --"] + jl
        nuc = read_safe(d / "04_nuclei_findings.txt")
        if nuc:
            preview += ["-- Nuclei --"] + nuc
    result.findings_preview = preview
    return result


def run_tool3(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=3, name="s3-reconFang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 3] Skipped.")
        return result

    out_parent = run_dir / "03_s3_recon"
    out_parent.mkdir(exist_ok=True)

    cmd = [
        "python3", str(TOOL3_SCRIPT), domain,
        "-o", str(out_parent),
        "-t", str(threads),
    ]
    log.info("[Tool 3] Running s3-reconFang (S3 bucket discovery)...")
    rc, elapsed = run_tool(cmd, "Tool3", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed
    result.output_dir = find_latest_subdir(out_parent)

    # Parse findings.json from the timestamped subdir
    findings_json = result.output_dir / "findings.json" if result.output_dir else None
    s3_data = []
    if findings_json and findings_json.exists():
        try:
            s3_data = json.loads(findings_json.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    result.counts = {
        "buckets_found":   len(s3_data),
        "listable":        sum(1 for b in s3_data if b.get("listable")),
        "writable":        sum(1 for b in s3_data if b.get("writable")),
        "takeover":        sum(1 for b in s3_data if b.get("takeover")),
        "object_public":   sum(1 for b in s3_data if b.get("object_public")),
    }
    preview = []
    for b in s3_data:
        flags = [k.upper() for k in ("listable", "writable", "takeover", "object_public") if b.get(k)]
        preview.append(f"  {b['bucket']}  [{', '.join(flags) or 'exists'}]  region={b.get('region','?')}")
    result.findings_preview = preview
    return result


def run_tool4(url_file: Path, domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=4, name="corsFang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 4] Skipped.")
        return result

    findings_path = run_dir / "04_cors_findings.json"
    cmd = [
        "python3", str(TOOL4_SCRIPT), str(url_file),
        "-td", domain,
        "-t", str(threads),
        "-o", str(findings_path),
    ] + _session_cli_args()
    log.info("[Tool 4] Running corsFang (CORS misconfiguration scan)...")
    rc, elapsed = run_tool(cmd, "Tool4", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    cors_data = []
    if findings_path.exists():
        try:
            cors_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    # Count by vuln type
    type_counts: dict[str, int] = {}
    preview = []
    for item in cors_data:
        for f in item.get("findings", []):
            vtype = f.get("vulnerability_type", "Unknown")
            type_counts[vtype] = type_counts.get(vtype, 0) + 1
            method = f.get("triggered_by_method", "?")
            origin = f.get("reflected_origin", "?")
            preview.append(f"  [{vtype}]  {item['url']}  via {method}  origin={origin}")

    result.counts = {"vulnerable_urls": len(cors_data), **type_counts}
    result.findings_preview = preview
    return result


def run_tool5(url_file: Path, redirect_url: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=5, name="redirect_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 5] Skipped.")
        return result

    findings_path = run_dir / "05_redirect_findings.json"
    cmd = [
        "python3", str(TOOL5_SCRIPT), str(url_file),
        "-r", redirect_url,
        "-t", str(threads),
        "-o", str(findings_path),
    ] + _session_cli_args()
    log.info("[Tool 5] Running redirect_fang (open redirect scan)...")
    rc, elapsed = run_tool(cmd, "Tool5", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    redirect_data = []
    if findings_path.exists():
        try:
            redirect_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    result.counts = {"open_redirects": len(redirect_data)}
    result.findings_preview = [
        f"  [{r['parameter']}]  {r['original_url']}  payload={r['payload'][:60]}"
        for r in redirect_data
    ]
    return result


def run_tool6(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=6, name="smuggler_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 6] Skipped.")
        return result

    # Use live_hosts.txt from Tool 1 — smuggling is a host-level vuln
    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 6] No live_hosts.txt found — skipping smuggler.")
        result.skipped = True
        return result

    findings_path = run_dir / "06_smuggler_findings.json"
    cmd = [
        "python3", str(TOOL6_SCRIPT), str(live_hosts),
        "-t", str(min(threads, 10)),   # cap at 10 — smuggler is connection-heavy
        "-o", str(findings_path),
    ]
    log.info("[Tool 6] Running smuggler_fang (HTTP request smuggling scan)...")
    rc, elapsed = run_tool(cmd, "Tool6", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    smuggler_data = []
    if findings_path.exists():
        try:
            smuggler_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    result.counts = {"vulnerable_hosts": len(smuggler_data)}
    result.findings_preview = [
        f"  {s['url']}  issues={'; '.join(s.get('issues', []))[:120]}"
        for s in smuggler_data
    ]
    return result

def run_tool10(domain: str, run_dir: Path,
               log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=10, name="github_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 10] Skipped.")
        return result

    findings_path = run_dir / "10_github_findings.json"
    cmd = [
        "python3", str(TOOL10_SCRIPT), domain,
        "-o", str(findings_path),
    ]
    if timeout:
        cmd += ["--timeout", str(timeout)]
    # GITHUB_TOKEN is inherited from the process environment automatically

    log.info("[Tool 10] Running github_fang (trufflehog secret scan)...")
    if not os.environ.get("GITHUB_TOKEN"):
        log.warning(
            "[Tool 10] GITHUB_TOKEN not set — GitHub API rate limits (60 req/h) "
            "will apply. Set export GITHUB_TOKEN=ghp_xxx for full coverage."
        )

    rc, elapsed = run_tool(cmd, "Tool10", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    github_data: list[dict] = []
    if findings_path.exists():
        try:
            github_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    verified   = sum(1 for f in github_data if f.get("verified"))
    unverified = len(github_data) - verified
    result.counts = {
        "total_secrets": len(github_data),
        "verified":      verified,
        "unverified":    unverified,
    }

    preview: list[str] = []
    for f in github_data:
        v_flag = "[VERIFIED]" if f.get("verified") else ""
        repo   = f.get("repository", "").replace("https://github.com/", "")
        preview.append(
            f"  {v_flag} [{f.get('detector', '?')}]  {repo}"
            f"  {f.get('file', '')}:{f.get('line', '')}  raw={str(f.get('raw', ''))[:60]}"
        )
    result.findings_preview = preview
    return result


def run_tool11(domain: str, run_dir: Path, threads: int,
               log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=11, name="takeover_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 11] Skipped.")
        return result

    # Use all_subdomains.txt from Tool 1 — takeover checks need the full subdomain list
    subdomains_file = TOOL1_FIXED_ROOT / domain / "all_subdomains.txt"
    if not subdomains_file.exists() or subdomains_file.stat().st_size == 0:
        log.warning("[Tool 11] No all_subdomains.txt found — skipping takeover scan.")
        result.skipped = True
        return result

    findings_path = run_dir / "11_takeover_findings.json"
    cmd = [
        "python3", str(TOOL11_SCRIPT), str(subdomains_file),
        "-t", str(min(threads, 40)),
        "-o", str(findings_path),
    ]
    if timeout:
        cmd += ["--timeout", str(timeout)]

    log.info("[Tool 11] Running takeover_fang (nuclei + subjack subdomain takeover scan)...")
    rc, elapsed = run_tool(cmd, "Tool11", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    takeover_data: list[dict] = []
    if findings_path.exists():
        try:
            takeover_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    high   = sum(1 for f in takeover_data if f.get("severity") in ("critical", "high"))
    medium = sum(1 for f in takeover_data if f.get("severity") == "medium")
    result.counts = {
        "total_vulnerable": len(takeover_data),
        "high_critical":    high,
        "medium":           medium,
    }

    preview: list[str] = []
    for f in takeover_data:
        sev  = f.get("severity", "?")
        tool = f.get("tool", "?")
        sub  = f.get("subdomain", "")
        svc  = f.get("service", "")
        cname = f.get("cname", "")
        preview.append(f"  [{sev.upper()}] [{tool}] {sub}  service={svc}  cname={cname}")
    result.findings_preview = preview
    return result


def run_tool13(domain: str, run_dir: Path, threads: int,
               log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=13, name="kiterunner_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 13] Skipped.")
        return result

    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 13] No live_hosts.txt found — skipping kiterunner.")
        result.skipped = True
        return result

    findings_path = run_dir / "13_kiterunner_findings.json"
    cmd = [
        "python3", str(TOOL13_SCRIPT), str(live_hosts),
        "-t", str(min(threads, 10)),   # cap parallel hosts — kiterunner is network-heavy
        "-o", str(findings_path),
    ] + _session_cli_args()
    if timeout:
        cmd += ["--timeout", str(timeout)]

    log.info("[Tool 13] Running kiterunner_fang (API route discovery)...")
    rc, elapsed = run_tool(cmd, "Tool13", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    kr_data: list[dict] = []
    if findings_path.exists():
        try:
            kr_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    high_value = sum(1 for f in kr_data if f.get("high_value"))
    result.counts = {
        "total_routes":    len(kr_data),
        "high_value":      high_value,
    }

    preview: list[str] = []
    for f in kr_data:
        hv = " [HIGH]" if f.get("high_value") else ""
        preview.append(
            f"  [{f.get('status', '?')}] [{f.get('method', '?')}] "
            f"{f.get('url', '')}  len={f.get('content_length', 0)}{hv}"
        )
    result.findings_preview = preview
    return result


def run_tool14(domain: str, run_dir: Path, threads: int,
               log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=14, name="graphql_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 14] Skipped.")
        return result

    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 14] No live_hosts.txt found — skipping GraphQL scan.")
        result.skipped = True
        return result

    findings_path = run_dir / "14_graphql_findings.json"
    cmd = [
        "python3", str(TOOL14_SCRIPT), str(live_hosts),
        "-t", str(min(threads, 20)),
        "-o", str(findings_path),
    ] + _session_cli_args()
    if timeout:
        cmd += ["--timeout", str(timeout)]

    log.info("[Tool 14] Running graphql_fang (GraphQL endpoint discovery & security scan)...")
    rc, elapsed = run_tool(cmd, "Tool14", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    gql_data: list[dict] = []
    if findings_path.exists():
        try:
            gql_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    high   = sum(1 for f in gql_data if f.get("severity") == "high")
    medium = sum(1 for f in gql_data if f.get("severity") == "medium")
    low_info = sum(1 for f in gql_data if f.get("severity") not in ("high", "medium"))
    result.counts = {
        "total_endpoints": len(gql_data),
        "high":            high,
        "medium":          medium,
        "low_info":        low_info,
    }

    preview: list[str] = []
    for f in gql_data:
        sev = f.get("severity", "info").upper()
        flags = ", ".join(f.get("findings", [])) or "found"
        preview.append(f"  [{sev}] {f.get('endpoint', '')}  {flags}")
    result.findings_preview = preview
    return result


def run_tool12(domain: str, redirect_url: Optional[str], run_dir: Path, threads: int,
               log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=12, name="hostheader_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 12] Skipped.")
        return result

    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 12] No live_hosts.txt found — skipping host header scan.")
        result.skipped = True
        return result

    findings_path = run_dir / "12_hostheader_findings.json"
    cmd = [
        "python3", str(TOOL12_SCRIPT), str(live_hosts),
        "-t", str(min(threads, 20)),
        "-o", str(findings_path),
    ] + _session_cli_args()
    if redirect_url:
        cmd += ["--oob", redirect_url]
    if timeout:
        cmd += ["--timeout", str(min(timeout, 15))]

    log.info("[Tool 12] Running hostheader_fang (Host header injection scan)...")
    rc, elapsed = run_tool(cmd, "Tool12", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    hh_data: list[dict] = []
    if findings_path.exists():
        try:
            hh_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    reflected = sum(1 for f in hh_data if f.get("reflected"))
    redirect  = sum(1 for f in hh_data if f.get("redirect"))
    result.counts = {
        "total_findings": len(hh_data),
        "reflected":      reflected,
        "redirect":       redirect,
    }

    preview: list[str] = []
    for f in hh_data:
        flags = []
        if f.get("reflected"):
            flags.append("REFLECTED")
        if f.get("redirect"):
            flags.append("REDIRECT")
        preview.append(
            f"  [{f.get('injection_type', '?')}] {f.get('url', '')}  "
            f"{'|'.join(flags)}  evidence={f.get('evidence', '')[:80]}"
        )
    result.findings_preview = preview
    return result


def run_tool9(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=9, name="screenshot_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 9] Skipped.")
        return result

    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 9] No live_hosts.txt found — skipping screenshots.")
        result.skipped = True
        return result

    manifest_path   = run_dir / "09_screenshot_manifest.json"
    screenshots_dir = run_dir / "09_screenshots"
    cmd = [
        "python3", str(TOOL9_SCRIPT), str(live_hosts),
        "-o", str(manifest_path),
        "-d", str(screenshots_dir),
        "-t", str(min(threads, 6)),  # cap — headless Chrome is resource-heavy
    ]
    log.info("[Tool 9] Running screenshot_fang (gowitness visual recon)...")
    rc, elapsed = run_tool(cmd, "Tool9", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    manifest = []
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    total_hosts = count_lines(live_hosts)
    taken       = sum(1 for e in manifest if e.get("screenshot"))
    failed      = total_hosts - taken
    result.counts = {
        "total_hosts":       total_hosts,
        "screenshots_taken": taken,
        "failed":            failed,
    }
    result.output_dir = screenshots_dir

    preview = []
    for e in manifest:
        if e.get("screenshot"):
            status = e.get("status_code", "")
            title  = e.get("title", "") or ""
            preview.append(
                f"  [{status}] {e.get('url', '')}  title=\"{title[:50]}\""
                f"  file={e.get('filename', '')}"
            )
    result.findings_preview = preview
    return result


def run_tool8(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=8, name="feroxbuster_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 8] Skipped.")
        return result

    # Use live_hosts.txt from Tool 1 — feroxbuster is a host-level scan
    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 8] No live_hosts.txt found — skipping feroxbuster.")
        result.skipped = True
        return result

    findings_path = run_dir / "08_feroxbuster_findings.json"
    cmd = [
        "python3", str(TOOL8_SCRIPT), str(live_hosts),
        "--workers", str(min(threads, 5)),  # cap workers — feroxbuster is connection-heavy
        "-t", str(min(threads, 50)),
        "-o", str(findings_path),
    ] + _session_cli_args()
    log.info("[Tool 8] Running feroxbuster_fang (directory & endpoint bruteforcing)...")
    rc, elapsed = run_tool(cmd, "Tool8", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    ferox_data = []
    if findings_path.exists():
        try:
            ferox_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    total_paths = sum(len(h.get("findings", [])) for h in ferox_data)
    high_value  = sum(
        sum(1 for f in h.get("findings", []) if f.get("high_value"))
        for h in ferox_data
    )
    result.counts = {
        "hosts_with_findings": len(ferox_data),
        "total_paths_found":   total_paths,
        "high_value_paths":    high_value,
    }
    preview = []
    for h in ferox_data:
        for f in h.get("findings", []):
            flag = " [HIGH]" if f.get("high_value") else ""
            preview.append(
                f"  [{f['status']}] {f['url']}  len={f['content_length']}{flag}"
            )
    result.findings_preview = preview
    return result


def run_tool7(domain: str, run_dir: Path, threads: int,
              log: logging.Logger, skip: bool, timeout: Optional[int]) -> ToolResult:
    result = ToolResult(tool_num=7, name="arjun_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 7] Skipped.")
        return result

    # Use live_hosts.txt from Tool 1 — scan base endpoints for hidden params
    live_hosts = TOOL1_FIXED_ROOT / domain / "live_hosts.txt"
    if not live_hosts.exists() or live_hosts.stat().st_size == 0:
        log.warning("[Tool 7] No live_hosts.txt found — skipping arjun.")
        result.skipped = True
        return result

    findings_path = run_dir / "07_arjun_findings.json"
    cmd = [
        "python3", str(TOOL7_SCRIPT), str(live_hosts),
        "-t", str(threads),
        "-o", str(findings_path),
    ] + _session_cli_args()
    log.info("[Tool 7] Running arjun_fang (hidden parameter discovery — GET + POST)...")
    rc, elapsed = run_tool(cmd, "Tool7", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    arjun_data = []
    if findings_path.exists():
        try:
            arjun_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    total_params = sum(len(e.get("params", [])) for e in arjun_data)
    result.counts = {
        "hosts_with_params": len(arjun_data),
        "total_params_found": total_params,
    }
    result.findings_preview = [
        f"  [{e['method']}] {e['url']}  →  {', '.join(e.get('params', []))}"
        for e in arjun_data
    ]
    return result


def run_tool17(domain: str, redirect_url: Optional[str], run_dir: Path,
               threads: int, log: logging.Logger, skip: bool,
               timeout: Optional[int]) -> ToolResult:
    """Tool 17: SSRF OOB fuzzer. Consumes Tool 7 arjun JSON +
    Tool 1 live_parameterized_urls.txt; injects the collaborator URL into
    every discovered (url, param) pair with per-attempt correlation IDs.
    Skipped if no collaborator URL is configured or if both inputs are
    empty."""
    result = ToolResult(tool_num=17, name="ssrf_oob_fang.py")
    if skip:
        result.skipped = True
        log.info("[Tool 17] Skipped.")
        return result
    if not redirect_url:
        log.warning("[Tool 17] No collaborator URL (-r) supplied — skipping SSRF fuzzer.")
        result.skipped = True
        return result

    arjun_path = run_dir / "07_arjun_findings.json"
    param_urls = TOOL1_FIXED_ROOT / domain / "live_parameterized_urls.txt"

    have_arjun = arjun_path.exists() and arjun_path.stat().st_size > 0
    have_urls  = param_urls.exists() and param_urls.stat().st_size > 0
    if not have_arjun and not have_urls:
        log.warning("[Tool 17] No arjun findings and no live_parameterized_urls.txt — "
                    "nothing to fuzz, skipping.")
        result.skipped = True
        return result

    findings_path = run_dir / "17_ssrf_oob_findings.json"
    cmd = [
        "python3", str(TOOL17_SCRIPT),
        "-r", redirect_url,
        "-o", str(findings_path),
        "-t", str(min(threads, 20)),
    ] + _session_cli_args()
    if have_arjun:
        cmd += ["--from-arjun", str(arjun_path)]
    if have_urls:
        cmd += ["--from-urls", str(param_urls)]

    log.info("[Tool 17] Running ssrf_oob_fang (SSRF OOB fuzzer)...")
    rc, elapsed = run_tool(cmd, "Tool17", log, timeout=timeout)
    result.returncode = rc
    result.duration_s = elapsed

    ssrf_data: list[dict] = []
    if findings_path.exists():
        try:
            ssrf_data = json.loads(findings_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    responses = sum(1 for r in ssrf_data
                    if isinstance(r.get("http_status"), int) and r["http_status"] < 500)
    confirmed = sum(1 for r in ssrf_data if r.get("oob_confirmed"))
    result.counts = {
        "attempts":           len(ssrf_data),
        "responses_received": responses,
        "oob_confirmed":      confirmed,
    }
    # Preview: just confirmed hits if any, else a sample of attempts.
    preview: list[str] = []
    confirmed_recs = [r for r in ssrf_data if r.get("oob_confirmed")]
    sample = confirmed_recs or ssrf_data[:5]
    for r in sample:
        tag = "[CONFIRMED]" if r.get("oob_confirmed") else "[sent]"
        preview.append(
            f"  {tag} cid={r.get('correlation_id', '?')}  "
            f"{r.get('variant', '?'):9s}  "
            f"{r.get('original_url', '')}  param={r.get('param', '')}"
        )
    if not confirmed_recs and ssrf_data:
        map_path = findings_path.with_suffix(findings_path.suffix + ".map.json")
        preview.append(f"  (manual confirmation — check collab for hits on *.{redirect_url.split('//')[-1].split('/')[0]} ; map={map_path})")
    result.findings_preview = preview
    return result

# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------
def _fmt_duration(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def _section(lines: list[str], result: ToolResult) -> None:
    lines.append("")
    lines.append("=" * 72)
    lines.append(f"TOOL {result.tool_num}: {result.name}  [{result.status}]  [{_fmt_duration(result.duration_s)}]")
    lines.append("=" * 72)


def generate_summary(
    domain: str,
    run_dir: Path,
    results: list[ToolResult],
    total_duration_s: float,
    url_file_source: str,
) -> Path:
    lines: list[str] = []
    # main() always appends exactly 15 results; ValueError here means a bug above
    r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r17 = results

    # Header
    lines += [
        "=" * 72,
        "BUG BOUNTY RECON SUMMARY",
        "=" * 72,
        f"Target        : {domain}",
        f"Date          : {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"Total runtime : {_fmt_duration(total_duration_s)}",
        f"Run directory : {run_dir}",
        f"Tool 1 output : {TOOL1_FIXED_ROOT / domain}",
        f"URL source    : {url_file_source}",
    ]

    # Tool 1
    _section(lines, r1)
    if r1.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r1.counts
        lines += [
            f"  Subdomains discovered      : {c.get('subdomains', 0)}",
            f"  Live hosts                 : {c.get('live_hosts', 0)}",
            f"  Passive URLs               : {c.get('passive_urls', 0)}",
            f"  Parameterized URLs         : {c.get('param_urls', 0)}",
            f"  Live parameterized URLs    : {c.get('live_param_urls', 0)}",
            f"  Nuclei findings (hosts)    : {c.get('nuclei_findings', 0)}",
            f"  Nuclei findings (params)   : {c.get('nuclei_params_findings', 0)}",
        ]
        if r1.findings_preview:
            lines += ["", "  --- Nuclei Findings ---"] + [f"  {ln}" for ln in r1.findings_preview]

    # Tool 2
    _section(lines, r2)
    if r2.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r2.counts
        lines += [
            f"  Subdomains                 : {c.get('subdomains', 0)}",
            f"  All JS URLs discovered     : {c.get('all_js_urls', 0)}",
            f"  Live JS URLs               : {c.get('live_js_urls', 0)}",
            f"  Confirmed .js files        : {c.get('js_only_urls', 0)}",
            f"  JSLeaks findings           : {c.get('jsleaks_findings', 0)}",
            f"  Nuclei JS findings         : {c.get('nuclei_findings', 0)}",
        ]
        if r2.findings_preview:
            lines += ["", "  --- Findings ---"] + [f"  {ln}" for ln in r2.findings_preview]

    # Tool 3
    _section(lines, r3)
    if r3.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r3.counts
        lines += [
            f"  Buckets found              : {c.get('buckets_found', 0)}",
            f"    Listable                 : {c.get('listable', 0)}",
            f"    Writable                 : {c.get('writable', 0)}",
            f"    Takeover candidates      : {c.get('takeover', 0)}",
            f"    Public objects exposed   : {c.get('object_public', 0)}",
        ]
        if r3.findings_preview:
            lines += ["", "  --- S3 Findings ---"] + r3.findings_preview

    # Tool 4
    _section(lines, r4)
    if r4.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r4.counts
        lines += [
            f"  Vulnerable URLs found      : {c.get('vulnerable_urls', 0)}",
            f"    Reflected + Credentials  : {c.get('Reflected Origin with Credentials', 0)}",
            f"    Wildcard + Credentials   : {c.get('Wildcard Origin with Credentials', 0)}",
            f"    Null Origin              : {c.get('Null Origin Reflection', 0)}",
            f"    Reflected (no creds)     : {c.get('Reflected Origin (No Credentials)', 0)}",
        ]
        if r4.findings_preview:
            lines += ["", "  --- CORS Findings ---"] + r4.findings_preview

    # Tool 5
    _section(lines, r5)
    if r5.skipped:
        lines.append("  Skipped by user.")
    else:
        lines.append(f"  Open redirects found       : {r5.counts.get('open_redirects', 0)}")
        if r5.findings_preview:
            lines += ["", "  --- Open Redirect Findings ---"] + r5.findings_preview

    # Tool 6
    _section(lines, r6)
    if r6.skipped:
        lines.append("  Skipped by user.")
    else:
        lines.append(f"  Vulnerable hosts found     : {r6.counts.get('vulnerable_hosts', 0)}")
        if r6.findings_preview:
            lines += ["", "  --- HTTP Request Smuggling Findings ---"] + r6.findings_preview

    # Tool 7
    _section(lines, r7)
    if r7.skipped:
        lines.append("  Skipped by user.")
    else:
        lines += [
            f"  Hosts with hidden params   : {r7.counts.get('hosts_with_params', 0)}",
            f"  Total hidden params found  : {r7.counts.get('total_params_found', 0)}",
        ]
        if r7.findings_preview:
            lines += ["", "  --- Hidden Parameter Findings ---"] + r7.findings_preview

    # Tool 8
    _section(lines, r8)
    if r8.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r8.counts
        lines += [
            f"  Hosts with findings        : {c.get('hosts_with_findings', 0)}",
            f"  Total paths found          : {c.get('total_paths_found', 0)}",
            f"    High-value (200/204/401/405) : {c.get('high_value_paths', 0)}",
        ]
        if r8.findings_preview:
            lines += ["", "  --- Directory Bruteforce Findings ---"] + r8.findings_preview

    # Tool 9
    _section(lines, r9)
    if r9.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r9.counts
        lines += [
            f"  Hosts scanned              : {c.get('total_hosts', 0)}",
            f"  Screenshots taken          : {c.get('screenshots_taken', 0)}",
            f"  Failed / no response       : {c.get('failed', 0)}",
        ]
        if r9.output_dir:
            lines.append(f"  Screenshot directory       : {r9.output_dir}")
        if r9.findings_preview:
            lines += ["", "  --- Screenshots (feed to AI for visual analysis) ---"] + r9.findings_preview

    # Tool 10
    _section(lines, r10)
    if r10.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r10.counts
        lines += [
            f"  Total secrets found        : {c.get('total_secrets', 0)}",
            f"    Verified (live creds)    : {c.get('verified', 0)}",
            f"    Unverified               : {c.get('unverified', 0)}",
        ]
        if r10.findings_preview:
            lines += ["", "  --- GitHub Secret Findings ---"] + r10.findings_preview

    # Tool 11
    _section(lines, r11)
    if r11.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r11.counts
        lines += [
            f"  Vulnerable subdomains      : {c.get('total_vulnerable', 0)}",
            f"    High / Critical          : {c.get('high_critical', 0)}",
            f"    Medium                   : {c.get('medium', 0)}",
        ]
        if r11.findings_preview:
            lines += ["", "  --- Subdomain Takeover Findings ---"] + r11.findings_preview

    # Tool 12
    _section(lines, r12)
    if r12.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r12.counts
        lines += [
            f"  Total findings             : {c.get('total_findings', 0)}",
            f"    Reflected in body        : {c.get('reflected', 0)}",
            f"    Redirect via Host        : {c.get('redirect', 0)}",
        ]
        if r12.findings_preview:
            lines += ["", "  --- Host Header Injection Findings ---"] + r12.findings_preview

    # Tool 13
    _section(lines, r13)
    if r13.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r13.counts
        lines += [
            f"  API routes discovered      : {c.get('total_routes', 0)}",
            f"    High-value (200/401/405)  : {c.get('high_value', 0)}",
        ]
        if r13.findings_preview:
            lines += ["", "  --- API Route Findings ---"] + r13.findings_preview

    # Tool 14
    _section(lines, r14)
    if r14.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r14.counts
        lines += [
            f"  GraphQL endpoints found    : {c.get('total_endpoints', 0)}",
            f"    High severity             : {c.get('high', 0)}",
            f"    Medium severity           : {c.get('medium', 0)}",
            f"    Low/info                  : {c.get('low_info', 0)}",
        ]
        if r14.findings_preview:
            lines += ["", "  --- GraphQL Findings ---"] + r14.findings_preview

    # Tool 17
    _section(lines, r17)
    if r17.skipped:
        lines.append("  Skipped by user.")
    else:
        c = r17.counts
        lines += [
            f"  SSRF fuzz attempts fired   : {c.get('attempts', 0)}",
            f"    Responses received        : {c.get('responses_received', 0)}",
            f"    OOB-confirmed hits        : {c.get('oob_confirmed', 0)}",
        ]
        if r17.findings_preview:
            lines += ["", "  --- SSRF OOB Attempts ---"] + r17.findings_preview

    # Footer
    lines += [
        "",
        "=" * 72,
        "END OF SUMMARY",
        "-" * 72,
        "Paste this entire file into Claude and ask:",
        f'  "Based on these recon findings for {domain}, what are the top 10',
        '   attack surfaces I should manually investigate, ranked by severity?',
        '   For each, suggest specific verification steps."',
        "=" * 72,
    ]

    summary_path = run_dir / "SUMMARY.txt"
    summary_path.write_text("\n".join(lines), encoding="utf-8")
    return summary_path

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="orchestrate.py",
        description="Bug Bounty Orchestrator — runs all 15 framework tools and generates SUMMARY.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 orchestrate.py example.com -r https://your-domain.com\n"
            "  python3 orchestrate.py example.com -r https://your-domain.com --skip 1 3\n"
        ),
    )
    p.add_argument("domain", help="Target root domain (e.g. example.com)")
    p.add_argument(
        "-r", "--redirect-url",
        default=None, metavar="URL",
        help="Attacker-controlled / collaborator URL used by Tools 5 (open redirect), "
             "12 (Host header OOB) and 17 (SSRF OOB). Required unless every tool that "
             "uses it is skipped (e.g. --skip 5 17).",
    )
    p.add_argument(
        "--base-output",
        default=str(DEFAULT_BASE_OUTPUT), metavar="DIR",
        help=f"Base directory for run output (default: {DEFAULT_BASE_OUTPUT})",
    )
    p.add_argument(
        "-t", "--threads",
        type=int, default=20,
        help="Thread count passed to tools 2/3/4/5/8/9 (default: 20; tool 10 manages its own concurrency)",
    )
    p.add_argument(
        "--skip",
        type=int, nargs="+",
        choices=[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17],
        default=[],
        metavar="N",
        help="Skip tool(s) by number. E.g. --skip 1 3",
    )
    p.add_argument(
        "--timeout",
        type=int, default=None, metavar="SECONDS",
        help="Per-tool wall-clock timeout in seconds (default: none)",
    )
    p.add_argument(
        "--analyze",
        action="store_true", default=False,
        help="Run AnalyzeFang after recon completes (requires ANTHROPIC_API_KEY env var)",
    )
    p.add_argument(
        "--act",
        action="store_true", default=False,
        help="Run ActFang after AnalyzeFang (implies --analyze; requires ANTHROPIC_API_KEY)",
    )
    p.add_argument(
        "--model",
        default="claude-opus-4-6",
        metavar="MODEL",
        help="Claude model for --analyze / --act (default: claude-opus-4-6)",
    )
    p.add_argument(
        "--session",
        default=None, metavar="PATH",
        help="Path to session.json for authenticated scanning (see auth_setup.py).",
    )
    p.add_argument(
        "--auth",
        action="store_true", default=False,
        help="Run auth_setup.py interactively before the scan starts and use the "
             "resulting session for every --session-aware tool.",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    # Validate redirect_url is provided unless every tool that needs it is skipped.
    _skipped = set(args.skip or [])
    _needs_collab = {5, 17} - _skipped
    if _needs_collab and not args.redirect_url:
        sys.exit(
            "Error: -r/--redirect-url is required when "
            f"Tool(s) {sorted(_needs_collab)} are not skipped.\n"
            "Provide a domain you control, e.g.: -r https://your-collaborator-domain.com\n"
            "Or skip those tools entirely (e.g. --skip 5 17)."
        )

    setup_environment()
    run_dir = build_run_dir(Path(args.base_output), args.domain)
    log = setup_logging(run_dir)

    # Authenticated scanning setup (optional). Must happen before any tool
    # runs so the session path is known. If --auth is passed without
    # --session, run auth_setup.py interactively and write to run_dir.
    global _SESSION_PATH
    if args.auth and not args.session:
        dest = run_dir / "session.json"
        print(f"\n  Launching interactive auth setup → {dest}")
        rc = subprocess.call(["python3", str(AUTH_SETUP), "-o", str(dest)])
        if rc != 0 or not dest.exists():
            sys.exit("Auth setup did not produce a session file — aborting.")
        args.session = str(dest)

    global _SESSION
    if args.session:
        try:
            sys.path.insert(0, str(FRAMEWORK_ROOT))
            from session import load_session, canary_check
            sess = load_session(args.session)
            _SESSION_PATH = args.session
            _SESSION = sess
            log.info(f"Session loaded: {sess.summary()}  [{args.session}]")
            print(f"\n  ✓ Authenticated scanning enabled: {sess.summary()}")
            ok, reason = canary_check(sess)
            if ok:
                log.info(f"Canary: {reason}")
                print(f"  ✓ Canary: {reason}")
            else:
                log.warning(f"Canary check failed: {reason}")
                print(f"  [!] Canary: {reason}")
                print(f"  [!] Session may be stale. Proceeding anyway — "
                      f"auth'd tool findings may be unreliable.")
        except Exception as e:
            log.error(f"Failed to load session {args.session}: {e}")
            sys.exit(f"Failed to load session from {args.session}: {e}")

    log.info(f"BugBounty Orchestrator started")
    log.info(f"Target      : {args.domain}")
    log.info(f"Run dir     : {run_dir}")
    log.info(f"Skipping    : {args.skip or 'none'}")
    log.info(f"Threads     : {args.threads}")
    log.info(f"Timeout     : {args.timeout or 'none'}")
    log.info(f"Auth        : {'yes (' + args.session + ')' if _SESSION_PATH else 'no'}")

    wall_start = time.monotonic()
    results: list[ToolResult] = []

    print(f"\n{'='*60}")
    print(f"  BugBounty Orchestrator — Target: {args.domain}")
    print(f"  Output: {run_dir}")
    print(f"{'='*60}\n")

    # Tool 1
    print(f"[1/15] Initial Wide Recon (ai_bb.sh — subfinder + dnsx)...")
    r1 = run_tool1(args.domain, log, skip=(1 in args.skip), timeout=args.timeout, run_dir=run_dir)
    results.append(r1)
    if not r1.skipped:
        c = r1.counts
        print(f"      → subdomains={c.get('subdomains',0)}  live={c.get('live_hosts',0)}  "
              f"param_urls={c.get('live_param_urls',0)}  nuclei={c.get('nuclei_findings',0)}")

    # Resolve URL input file for tools 4 & 5
    url_file, url_source = resolve_url_file(args.domain, run_dir)
    log.info(f"URL file for Tools 4&5: {url_file}  [{url_source}]")

    # Tool 2
    print(f"\n[2/15] JS Recon (js-ReconFang)...")
    r2 = run_tool2(args.domain, run_dir, args.threads, log, skip=(2 in args.skip), timeout=args.timeout)
    results.append(r2)
    if not r2.skipped:
        c = r2.counts
        print(f"      → js_urls={c.get('all_js_urls',0)}  live_js={c.get('live_js_urls',0)}  "
              f"secrets={c.get('jsleaks_findings',0)}  nuclei={c.get('nuclei_findings',0)}")

    # Tool 3
    print(f"\n[3/15] S3 Recon (s3-reconFang)...")
    r3 = run_tool3(args.domain, run_dir, args.threads, log, skip=(3 in args.skip), timeout=args.timeout)
    results.append(r3)
    if not r3.skipped:
        c = r3.counts
        print(f"      → buckets={c.get('buckets_found',0)}  listable={c.get('listable',0)}  "
              f"writable={c.get('writable',0)}  takeover={c.get('takeover',0)}")

    # Tool 4
    print(f"\n[4/15] CORS Scan (corsFang)...")
    r4 = run_tool4(url_file, args.domain, run_dir, args.threads, log, skip=(4 in args.skip), timeout=args.timeout)
    results.append(r4)
    if not r4.skipped:
        print(f"      → vulnerable_urls={r4.counts.get('vulnerable_urls', 0)}")

    # Tool 5
    print(f"\n[5/15] Open Redirect Scan (redirect_fang)...")
    r5 = run_tool5(url_file, args.redirect_url or "", run_dir, args.threads, log, skip=(5 in args.skip), timeout=args.timeout)
    results.append(r5)
    if not r5.skipped:
        print(f"      → open_redirects={r5.counts.get('open_redirects', 0)}")

    # Tool 6
    print(f"\n[6/15] HTTP Request Smuggling (smuggler_fang)...")
    r6 = run_tool6(args.domain, run_dir, args.threads, log, skip=(6 in args.skip), timeout=args.timeout)
    results.append(r6)
    if not r6.skipped:
        print(f"      → vulnerable_hosts={r6.counts.get('vulnerable_hosts', 0)}")

    # Tool 7
    print(f"\n[7/15] Hidden Parameter Discovery (arjun_fang)...")
    r7 = run_tool7(args.domain, run_dir, args.threads, log, skip=(7 in args.skip), timeout=args.timeout)
    results.append(r7)
    if not r7.skipped:
        print(f"      → hosts_with_params={r7.counts.get('hosts_with_params', 0)}  "
              f"total_params={r7.counts.get('total_params_found', 0)}")

    # Tool 8
    print(f"\n[8/15] Directory & Endpoint Bruteforcing (feroxbuster_fang)...")
    r8 = run_tool8(args.domain, run_dir, args.threads, log, skip=(8 in args.skip), timeout=args.timeout)
    results.append(r8)
    if not r8.skipped:
        print(f"      → hosts_with_findings={r8.counts.get('hosts_with_findings', 0)}  "
              f"total_paths={r8.counts.get('total_paths_found', 0)}  "
              f"high_value={r8.counts.get('high_value_paths', 0)}")

    # Tool 9
    print(f"\n[9/15] Visual Recon / Screenshots (screenshot_fang)...")
    r9 = run_tool9(args.domain, run_dir, args.threads, log, skip=(9 in args.skip), timeout=args.timeout)
    results.append(r9)
    if not r9.skipped:
        print(f"      → screenshots_taken={r9.counts.get('screenshots_taken', 0)}  "
              f"failed={r9.counts.get('failed', 0)}")

    # Tool 10
    print(f"\n[10/15] GitHub Secret Exposure (github_fang)...")
    r10 = run_tool10(args.domain, run_dir, log, skip=(10 in args.skip), timeout=args.timeout)
    results.append(r10)
    if not r10.skipped:
        print(f"      → secrets={r10.counts.get('total_secrets', 0)}  "
              f"verified={r10.counts.get('verified', 0)}")

    # Tool 11
    print(f"\n[11/15] Subdomain Takeover Scan (takeover_fang)...")
    r11 = run_tool11(args.domain, run_dir, args.threads, log, skip=(11 in args.skip), timeout=args.timeout)
    results.append(r11)
    if not r11.skipped:
        print(f"      → vulnerable={r11.counts.get('total_vulnerable', 0)}  "
              f"high/critical={r11.counts.get('high_critical', 0)}")

    # Tool 12
    print(f"\n[12/15] Host Header Injection Scan (hostheader_fang)...")
    r12 = run_tool12(args.domain, args.redirect_url, run_dir, args.threads, log, skip=(12 in args.skip), timeout=args.timeout)
    results.append(r12)
    if not r12.skipped:
        print(f"      → findings={r12.counts.get('total_findings', 0)}  "
              f"reflected={r12.counts.get('reflected', 0)}  "
              f"redirect={r12.counts.get('redirect', 0)}")

    # Tool 13
    print(f"\n[13/15] API Route Discovery (kiterunner_fang)...")
    r13 = run_tool13(args.domain, run_dir, args.threads, log, skip=(13 in args.skip), timeout=args.timeout)
    results.append(r13)
    if not r13.skipped:
        print(f"      → routes={r13.counts.get('total_routes', 0)}  "
              f"high_value={r13.counts.get('high_value', 0)}")

    # Tool 14
    print(f"\n[14/15] GraphQL Endpoint Discovery & Security Scan (graphql_fang)...")
    r14 = run_tool14(args.domain, run_dir, args.threads, log, skip=(14 in args.skip), timeout=args.timeout)
    results.append(r14)
    if not r14.skipped:
        print(f"      → endpoints={r14.counts.get('total_endpoints', 0)}  "
              f"high={r14.counts.get('high', 0)}  "
              f"medium={r14.counts.get('medium', 0)}")

    # Tool 17 — SSRF OOB fuzzer (runs after arjun so its output is available)
    print(f"\n[15/15] SSRF OOB Fuzzer (ssrf_oob_fang)...")
    r17 = run_tool17(args.domain, args.redirect_url, run_dir, args.threads,
                     log, skip=(17 in args.skip), timeout=args.timeout)
    results.append(r17)
    if not r17.skipped:
        print(f"      → attempts={r17.counts.get('attempts', 0)}  "
              f"responses={r17.counts.get('responses_received', 0)}  "
              f"confirmed={r17.counts.get('oob_confirmed', 0)}")

    # Generate summary
    print(f"\n{'='*60}")
    print("  Generating SUMMARY.txt...")
    total_duration = time.monotonic() - wall_start
    summary_path = generate_summary(
        domain=args.domain,
        run_dir=run_dir,
        results=results,
        total_duration_s=total_duration,
        url_file_source=url_source,
    )

    print(f"\n  ✓ Done in {_fmt_duration(total_duration)}")
    print(f"  ✓ Summary  : {summary_path}")
    print(f"  ✓ Full log : {run_dir / 'orchestrator.log'}")
    print(f"  ✓ All output: {run_dir}")

    # Unified findings DB — additive; failure must not break the pipeline.
    try:
        from findings_db import build_findings_db
        db_path = build_findings_db(
            run_dir=run_dir,
            domain=args.domain,
            tool1_dir=TOOL1_FIXED_ROOT / args.domain,
        )
        if db_path and db_path.exists():
            try:
                db_stats = json.loads(db_path.read_text()).get("stats", {})
                sev = db_stats.get("by_severity", {}) or {}
                sev_line = "  ".join(f"{k}={v}" for k, v in sev.items()) or "none"
                print(f"  ✓ Findings DB: {db_path}  (total={db_stats.get('total', 0)}  {sev_line})")
            except (json.JSONDecodeError, OSError):
                print(f"  ✓ Findings DB: {db_path}")
    except Exception as e:
        log.warning(f"findings_db build failed (non-fatal): {e}")

    # --act implies --analyze
    run_analyze = args.analyze or args.act
    run_act     = args.act

    # Optional AI analysis
    analysis_path = run_dir / "ANALYSIS.md"
    if run_analyze:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            print("\n  [!] --analyze/--act requested but ANTHROPIC_API_KEY is not set — skipping.")
            run_act = False
        else:
            print(f"\n  Running AnalyzeFang ({args.model})...")
            analysis_cmd = [
                "python3", str(ANALYZE_SCRIPT),
                str(summary_path),
                "--model", args.model,
            ]
            rc, elapsed = run_tool(analysis_cmd, "Analyze", log, timeout=None)
            if rc == 0:
                print(f"  ✓ Analysis : {analysis_path}  [{_fmt_duration(elapsed)}]")
            else:
                print(f"  [!] AnalyzeFang exited with code {rc}.")
                run_act = False
    else:
        print(f"\n  Tip: Re-run with --analyze to get AI-powered attack surface analysis.")
        print(f"       Or: python3 {ANALYZE_SCRIPT} {summary_path}")

    # Optional PoC + report generation
    if run_act:
        print(f"\n  Running ActFang ({args.model})...")
        act_cmd = [
            "python3", str(ACT_SCRIPT),
            str(analysis_path),
            "--model", args.model,
        ]
        rc, elapsed = run_tool(act_cmd, "Act", log, timeout=None)
        if rc == 0:
            print(f"  ✓ Actions      : {run_dir / 'ACTIONS.md'}  [{_fmt_duration(elapsed)}]")
            print(f"  ✓ Report draft : {run_dir / 'REPORT_DRAFT.md'}")
        else:
            print(f"  [!] ActFang exited with code {rc}.")
    elif args.act and not os.environ.get("ANTHROPIC_API_KEY"):
        pass  # already printed the key-missing warning above
    elif not args.act:
        print(f"  Tip: Add --act to also generate PoC commands and a report draft.")
        print(f"       Or: python3 {ACT_SCRIPT} {run_dir}")

    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
