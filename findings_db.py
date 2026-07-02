#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
findings_db.py — Unified findings database builder.

Reads every per-tool JSON/text output from a run directory (and Tool 1's
fixed output directory), normalises records into a single schema, dedupes
across tools, and writes findings_db.json alongside SUMMARY.txt.

Purely additive — does not modify any tool or existing output. Safe to
invoke standalone:

    python3 findings_db.py <run_dir>
    python3 findings_db.py <run_dir> <domain>
    python3 findings_db.py <run_dir> <domain> --tool1-dir ~/bugbounty/output/<domain>

Unified record shape:
    {
        "id":         "<12-char sha1>",
        "host":       "sub.example.com",
        "url":        "https://sub.example.com/path",
        "vuln_class": "cors_reflected_creds",
        "title":      "short human label",
        "severity":   "critical|high|medium|low|info",
        "confidence": "confirmed|likely|possible",
        "tools":      ["Tool 4 - corsFang"],
        "evidence":   "...",
        "details":    { <raw fields from source tool> }
    }
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DEFAULT_TOOL1_ROOT = Path.home() / "bugbounty" / "output"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _fid(*parts: Any) -> str:
    h = hashlib.sha1("|".join(str(p) for p in parts).encode("utf-8", "replace"))
    return h.hexdigest()[:12]


def _host_of(url: str) -> str:
    if not url:
        return ""
    try:
        p = urlparse(url if "://" in url else f"https://{url}")
        return p.netloc or url
    except ValueError:
        return url


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(errors="replace"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return None


def _load_text_lines(path: Path) -> list[str]:
    try:
        return [ln.rstrip() for ln in path.read_text(errors="replace").splitlines() if ln.strip()]
    except (FileNotFoundError, OSError):
        return []


def _slug(s: str) -> str:
    s = (s or "").lower().strip()
    s = re.sub(r"[^a-z0-9]+", "_", s)
    return s.strip("_") or "unknown"


def _rec(
    host: str,
    url: str,
    vuln_class: str,
    title: str,
    severity: str,
    confidence: str,
    tool: str,
    evidence: str,
    details: dict,
    dedupe_key: tuple,
) -> dict:
    return {
        "id": _fid(*dedupe_key),
        "_dedupe_key": dedupe_key,   # stripped before writing
        "host": host,
        "url": url,
        "vuln_class": vuln_class,
        "title": title,
        "severity": severity if severity in SEVERITY_ORDER else "info",
        "confidence": confidence,
        "tools": [tool],
        "evidence": (evidence or "")[:500],
        "details": details,
    }

# ---------------------------------------------------------------------------
# Per-tool parsers — every parser is best-effort, never raises
# ---------------------------------------------------------------------------
# Nuclei default text format:
#   [template-id] [protocol] [severity] url [extractor]
# or older variants. Best-effort regex.
_NUCLEI_LINE = re.compile(
    r"^\[(?P<tpl>[^\]]+)\]\s+\[(?P<proto>[^\]]+)\]\s+\[(?P<sev>[^\]]+)\]\s+(?P<url>\S+)(?:\s+(?P<extra>.*))?$"
)


def parse_nuclei_text(path: Path, tool_label: str, vuln_class: str) -> list[dict]:
    out: list[dict] = []
    for line in _load_text_lines(path):
        m = _NUCLEI_LINE.match(line)
        if not m:
            continue
        tpl = m.group("tpl").strip()
        sev = m.group("sev").strip().lower()
        url = m.group("url").strip()
        extra = (m.group("extra") or "").strip()
        host = _host_of(url)
        out.append(_rec(
            host=host,
            url=url,
            vuln_class=vuln_class,
            title=f"nuclei:{tpl}",
            severity=sev,
            confidence="confirmed",
            tool=tool_label,
            evidence=line,
            details={"template": tpl, "extra": extra},
            dedupe_key=(host, vuln_class, tpl, url),
        ))
    return out


def parse_tool1(tool1_dir: Path) -> list[dict]:
    out: list[dict] = []
    out += parse_nuclei_text(tool1_dir / "nuclei_results.txt",
                             "Tool 1 - ai_bb.sh (hosts)", "nuclei_host")
    out += parse_nuclei_text(tool1_dir / "nuclei_params_results.txt",
                             "Tool 1 - ai_bb.sh (params)", "nuclei_param")
    return out


def parse_tool2(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    # js-ReconFang writes into 02_js_recon/<timestamp>/
    parent = run_dir / "02_js_recon"
    if not parent.is_dir():
        return out
    subs = [p for p in parent.iterdir() if p.is_dir()]
    if not subs:
        return out
    d = max(subs, key=lambda p: p.stat().st_mtime)

    for line in _load_text_lines(d / "03_jsleaks_findings.txt"):
        # jsleaks typical format: "URL : pattern_name : match"
        parts = [p.strip() for p in line.split(":", 2)]
        url = parts[0] if parts else ""
        pat = parts[1] if len(parts) > 1 else "secret"
        match = parts[2] if len(parts) > 2 else line
        host = _host_of(url)
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="js_secret",
            title=f"Secret pattern in JS: {pat}",
            severity="high",
            confidence="likely",
            tool="Tool 2 - jsleaks",
            evidence=match[:200],
            details={"pattern": pat, "raw_line": line},
            dedupe_key=("js_secret", url, pat, match[:80]),
        ))

    out += parse_nuclei_text(d / "04_nuclei_findings.txt",
                             "Tool 2 - js-recon (nuclei)", "nuclei_js")
    return out


def parse_tool3(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    parent = run_dir / "03_s3_recon"
    if not parent.is_dir():
        return out
    subs = [p for p in parent.iterdir() if p.is_dir()]
    if not subs:
        return out
    d = max(subs, key=lambda p: p.stat().st_mtime)
    data = _load_json(d / "findings.json") or []
    if not isinstance(data, list):
        return out

    for b in data:
        bucket = b.get("bucket", "")
        region = b.get("region", "?")
        flags: list[tuple[str, str, str]] = []   # (vuln_class, severity, title)
        if b.get("takeover"):
            flags.append(("s3_takeover", "critical", "S3 bucket takeover candidate"))
        if b.get("writable"):
            flags.append(("s3_writable", "critical", "S3 bucket writable unauthenticated"))
        if b.get("listable"):
            flags.append(("s3_listable", "high", "S3 bucket listable unauthenticated"))
        if b.get("object_public"):
            flags.append(("s3_public_object", "high", "S3 public object exposed"))
        if not flags:
            flags.append(("s3_exists", "info", "S3 bucket exists (no public misconfig)"))

        for vc, sev, title in flags:
            out.append(_rec(
                host=bucket,
                url=f"https://{bucket}.s3.amazonaws.com/",
                vuln_class=vc,
                title=title,
                severity=sev,
                confidence="confirmed",
                tool="Tool 3 - s3-reconFang",
                evidence=f"bucket={bucket} region={region}",
                details=b,
                dedupe_key=(vc, bucket),
            ))
    return out


_CORS_SEVERITY = {
    "Reflected Origin with Credentials":  "high",
    "Wildcard Origin with Credentials":   "high",
    "Null Origin Reflection":             "high",
    "Subdomain Confusion":                "medium",
    "Prefix/Suffix Match Bypass":         "medium",
    "Special Character Insertion":        "medium",
    "Reflected Origin (No Credentials)":  "low",
}


def parse_tool4(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "04_cors_findings.json") or []
    if not isinstance(data, list):
        return out
    for item in data:
        url = item.get("url", "")
        host = _host_of(url)
        for f in item.get("findings", []):
            vtype = f.get("vulnerability_type", "Unknown")
            sev = _CORS_SEVERITY.get(vtype, "medium")
            method = f.get("triggered_by_method", "?")
            origin = f.get("reflected_origin", "?")
            vc = f"cors_{_slug(vtype)}"
            out.append(_rec(
                host=host,
                url=url,
                vuln_class=vc,
                title=f"CORS: {vtype}",
                severity=sev,
                confidence="confirmed",
                tool="Tool 4 - corsFang",
                evidence=f"method={method} reflected_origin={origin}",
                details=f,
                dedupe_key=(vc, url),
            ))
    return out


def parse_tool5(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "05_redirect_findings.json") or []
    if not isinstance(data, list):
        return out
    for r in data:
        url = r.get("original_url", "")
        host = _host_of(url)
        param = r.get("parameter", "")
        payload = r.get("payload", "")
        confirmed_oob = bool(r.get("oob_confirmed") or r.get("confirmed"))
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="open_redirect",
            title=f"Open redirect via {param}",
            severity="medium",
            confidence="confirmed" if confirmed_oob else "likely",
            tool="Tool 5 - redirect_fang",
            evidence=f"param={param} payload={payload[:120]}",
            details=r,
            dedupe_key=("open_redirect", url, param),
        ))
    return out


def parse_tool6(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "06_smuggler_findings.json") or []
    if not isinstance(data, list):
        return out
    for s in data:
        url = s.get("url", "")
        host = _host_of(url)
        issues = s.get("issues", []) or []
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="http_smuggling",
            title="HTTP request smuggling (desync)",
            severity="high",
            confidence="likely",
            tool="Tool 6 - smuggler_fang",
            evidence="; ".join(issues)[:300],
            details=s,
            dedupe_key=("http_smuggling", host),
        ))
    return out


def parse_tool7(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "07_arjun_findings.json") or []
    if not isinstance(data, list):
        return out
    for e in data:
        url = e.get("url", "")
        host = _host_of(url)
        method = e.get("method", "?")
        params = e.get("params", []) or []
        if not params:
            continue
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="hidden_param",
            title=f"{len(params)} hidden {method} parameter(s) discovered",
            severity="info",
            confidence="likely",
            tool="Tool 7 - arjun_fang",
            evidence=f"method={method} params={', '.join(params)[:300]}",
            details=e,
            dedupe_key=("hidden_param", url, method),
        ))
    return out


def parse_tool17(run_dir: Path) -> list[dict]:
    """SSRF OOB fuzzer (Tool 17). Each input record is one (url, param, variant)
    injection attempt. We emit one finding per (url, param) pair — variants are
    just retries against the same logical target. Severity is high for
    OOB-confirmed hits, info otherwise (the attempt itself is not a vuln)."""
    out: list[dict] = []
    data = _load_json(run_dir / "17_ssrf_oob_findings.json") or []
    if not isinstance(data, list):
        return out

    # Group attempts by (url, param) — many variants per pair.
    by_target: dict[tuple[str, str], list[dict]] = {}
    for rec in data:
        url = rec.get("original_url", "")
        param = rec.get("param", "")
        if not url or not param:
            continue
        by_target.setdefault((url, param), []).append(rec)

    for (url, param), attempts in by_target.items():
        host = _host_of(url)
        confirmed = [a for a in attempts if a.get("oob_confirmed")]
        is_confirmed = bool(confirmed)
        variants = sorted({a.get("variant", "") for a in attempts if a.get("variant")})
        cids = sorted({a.get("correlation_id", "") for a in attempts
                       if a.get("correlation_id")})
        evidence = (
            f"variants={','.join(variants)}"
            f" attempts={len(attempts)}"
            f" cids={','.join(cids[:6])}"
            + ("" if len(cids) <= 6 else f" (+{len(cids) - 6} more)")
        )
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="ssrf_candidate",
            title=f"SSRF OOB candidate via {param}",
            severity="high" if is_confirmed else "info",
            confidence="confirmed" if is_confirmed else "possible",
            tool="Tool 17 - ssrf_oob_fang",
            evidence=evidence,
            details={
                "original_url": url,
                "param": param,
                "variants": variants,
                "correlation_ids": cids,
                "attempts": attempts,
                "oob_confirmed": is_confirmed,
            },
            dedupe_key=("ssrf_candidate", url, param),
        ))
    return out


def parse_tool8(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "08_feroxbuster_findings.json") or []
    if not isinstance(data, list):
        return out
    for host_entry in data:
        for f in host_entry.get("findings", []):
            url = f.get("url", "")
            host = _host_of(url)
            high_value = bool(f.get("high_value"))
            status = f.get("status", "?")
            sev = "medium" if high_value else "low"
            out.append(_rec(
                host=host,
                url=url,
                vuln_class="exposed_path",
                title=f"Exposed path [{status}]",
                severity=sev,
                confidence="confirmed",
                tool="Tool 8 - feroxbuster_fang",
                evidence=f"status={status} len={f.get('content_length', 0)} high_value={high_value}",
                details=f,
                dedupe_key=("exposed_path", url),
            ))
    return out


def parse_tool10(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "10_github_findings.json") or []
    if not isinstance(data, list):
        return out
    for f in data:
        verified = bool(f.get("verified"))
        detector = f.get("detector", "unknown")
        repo = f.get("repository", "")
        file_ = f.get("file", "")
        line = f.get("line", 0)
        host = _host_of(repo) or "github.com"
        out.append(_rec(
            host=host,
            url=repo,
            vuln_class="github_secret",
            title=f"GitHub secret ({detector}){' [VERIFIED]' if verified else ''}",
            severity="high" if verified else "medium",
            confidence="confirmed" if verified else "likely",
            tool="Tool 10 - trufflehog",
            evidence=f"{file_}:{line} raw={str(f.get('raw', ''))[:80]}",
            details=f,
            dedupe_key=("github_secret", repo, file_, line, detector),
        ))
    return out


def parse_tool11(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "11_takeover_findings.json") or []
    if not isinstance(data, list):
        return out
    for f in data:
        sub = f.get("subdomain", "")
        svc = f.get("service", "Unknown")
        sev = (f.get("severity") or "high").lower()
        cname = f.get("cname", "")
        tool_name = f.get("tool", "?")
        out.append(_rec(
            host=sub,
            url=f"https://{sub}/" if sub else "",
            vuln_class="subdomain_takeover",
            title=f"Subdomain takeover: {svc}",
            severity=sev,
            confidence="likely",
            tool=f"Tool 11 - {tool_name}",
            evidence=f"service={svc} cname={cname}",
            details=f,
            dedupe_key=("subdomain_takeover", sub.lower(), svc.lower()),
        ))
    return out


def parse_tool12(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "12_hostheader_findings.json") or []
    if not isinstance(data, list):
        return out
    for f in data:
        url = f.get("url", "")
        host = _host_of(url)
        reflected = bool(f.get("reflected"))
        redirect = bool(f.get("redirect"))
        oob = bool(f.get("oob_confirmed") or f.get("oob"))
        itype = f.get("injection_type", "?")
        if oob or (reflected and redirect):
            sev, conf = "high", "confirmed" if oob else "likely"
        elif reflected or redirect:
            sev, conf = "medium", "likely"
        else:
            sev, conf = "low", "possible"
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="host_header_injection",
            title=f"Host header injection: {itype}",
            severity=sev,
            confidence=conf,
            tool="Tool 12 - hostheader_fang",
            evidence=f"reflected={reflected} redirect={redirect} oob={oob} ev={f.get('evidence','')[:120]}",
            details=f,
            dedupe_key=("host_header_injection", url, itype),
        ))
    return out


def parse_tool13(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "13_kiterunner_findings.json") or []
    if not isinstance(data, list):
        return out
    for f in data:
        url = f.get("url", "")
        host = _host_of(url)
        status = f.get("status", "?")
        method = f.get("method", "?")
        high_value = bool(f.get("high_value"))
        sev = "medium" if high_value else "info"
        out.append(_rec(
            host=host,
            url=url,
            vuln_class="api_route_discovered",
            title=f"API route [{status} {method}]",
            severity=sev,
            confidence="confirmed",
            tool="Tool 13 - kiterunner_fang",
            evidence=f"status={status} method={method} len={f.get('content_length', 0)}",
            details=f,
            dedupe_key=("api_route_discovered", url, method),
        ))
    return out


def parse_tool14(run_dir: Path) -> list[dict]:
    out: list[dict] = []
    data = _load_json(run_dir / "14_graphql_findings.json") or []
    if not isinstance(data, list):
        return out
    for f in data:
        endpoint = f.get("endpoint", "")
        host = _host_of(endpoint)
        sev = (f.get("severity") or "info").lower()
        tests = f.get("findings", []) or []
        # emit one record per distinct test finding so severities are accurate
        if not tests:
            out.append(_rec(
                host=host,
                url=endpoint,
                vuln_class="graphql_endpoint",
                title="GraphQL endpoint discovered",
                severity="info",
                confidence="confirmed",
                tool="Tool 14 - graphql_fang",
                evidence="",
                details=f,
                dedupe_key=("graphql_endpoint", endpoint),
            ))
            continue
        for t in tests:
            vc = f"graphql_{_slug(t)}"
            out.append(_rec(
                host=host,
                url=endpoint,
                vuln_class=vc,
                title=f"GraphQL: {t}",
                severity=sev,
                confidence="confirmed",
                tool="Tool 14 - graphql_fang",
                evidence=str(t),
                details=f,
                dedupe_key=(vc, endpoint),
            ))
    return out

# ---------------------------------------------------------------------------
# Deduplication + stats
# ---------------------------------------------------------------------------
def dedupe(records: Iterable[dict]) -> list[dict]:
    merged: dict[tuple, dict] = {}
    for r in records:
        k = r["_dedupe_key"]
        if k in merged:
            existing = merged[k]
            for t in r["tools"]:
                if t not in existing["tools"]:
                    existing["tools"].append(t)
            # Prefer the stronger severity + confidence
            if SEVERITY_ORDER[r["severity"]] < SEVERITY_ORDER[existing["severity"]]:
                existing["severity"] = r["severity"]
            conf_order = {"confirmed": 0, "likely": 1, "possible": 2}
            if conf_order.get(r["confidence"], 3) < conf_order.get(existing["confidence"], 3):
                existing["confidence"] = r["confidence"]
        else:
            merged[k] = r
    return list(merged.values())


def compute_stats(records: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    by_class: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    for r in records:
        by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
        by_class[r["vuln_class"]] = by_class.get(r["vuln_class"], 0) + 1
        for t in r["tools"]:
            by_tool[t] = by_tool.get(t, 0) + 1
    return {
        "total": len(records),
        "by_severity": dict(sorted(by_sev.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 99))),
        "by_class": dict(sorted(by_class.items(), key=lambda kv: -kv[1])),
        "by_tool": dict(sorted(by_tool.items(), key=lambda kv: -kv[1])),
    }


def sort_findings(records: list[dict]) -> list[dict]:
    return sorted(
        records,
        key=lambda r: (SEVERITY_ORDER.get(r["severity"], 99), r["vuln_class"], r["host"]),
    )

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def build_findings_db(
    run_dir: Path,
    domain: str,
    tool1_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Build and write findings_db.json into run_dir. Returns the path, or
    None if nothing could be parsed (still writes an empty DB so callers can
    rely on the file existing)."""
    tool1_dir = tool1_dir or (DEFAULT_TOOL1_ROOT / domain)

    parsers = [
        ("Tool 1",  lambda: parse_tool1(tool1_dir)),
        ("Tool 2",  lambda: parse_tool2(run_dir)),
        ("Tool 3",  lambda: parse_tool3(run_dir)),
        ("Tool 4",  lambda: parse_tool4(run_dir)),
        ("Tool 5",  lambda: parse_tool5(run_dir)),
        ("Tool 6",  lambda: parse_tool6(run_dir)),
        ("Tool 7",  lambda: parse_tool7(run_dir)),
        ("Tool 8",  lambda: parse_tool8(run_dir)),
        ("Tool 10", lambda: parse_tool10(run_dir)),
        ("Tool 11", lambda: parse_tool11(run_dir)),
        ("Tool 12", lambda: parse_tool12(run_dir)),
        ("Tool 13", lambda: parse_tool13(run_dir)),
        ("Tool 14", lambda: parse_tool14(run_dir)),
        ("Tool 17", lambda: parse_tool17(run_dir)),
    ]

    all_records: list[dict] = []
    parse_errors: list[str] = []
    for label, fn in parsers:
        try:
            all_records.extend(fn())
        except Exception as e:  # never let one bad file kill the whole DB
            parse_errors.append(f"{label}: {type(e).__name__}: {e}")

    merged = dedupe(all_records)
    merged = sort_findings(merged)

    # Strip internal dedupe key before serialising
    for r in merged:
        r.pop("_dedupe_key", None)

    out = {
        "target":       domain,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "run_dir":      str(run_dir),
        "tool1_dir":    str(tool1_dir),
        "stats":        compute_stats(merged),
        "parse_errors": parse_errors,
        "findings":     merged,
    }

    dest = run_dir / "findings_db.json"
    dest.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return dest

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _infer_domain_from_run_dir(run_dir: Path) -> Optional[str]:
    # run dir format: <domain_with_underscores>_<14-digit-timestamp>
    m = re.match(r"^(?P<stem>.+)_(?P<ts>\d{14})$", run_dir.name)
    if not m:
        return None
    return m.group("stem").replace("_", ".")


def main() -> int:
    p = argparse.ArgumentParser(
        prog="findings_db.py",
        description="Build unified findings_db.json from a bughunting_framework run directory.",
    )
    p.add_argument("run_dir", type=Path, help="Timestamped run directory produced by orchestrate.py")
    p.add_argument("domain", nargs="?", default=None,
                   help="Target domain (optional — will be inferred from run_dir name if omitted)")
    p.add_argument("--tool1-dir", type=Path, default=None,
                   help=f"Override Tool 1 output directory (default: {DEFAULT_TOOL1_ROOT}/<domain>)")
    args = p.parse_args()

    run_dir: Path = args.run_dir.resolve()
    if not run_dir.is_dir():
        print(f"Error: run_dir does not exist: {run_dir}", file=sys.stderr)
        return 2

    domain = args.domain or _infer_domain_from_run_dir(run_dir)
    if not domain:
        print("Error: could not infer domain from run_dir name — pass it as the second argument.",
              file=sys.stderr)
        return 2

    dest = build_findings_db(run_dir, domain, tool1_dir=args.tool1_dir)
    if not dest:
        print("No findings parsed.", file=sys.stderr)
        return 1

    data = json.loads(dest.read_text())
    stats = data["stats"]
    print(f"Findings DB written: {dest}")
    print(f"  total={stats['total']}")
    if stats["by_severity"]:
        sev_line = "  ".join(f"{k}={v}" for k, v in stats["by_severity"].items())
        print(f"  severity: {sev_line}")
    if data["parse_errors"]:
        print(f"  parse errors ({len(data['parse_errors'])}):")
        for e in data["parse_errors"]:
            print(f"    - {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
