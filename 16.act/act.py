#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ActFang v1.0 — PoC Generation & Bug Bounty Report Drafting

Reads the ANALYSIS.md produced by analyze.py and makes two focused Claude
calls to generate actionable outputs:

  ACTIONS.md      — Per-finding verification commands, expected vulnerable
                    responses, and minimal PoC scripts (bash/Python) for
                    every High/Critical finding; one-liners for Medium.

  REPORT_DRAFT.md — A complete HackerOne/Bugcrowd-style submission report
                    for the single most impactful finding, ready to edit
                    and submit.

If ANALYSIS.md is not found in the run directory, act.py falls back to
SUMMARY.txt and performs the analysis + action generation in a single pass.

Requires:
  ANTHROPIC_API_KEY environment variable.

Usage:
    python3 act.py /path/to/run_dir/
    python3 act.py ANALYSIS.md
    python3 act.py ANALYSIS.md --no-report
    python3 act.py ANALYSIS.md --model claude-sonnet-4-6
"""

import argparse
import os
import sys
from pathlib import Path
from typing import Optional

import anthropic
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule

console = Console()

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_MODEL     = "claude-opus-4-6"
_MAX_INPUT_CHARS   = 180_000   # ~45K tokens
_MAX_OUTPUT_TOKENS = 8192      # larger than analyze — action plans are verbose

# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """\
You are an expert bug bounty hunter and offensive security engineer. \
You write precise, working exploit code and professional vulnerability reports. \
Your verification commands are exact and copy-paste ready. \
Your bug bounty reports follow HackerOne/Bugcrowd standards and are accepted \
on first submission."""

# Appended directly (no .format()) — safe against { } in analysis text
_ACTIONS_PROMPT_PREFIX = """\
Below is an attack surface analysis for a bug bounty target.

Generate a complete ACTIONS playbook in Markdown. Structure it as follows:

---

## Actions Playbook

For EVERY **High** and **Critical** finding, create a subsection with:

### [Finding Name] — [Severity]
**Endpoint / Target:** (exact URL or host from the analysis)

**Verification Command:**
```
(exact curl / httpx / python3 / nuclei command — copy-paste ready)
```

**Vulnerable Response Looks Like:**
(status code, body snippet, header, or behaviour that confirms the bug)

**Minimal PoC:**
```bash
# or python3
(5–20 line working PoC script)
```

---

For EVERY **Medium** finding, create a compact subsection:

### [Finding Name] — Medium
**One-liner:** `(single verification command)`
**Confirmed if:** (what to look for)

---

For **Low / Info** findings, list them in a single table at the end:
| Finding | Endpoint | One-liner verification |
|---------|----------|------------------------|

---

IMPORTANT:
- Use actual URLs, parameters, and hostnames from the analysis.
- All commands must be syntactically correct and immediately runnable.
- Do not add placeholders like <TARGET> — use the real values.
- If the analysis does not specify an exact URL, note "see analysis" but still \
provide the command template.

---

ANALYSIS:

"""

_REPORT_PROMPT_PREFIX = """\
Below is an attack surface analysis for a bug bounty target.

Select the SINGLE MOST IMPACTFUL finding and write a complete, professional \
bug bounty report for it in Markdown. Use HackerOne/Bugcrowd standard format.

The report MUST include every section below — do not omit any:

---

# [Descriptive Vulnerability Title]

## Summary
(2–3 sentences: what the vulnerability is, where it exists, and why it is \
exploitable by an external attacker)

## Severity
**Rating:** Critical / High / Medium / Low
**CVSS Score:** (estimate with brief justification)

## Affected Asset
(exact URL, endpoint, or host)

## Vulnerability Details
(technical explanation: root cause, how the server behaves, why it matters)

## Steps to Reproduce
1. (exact step — include full request if relevant)
2.
3.
...
(Include curl commands or a minimal PoC script the triager can run verbatim)

## Proof of Concept
```
(full curl command or Python script that demonstrates the vulnerability)
```

## Impact
(what an attacker can achieve: data exfiltration, account takeover, SSRF \
pivot, etc. — be specific and realistic)

## Remediation
(concrete fix: exact header to add, config change, code pattern to avoid)

## Supporting Evidence
(reference the specific tool output line or finding from the analysis that \
confirms this is real, not theoretical)

---

IMPORTANT:
- Use real URLs and values from the analysis — no generic placeholders.
- The Steps to Reproduce must be runnable by a non-expert triager.
- Severity should reflect actual exploitability, not just theoretical impact.

---

ANALYSIS:

"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_input(path_arg: str) -> tuple[Path, str]:
    """
    Resolve input to (file_path, kind) where kind is 'analysis' or 'summary'.
    Accepts:
      - A run directory  → prefers ANALYSIS.md, falls back to SUMMARY.txt
      - A direct file path (ANALYSIS.md or SUMMARY.txt)
    """
    p = Path(path_arg).expanduser().resolve()

    if p.is_dir():
        for name, kind in [("ANALYSIS.md", "analysis"), ("SUMMARY.txt", "summary")]:
            candidate = p / name
            if candidate.exists() and candidate.stat().st_size > 0:
                return candidate, kind
        console.print(f"[bold red][!] Neither ANALYSIS.md nor SUMMARY.txt found in: {p}[/bold red]")
        sys.exit(1)

    if not p.exists():
        console.print(f"[bold red][!] File not found: {p}[/bold red]")
        sys.exit(1)

    kind = "analysis" if p.name.endswith(".md") else "summary"
    return p, kind


def _load_text(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    if len(text) > _MAX_INPUT_CHARS:
        console.print(
            f"[yellow][!] Input is large ({len(text):,} chars). "
            f"Truncating to {_MAX_INPUT_CHARS:,} chars.[/yellow]"
        )
        text = text[:_MAX_INPUT_CHARS]
    return text


def _stream_to_file(
    client: anthropic.Anthropic,
    prompt_prefix: str,
    content: str,
    model: str,
    max_tokens: int,
    label: str,
    out_path: Path,
) -> bool:
    """
    Stream a Claude response to the terminal and save it to out_path.
    Returns True on success, False on API error.
    """
    prompt = prompt_prefix + content

    console.print(Rule(f"[bold cyan]{label}[/bold cyan]"))
    console.print()

    full_text: list[str] = []
    try:
        with client.messages.stream(
            model=model,
            max_tokens=max_tokens,
            system=_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        ) as stream:
            for chunk in stream.text_stream:
                console.print(chunk, end="", markup=False, highlight=False)
                full_text.append(chunk)
    except anthropic.APIError as exc:
        console.print(f"\n[bold red][!] API error during {label}: {exc}[/bold red]")
        return False

    console.print()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("".join(full_text), encoding="utf-8")
    return True


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="act.py",
        description="ActFang — PoC Generation & Bug Bounty Report Drafting",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 act.py /path/to/run_dir/\n"
            "  python3 act.py ANALYSIS.md\n"
            "  python3 act.py ANALYSIS.md --no-report\n"
            "  python3 act.py ANALYSIS.md --model claude-sonnet-4-6\n"
        ),
    )
    parser.add_argument(
        "input",
        help="Run directory, ANALYSIS.md, or SUMMARY.txt",
    )
    parser.add_argument(
        "-o", "--output-dir",
        default=None,
        metavar="DIR",
        help="Directory for output files (default: same directory as input file)",
    )
    parser.add_argument(
        "--no-report",
        action="store_true", default=False,
        help="Skip REPORT_DRAFT.md generation (only produce ACTIONS.md)",
    )
    parser.add_argument(
        "--model",
        default=_DEFAULT_MODEL,
        metavar="MODEL",
        help=f"Claude model to use (default: {_DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--max-tokens",
        type=int, default=_MAX_OUTPUT_TOKENS,
        metavar="N",
        help=f"Max output tokens per call (default: {_MAX_OUTPUT_TOKENS})",
    )
    args = parser.parse_args()

    # Resolve input
    input_path, input_kind = _find_input(args.input)
    content = _load_text(input_path)

    # API key check
    api_key: Optional[str] = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        console.print(
            "[bold red][!] ANTHROPIC_API_KEY environment variable is not set.[/bold red]\n"
            "    Export it before running:\n"
            "      export ANTHROPIC_API_KEY=sk-ant-..."
        )
        sys.exit(1)

    # Resolve output directory
    out_dir = Path(args.output_dir) if args.output_dir else input_path.parent
    actions_path = out_dir / "ACTIONS.md"
    report_path  = out_dir / "REPORT_DRAFT.md"

    input_label = "ANALYSIS.md" if input_kind == "analysis" else "SUMMARY.txt (no ANALYSIS.md found)"

    console.print(Panel(
        f"[bold]ActFang v1.0 Started[/bold]\n"
        f"Input       : [cyan]{input_path}[/cyan]  ([dim]{input_label}[/dim])\n"
        f"Actions     : [cyan]{actions_path}[/cyan]\n"
        f"Report draft: [cyan]{'(skipped)' if args.no_report else str(report_path)}[/cyan]\n"
        f"Model       : [cyan]{args.model}[/cyan]  |  "
        f"Max tokens  : [cyan]{args.max_tokens}/call[/cyan]\n"
        f"Input size  : [cyan]{len(content):,} chars[/cyan]",
        title="[bold red]ActFang[/bold red]",
        subtitle="[cyan]PoC Generation & Report Drafting[/cyan]",
    ))

    client = anthropic.Anthropic(api_key=api_key)

    # Call 1: ACTIONS.md
    ok1 = _stream_to_file(
        client=client,
        prompt_prefix=_ACTIONS_PROMPT_PREFIX,
        content=content,
        model=args.model,
        max_tokens=args.max_tokens,
        label="Generating ACTIONS.md — Verification Commands & PoCs",
        out_path=actions_path,
    )

    # Call 2: REPORT_DRAFT.md (optional)
    ok2 = True
    if not args.no_report:
        ok2 = _stream_to_file(
            client=client,
            prompt_prefix=_REPORT_PROMPT_PREFIX,
            content=content,
            model=args.model,
            max_tokens=args.max_tokens,
            label="Generating REPORT_DRAFT.md — Bug Bounty Submission",
            out_path=report_path,
        )

    # Summary
    console.print(Rule())
    if ok1:
        console.print(f"[bold green]✓ Actions saved to  :[/] {actions_path}")
    if not args.no_report and ok2:
        console.print(f"[bold green]✓ Report draft saved:[/] {report_path}")
    console.print(
        f"\n[dim]Next steps:\n"
        f"  1. Review ACTIONS.md — run verification commands against the live target\n"
        f"  2. Confirm vulnerability is real before submitting\n"
        f"  3. Edit REPORT_DRAFT.md with your screenshots/evidence, then submit[/dim]"
    )


if __name__ == "__main__":
    main()
