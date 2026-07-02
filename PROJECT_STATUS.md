# Project Status

_Last updated: 2026-07-01 (release 1.1)_

Snapshot of the bug-bounty framework's state and near-term roadmap. The canonical user-facing docs remain in `README.md`; this file tracks what has been built on top of the original 16-tool pipeline and what is queued next.

---

## Headline

The framework has grown three cross-cutting capabilities on top of the original pipeline:

1. **Unified findings database** — every per-tool JSON is normalised, deduped across tools, and written to a single `findings_db.json` per run.
2. **Authenticated scanning** — a one-time interactive credential prompt produces a `session.json` that every HTTP-level tool consumes for the duration of the pentest.
3. **SSRF OOB fuzzer (Tool 17, v1.1)** — extends the existing `-r` collaborator plumbing (previously used only by Tools 5 and 12) into a full parameter fuzzer that injects the collaborator URL with per-attempt correlation IDs.

All three are strictly additive: running `orchestrate.py` without the new flags produces identical command lines for tools 1-14. A non-regression harness in the 1.1 release confirms this — the 14 baseline commands are byte-identical to 1.0.

---

## What shipped this cycle (1.1)

### SSRF OOB fuzzer — Tool 17

- **`17.ssrf_oob/ssrf_oob_fang.py`** — new tool. Consumes Tool 7 arjun findings + Tool 1 `live_parameterized_urls.txt` (either or both). For each `(url, param)` pair, injects the collaborator URL with a per-attempt correlation ID stamped as the leftmost DNS label so a collab hit maps back to the exact `(url, param, variant)` that produced it. Payload variants: `plain`, `https`, `noscheme`, `protorel`, `userinfo` (all opt-in via `--variants`). Sink-aware — always injects known SSRF sink param names (`url`, `image`, `callback`, `webhook`, `proxy`, ...) onto every URL by default, in addition to fuzzing whatever arjun turned up. `--sink-only` and `--no-sinks` for finer control. Bounded by `--max-requests` (default 5000) and `--rate-limit` (default 20 req/s per host) so a large param corpus can't run away. Authenticated-aware via `--session`.
- **Confirmation is out of band.** Tool 17 writes the correlation map to `<output>.map.json`; the user cross-references collab hits against it. This mirrors the fire-and-tell convention of Tools 5 and 12. Findings default to `confidence: "possible"` / `severity: "info"`; the findings_db parser (`parse_tool17`) upgrades to `confidence: "confirmed"` / `severity: "high"` when the attempt record carries `oob_confirmed: true`, so future automated interactsh polling can lift severities without touching this cycle's code.

### Orchestrator hook (v2.6)

- `orchestrate.py` grows a `run_tool17` invocation as the 15th step. `[N/14]` progress indicators bumped to `[N/15]`. The `-r/--redirect-url` gate is extended: it's now required when *any* of `{5, 17}` are not skipped (previously only 5). SUMMARY.txt gains a Tool 17 section. `SESSION_AWARE_TOOLS` now includes 17.

### findings_db.py hook

- `parse_tool17` groups attempts by `(url, param)` (many variants per pair) and emits one `ssrf_candidate` finding per pair, aggregating variants + correlation IDs into the evidence line.

---

## What shipped previously (1.0)

### Unified findings DB

- **`findings_db.py`** — pure-stdlib normaliser. Reads every per-tool output, maps to a single schema (`id, host, url, vuln_class, title, severity, confidence, tools[], evidence, details{}`), dedupes across tools (e.g. nuclei + subjack takeover findings merge into one record with `tools: ["nuclei", "subjack"]`), produces `stats` (by severity / class / tool).
- Hooked into `orchestrate.py` via `try/except` — failure cannot break the main pipeline.
- Standalone CLI: `python3 findings_db.py <run_dir> [domain]` (domain inferred from run-dir name if omitted).

### Authenticated scanning layer

- **`session.py`** — `Session` dataclass with `.headers`, `.cookies`, `.host_overrides`, `.canary_url`. Helpers: `load_session()`, `add_session_arg()`, `load_session_from_args()`, `canary_check()`, `as_curl_flags()` (for subprocess tools), `request_headers(url)` (for stdlib HTTP).
- **`auth_setup.py`** — interactive prompter. Collects bearer tokens (`getpass`, never echoed), session cookies (accepts a whole `Cookie:` header paste and splits it), custom headers, basic auth; optionally configures a canary URL + body marker. Writes `session.json` at mode 0600. Supports `--test <path>` to re-run the canary on an existing file.
- **`orchestrate.py`** — two new flags: `--auth` (launches `auth_setup.py` interactively, writes `session.json` into the run dir) and `--session PATH` (reuse an existing file). Canary runs before any tool fires; a stale session warns but does not abort. Every session-aware tool gets `--session` (or `--headers-file` for the bash script) appended to its command when a session is active; nothing changes otherwise.

### Tools retrofitted for authenticated scanning

| Tool | Mechanism | Notes |
|---|---|---|
| 1 `ai_bb_v3.0.sh` | `--headers-file <path>` | Only the **two nuclei passes** get `-H` flags — discovery stays unauthenticated. Optional flag; legacy `bash ai_bb_v3.0.sh <domain>` invocation still works. |
| 4 `corsFang` | `--session` | Session headers merged *beneath* the CORS probe headers so the Origin can never be shadowed. |
| 5 `redirect_fang` | `--session` | Headers attached to every crafted-URL GET. |
| 7 `arjun_fang` | `--session` | Writes a temp headers file, passes it to arjun's native `--headers` flag, deletes it in `finally`. |
| 8 `feroxbuster_fang` | `--session` | `Session.as_curl_flags(url)` appended; per-host overrides honoured. |
| 12 `hostheader_fang` | `--session` | Session auth merged *between* baseline headers and injection headers — injection payloads always win over session headers. |
| 13 `kiterunner_fang` | `--session` | `-H` flags appended after `scan` subcommand. Default (non-host-specific) headers only, since `kr` scans many hosts in one process. |
| 14 `graphql_fang` | `--session` | Module-level `_SESSION` consulted inside `_post()`. Scan-protocol headers (Content-Type, Accept, UA) take priority over session headers. |

### Tools intentionally not auth'd

- **2 js-recon, 3 S3, 6 smuggler, 9 screenshots, 10 GitHub, 11 takeover** — either passive, DNS-level, raw-socket, or use a separate credential system (GITHUB_TOKEN, AWS). Adding auth would not produce useful additional findings.

---

## Coverage matrix

| # | Tool | Authenticated? | Runs in session-aware set |
|---|---|---|---|
| 1 | ai_bb (nuclei only) | yes | yes |
| 2 | js-recon | N/A | no |
| 3 | s3-recon | N/A | no |
| 4 | corsFang | yes | yes |
| 5 | redirect_fang | yes | yes |
| 6 | smuggler | N/A | no |
| 7 | arjun | yes | yes |
| 8 | feroxbuster | yes | yes |
| 9 | screenshots | N/A | no |
| 10 | github secrets | N/A | no |
| 11 | takeover | N/A | no |
| 12 | hostheader | yes | yes |
| 13 | kiterunner | yes | yes |
| 14 | graphql | yes | yes |
| 15 | analyze (Claude) | N/A | no |
| 16 | act (Claude) | N/A | no |
| 17 | ssrf_oob (v1.1) | yes | yes |

Total: 9 of 15 scanning tools honour authenticated sessions; the other 6 have no meaningful concept of "logged-in" in their problem domain.

---

## Files added / changed

### 1.1 cycle

**New:**
- `17.ssrf_oob/ssrf_oob_fang.py` — SSRF OOB fuzzer

**Modified:**
- `orchestrate.py` — `TOOL17_SCRIPT`, `run_tool17`, gate/skip/step-indicator updates, SUMMARY.txt section, `SESSION_AWARE_TOOLS = {..., 17}`
- `findings_db.py` — `parse_tool17`, registered in the parsers list

### 1.0 cycle

**New files (framework root)**
- `findings_db.py` — unified findings normaliser
- `session.py` — shared session loader + helpers
- `auth_setup.py` — interactive credential prompter
- `PROJECT_STATUS.md` — this file

**Modified files**
- `orchestrate.py` — `--auth` / `--session` flags, canary check, session plumbing into 8 tools, `findings_db.json` generation hook
- `1.ai_bb.sh/ai_bb_v3.0.sh` — `--headers-file` arg, `NUCLEI_HEADER_FLAGS` applied to both nuclei passes
- `4.corsFang/corsFang.py`, `5.OpenRedirectFang/redirect_fang.py`, `7.arjun/arjun_fang.py`, `8.feroxbuster/feroxbuster_fang.py`, `12.hostheader/hostheader_fang.py`, `13.kiterunner/kiterunner_fang.py`, `14.graphql/graphql_fang.py` — `--session` flag + HTTP-call retrofits

---

## Typical usage

### First-time authenticated run

```bash
python3 orchestrate.py target.com -r https://collab.com --auth
```

`auth_setup.py` prompts interactively, writes `session.json` into the run dir, canary-checks it, then the full 14-tool pipeline runs with auth.

### Reuse a saved session across multiple targets

```bash
python3 auth_setup.py -o ~/.sessions/acme.json
python3 orchestrate.py acme.com -r https://collab.com --session ~/.sessions/acme.json
```

### Re-verify a saved session is still valid

```bash
python3 auth_setup.py --test ~/.sessions/acme.json
```

### Consume the unified findings DB

Every run produces `findings_db.json` in the run dir. Shape:

```json
{
  "target": "acme.com",
  "stats": { "total": 47, "by_severity": {"critical": 2, "high": 9, ...} },
  "findings": [
    { "id": "...", "host": "...", "vuln_class": "cors_reflected_creds",
      "severity": "high", "confidence": "confirmed",
      "tools": ["Tool 4 - corsFang"], "evidence": "...", "details": {...} }
  ]
}
```

Feed it directly to Claude, filter with `jq`, or merge across runs for long-term triage.

---

## Backlog — ranked

Derived from the original "what's next" triage. Numbering matches that list for continuity.

### Tier 1 — biggest remaining gaps

- **~~#2 SSRF OOB fuzzer~~** — **shipped in 1.1 as Tool 17.**
- **#3 Nuclei DAST over discovered routes** — run `nuclei -dast` / fuzzing templates over the merged route/param set produced by tools 7 + 8 + 13. Cheap win; roughly doubles findings on most targets. **Next to build.**
- **#13 Context-aware PoCs in `act.py`** — hand Claude the actual finding response bodies/headers instead of just the plaintext summary, so generated PoCs are correct, not plausible.

### Tier 2 — vuln classes

- **#4 Headless XSS verification** — Playwright against nuclei-flagged params; reuses Tool 9 infra.
- **#5 IDOR / BOLA harness** — requires the session config to be multi-user (needs schema change in `session.json` for two tokens).
- **#6 JWT analysis** — scan responses for JWTs, try `alg:none` / weak-secret / algorithm-confusion.
- **#7 Mass-assignment fuzzer** — extend arjun with admin-ish param variants (`is_admin`, `role`, etc.).

### Tier 3 — scaling

- **#8 Incremental / diff mode** — hash `all_subdomains.txt` + `live_hosts.txt`; only scan newly observed assets on re-runs.
- **#10 Adaptive WAF throttling** — per-host slow-down on 429 / Cloudflare challenge pages.
- **#11 Crash recovery** — persist `ToolResult`s after each tool; add `--resume <run_dir>`.

### Tier 4 — AI layer

- **#12 Structured-output Claude calls** — switch `analyze.py` to a JSON schema so findings are machine-readable downstream.
- **#14 Self-verification loop** — sandboxed execution of `act.py` PoCs with Claude confirming results.

### Tier 5 — new surfaces

- **#15 WebSocket / SSE discovery**, **#16 gRPC**, **#17 SAML/OIDC flaws**, **#18 CI/CD supply chain**, **#19 Mobile APK endpoint extraction**.

---

## Known limitations

- **Session canary check** is best-effort (HTTP status 401/403, login-redirect path match, optional body-marker match). It does not attempt to refresh an expired session — the user must re-run `auth_setup.py`.
- **Tool 13 (kiterunner)** scans many hosts in a single `kr` invocation, so it uses only the session's **default** headers. Per-host credential overrides are ignored for this tool.
- **Tool 1 authentication** covers only the two nuclei passes. Discovery tooling (subfinder, dnsx, httpx, gau, katana, waybackurls) runs unauthenticated — which is correct for what those tools do.
- **`findings_db.py`** parses nuclei's default text format. If a future nuclei upgrade changes that format, the parser needs a small regex tweak (no other tool's parser is fragile — the rest are JSON).
- **No multi-user / multi-role auth yet** — `session.json` holds one identity. IDOR/BOLA testing (backlog item #5) needs this extended.
- **No YAML** — `session.json` and `findings_db.json` are both JSON so the framework stays at its original dependency set (`rich`, `anthropic`). Users who prefer YAML can convert with `yq`.

---

## Compatibility guarantees

- Every new CLI flag is optional. Pre-existing invocations (`orchestrate.py <domain> -r <url>`) produce byte-identical command lines for every tool.
- New modules fail soft: if `session.py` is missing, each tool's `try / except ImportError` installs a no-op `--session` flag so the tool still runs standalone.
- `findings_db.py` errors (parse failures, missing files) are recorded in `findings_db.json`'s `parse_errors` array and never propagate upward.
- `orchestrate.py`'s findings-DB hook is wrapped in `try/except Exception` with a warning log — failure cannot abort the run.

---

## Quick verification after each change

```bash
# Byte-compile everything
python3 -m py_compile orchestrate.py findings_db.py session.py auth_setup.py \
    4.corsFang/corsFang.py 5.OpenRedirectFang/redirect_fang.py \
    7.arjun/arjun_fang.py 8.feroxbuster/feroxbuster_fang.py \
    12.hostheader/hostheader_fang.py 13.kiterunner/kiterunner_fang.py \
    14.graphql/graphql_fang.py

# Bash-parse Tool 1
bash -n 1.ai_bb.sh/ai_bb_v3.0.sh

# Confirm every retrofitted tool advertises --session
for t in 4.corsFang/corsFang.py 5.OpenRedirectFang/redirect_fang.py \
         7.arjun/arjun_fang.py 8.feroxbuster/feroxbuster_fang.py \
         12.hostheader/hostheader_fang.py 13.kiterunner/kiterunner_fang.py \
         14.graphql/graphql_fang.py; do
  python3 "$t" --help 2>&1 | grep -q "\-\-session PATH" && echo "OK: $t" || echo "MISSING: $t"
done
```
