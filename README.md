# Bug Bounty Framework

A modular, automated bug bounty recon and vulnerability scanning framework. Runs 16 tools end-to-end against a target domain, produces a consolidated `SUMMARY.txt`, then optionally feeds it through Claude for AI-powered attack surface analysis, PoC generation, and report drafting.

---

## Pipeline Overview

```
Target domain
     │
     ▼
┌─────────────────────────────────────────────────────────────────┐
│  RECON & SCANNING  (Tools 1–14, orchestrate.py)                 │
│                                                                  │
│  1. Wide Recon         — subfinder, dnsx, httpx, nuclei, gau    │
│  2. JS Recon           — jsleaks, nuclei JS templates           │
│  3. S3 Recon           — bucket enum, list/write/takeover       │
│  4. CORS               — 6 origin-bypass techniques             │
│  5. Open Redirect      — OOB confirmation via collaborator      │
│  6. HTTP Smuggling     — CL.TE / TE.CL / TE.TE                  │
│  7. Hidden Params      — arjun GET + POST brute-force           │
│  8. Dir Bruteforce     — feroxbuster, high-value path filter    │
│  9. Screenshots        — gowitness visual recon                 │
│ 10. GitHub Secrets     — trufflehog on org repos                │
│ 11. Subdomain Takeover — nuclei takeover + subjack              │
│ 12. Host Header Inject — 7 injection techniques, OOB + reflect  │
│ 13. API Route Discovery— kiterunner 364K-route wordlist         │
│ 14. GraphQL            — introspection, CSRF, batching, depth   │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                               ▼
                         SUMMARY.txt
                               │
                ───────────────┼───────────────
                │                              │
                ▼                              ▼
┌──────────────────────────┐   ┌──────────────────────────────────┐
│  15. analyze.py          │   │  Manual: paste SUMMARY.txt       │
│                          │   │  into Claude for analysis        │
│  Claude reads SUMMARY.txt│   └──────────────────────────────────┘
│  → ANALYSIS.md           │
│    • Exec summary        │
│    • Top 10 attack       │
│      surfaces ranked     │
│    • Vuln chains         │
│    • Quick wins          │
│    • Testing order       │
└──────────────┬───────────┘
               │
               ▼
┌──────────────────────────┐
│  16. act.py              │
│                          │
│  Claude reads ANALYSIS.md│
│  → ACTIONS.md            │
│    • curl/PoC per finding│
│    • Vulnerable response │
│  → REPORT_DRAFT.md       │
│    • HackerOne/Bugcrowd  │
│      submission template │
└──────────────────────────┘
```

---

## Quick Start

```bash
# Recon only
python3 orchestrate.py example.com -r https://your-collaborator.com

# Recon + AI analysis
python3 orchestrate.py example.com -r https://your-collaborator.com --analyze

# Full pipeline: recon + analysis + PoC commands + report draft
python3 orchestrate.py example.com -r https://your-collaborator.com --act
```

Set your API key before using `--analyze` or `--act`:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

---

## orchestrate.py — All Flags

```
python3 orchestrate.py <domain> [options]
```

| Flag | Default | Description |
|------|---------|-------------|
| `domain` | required | Target root domain (e.g. `example.com`) |
| `-r, --redirect-url` | required* | Attacker-controlled URL for open redirect/host-header OOB confirmation |
| `--skip N [N ...]` | none | Skip tool(s) by number. E.g. `--skip 1 6 9` |
| `-t, --threads` | 20 | Thread count for parallelisable tools |
| `--timeout SECONDS` | none | Per-tool wall-clock timeout |
| `--base-output DIR` | `~/bugbounty/orchestrated/` | Override output root directory |
| `--analyze` | off | Run `analyze.py` after recon (requires `ANTHROPIC_API_KEY`) |
| `--act` | off | Run `act.py` after analyze (implies `--analyze`) |
| `--model MODEL` | `claude-opus-4-6` | Claude model for `--analyze` / `--act` |

\* Required unless Tool 5 is skipped (`--skip 5`).

---

## Output Structure

Each run creates a timestamped directory:

```
~/bugbounty/orchestrated/<domain>/<domain>_<YYYYMMDD_HHMMSS>/
│
├── orchestrator.log            # Full debug log of all tool runs
├── SUMMARY.txt                 # Consolidated findings for AI analysis
│
├── ANALYSIS.md                 # AI attack surface analysis  (--analyze)
├── ACTIONS.md                  # Per-finding PoC commands    (--act)
├── REPORT_DRAFT.md             # Bug bounty report template  (--act)
│
├── 02_js_recon_findings.json
├── 03_s3_findings.json
├── 04_cors_findings.json
├── 05_redirect_findings.json
├── 06_smuggler_findings.json
├── 07_arjun_findings.json
├── 08_feroxbuster_findings.json
├── 09_screenshots/             # gowitness screenshot images
├── 10_github_findings.json
├── 11_takeover_findings.json
├── 12_hostheader_findings.json
├── 13_kiterunner_findings.json
└── 14_graphql_findings.json
```

Tool 1 always writes to `~/bugbounty/output/<domain>/` regardless of run.

---

## Tools

### Tool 1 — Wide Recon (`1.ai_bb.sh/ai_bb_v3.0.sh`)

Foundation of the entire framework. All downstream tools depend on its output.

1. `subfinder` — passive subdomain enumeration across 40+ sources
2. `dnsx` — active brute-force using Assetnote 9.5M wordlist (`~/wordlists/best-dns-wordlist.txt`)
3. `httpx` — probe all subdomains; identify live hosts with status, title, tech stack
4. `nuclei` pass 1 — scan live hosts for CVEs, misconfigs, exposures, takeover candidates
5. `gau` + `waybackurls` — collect passive URLs from Wayback Machine, CommonCrawl, OTX
6. `katana` — actively crawl all live hosts
7. `httpx` — probe all discovered parameterized URLs
8. `nuclei` pass 2 — scan live parameterized URLs (XSS, SQLi, SSRF, LFI, RCE, IDOR)

Output: `~/bugbounty/output/<domain>/`

---

### Tool 2 — JS Recon (`2.js-recon/js-ReconFang-2.0.py`)

Discovers and analyses JavaScript files for exposed secrets and vulnerabilities.

- `subfinder` + `katana` enumerate JS file URLs across all subdomains
- `httpx` confirms live JS files
- `jsleaks` scans for hardcoded secrets, API keys, tokens, and credentials
- `nuclei` JS-specific templates for additional findings

---

### Tool 3 — S3 Recon (`3.S3-reconFang/s3-reconFang.py`)

Discovers and tests AWS S3 buckets associated with the target.

- Bucket existence via DNS + HTTP
- Listable (unauthenticated directory listing)
- Writable (unauthenticated object upload)
- Takeover candidates (CNAME pointing to unclaimed bucket)
- Publicly exposed objects

---

### Tool 4 — CORS Scan (`4.corsFang/corsFang.py`)

Tests every live URL for CORS misconfiguration using six bypass techniques:

- Reflected origin with credentials ← critical
- Wildcard origin with credentials
- Null origin reflection
- Subdomain confusion (`evil.example.com` reflects)
- Prefix/suffix match bypass
- Special character insertion (`example.com.evil.com`)

---

### Tool 5 — Open Redirect (`5.OpenRedirectFang/redirect_fang.py`)

Tests all parameterized URLs for open redirect vulnerabilities. Confirms via OOB callback to the attacker-controlled `-r` URL. Requires `-r` unless skipped.

---

### Tool 6 — HTTP Request Smuggling (`6.smuggler/smuggler_fang.py`)

Tests all live hosts for HTTP desync using defparam's `smuggler.py` (auto-downloaded on first run).

- CL.TE — Content-Length / Transfer-Encoding desync
- TE.CL — Transfer-Encoding / Content-Length desync
- TE.TE — Transfer-Encoding header obfuscation

Threads capped at 10 regardless of `-t` — smuggler is connection-heavy.

---

### Tool 7 — Hidden Parameter Discovery (`7.arjun/arjun_fang.py`)

Brute-forces hidden and undocumented HTTP parameters against every live host using `arjun`. Discovers parameters that never appear in crawled pages or passive URL archives — common in internal APIs, debug endpoints, and legacy features.

Methods: GET and POST. Rate limit: 30 req/s per host.

---

### Tool 8 — Directory Bruteforcing (`8.feroxbuster/feroxbuster_fang.py`)

Discovers hidden directories and endpoints on every live host using `feroxbuster`.

- Assetnote `best-words.txt` wordlist (auto-downloaded)
- Filters to high-value status codes: 200, 204, 301, 302, 401, 403, 405
- Depth-limited to avoid runaway scans on large scopes

---

### Tool 9 — Screenshots (`9.screenshot/screenshot_fang.py`)

Takes full-page screenshots of every live host using `gowitness`. Screenshots are saved as PNG files for visual recon — useful for spotting admin panels, login portals, staging environments, and default installs that automated tools miss.

---

### Tool 10 — GitHub Secret Exposure (`10.github/github_fang.py`)

Scans all GitHub repositories belonging to the target organisation for exposed secrets using `trufflehog`.

- Regex + entropy-based detection
- Verified secrets (live credentials confirmed by trufflehog)
- Covers all repos found via GitHub API org enumeration

---

### Tool 11 — Subdomain Takeover (`11.takeover/takeover_fang.py`)

Tests every discovered subdomain for takeover vulnerabilities using two tools:

1. `nuclei` with the `takeovers/` template pack — fingerprints 100+ dangling CNAME services
2. `subjack` — secondary confirmation with a different detection engine

Deduplicates findings by `(subdomain, service)` pair.

---

### Tool 12 — Host Header Injection (`12.hostheader/hostheader_fang.py`)

Tests every live host for host header injection vulnerabilities using seven techniques:

| Technique | Header used |
|-----------|-------------|
| Direct Host override | `Host: evil.com` |
| X-Forwarded-Host | `X-Forwarded-Host: evil.com` |
| X-Host | `X-Host: evil.com` |
| X-Forwarded-Server | `X-Forwarded-Server: evil.com` |
| X-HTTP-Host-Override | `X-HTTP-Host-Override: evil.com` |
| Forwarded | `Forwarded: host=evil.com` |
| Absolute-URI request line | `GET http://evil.com/ HTTP/1.1` |

Detects: payload reflected in response body, redirect to injected host, OOB DNS/HTTP callback (requires `-r`).

Pure Python stdlib — no external dependencies.

---

### Tool 13 — API Route Discovery (`13.kiterunner/kiterunner_fang.py`)

Brute-forces API routes against all live hosts using `kiterunner` (`kr`).

- Assetnote `apiroutes-260227` wordlist — 364K routes derived from HTTP Archive data (auto-downloaded)
- Two-phase smart scanning with `--kitebuilder-full-scan`
- Wildcard host detection and automatic quarantine
- High-value filter: 200, 201, 204, 401, 405

Install kiterunner:
```bash
git clone https://github.com/assetnote/kiterunner
cd kiterunner && go build -o ~/go/bin/kr ./cmd/kiterunner/
```

---

### Tool 14 — GraphQL Security Scan (`14.graphql/graphql_fang.py`)

Discovers GraphQL endpoints across 15 common paths per host and runs five security tests against each confirmed endpoint.

| Test | What it detects |
|------|-----------------|
| Introspection | Full schema exposed — reveals all types, fields, mutations |
| Suggestions | "Did you mean" hints leak schema when introspection is off |
| Batching | Server accepts query arrays — enables brute-force amplification |
| CSRF | Accepts `application/x-www-form-urlencoded` — allows cross-origin mutations |
| Depth limit | Deeply nested queries not rejected — resource exhaustion risk |

Pure Python stdlib — no external dependencies.

---

### Tool 15 — AI Analysis (`15.analyze/analyze.py`)

Reads `SUMMARY.txt` and sends it to Claude for a structured attack surface report.

```bash
# Run standalone
python3 15.analyze/analyze.py /path/to/run_dir/
python3 15.analyze/analyze.py SUMMARY.txt --model claude-sonnet-4-6
```

**Output — `ANALYSIS.md`:**
- Executive summary
- Top 10 attack surfaces ranked by severity (with verification steps and tool references)
- Vulnerability chaining opportunities (e.g. CORS + open redirect → account takeover)
- Quick wins (verifiable in < 30 minutes)
- Complex / high-value targets
- Recommended testing order

Requires `ANTHROPIC_API_KEY`. Default model: `claude-opus-4-6`.

---

### Tool 16 — PoC & Report Generation (`16.act/act.py`)

Reads `ANALYSIS.md` and makes two focused Claude calls to generate executable outputs.

```bash
# Run standalone
python3 16.act/act.py /path/to/run_dir/
python3 16.act/act.py ANALYSIS.md --no-report
python3 16.act/act.py ANALYSIS.md --model claude-sonnet-4-6
```

**Call 1 → `ACTIONS.md`:**
- For every High/Critical finding: exact `curl`/`httpx`/`python3` verification command, expected vulnerable response, and a 5–20 line PoC script
- For Medium findings: one-liner verification command
- For Low/Info: a reference table

**Call 2 → `REPORT_DRAFT.md`:**
- Complete HackerOne/Bugcrowd submission for the top finding
- All required sections: Summary, Severity + CVSS, Affected Asset, Vulnerability Details, Steps to Reproduce, Proof of Concept, Impact, Remediation, Supporting Evidence

Falls back to `SUMMARY.txt` if `ANALYSIS.md` is not present.
Requires `ANTHROPIC_API_KEY`. Default model: `claude-opus-4-6`.

---

## Dependencies

### Go tools
```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/ferroxbuster/feroxbuster@latest   # or install via package manager
go install github.com/sensepost/gowitness@latest
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/haccer/subjack@latest

# kiterunner — build from source
git clone https://github.com/assetnote/kiterunner
cd kiterunner && go build -o ~/go/bin/kr ./cmd/kiterunner/
```

### Python packages
```bash
pip install rich anthropic
```

### Other
```bash
# arjun
pip install arjun

# jsleaks
npm install -g jsleaks    # or see https://github.com/0xdevalias/jsleaks

# feroxbuster (alternative)
apt install feroxbuster
```

### Wordlists
```bash
# Tool 1 DNS brute-force
mkdir -p ~/wordlists
wget -O ~/wordlists/best-dns-wordlist.txt \
  https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt

# Tool 8 directory brute-force (feroxbuster auto-downloads on first run via -A flag)
```

---

## Notes

- Only run against domains you have **explicit written permission** to test.
- Tool 1 output directory (`~/bugbounty/output/<domain>/`) persists across runs and is shared between orchestrator invocations. Downstream tools 2–14 always read from it.
- `smuggler_fang` thread count is capped at 10 regardless of `-t` — smuggler is connection-heavy.
- `kiterunner_fang` thread count is capped at 10 regardless of `-t`.
- `arjun_fang` rate limit defaults to 30 req/s per host — increase carefully on large scopes.
- The dnsx wordlist path can be overridden: `export DNSX_WORDLIST=/path/to/other.txt`.
- `--act` implies `--analyze` — you do not need to pass both flags.
- If `ANTHROPIC_API_KEY` is not set, `--analyze` and `--act` are silently skipped with a warning.
