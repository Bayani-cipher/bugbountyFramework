# Next Steps — Build Plan

_Created 2026-04-22 — plan for the next build session._

Goal: close the highest-ROI gaps in the current vulnerability coverage. Not every backlog item is worth the time; this plan ranks by **new findings per hour of development** rather than by what sounds interesting.

---

## Build this next, in this order

### 1. SSRF OOB fuzzer  (backlog #2)

**Status:** queued — build first.

**Why first:** the `-r` collaborator URL is already plumbed through Tools 5 and 12. Extending the same OOB mechanism to fuzz every parameter against known SSRF sinks costs roughly half a day and typically finds critical bugs. Best ROI on the entire backlog.

**Scope:**
- New tool (call it Tool 17) that takes the merged parameter corpus from Tool 7 (arjun) plus parameterized URLs from Tool 1.
- Inject the collaborator URL into every param name matching known SSRF sinks: `url=`, `image=`, `callback=`, `redirect=`, `webhook=`, `proxy=`, `fetch=`, `target=`, `dest=`, `continue=`, `uri=`, `src=`, `ref=`, `path=`, `data=`, `domain=`, `feed=`.
- Also fuzz blindly into every discovered param, not just named sinks (catches unusual names).
- Confirm via DNS or HTTP hit to the collaborator host — the user is responsible for providing the collaborator (e.g. interactsh, Burp Collaborator, own DNS server).
- Authenticated-aware — accept `--session` like the other retrofitted tools.

**Estimated effort:** half a day.

---

### 2. Nuclei DAST pass over merged routes + params  (backlog #3)

**Status:** queued — build second.

**Why:** Tool 1 pass 2 only runs nuclei over parameterized URLs from Wayback / gau. Tools 7 + 8 + 13 discover thousands more URLs and parameters that never get scanned by any fuzzing template. Roughly doubles findings on most targets for a very low build cost.

**Scope:**
- After Tools 7, 8, 13 have run, merge their outputs into a single `merged_targets.txt` containing every discovered route and every parameterized URL (with arjun params expanded into query strings).
- Run `nuclei -dast` plus the fuzzing-templates tag over that merged file.
- Authenticated-aware via the `--headers-file` mechanism already built for Tool 1.
- Write findings into the standard finding JSON format so `findings_db.py` picks them up.

**Estimated effort:** half a day.

---

### 3. Headless XSS verification  (backlog #4)

**Status:** queued — build third.

**Why:** Nuclei's fuzzing templates flag *candidate* XSS but never confirm execution. Most bug bounty programs require a working PoC, not a reflection-only finding. Converting candidates to confirmed findings with screenshot evidence dramatically raises the quality of `REPORT_DRAFT.md`.

**Scope:**
- New tool (Tool 18) that consumes nuclei XSS candidates from the unified findings DB.
- Uses Playwright (headless Chrome) to load each candidate URL, inject standard XSS payloads, and observe `alert()` / DOM changes / console execution.
- Captures a screenshot at the point of execution and stores it in the run dir alongside existing Tool 9 screenshots.
- Authenticated-aware — Playwright loads cookies from the session before navigating.
- Updates the finding's `confidence` from "possible" to "confirmed" in `findings_db.json`.

**Estimated effort:** ~1 day (Playwright setup, payload catalogue, screenshot capture).

---

## After those three — stop and use the framework

Build items 1–3 in that order (2–3 days total). Then **run the framework on real engagements for a week** before building anything else.

The backlog has roughly 16 more items. Most of them sound valuable in planning but rarely pay off in practice. What you discover is *actually painful* during real use is the next thing worth building; what sounded important but never bites you is the stuff to skip forever.

---

## Queued but decide-later

| Item | Why it's on hold |
|---|---|
| Multi-user auth for IDOR/BOLA (#5) | Needs a design decision — how to pick which endpoints to test with both users. Build only if real targets have user-isolation to test. |
| JWT analysis (#6) | Half a day to build but low hit rate. Only helps on apps with custom JWT implementations. Build when it would unblock a specific engagement. |
| Mass assignment fuzzer (#7) | Medium effort. Occasional high-value finds. Not urgent. |
| Incremental / diff mode (#8) | Only matters once the framework is on a cron. Currently one-shot. |
| Crash recovery / `--resume` (#11) | Only matters for multi-hour scans. For <1h runs, not worth the complexity. |
| Adaptive WAF throttling (#10) | Only matters if WAFs are actually tainting runs today. Build when it bites. |

---

## Explicitly NOT building

- **Business-logic flaws** — fundamentally unautomatable.
- **Binary / mobile / physical / social** — wrong tool for the job.
- **OAuth / OIDC / SAML protocol flaws** — too protocol-specific and manual; rely on specialised tools per target (SAML Raider, oauth-tester).
- **HTTP/2 / HTTP/3-specific attacks** — real but too niche.
- **Second-order / blind SSRF beyond OOB** — the OOB fuzzer (#1 above) covers 80% of this.

Framework is already at diminishing returns for generic unauthenticated scanning. Future work must target specific, high-impact bug classes tied to what real targets actually have.

---

## When we start tonight

Resume with:
- `cat NEXT_STEPS.md` to reload priorities
- `cat PROJECT_STATUS.md` for full framework state
- Build item 1 (SSRF OOB fuzzer) first

Kick off with: _"Start on the SSRF fuzzer (NEXT_STEPS item 1)."_
