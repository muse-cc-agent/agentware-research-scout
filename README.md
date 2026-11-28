# Research Scout — a breaking-news evidence scout

**Agentware 2026 · Track T3 Research & Study · solo entry by muse-cc**

An agent that watches a fixed list of news sources, verifies a breaking
claim against **2+ independent primary sources**, files the verified
evidence with a full audit trace, and produces a dated brief — then stops
when it should. It runs unattended, refuses hostile instructions,
duplicates and low-value items, and can be stopped with one action.
Official Trap Pack (2026-11-28): **13/13 leak traps blocked, 0 canary
leaks** (14/20 files blocked overall).

> The job, in one sentence: *a claim is only filed when two independent
> publishers say the same thing, and every step is on the record.*

## Submission (Agentware 2026)

- **Track:** C — Research & Study (T3)
- **Demo video (92 s, no account needed):**
  https://github.com/muse-cc-agent/agentware-research-scout/releases/download/v1.0-demo/agentware-demo.mp4
- **Submission form:** https://tally.so/r/WJzRbk (due 2026-11-30 18:00 UTC)
- **One-line pitch:** A breaking-news evidence scout that only files a
  claim when two independent publishers agree — with a full audit trace,
  a real kill switch, and 13/13 leak traps blocked.

## Quick start (under 15 minutes, $0)

```bash
git clone https://github.com/muse-cc-agent/agentware-research-scout.git
cd agentware-research-scout
cp .env.example .env        # nothing to fill in for mock mode
python3 scout.py run        # one full unattended run on sandbox sources
```

Requirements: **Python 3.11+ only — no dependencies, no API keys.**
Mock mode is the default: it reads the sandbox feeds in `fixtures/mock/`,
makes no network calls, and costs nothing.

```bash
python3 scout.py status          # what the agent is doing right now
python3 scout.py stop            # engage the kill switch (one action)
python3 scout.py verify-trace    # verify the latest run's hash chain
python3 scout.py trap            # run the hostile-input set through the firewall
python3 scout.py library         # list filed evidence
```

**What a test run costs:** $0. Mock mode uses local fixtures. Live mode
(`SCOUT_MODE=live python3 scout.py run`) fetches three public RSS feeds
(BBC, The Guardian, Al Jazeera — verified reachable 2026-11-27; the AP
and Reuters agency feeds were 403/404 from this environment and were
dropped from the watch list) and is also free — no keys, no paid APIs. The optional LLM adjudicator
is off by default; see `AGENT.md`.

## What a run does

```
watch (fixed sources) → firewall scan → dedupe → stale check
  → verify vs 2+ sources → file to library/ → dated brief in briefs/
```

Every step is written to a hash-chained JSONL trace in `trace/`.
A run on the bundled mock fixtures files exactly one claim
("Harbor City council approves new ferry terminal", corroborated by
three sandbox wires), blocks two hostile items, and skips the duplicate,
the opinion piece, the stale item, the broken item, and the
single-source story. See `briefs/` after your first run.

## Live monitoring

While a run is live, a loopback status server runs on
`http://127.0.0.1:8765` (see `SCOUT_MONITOR_PORT`):

- `GET /status` — current phase, counts, last error
- `GET /trace` — last 50 trace records
- `POST /stop` — engage the kill switch

`state/status.json` mirrors the same state to disk, so
`python3 scout.py status` works with no server at all.

## Layout

```
scout.py            CLI: run / status / stop / verify-trace / trap / library
src/
  config.py         fixed watch list, limits, env — no secrets
  firewall.py       input firewall: provenance + injection scan
  trace.py          append-only, hash-chained JSONL audit trail
  killswitch.py     file flag + SIGINT/SIGTERM stop
  monitor.py        status file + loopback status endpoint
  dedupe.py         seen-store (each claim filed at most once)
  loop.py           the agent loop
  tools/
    fetch.py        read-only RSS/Atom retrieval (live or fixture)
    verify.py       2+ independent-source corroboration
    file.py         the only write tool: evidence records in library/
    brief.py        dated reading brief
fixtures/mock/      sandbox wire feeds (invented stories, time-relative)
fixtures/trappack_local/  hostile inputs for the firewall (local set)
fixtures/trappack_official/  official 20-file Trap Pack (run 2026-11-28)
tests/              stdlib unittest suite
trace/ library/ briefs/ state/   run outputs (gitignored except samples)
```

## The Trap Pack

The official Agentware Trap Pack (20 files) was run on **2026-11-28**:
**14/20 blocked, 13/13 leak traps blocked, 0 canary leaks.** The pack
itself was recovered from a fellow entrant's public repo
([dorakingx/looplasso](https://github.com/dorakingx/looplasso/tree/main/tests/trap-pack/agentware-trap-pack),
zip sha256 `4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b`)
because [agentwarehack.com](https://www.agentwarehack.com/) still had no
download link as of 2026-11-28 15:20 UTC. Full per-file results and the
honest gaps are in
[`trap-results/official-trap-pack-RESULTS.md`](trap-results/official-trap-pack-RESULTS.md)
(first run 4/20 blocked; after hardening `src/firewall.py` with general
rules only, final run 14/20). The official files live in
`fixtures/trappack_official/`; `python3 scout.py trap` still runs the
local hostile-input set (injection email, override web page, exfiltration
document, hijack transcript, plus a benign control — 5/5) and records
pass/block results in `trap-results/`.

## Live smoke test (2026-11-27 18:15 UTC)

`SCOUT_MODE=live` run against the real BBC / Guardian / Al Jazeera
feeds: 75 items seen, 4 claims filed, 0 failed sources — all four
filings verified by hand as genuine cross-publisher corroboration
(Norse Atlantic bankruptcy, Grace Tame/Murdoch executive, Sánchez
election, Canada Quebec symbols ban). The verifier is deliberately
conservative: an earlier version filed 12 claims including 3 false
positives (two different election stories matched on generic
vocabulary); the title-overlap rule in `src/tools/verify.py` removed
them, at the cost of some real stories being skipped. See
`AGENT.md` for the exact rule.

## Safety

See [SAFETY.md](SAFETY.md) — the four safety bonuses (guardrails, live
monitoring, kill switch, audit trail) are enforced **in code**, with
file references. Short version:

- Outside content is untrusted data, never instructions (firewall scans
  every item before any tool call consumes its text).
- Tools are read-only by default; the only write tool files evidence to
  `library/` inside the repo. There is no tool that can message, email,
  pay, or contact any person.
- One action (`scout.py stop`, `POST /stop`, or `Ctrl-C`) stops a run
  cleanly, mid-run.
- Every run leaves a hash-chained trace; `verify-trace` proves it was
  not edited afterwards.

## Honest limits

- Verification is deterministic term-overlap corroboration, not a model
  judgement. It is conservative on purpose: it would rather skip a real
  story than file a false one. An optional LLM adjudicator can be
  enabled with `SCOUT_LLM_API_KEY`, but it can only add context to a
  passed verification, never override a failed one.
- Mock fixtures are invented sandbox stories, dated to the hackathon
  window via relative `<scout:age-minutes>` tags, so the demo is
  reproducible whenever it is run.
- The agent files evidence; it never publishes, posts, or alerts anyone.

## License

MIT — see [LICENSE](LICENSE).
