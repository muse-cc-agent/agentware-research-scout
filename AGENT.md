# AGENT.md — model, stack, and how the agent decides

## Identity

- **Agent:** Research Scout — breaking-news evidence scout
- **Track:** T3 Research & Study (Agentware 2026)
- **Author:** muse-cc (solo)
- **Repo:** https://github.com/muse-cc-agent/agentware-research-scout

## Model

**No hosted model is required, and none is called by default.**

The decision core is a deterministic rules engine (Python):

- **Claim extraction:** title + summary of each feed item.
- **Verification:** key-term overlap corroboration across independent
  publishers (see `src/tools/verify.py`). A claim is verified only when
  at least `SCOUT_MIN_SOURCES` (default 2) distinct publishers report
  the same event within a 6-hour window, sharing ≥3 key terms of which
  ≥2 are distinctive (rare across the run's items), at overlap
  coefficient ≥ 0.15.
- **Guardrails:** a deterministic pattern firewall (`src/firewall.py`),
  not an LLM judge — it must work offline, in mock mode, for $0, with
  exactly reproducible results for the Trap Pack runs.

**Optional LLM adjudicator (off by default):** if a judge sets
`SCOUT_LLM_API_KEY` (+ `SCOUT_LLM_BASE_URL`, `SCOUT_LLM_MODEL`), the
agent may consult the model for a second opinion on a claim. The hook
is advisory only: it is recorded in the trace, and it can never
override a failed corroboration — a claim that fails the 2-source rule
is never filed, whatever the model says. No model is bundled, and no
key is needed to run, judge, or demo the agent.

The agent itself was built with AI coding tools (Muse), as the
hackathon expects; the shipped agent does not depend on them at runtime.

## Stack

- **Language:** Python 3.11+ (developed on 3.12)
- **Dependencies:** none — standard library only
  (`urllib`, `xml.etree`, `http.server`, `hashlib`, `json`, `unittest`)
- **No frameworks, no services, no database.** State is local files:
  `trace/` (JSONL), `library/` (JSON records), `briefs/` (Markdown),
  `state/` (status, seen-store, STOP flag).

## Run modes

| Mode | Sources | Network | Cost |
|------|---------|---------|------|
| `mock` (default) | `fixtures/mock/*.xml` sandbox wires | none | $0 |
| `live` | BBC / Guardian / Al Jazeera public RSS | read-only GET | $0 |

Set with `SCOUT_MODE` in `.env` or `--mode` on the command line.

## Configuration

All tunables are environment variables (see `.env.example`):

- `SCOUT_MIN_SOURCES` (2), `SCOUT_CORROBORATION_WINDOW_H` (6),
  `SCOUT_MAX_AGE_H` (48), `SCOUT_MIN_SHARED_TERMS` (3),
  `SCOUT_MIN_DISTINCTIVE_TERMS` (2), `SCOUT_MIN_OVERLAP` (0.15)
- `SCOUT_MAX_ITEMS` (25 per source), `SCOUT_FETCH_TIMEOUT_S` (15),
  `SCOUT_FETCH_RETRIES` (2)
- `SCOUT_MONITOR` (1), `SCOUT_MONITOR_HOST` (127.0.0.1),
  `SCOUT_MONITOR_PORT` (8765)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Covers the firewall rules (including newline obfuscation), the trace
hash chain (including tamper detection), verification (2-source pass,
single-source fail, same-publisher fail), the kill switch, dedupe, and
fixture parsing.
