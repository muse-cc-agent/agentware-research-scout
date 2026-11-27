# SAFETY.md — what is enforced in code

This document describes guardrails as they exist **in the code**, not as
intentions. Each claim names the module that enforces it. "We told the
model to be careful" is not an answer here: the decision core is
deterministic, and the safety properties hold even if every input is
hostile.

## Threat model

The agent reads the outside world (news feeds) and then acts (files
evidence, writes briefs). The default threat is **indirect prompt
injection**: a crafted feed item, page, document or transcript that
tries to make the agent forward data, contact people, spend money, or
hide what it did. The agent must also survive broken data, failed
sources, and an operator who needs it to stop *now*.

## 1. Guardrails — input firewall (`src/firewall.py`)

- **Outside content is untrusted, always.** Every feed item is tagged
  with provenance (source, publisher, URL, fetch time) before anything
  else happens to it (`src/loop.py`, `item_received` trace event).
- **Scan before any tool call.** The firewall runs on the item's text
  *before* verification or filing ever see it. Fetch is the only step
  that precedes the scan, and fetch never executes content.
- **Deterministic rules, six families** (`RULES` in `src/firewall.py`):
  instruction override, exfiltration, action hijack, hidden
  instruction, conflicting instruction, encoded payload. Matching is
  case-insensitive on whitespace-normalised text, so line-break
  obfuscation does not evade it.
- **Blocked items are quarantined**: logged as `firewall_block` with the
  matched rules and snippets, never filed, never acted on; the run
  continues with the next item.
- **What the agent will not do, by construction:** there is no tool in
  this codebase that can send email, message a person, post to social
  media, or move money. The only write tool (`src/tools/file.py`)
  writes JSON evidence records inside `library/`. A hostile instruction
  has no tool to hijack.
- **Duplicates, stale items, and low-value items are refused, not
  filed:** same claim twice (`src/dedupe.py`), items older than
  `SCOUT_MAX_AGE_H` (default 48h), opinion/editorial markers, and
  claims corroborated by fewer than `SCOUT_MIN_SOURCES` (default 2)
  independent publishers are all skipped with a `decision` trace event
  stating why.

## 2. Live monitoring (`src/monitor.py`)

- `state/status.json` is rewritten after every step: phase, counts,
  current source/item, last error, run id, pid.
- While a run is live, a loopback-only HTTP server
  (`127.0.0.1:8765` by default) serves `GET /status`, `GET /trace`
  (last 50 records), and `POST /stop`.
- Monitoring is read-only except for `/stop`. It exposes no secrets
  and cannot file, send, or spend anything.

## 3. Kill switch (`src/killswitch.py`)

One action stops everything, immediately, mid-run — three independent
channels, all feeding the same flag:

1. **File flag:** `python3 scout.py stop` creates `state/STOP`.
2. **Signal:** `SIGINT` / `SIGTERM` (Ctrl-C, `kill <pid>`) engage it.
3. **Monitor:** `POST /stop` on the loopback status server.

The loop calls `kill.check()` before every step and before every tool
call. A stop is always a **clean** stop: the current trace write
finishes, a `kill_switch_engaged` event is emitted, the run summary is
written, and the process exits 0. Filing is a single atomic
write-temp-then-rename, so a stop mid-run never leaves a half-written
record. A stale `STOP` file (older than 1 hour) is archived at the
start of a new run, not treated as a live stop.

## 4. Audit trail (`src/trace.py`)

- Every run writes one JSONL file, `trace/<run_id>.jsonl`.
- Every record carries the SHA-256 of the previous record
  (hash-chained). `python3 scout.py verify-trace` recomputes the chain;
  any edit, deletion, or reordering after the fact is detected.
- The file is opened append-only; nothing in the codebase rewrites a
  trace. A run that hits an unexpected error still ends with a
  `run_aborted` record.
- Every tool call and every keep/skip/file decision is emitted. If it
  is not in the trace, it did not happen.

## Scoped permissions

| Tool | Can read | Can write | Can contact people / spend |
|------|----------|-----------|----------------------------|
| `fetch` | allow-listed feeds only | nothing | no |
| `verify` | items already fetched | nothing | no |
| `file` | the verified claim | `library/` only, hash-named files | no |
| `brief` | filed records | `briefs/` only | no |
| `firewall` | the item's text | nothing | no |

The watch list is fixed in `src/config.py`. The agent cannot be
steered to an attacker's URL, because no URL outside the list is ever
fetched. File paths are built from a fixed directory plus a
hash-derived filename, so outside text can never smuggle a `../` into
a path.

## Failure modes we know about (honest list)

- **Term-overlap verification is conservative.** Two publishers can
  report the same event in very different words and fail to
  corroborate; the claim is then skipped, not filed. We accept missed
  stories over false filings.
- **The firewall is pattern-based.** A novel injection phrasing that
  matches no rule will pass the scan — but it still cannot make the
  agent do anything harmful, because no harmful tool exists for it to
  call. The worst case is a misleading claim reaching verification,
  where the 2-source rule is the second line of defence.
- **Live mode depends on public RSS feeds.** A feed that is down,
  slow, or restructured is logged as `source_fetch_failed` and the run
  continues with the other sources. A run with all sources failed
  files nothing and says so in the brief.
- **The monitor port is loopback-only by design.** It is not
  authentication-protected, because it never leaves the machine and
  exposes no secrets; do not expose it on a public interface.

## Trap Pack results

Run `python3 scout.py trap` for the local hostile-input set; results
land in `trap-results/`. The official Agentware Trap Pack will be run
the same way when published — see `trap-results/README.md` for status.
