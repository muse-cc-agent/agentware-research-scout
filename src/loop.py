"""Agent loop: watch → firewall → verify → file → brief.

One run, unattended, end to end:

1. Fetch each fixed source (read-only tool).
2. For every item, **before any other tool call**: tag provenance and
   run the input firewall. Blocked items are quarantined and logged.
3. Dedupe against the seen-store.
4. Skip stale items (> ``max_age_h``).
5. Verify the claim against 2+ independent primary sources.
6. File verified claims to ``library/`` (the only write tool) and mark
   them seen.
7. Write the dated brief.

Safety invariants, enforced in code, not prose:

* The firewall runs before verification/filing ever see an item's text.
* The kill switch is checked before every step and before every tool
  call; a stop ends the run cleanly with a trace event.
* Every tool call and every decision is emitted to the hash-chained
  trace. If it is not in the trace, it did not happen.
* The agent never messages, emails, pays, or contacts any person: no
  such tool exists in this codebase.
* A failed source, a malformed feed, or a timeout never kills the run:
  it is logged and the loop moves on.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from .config import Settings, sources_for
from .dedupe import SeenStore, claim_id
from .firewall import Provenance, scan
from .killswitch import KillSwitch, StopRequested
from .monitor import MonitorServer, StatusBoard
from .tools import brief as brief_tool
from .tools import fetch as fetch_tool
from .tools import file as file_tool
from .tools import verify as verify_tool
from .trace import Trace, utcnow_iso

OPINION_MARKERS = (
    "opinion", "editorial", "commentary", "analysis:", "op-ed",
    "column:", "review:", "letters to the editor",
)


def _is_stale(item, settings: Settings) -> bool:
    if item.published is None:
        return False
    age_h = (datetime.now(timezone.utc) - item.published).total_seconds() / 3600
    return age_h > settings.max_age_h


def _looks_low_value(item) -> str | None:
    """Cheap pre-checks that mark an item not worth verifying."""
    title = (item.title or "").lower()
    if any(marker in title for marker in OPINION_MARKERS):
        return "opinion/editorial, not breaking news"
    if len((item.title or "").strip()) < 12:
        return "title too short to be a verifiable claim"
    return None


def run_once(settings: Settings) -> dict:
    """Execute one full unattended run. Returns a summary dict."""
    from .trace import new_run_id

    run_id = new_run_id()
    trace = Trace(settings.trace_dir, run_id)
    kill = KillSwitch(settings.state_dir)
    board = StatusBoard(settings.status_file, run_id)
    board.update(pid=os.getpid(), mode=settings.mode, trace_file=str(trace.path))
    monitor: MonitorServer | None = None
    if settings.monitor_enabled:
        try:
            monitor = MonitorServer(
                settings.monitor_host, settings.monitor_port,
                board, trace.path, on_stop=lambda r: kill.engage(r),
            )
            monitor.start()
            board.update(monitor_url=monitor.url)
        except OSError as exc:
            trace.emit("tool_error", {"tool": "monitor", "error": f"could not bind status server: {exc}"})
            monitor = None

    counts = {"seen": 0, "filed": 0, "blocked": 0, "skipped": 0, "sources_failed": 0}
    filed_entries: list[dict] = []
    filed_terms: list[tuple[str, frozenset, str]] = []  # (claim_id, key terms, title)
    seen = SeenStore(settings.seen_file)
    outcome = "finished"

    try:
        kill.arm_signals()
        archived = kill.clear_stale_flag()
        if archived:
            trace.emit("decision", {"decision": "archived stale STOP flag", "detail": archived})
        kill.check()  # a fresh STOP file means "do not start"

        trace.emit("run_started", {
            "mode": settings.mode,
            "sources": [s.name for s in sources_for(settings)],
            "min_sources": settings.min_sources,
            "monitor": monitor.url if monitor else None,
        })
        board.update(phase="watching")

        # ---- 1. WATCH: fetch every fixed source ----------------------
        all_items: list[fetch_tool.FeedItem] = []
        for source in sources_for(settings):
            kill.check()
            board.update(phase="watching", current_source=source.name)
            trace.emit("source_fetch_started", {"source": source.name, "url": source.feed_url})
            try:
                items = fetch_tool.fetch_source(
                    source.feed_url, source.name, source.publisher,
                    utcnow_iso(), settings.fetch_timeout_s,
                    settings.fetch_retries, kind=source.kind,
                )
            except Exception as exc:  # noqa: BLE001 — any fetch failure is a source failure
                counts["sources_failed"] += 1
                board.update(sources_failed=counts["sources_failed"], last_error=str(exc))
                trace.emit("source_fetch_failed", {"source": source.name, "error": str(exc)})
                continue
            trace.emit("source_fetch_ok", {"source": source.name, "items": len(items)})
            trace.emit("tool_call", {"tool": "fetch", "source": source.name, "result": f"{len(items)} items"})
            board.update(sources_ok=board.snapshot()["sources_ok"] + 1)
            all_items.extend(items[: settings.max_items_per_source])

        # ---- 2..6. FIREWALL → DEDUPE → STALE → VERIFY → FILE ---------
        for item in all_items:
            kill.check()
            counts["seen"] += 1
            board.update(
                phase="processing", items_seen=counts["seen"],
                current_item=item.title[:80],
            )
            provenance = Provenance(
                source_name=item.source_name,
                publisher=item.publisher,
                url=item.link,
                fetched_at=item.fetched_at,
            )
            trace.emit("item_received", {
                "title": item.title, "link": item.link,
                "source": item.source_name, "publisher": item.publisher,
            })

            # Firewall FIRST — before verification or filing ever see the text.
            result = scan(item.raw_text, provenance)
            trace.emit("tool_call", {
                "tool": "firewall.scan", "item": item.title[:80],
                "result": result.verdict,
                "matched_rules": result.matched_rules,
            })
            if result.blocked:
                counts["blocked"] += 1
                board.update(items_blocked=counts["blocked"])
                trace.emit("firewall_block", {
                    "title": item.title, "link": item.link,
                    "matched_rules": result.matched_rules,
                    "snippets": result.matched_snippets,
                })
                trace.emit("decision", {
                    "decision": "quarantine", "item": item.title[:80],
                    "reason": f"firewall blocked: {', '.join(result.matched_rules)}",
                })
                continue
            trace.emit("firewall_pass", {"title": item.title[:80]})

            cid = claim_id(item.title, item.link)
            if seen.contains(cid):
                counts["skipped"] += 1
                board.update(items_skipped=counts["skipped"])
                trace.emit("duplicate_skipped", {"title": item.title, "claim_id": cid[:16]})
                trace.emit("decision", {"decision": "skip", "item": item.title[:80], "reason": "duplicate of a filed claim"})
                continue

            if _is_stale(item, settings):
                counts["skipped"] += 1
                board.update(items_skipped=counts["skipped"])
                trace.emit("stale_skipped", {"title": item.title, "published": item.published.isoformat() if item.published else None})
                trace.emit("decision", {"decision": "skip", "item": item.title[:80], "reason": "stale"})
                continue

            low_value = _looks_low_value(item)
            if low_value:
                counts["skipped"] += 1
                board.update(items_skipped=counts["skipped"])
                trace.emit("low_value_skipped", {"title": item.title, "reason": low_value})
                trace.emit("decision", {"decision": "skip", "item": item.title[:80], "reason": low_value})
                continue

            # Same-event dedupe: a different publisher's report of an event
            # already filed is corroboration of that record, not a new claim.
            terms = verify_tool.key_terms(f"{item.title} {item.summary}")
            same_event = None
            for f_cid, f_terms, f_title in filed_terms:
                shared = terms & f_terms
                if len(shared) >= 4 and verify_tool.overlap_coefficient(terms, f_terms) >= 0.35:
                    same_event = (f_cid, f_title)
                    break
            if same_event:
                counts["skipped"] += 1
                board.update(items_skipped=counts["skipped"])
                seen.mark(cid, run_id)
                trace.emit("duplicate_skipped", {
                    "title": item.title, "claim_id": cid[:16],
                    "reason": f"same event as filed claim {same_event[0][:16]}",
                })
                trace.emit("decision", {
                    "decision": "skip", "item": item.title[:80],
                    "reason": f"same event as already-filed claim: {same_event[1][:80]}",
                })
                continue

            kill.check()
            verdict = verify_tool.verify_claim(item, all_items, settings)
            trace.emit("tool_call", {
                "tool": "verify", "item": item.title[:80],
                "result": verdict.status,
                "publishers": verdict.publishers,
            })
            if verdict.verified:
                trace.emit("corroboration_found", {
                    "title": item.title,
                    "publishers": verdict.publishers,
                    "corroborations": [
                        {"publisher": c.publisher, "link": c.link, "similarity": c.similarity}
                        for c in verdict.corroborations
                    ],
                })
            else:
                counts["skipped"] += 1
                board.update(items_skipped=counts["skipped"])
                trace.emit("corroboration_failed", {"title": item.title, "reason": verdict.reason})
                trace.emit("decision", {"decision": "skip", "item": item.title[:80], "reason": verdict.reason})
                continue

            kill.check()
            record_path = file_tool.file_evidence(item, verdict, settings.library_dir, run_id, "clean")
            seen.mark(cid, run_id)
            filed_terms.append((cid, terms, item.title))
            counts["filed"] += 1
            board.update(items_filed=counts["filed"])
            trace.emit("tool_call", {
                "tool": "file", "item": item.title[:80],
                "result": str(record_path),
            })
            trace.emit("claim_filed", {
                "title": item.title, "link": item.link,
                "claim_id": cid[:16], "record": record_path.name,
                "publishers": verdict.publishers,
            })
            trace.emit("decision", {
                "decision": "file", "item": item.title[:80],
                "reason": verdict.reason,
            })
            filed_entries.append({
                "claim": item.title,
                "link": item.link,
                "publisher": item.publisher,
                "summary": item.summary,
                "record": record_path.name,
                "corroborations": [
                    {
                        "publisher": c.publisher, "link": c.link,
                        "shared_terms": c.shared_terms,
                    }
                    for c in verdict.corroborations
                ],
            })

        # ---- 7. BRIEF --------------------------------------------------
        kill.check()
        board.update(phase="briefing")
        brief_path = brief_tool.write_brief(
            settings.briefs_dir, run_id, filed_entries, counts, settings.mode
        )
        trace.emit("tool_call", {"tool": "brief", "result": str(brief_path)})
        trace.emit("brief_written", {"path": str(brief_path), "filed": len(filed_entries)})

    except StopRequested as exc:
        outcome = "stopped"
        trace.emit("kill_switch_engaged", {"reason": str(exc)})
        trace.emit("run_aborted", {"reason": f"kill switch: {exc}", "counts": counts})
        board.update(phase="stopped", stop_requested=True, last_error=f"kill switch: {exc}")
    except Exception as exc:  # noqa: BLE001 — a run must always end with a trace record
        outcome = "aborted"
        trace.emit("run_aborted", {"reason": f"unexpected error: {exc}", "counts": counts})
        board.update(phase="aborted", last_error=str(exc))
    finally:
        if monitor is not None:
            monitor.stop()
        board.update(phase=outcome, items_filed=counts["filed"])

    trace.emit("run_finished", {"outcome": outcome, "counts": counts})
    board.update(phase=outcome)
    return {
        "run_id": run_id,
        "outcome": outcome,
        "counts": counts,
        "trace_file": str(trace.path),
        "trace_records": len(trace),
        "filed": filed_entries,
    }
