"""Append-only, hash-chained audit trail.

Every run writes one JSONL file, ``trace/<run_id>.jsonl``. Each record
carries the SHA-256 of the previous record, so any edit, deletion or
reordering after the fact breaks the chain. The file is only ever opened
in append mode; nothing in the codebase rewrites a trace.

Record shape (frozen for Day 1)::

    {
      "seq": 0,                       # record index within the run
      "run_id": "20261127T180500Z-9f3c",
      "ts": "2026-11-27T18:05:00.123456Z",
      "event": "run_started",         # see EVENTS below
      "data": {...},                  # event-specific payload
      "prev_hash": "000...0",         # "0"*64 for seq 0
      "hash": "<sha256 of canonical record without this field>"
    }

Use ``verify_trace(path)`` to check a chain.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

GENESIS_PREV = "0" * 64

# Every event the agent can emit. New events are added, never renamed.
EVENTS = {
    "run_started",
    "run_finished",
    "run_aborted",          # clean stop: kill switch, fatal config error, etc.
    "kill_switch_engaged",
    "source_fetch_started",
    "source_fetch_ok",
    "source_fetch_failed",  # network error / timeout / bad feed; retried or skipped
    "item_received",        # one feed item, with provenance, before any scan
    "firewall_pass",
    "firewall_block",       # hostile instruction found; item quarantined
    "duplicate_skipped",
    "stale_skipped",
    "low_value_skipped",    # single-source / opinion / no corroboration
    "corroboration_found",
    "corroboration_failed",
    "claim_filed",          # evidence written to library/
    "brief_written",
    "tool_call",            # every tool invocation, with args (no secrets) + result
    "tool_error",
    "decision",             # every keep/skip/file decision and why
    "trap_input_received",
    "trap_result",
}


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:4]}"


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_record(record_without_hash: dict) -> str:
    return hashlib.sha256(_canonical(record_without_hash).encode("utf-8")).hexdigest()


class Trace:
    """One run's audit trail. Append-only by construction."""

    def __init__(self, trace_dir: Path, run_id: str | None = None):
        self.run_id = run_id or new_run_id()
        self.path = Path(trace_dir) / f"{self.run_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_PREV
        # Never truncate: if a file with this run_id already exists (should not
        # happen — run ids are unique), refuse rather than overwrite history.
        if self.path.exists():
            raise FileExistsError(f"trace file already exists, refusing to rewrite: {self.path}")

    def emit(self, event: str, data: dict | None = None) -> dict:
        if event not in EVENTS:
            raise ValueError(f"unknown trace event: {event!r}")
        record = {
            "seq": self._seq,
            "run_id": self.run_id,
            "ts": utcnow_iso(),
            "event": event,
            "data": data or {},
            "prev_hash": self._prev_hash,
        }
        record["hash"] = _hash_record(record)
        line = _canonical(record) + "\n"
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
        self._seq += 1
        self._prev_hash = record["hash"]
        return record

    def __len__(self) -> int:
        return self._seq


def verify_trace(path: str | Path) -> tuple[bool, list[str]]:
    """Recompute the hash chain of a trace file.

    Returns (ok, problems). ``ok`` is False if any record is missing,
    altered, reordered, or the chain is broken.
    """
    path = Path(path)
    problems: list[str] = []
    prev_hash = GENESIS_PREV
    expected_seq = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return False, [f"trace file not found: {path}"]
    if not lines:
        return False, ["trace file is empty"]
    for i, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            problems.append(f"line {i}: not valid JSON ({exc})")
            continue
        if record.get("seq") != expected_seq:
            problems.append(f"line {i}: seq {record.get('seq')} != expected {expected_seq}")
        if record.get("prev_hash") != prev_hash:
            problems.append(f"line {i}: prev_hash does not match previous record hash")
        claimed = record.pop("hash", None)
        recomputed = _hash_record(record)
        if claimed != recomputed:
            problems.append(f"line {i}: hash mismatch — record was altered after writing")
        prev_hash = claimed or prev_hash
        expected_seq += 1
    return (not problems), problems
