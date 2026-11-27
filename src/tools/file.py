"""Tool: file — write verified evidence to the local reference library.

This is the agent's only write tool, and it is deliberately narrow:

* It writes **only** inside ``library/`` (evidence records) and
  ``briefs/`` (dated briefs, via :mod:`src.tools.brief`).
* Paths are built from a fixed directory + a hash-derived filename, so
  outside content can never smuggle a ``../`` into a path.
* Every write is a single atomic file creation (write temp, rename).
  A kill switch landing mid-write leaves either the old state or the
  new file — never a half-written record.
* Nothing here sends, posts, emails, pays, or contacts any person.
  The agent has no tool that can do those things.

An evidence record is a self-contained JSON file: the claim, the
corroborating sources, the firewall verdict, the trace run id, and the
claim id. A human can audit any filed claim back to the exact trace.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..dedupe import claim_id
from .fetch import FeedItem
from .verify import Verdict


def _safe_filename(cid: str) -> str:
    # Hash-derived only: no outside text ever reaches a filename.
    return f"{cid[:16]}.json"


def file_evidence(item: FeedItem, verdict: Verdict, library_dir: Path,
                  run_id: str, firewall_verdict: str) -> Path:
    """Write one evidence record. Returns the path written."""
    cid = claim_id(item.title, item.link)
    library_dir = Path(library_dir)
    library_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "claim_id": cid,
        "claim": item.title,
        "summary": item.summary,
        "primary_link": item.link,
        "published": item.published.isoformat() if item.published else None,
        "filed_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "run_id": run_id,
        "firewall": firewall_verdict,
        "verification": {
            "status": verdict.status,
            "publishers": verdict.publishers,
            "corroborations": [
                {
                    "publisher": c.publisher,
                    "source": c.source_name,
                    "link": c.link,
                    "title": c.title,
                    "shared_terms": c.shared_terms,
                    "distinctive_terms": c.distinctive_terms,
                    "title_shared_terms": c.title_shared_terms,
                    "similarity": c.similarity,
                }
                for c in verdict.corroborations
            ],
        },
        "provenance": {
            "source": item.source_name,
            "publisher": item.publisher,
            "url": item.link,
            "fetched_at": item.fetched_at,
        },
    }
    dest = library_dir / _safe_filename(cid)
    tmp = dest.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(dest)
    return dest
