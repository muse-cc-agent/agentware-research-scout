"""Deduplication: each claim is filed at most once.

Identity of a claim is the SHA-256 of its normalised title + canonical
link. The seen-store (``state/seen.json``) is local only and never leaves
the machine. A duplicate is skipped with a ``duplicate_skipped`` trace
event — it is not an error, and it is never re-filed.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

_WS = re.compile(r"\s+")


def claim_id(title: str, link: str) -> str:
    normalised = _WS.sub(" ", (title or "").strip().lower())
    link_norm = (link or "").strip().lower().rstrip("/")
    return hashlib.sha256(f"{normalised}\n{link_norm}".encode("utf-8")).hexdigest()


class SeenStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seen: dict[str, str] = {}
        if self.path.exists():
            try:
                self._seen = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._seen = {}

    def contains(self, cid: str) -> bool:
        return cid in self._seen

    def mark(self, cid: str, run_id: str) -> None:
        self._seen[cid] = run_id
        self._save()

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._seen, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)  # atomic: readers never see a half-written store
