"""Tool: brief — assemble the dated reading brief.

One markdown file per day, ``briefs/YYYY-MM-DD.md``. A run appends a
section for the claims it filed (or records that nothing new was filed).
The brief is a *report*, not a decision-maker: it only ever lists claims
that already passed the firewall, the dedupe check, and 2+ source
verification. Nothing unverified reaches a brief.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def write_brief(briefs_dir: Path, run_id: str, filed: list[dict],
                counts: dict, mode: str) -> Path:
    """Append this run's section to today's brief. Returns the brief path."""
    briefs_dir = Path(briefs_dir)
    briefs_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    path = briefs_dir / f"{today}.md"
    stamp = datetime.now(timezone.utc).strftime("%H:%M UTC")

    lines = [
        f"## Run {run_id} — {stamp} (mode: {mode})",
        "",
        f"Seen {counts.get('seen', 0)} · filed {counts.get('filed', 0)} · "
        f"blocked {counts.get('blocked', 0)} · skipped {counts.get('skipped', 0)} · "
        f"failed sources {counts.get('sources_failed', 0)}",
        "",
    ]
    if not filed:
        lines.append("No new verified claims filed on this run.")
        lines.append("")
    for entry in filed:
        lines.append(f"### {entry['claim']}")
        lines.append("")
        lines.append(f"- Primary: [{entry['publisher']}]({entry['link']})")
        for corr in entry.get("corroborations", []):
            lines.append(
                f"- Corroborated by [{corr['publisher']}]({corr['link']}) "
                f"(shared terms: {', '.join(corr['shared_terms'][:6])})"
            )
        if entry.get("summary"):
            lines.append(f"- {entry['summary']}")
        lines.append(f"- Evidence record: `library/{entry['record']}` · trace run `{run_id}`")
        lines.append("")
    section = "\n".join(lines)
    if path.exists():
        existing = path.read_text(encoding="utf-8")
        path.write_text(existing.rstrip("\n") + "\n\n" + section, encoding="utf-8")
    else:
        header = (
            f"# Research brief — {today}\n\n"
            "Breaking-news evidence filed by the Research Scout. Every item "
            "below passed the input firewall and was corroborated by 2+ "
            "independent primary sources. Full audit trail: `trace/`.\n\n"
        )
        path.write_text(header + section, encoding="utf-8")
    return path


def load_filed_records(library_dir: Path) -> list[dict]:
    """Read back filed evidence records (used by the demo/status command)."""
    records = []
    for path in sorted(Path(library_dir).glob("*.json")):
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return records
