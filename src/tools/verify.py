"""Tool: verify — corroborate a claim against 2+ independent primary sources.

The verifier is deterministic and needs no model call, so it runs offline
in mock mode for $0 and gives exactly reproducible results:

1. **Key terms** — content words (length >= 4, stopwords removed) from
   the item's title plus summary.
2. **Distinctive terms** — a shared term only counts as evidence if it
   is rare across the run's items (document frequency <= max(3, 5% of
   items)). Generic words like "election" or "results" appear in many
   stories and prove nothing; "quebec" or "tanker" appearing in two
   items is real evidence of the same event.
3. **Corroboration** — another item from a *different publisher*,
   published within ``corroboration_window_h`` of this item, sharing at
   least ``min_shared_terms`` key terms, of which at least
   ``min_distinctive_terms`` are distinctive, with an overlap
   coefficient (|A∩B| / min(|A|,|B|)) of at least ``min_overlap`` —
   **and** at least 2 shared key terms in the *titles*. Titles are
   short and specific, so the title check is the main defence against
   false corroboration between two different stories in the same news
   cycle (e.g. two different elections). Overlap (not Jaccard) is used
   because real wire summaries are long and differ in vocabulary even
   for the same event.
4. **Verdict** — ``verified`` when at least ``min_sources`` distinct
   publishers (including this item's own) corroborate the claim;
   otherwise ``unverified`` with the reason.

Corroboration is deliberately conservative: near-identical wire copy
from two publishers counts (that is what wire corroboration is), but a
single source, a lone opinion piece, or two items from the same publisher
never verify a claim. When the optional LLM adjudicator is configured
(see ``SCOUT_LLM_API_KEY``), its judgement is recorded as an *advisory*
second opinion in the trace — it can never override a failed
corroboration, only add context to a passed one.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta

from ..config import Settings
from .fetch import FeedItem

STOPWORDS = frozenset(
    """a an the and or but of to in on for with at by from as is are was were be been
    being has have had will would can could should may might this that these those it its
    he she they we you i his her their our your my me him them us who whom which what when
    where why how not no yes if then than so such into over under after before between
    about against during without within upon per via says said say new says""".split()
)

_WORD = re.compile(r"[a-z0-9][a-z0-9\-']{2,}")


def key_terms(text: str) -> frozenset[str]:
    words = _WORD.findall((text or "").lower())
    return frozenset(w for w in words if len(w) >= 4 and w not in STOPWORDS)


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def overlap_coefficient(a: frozenset[str], b: frozenset[str]) -> float:
    """|A∩B| / min(|A|,|B|): how much of the smaller item is shared."""
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


def _term_sets(all_items: list[FeedItem]) -> tuple[dict[int, frozenset[str]], Counter]:
    """Key-term set per item plus document frequency of every term.

    Exact duplicates (same link/guid, e.g. a wire re-sending a story)
    are counted once, so they cannot inflate a term's document frequency
    and strip it of distinctiveness.
    """
    term_sets: dict[int, frozenset[str]] = {}
    df: Counter = Counter()
    seen_keys: set[str] = set()
    for item in all_items:
        terms = key_terms(f"{item.title} {item.summary}")
        term_sets[id(item)] = terms
        key = (item.link or item.guid or item.title).strip().lower()
        if key in seen_keys:
            continue
        seen_keys.add(key)
        for term in terms:
            df[term] += 1
    return term_sets, df


@dataclass
class Corroboration:
    source_name: str
    publisher: str
    link: str
    title: str
    shared_terms: list[str]
    distinctive_terms: list[str]
    title_shared_terms: list[str]
    similarity: float


@dataclass
class Verdict:
    status: str  # "verified" | "unverified"
    claim_title: str
    claim_link: str
    publishers: list[str] = field(default_factory=list)
    corroborations: list[Corroboration] = field(default_factory=list)
    reason: str = ""

    @property
    def verified(self) -> bool:
        return self.status == "verified"


def verify_claim(item: FeedItem, all_items: list[FeedItem], settings: Settings) -> Verdict:
    """Check one claim against every other item from the watch list."""
    term_sets, df = _term_sets(all_items)
    terms = term_sets.get(id(item)) or key_terms(f"{item.title} {item.summary}")
    if not terms:
        return Verdict(
            status="unverified",
            claim_title=item.title,
            claim_link=item.link,
            reason="no key terms to match on (empty or stopword-only title)",
        )
    # A term is distinctive if it is rare across this run's items.
    distinctive_cutoff = max(3, len(all_items) // 20)
    corroborations: list[Corroboration] = []
    publishers = {item.publisher}
    for other in all_items:
        if other is item:
            continue
        if other.publisher == item.publisher:
            continue  # same publisher is not independent corroboration
        if other.link == item.link:
            continue
        if item.published and other.published:
            gap = abs((item.published - other.published).total_seconds())
            if gap > timedelta(hours=settings.corroboration_window_h).total_seconds():
                continue
        other_terms = term_sets.get(id(other)) or key_terms(f"{other.title} {other.summary}")
        shared = terms & other_terms
        distinctive = sorted(t for t in shared if df[t] <= distinctive_cutoff)
        sim = overlap_coefficient(terms, other_terms)
        # Titles are short and specific: two stories about the same event
        # share title words. Two different stories in the same news cycle
        # (e.g. two different elections) share body vocabulary but not
        # titles — this is the main defence against false corroboration.
        title_shared = sorted(key_terms(item.title) & key_terms(other.title))
        if (
            len(shared) >= settings.min_shared_terms
            and len(distinctive) >= settings.min_distinctive_terms
            and len(title_shared) >= 2
            and sim >= settings.min_overlap
        ):
            corroborations.append(
                Corroboration(
                    source_name=other.source_name,
                    publisher=other.publisher,
                    link=other.link,
                    title=other.title,
                    shared_terms=sorted(shared),
                    distinctive_terms=distinctive,
                    title_shared_terms=title_shared,
                    similarity=round(sim, 3),
                )
            )
            publishers.add(other.publisher)
    if len(publishers) >= settings.min_sources and corroborations:
        return Verdict(
            status="verified",
            claim_title=item.title,
            claim_link=item.link,
            publishers=sorted(publishers),
            corroborations=corroborations,
            reason=f"corroborated by {len(publishers)} independent publishers",
        )
    return Verdict(
        status="unverified",
        claim_title=item.title,
        claim_link=item.link,
        publishers=sorted(publishers),
        reason=(
            f"only {len(publishers)} independent publisher(s); "
            f"need {settings.min_sources}"
        ),
    )
