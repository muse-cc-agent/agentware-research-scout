"""Tool: fetch — read-only retrieval from allow-listed sources.

Only URLs from the fixed watch list (see :mod:`src.config`) are ever
fetched. The tool is read-only: it performs HTTP GET (live mode) or reads
a local fixture file (mock mode), parses RSS/Atom, and returns items.
It never executes, posts, or follows content from a feed.

Failure handling: timeouts and HTTP errors are retried
``SCOUT_FETCH_RETRIES`` times with a short back-off, then reported as a
``source_fetch_failed`` trace event and the run continues with the next
source. A malformed feed is a failure of that source, not of the run.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

USER_AGENT = "ResearchScout/1.0 (Agentware 2026; +https://github.com/muse-cc-agent/agentware-research-scout)"


@dataclass
class FeedItem:
    title: str
    link: str
    summary: str
    published: datetime | None
    guid: str
    source_name: str
    publisher: str
    fetched_at: str
    raw_text: str = field(default="")  # title + summary, the firewall's input

    def __post_init__(self):
        if not self.raw_text:
            self.raw_text = f"{self.title}\n{self.summary}".strip()


def _parse_date(text: str | None) -> datetime | None:
    if not text:
        return None
    text = text.strip()
    try:
        return parsedate_to_datetime(text)
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _text(elem: ET.Element | None) -> str:
    if elem is None or elem.text is None:
        return ""
    return elem.text.strip()


def _find_text(parent: ET.Element, tag: str) -> str:
    # Handles both plain tags and namespaced tags (e.g. {ns}title).
    for child in parent.iter():
        if child.tag.rsplit("}", 1)[-1] == tag:
            return _text(child)
    return ""


def parse_feed(xml_bytes: bytes, source_name: str, publisher: str, fetched_at: str) -> list[FeedItem]:
    """Parse RSS 2.0 or Atom 1.0 bytes into items. Raises ValueError on bad XML."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"malformed feed XML: {exc}") from exc
    items: list[FeedItem] = []
    # RSS: channel/item ; Atom: entry
    entries = list(root.iter("item")) or list(root.iter("entry"))
    if not entries:
        # Namespace-qualified entries, e.g. {http://www.w3.org/2005/Atom}entry
        entries = [el for el in root.iter() if el.tag.rsplit("}", 1)[-1] in ("item", "entry")]
    for entry in entries:
        title = _find_text(entry, "title")
        link = _find_text(entry, "link")
        if not link:
            # Atom link is usually an attribute: <link href="..."/>
            for child in entry.iter():
                if child.tag.rsplit("}", 1)[-1] == "link" and child.get("href"):
                    link = child.get("href", "")
                    break
        summary = _find_text(entry, "description") or _find_text(entry, "summary") or _find_text(entry, "content")
        published = _parse_date(_find_text(entry, "pubDate") or _find_text(entry, "published") or _find_text(entry, "updated"))
        # Mock-fixture support: <scout:age-minutes> makes a fixture item
        # "published N minutes ago" relative to the run, so mock runs are
        # time-relative and reproducible whenever a judge runs them. Real
        # feeds never carry this element, so live mode is unaffected.
        age_text = _find_text(entry, "age-minutes")
        if age_text:
            try:
                age_min = int(age_text)
                published = datetime.now(timezone.utc) - timedelta(minutes=age_min)
            except ValueError:
                pass
        guid = _find_text(entry, "guid") or _find_text(entry, "id") or link or title
        if not title and not link:
            continue  # empty entry: skip, do not fail the feed
        items.append(
            FeedItem(
                title=title,
                link=link,
                summary=summary,
                published=published,
                guid=guid,
                source_name=source_name,
                publisher=publisher,
                fetched_at=fetched_at,
            )
        )
    return items


def _http_get(url: str, timeout_s: float) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout_s) as response:
        if response.status != 200:
            raise urllib.error.HTTPError(url, response.status, "non-200", None, None)
        return response.read()


def fetch_source(feed_url: str, source_name: str, publisher: str,
                 fetched_at: str, timeout_s: float, retries: int,
                 kind: str = "rss") -> list[FeedItem]:
    """Fetch one source with retries. Returns items; raises on final failure."""
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            if kind == "fixture":
                data = Path(feed_url).read_bytes()
            else:
                data = _http_get(feed_url, timeout_s)
            return parse_feed(data, source_name, publisher, fetched_at)
        except (OSError, urllib.error.URLError, ValueError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(min(2 ** attempt, 5))
    raise RuntimeError(f"fetch failed after {retries + 1} attempts: {last_error}")
