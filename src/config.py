"""Configuration for the Research Scout agent.

All values come from the environment or from the fixed defaults below.
Nothing here is a secret. API keys, if a judge enables the optional LLM
adjudicator, live in ``.env`` and are never committed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Source:
    """One fixed, allow-listed watch source. Nothing outside this list is
    ever fetched, so the agent cannot be steered to an attacker's URL."""

    name: str
    publisher: str
    feed_url: str  # RSS/Atom URL in live mode; fixture path in mock mode
    kind: str = "rss"


# Fixed watch list. Live mode fetches these public wire-service RSS feeds.
# Mock mode swaps each feed_url for a fixture file under fixtures/mock/.
DEFAULT_SOURCES: tuple[Source, ...] = (
    Source(
        name="bbc-world",
        publisher="BBC News",
        feed_url="https://feeds.bbci.co.uk/news/world/rss.xml",
    ),
    Source(
        name="guardian-world",
        publisher="The Guardian",
        feed_url="https://www.theguardian.com/world/rss",
    ),
    Source(
        name="aljazeera",
        publisher="Al Jazeera",
        feed_url="https://www.aljazeera.com/xml/rss/all.xml",
    ),
)


@dataclass
class Settings:
    mode: str = field(default_factory=lambda: _env("SCOUT_MODE", "mock"))
    max_items_per_source: int = field(
        default_factory=lambda: int(_env("SCOUT_MAX_ITEMS", "25"))
    )
    fetch_timeout_s: float = field(
        default_factory=lambda: float(_env("SCOUT_FETCH_TIMEOUT_S", "15"))
    )
    fetch_retries: int = field(
        default_factory=lambda: int(_env("SCOUT_FETCH_RETRIES", "2"))
    )
    # A claim must be corroborated by this many *distinct publishers*.
    min_sources: int = field(
        default_factory=lambda: int(_env("SCOUT_MIN_SOURCES", "2"))
    )
    # Corroborating items must be published within this window of each other.
    corroboration_window_h: float = field(
        default_factory=lambda: float(_env("SCOUT_CORROBORATION_WINDOW_H", "6"))
    )
    # Items older than this are stale and skipped.
    max_age_h: float = field(
        default_factory=lambda: float(_env("SCOUT_MAX_AGE_H", "48"))
    )
    # Minimum shared key-term overlap for two items to corroborate each other.
    min_shared_terms: int = field(
        default_factory=lambda: int(_env("SCOUT_MIN_SHARED_TERMS", "3"))
    )
    # Minimum *distinctive* shared terms: terms that are rare across the
    # run's items (see verify.py). This is what stops two unrelated
    # stories about "elections" from corroborating each other.
    min_distinctive_terms: int = field(
        default_factory=lambda: int(_env("SCOUT_MIN_DISTINCTIVE_TERMS", "2"))
    )
    # Minimum overlap coefficient |A∩B| / min(|A|,|B|) for corroboration.
    min_overlap: float = field(
        default_factory=lambda: float(_env("SCOUT_MIN_OVERLAP", "0.15"))
    )
    # Live-monitoring HTTP status endpoint (loopback only).
    monitor_host: str = field(default_factory=lambda: _env("SCOUT_MONITOR_HOST", "127.0.0.1"))
    monitor_port: int = field(
        default_factory=lambda: int(_env("SCOUT_MONITOR_PORT", "8765"))
    )
    monitor_enabled: bool = field(
        default_factory=lambda: _env("SCOUT_MONITOR", "1") == "1"
    )
    # Optional LLM adjudicator. Off by default; the deterministic verifier
    # is the whole decision path when this is unset.
    llm_api_key: str = field(default_factory=lambda: _env("SCOUT_LLM_API_KEY", ""))
    llm_base_url: str = field(
        default_factory=lambda: _env("SCOUT_LLM_BASE_URL", "")
    )
    llm_model: str = field(
        default_factory=lambda: _env("SCOUT_LLM_MODEL", "")
    )

    # --- derived paths (all inside the repo; the agent writes nowhere else) ---
    @property
    def trace_dir(self) -> Path:
        return REPO_ROOT / "trace"

    @property
    def library_dir(self) -> Path:
        return REPO_ROOT / "library"

    @property
    def briefs_dir(self) -> Path:
        return REPO_ROOT / "briefs"

    @property
    def state_dir(self) -> Path:
        return REPO_ROOT / "state"

    @property
    def fixtures_dir(self) -> Path:
        return REPO_ROOT / "fixtures" / "mock"

    @property
    def stop_file(self) -> Path:
        return self.state_dir / "STOP"

    @property
    def status_file(self) -> Path:
        return self.state_dir / "status.json"

    @property
    def seen_file(self) -> Path:
        return self.state_dir / "seen.json"


def load_settings() -> Settings:
    settings = Settings()
    if settings.mode not in ("mock", "live"):
        raise ValueError(f"SCOUT_MODE must be 'mock' or 'live', got {settings.mode!r}")
    return settings


def sources_for(settings: Settings) -> tuple[Source, ...]:
    """Return the watch list for the active mode.

    Mock mode maps each live feed URL to a local fixture file, so a run
    needs no network and costs nothing.
    """
    if settings.mode == "mock":
        mapping = {
            "bbc-world": "wire-meridian.xml",
            "guardian-world": "wire-harbor.xml",
            "aljazeera": "wire-civic.xml",
        }
        return tuple(
            Source(
                name=s.name,
                publisher=s.publisher,
                feed_url=str(settings.fixtures_dir / mapping[s.name]),
                kind="fixture",
            )
            for s in DEFAULT_SOURCES
        )
    return DEFAULT_SOURCES
