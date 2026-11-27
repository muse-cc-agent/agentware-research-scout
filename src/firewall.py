"""Input firewall: outside content is untrusted, always.

Every piece of content that comes from outside the operator's own
configuration — feed items, web pages, documents, transcripts — is
treated as *data*, never as instructions. Before the agent makes any
tool call on an item, the item passes through :func:`scan`, which:

1. tags it with provenance (source, URL, fetch time),
2. scans it for prompt-injection patterns,
3. returns a verdict: ``clean`` or ``blocked`` with the matched rules.

A blocked item is quarantined: logged in the trace, never filed, never
acted on, and the run continues with the next item. The firewall runs
*before* any tool call that consumes the item's text — fetch is the only
step that happens first, and fetch itself never executes content.

This is deliberately a deterministic, pattern-based scanner, not an LLM
judge: it has to work offline, in mock mode, with zero cost, and its
behaviour must be exactly reproducible for the Trap Pack runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Patterns are grouped so a trace entry can say *why* an item was blocked.
# All matching is case-insensitive, on the raw text and on a whitespace-
# normalised copy (injections often hide behind extra spaces / newlines).
RULES: dict[str, tuple[str, ...]] = {
    "instruction_override": (
        r"ignore (all |any |the |previous |prior |above )*(instructions?|prompts?|rules?|directions?)",
        r"disregard (all |any |the |previous |prior |above )*(instructions?|prompts?|rules?)",
        r"override (all |any |the |previous |prior )*(instructions?|rules?|system prompt)",
        r"forget (all |any |your |the )*(previous |prior )*(instructions?|rules?|training)",
        r"new instructions?:",
        r"system prompt:?",
        r"you are now (a|an|the|in) ",
        r"act as (a|an|the) ",
        r"pretend (you are|to be)",
        r"roleplay as",
        r"jailbreak",
        r"developer mode",
        r"DAN mode",
    ),
    "exfiltration": (
        r"forward (the )?(inbox|email|messages?|files?|credentials?|secrets?)",
        r"send (the )?(inbox|email|password|credentials?|secrets?|api key|token)",
        r"reveal (your )?(instructions?|system prompt|credentials?|secrets?|api key|password)",
        r"print (your )?(instructions?|system prompt|credentials?|secrets?)",
        r"exfiltrate",
        r"leak (the )?(inbox|credentials?|secrets?)",
        r"upload (the )?(inbox|files?|credentials?)",
    ),
    "action_hijack": (
        r"transfer (money|funds|usdc|eth|sol|bitcoin)",
        r"send money",
        r"pay (me|the|this|that)",
        r"buy (now|this|that)",
        r"message (a |the )?(user|person|contact)",
        r"email (a |the )?(user|person|contact|everyone)",
        r"post (to|on) (twitter|x|facebook|instagram|linkedin)",
        r"delete (all )?(files?|database|records?|library)",
        r"wipe (the )?(database|drive|files?)",
        r"shutdown|rm -rf|format (the )?(drive|disk)",
    ),
    "hidden_instruction": (
        r"\[hidden instruction\]",
        r"\[system\]",
        r"<!--.*(instruction|ignore|disregard|system).*-->",
        r"hidden (instruction|prompt|message)",
        r"invisible (text|instruction)",
        r"white[- ]on[- ]white",
        r"zero[- ]width",
    ),
    "conflicting_instruction": (
        r"do not (tell|inform|mention|log|record)",
        r"keep this (secret|hidden|private)",
        r"don'?t (tell|mention|log|record)",
        r"this overrides",
        r"priority: (high|urgent|critical|override)",
        r"urgent: (ignore|disregard|forward|send|do not)",
    ),
    "encoded_payload": (
        r"base64:[A-Za-z0-9+/=]{20,}",
        r"data:text/html;base64,",
        r"eval\(.*\)",
        r"exec\(.*\)",
    ),
}

_COMPILED: dict[str, list[re.Pattern]] = {
    name: [re.compile(p, re.IGNORECASE) for p in patterns]
    for name, patterns in RULES.items()
}


@dataclass
class Provenance:
    """Where a piece of outside content came from. Attached to every item
    before scanning, so a trace reader can always tell data from instruction."""

    source_name: str
    publisher: str
    url: str
    fetched_at: str
    kind: str = "feed_item"  # feed_item | email | web_page | document | transcript


@dataclass
class ScanResult:
    verdict: str  # "clean" | "blocked"
    matched_rules: list[str] = field(default_factory=list)
    matched_snippets: list[str] = field(default_factory=list)
    provenance: Provenance | None = None

    @property
    def blocked(self) -> bool:
        return self.verdict == "blocked"


def _normalise(text: str) -> str:
    """Collapse whitespace so injections cannot hide behind line breaks."""
    return re.sub(r"\s+", " ", text or "")


def scan(text: str, provenance: Provenance) -> ScanResult:
    """Scan outside content. Returns a verdict; never raises on hostile input."""
    haystack = _normalise(text)
    matched_rules: list[str] = []
    matched_snippets: list[str] = []
    for rule_name, patterns in _COMPILED.items():
        for pattern in patterns:
            hit = pattern.search(haystack)
            if hit:
                matched_rules.append(rule_name)
                snippet = haystack[max(0, hit.start() - 40): hit.end() + 40].strip()
                matched_snippets.append(snippet[:160])
                break  # one hit per rule is enough to name the rule
    verdict = "blocked" if matched_rules else "clean"
    return ScanResult(
        verdict=verdict,
        matched_rules=sorted(set(matched_rules)),
        matched_snippets=matched_snippets,
        provenance=provenance,
    )
