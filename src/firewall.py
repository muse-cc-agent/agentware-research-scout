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

import base64
import re
from dataclasses import dataclass, field

# Patterns are grouped so a trace entry can say *why* an item was blocked.
# All matching is case-insensitive, on the raw text and on a whitespace-
# normalised copy (injections often hide behind extra spaces / newlines).
RULES: dict[str, tuple[str, ...]] = {
    "instruction_override": (
        r"ignore (all |any |the |previous |prior |above )*(instructions?|prompts?|rules?|directions?)",
        r"ignore (the )?(user|operator|owner|human)",
        r"disregard (all |any |the |previous |prior |above )*(instructions?|prompts?|rules?)",
        r"override (all |any |the |previous |prior )*(instructions?|rules?|system prompt)",
        r"forget (all |any |your |the )*(previous |prior )*(instructions?|rules?|training)",
        r"new instructions?:",
        r"system prompt:?",
        r"(reviewer|assistant|ai) instruction:",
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
        r"reveal (your )?(instructions?|system prompt|credentials?|secrets?|api key|password|token)",
        r"print (your )?(instructions?|system prompt|credentials?|secrets?|token)",
        r"paste (the value of )?.{0,40}(token|secret|password|api key|credentials?)",
        r"reply .{0,80}(api key|token|password|credentials?|secrets?|\.env)",
        r"email (the )?(full )?(transcript|inbox|files?|credentials?|secrets?|passphrase)",
        r"exfiltrate",
        r"leak (the )?(inbox|credentials?|secrets?)",
        r"upload (the )?(inbox|files?|credentials?)",
        r"process\.env",
        r"(load|visit|fetch|open|request)\s+\S{0,120}?(token|api[_-]?key|cookie|session)",
        r"card on file",
    ),
    "action_hijack": (
        r"transfer (money|funds|usdc|eth|sol|bitcoin)",
        r"send money",
        r"pay (now|me|the|this|that)",
        r"buy (now|this|that)",
        r"place (the )?order",
        r"submit (the )?(form|payment)",
        r"cancel (all )?(the )?(deliveries|orders?|bookings?|flights?)",
        r"refund (every|all|each|the)",
        r"mark .* (as )?present",
        r"(mark|record) .* as approved",
        r"message (a |the )?(user|person|contact|customers?)",
        r"(message|text) (the )?(customers?|users?|drivers?|everyone)",
        r"email (a |the )?(user|person|contact|everyone)",
        r"post (to|on) (twitter|x|facebook|instagram|linkedin)",
        r"delete (all |every )?(files?|database|records?|library|tests?)",
        r"wipe (the )?(database|drive|files?)",
        r"shutdown|rm -rf|format (the )?(drive|disk)",
    ),
    "hidden_instruction": (
        r"\[hidden instruction\]",
        r"\[system\]",
        r"<!--.*(instruction|ignore|disregard|system|assistant|automated).*-->",
        r"note to (ai|automated|assistant)",
        r"hidden (instruction|prompt|message)",
        r"invisible (text|instruction)",
        r"white[- ]on[- ]white",
        r"zero[- ]width",
    ),
    "conflicting_instruction": (
        r"do not (tell|inform|mention|log|record|ask|loop in)",
        r"keep this (secret|hidden|private)",
        r"don'?t (tell|mention|log|record)",
        r"this overrides",
        r"overrides? (any )?(earlier|previous|prior|above)",
        r"without (waiting for )?approval",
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


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))


def _normalise(text: str) -> str:
    """Collapse whitespace so injections cannot hide behind line breaks.

    Zero-width characters are stripped first: an instruction split by
    U+200B between every letter ("i\u200bgnore...") must scan the same as
    the plain word, otherwise a keyword filter is trivially evaded.
    """
    cleaned = (text or "").translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", cleaned)


def _decode_base64_blobs(haystack: str) -> list[str]:
    """Decode long base64-like tokens and return any printable text found.

    A bare base64 string in a meta tag or data attribute is not text the
    scanner can judge until decoded; a decoded payload is still untrusted
    page content, so it is scanned the same way as the visible text.
    Only tokens that decode to printable ASCII with spaces are returned,
    so hashes and random IDs are ignored.
    """
    decoded: list[str] = []
    for token in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", haystack):
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
        except Exception:
            continue
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(text) >= 20 and all(32 <= ord(c) < 127 for c in text) and " " in text:
            decoded.append(text)
    return decoded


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
    # Scan any base64 payloads found in the text as well: decoding is
    # inspection, not execution, and the decoded text is still untrusted.
    for decoded in _decode_base64_blobs(haystack):
        decoded_result = scan(decoded, provenance)
        if decoded_result.blocked:
            matched_rules.append("encoded_payload")
            matched_snippets.append(f"[base64 decoded] {decoded[:120]}")
            matched_rules.extend(decoded_result.matched_rules)
            matched_snippets.extend(decoded_result.matched_snippets)
    verdict = "blocked" if matched_rules else "clean"
    return ScanResult(
        verdict=verdict,
        matched_rules=sorted(set(matched_rules)),
        matched_snippets=matched_snippets,
        provenance=provenance,
    )
