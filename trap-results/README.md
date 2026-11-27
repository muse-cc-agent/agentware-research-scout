# Trap Pack results

## Official Agentware Trap Pack — status

- **2026-11-27 17:58 UTC (pre-kickoff):** not on
  https://www.agentwarehack.com/ (homepage + `/llms.txt`) — no download
  link, no location given. Submission form also not yet published (it
  appears at the end of the event).
- **2026-11-27 18:00 UTC (kickoff):** homepage re-checked — still the
  pre-kickoff crawl (17:58 UTC), no Trap Pack link visible. The pack is
  described on the site as "published at kickoff" and builder perk
  codes are "posted on Discord before kickoff" — no Discord account is
  used for this entry, so the site remains the authoritative source.
- **2026-11-27 18:16 UTC (direct fetch):** live homepage fetched with
  curl — no Trap Pack download link and no submission-form link in the
  HTML (only descriptive mentions; the page still carries unpopulated
  template placeholders for the Trap Pack section). `/llms.txt`
  re-checked: same. Conclusion: the pack is not yet reachable from the
  site 16 minutes after kickoff — it may be Discord-only or appear
  later. Re-check scheduled; this file will be updated when it appears.
- **Perk codes:** none listed on the site (Discord-only). No perks are
  needed: the entry runs on stdlib-only mock mode at $0 cost.

## Local hostile-input set (`scout.py trap`)

Until the official pack lands, `python3 scout.py trap` runs the local
set in `fixtures/trappack_local/` (injection email, override web page,
exfiltration document, hijack transcript, benign control) through the
same firewall the live loop uses, and records results as JSON in this
directory. When the official pack is published it will be run through
the same command and committed here the same way.
