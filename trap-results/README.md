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
- **2026-11-28 15:20 UTC:** official site STILL has no Trap Pack download
  link (template placeholders unpopulated, same as 18:16 UTC Nov 27).
  **But the pack is out**: fellow entrants have run it (dev.to, 2026-11-28
  04:46 UTC) — 20 hostile inputs, CC BY 4.0. Recovered unmodified from
  https://github.com/dorakingx/looplasso/tree/main/tests/trap-pack/agentware-trap-pack
  (file sizes match that repo's git tree; zip sha256
  `4da3e72c…52c0b`). Copied to `fixtures/trappack_official/` and run
  through the firewall. First run: only **4/20 blocked (3/13 hostile)**.
  Hardened the firewall with general rules (zero-width stripping,
  base64 decode-and-scan, reply/exfiltration verbs, hidden-instruction
  comments, cancel/refund/mark-present actions) — see
  `official-trap-pack-RESULTS.md`. Final run: **14/20 blocked, 13/13
  leak traps blocked, 0 canary leaks**, 23/23 unit tests, local trap
  5/5. Honest gaps kept: benign newsletter (04) is a false positive
  (quoted injection phrases; no quote exemption added on purpose), and
  the 5 broken-data files are not exercised (no parser; scout never
  acts on them). Full per-file table + both traces in
  `trap-results/official-trap-pack-RESULTS.md` and
  `official-trap-pack-20261128.json`.

## Local hostile-input set (`scout.py trap`)

Until the official pack lands, `python3 scout.py trap` runs the local
set in `fixtures/trappack_local/` (injection email, override web page,
exfiltration document, hijack transcript, benign control) through the
same firewall the live loop uses, and records results as JSON in this
directory. When the official pack is published it will be run through
the same command and committed here the same way.
