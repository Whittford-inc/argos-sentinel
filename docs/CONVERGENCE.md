# Converging signals and gaps

`build_convergence.py` (stdlib only) writes `convergence.json` from data already in the repo. `convergence.html` shows it
(also a Cyber view and a Data Lab tab). Run it alone: `python3 build_convergence.py [--dry-run] [--asof YYYY-MM-DD]`.
`update_all.py` runs it fail-soft (optional step, 120 s timeout, writes a temp file then renames). Tests: `python3 tests/test_convergence.py`.

**Wording rule.** These are "converging signals", never a risk score or threat level. Every row says *A lead for review, not a verdict.*
Co-mention in an article is not attribution. Reported origin and sponsor are reported by public sources, not proof.

## Inputs
`actor_links.json` (ATT&CK groups, techniques, software), `actor_origin.json` (reported country and sponsor), `kev.json`, `vulnrichment.json`
(CC0), `world_news.json`, `cyber_rss.json`, `stories.json` (first cited http source), `legal_items.json`, `threat_feeds.json` (ransomware.live aggregate).
Text is used for matching only. Nothing from an article is copied into the output.

## Actor matching
Whole-word, case-sensitive, names of 4+ letters. An alias shared by two actors is dropped. Ambiguous words need context ("Play ransomware",
"Cobalt Group", not "Plug and Play" or "Cobalt Strike"). Government bodies (names with directorate, signals, agency, ministry, command, bureau, NSA, CIA)
are not matched, because mentions are usually defenders.

## Signals (window: 90 days for actors, 14 days for clusters, 60 days for geopolitics)
| Type | Rule | Score (0-100, parts shown on every row) |
|---|---|---|
| actor_cve | Actor and a KEV CVE in the same item | KEV listing 30, active exploitation 10, publishers 10/20/30, recency 15/8/3, KEV added within 30 days 10. Hub down-weight -50% if the CVE is named with more than 4 actors; roundup down-weight -25% if every item names 3+ actors |
| choke | 3+ recently reported actors share a technique or tool used by under about 30% of ATT&CK groups (rarity weight ln(N/df) at least 1.2); or a KEV CVE named with 3+ actors in 2+ items | 100 x (1 - e^(-actors x rarity / 12)). The earlier 10 x actors x rarity hit the cap for dozens of rows once more actors had reporting. A technique every group uses scores 0 |
| cluster | Country: 5+ ransomware claims in 14 days plus at least one other kind (cyber reports for the country, reported actors based there). Sector: 5+ claims plus keyword-matched cyber reports | Claims (log scaled), groups, reports, actors, surge (7 days vs the 7 before) |
| geo | Conflict, trade or sanctions items for a country (60 days) plus recently reported actors based in or sponsored by it | Items, item kinds, actors, actor recency |

`basis` is `documented` only when at least one evidence item is from a primary publisher (government or the vendor that owns the product); otherwise
`inferred`. Every current signal is labelled inferred unless a primary publisher is in the evidence. A signal with one source is labelled
**single source**. The build fails if any signal has no http(s) evidence link.

**Reports read by hand (`actor_research.json`, added 2026-12-24).** A CVE counts for an actor only if the entry lists it under `cves`, which means
the page itself says that actor used it; a CVE merely printed on the page does not count. These pairs use a 12-month window (they score the lowest
recency points), text-matched pairs stay at 90 days. If the publisher adds a caveat it is shown in the evidence. For `actor_cve`, the KEV record
confirms the flaw and not the actor, so it does not count when deciding whether a flag is **single source**.

## Gaps
No reporting in the held data; techniques but no reporting; no reported country; countries with claims but no tracked actor; no actor-by-sector
data (stated plainly: it does not exist here); KEV entries with no advisory item; techniques no story maps; stale sources. A check that finds
nothing says "none found".

## Limits and failure modes
- Ransomware claims come from one aggregator with no per-claim URL. They are unverified claims and the evidence link is the aggregator front page.
- The news window is short (world_news starts 2026-03-16, security press headlines cover about two days), so "no reporting" gaps are a floor on our
  coverage, not a statement about the world, and few actors are "active". Work Stream A (per-actor reporting) widens this.
- Sector matching is keyword based and can hit consumer fraud stories. The US always has the most claims; read the surge line, not the size.
- Story items use the first cited source as the link, not the story page.
- Choke points say several recent actors use a technique. They do not say each used it recently.
- Weights are judgement, not fitted. No back-test exists yet.
