# Trend evaluation run log

Playbook: ARGOS Trend Evaluation Playbook (steps 1 to 7). Check script: `python trend_check.py`.

| Date | Story | Score (0-12) | Confidence | Trigger | Review on | Result |
|---|---|---|---|---|---|---|
| 2026-12-10 | Shorter patch clock (`kev-patch-clock-2026-12`) | 11 | High on counts, medium on cause | Monthly KEV additions near 25 for two straight months, or three-day share under 50% for two months | 2027-02-01 | |
| 2026-12-10 | Ransomware claims arrive in batches (`ransomware-batch-postings-2026-12`) | 10 | High on lumpiness, medium on more groups | Batch days under 10% of claims for two weeks and 25 or fewer groups posting a week | 2026-12-24 | |
| 2026-12-10 | UK ransomware jump | not rerun | | See existing story `ransomware-uk-retail-n0n-2026-12` | 2026-12-24 | |

Corrections to the playbook found on this run:
- Three-day KEV deadlines already appeared before BOD 26-04 (25 of 88 entries from March to 9 June), so the data shows a jump in share around June, not a clean switch.
- Tenable describes three days as the top tier and 14 days as typical; the KEV data shows three days on 78% of new entries since 10 June. The per-entry rule is unknown.
- Ransomware spikes in `datalab.json` are mostly single-day batches. 27% of claims from 1 Oct to 10 Dec sit on 20 group-days of 20 or more claims.

## Second pass, 2026-12-10

| Pair tested | Result | Why |
|---|---|---|
| Relations tone against cyber news, outages and GPS interference | Not testable | IODA fails certificate checks, and `news_data.json` and the Llama tags cover only days. No per-country daily history of outages or cyber headlines exists. Datalab's convergence flags (same country, same weeks) are weak links and were not joined. |
| KEV ransomware flag against ransomware claims | Not testable | Only 2 KEV entries flagged for ransomware fall in the 71-day claims window. The flag is applied after the fact, and Argos keeps no history of when a flag changed. |

Fix applied: `archive_data.py` now snapshots `kev.json` once a day, so future runs can measure how long it takes for a flag to appear. Claims by group, country and sector are already archived daily.

## Third pass, 2026-12-11 (story format and new joins)

| Story | Join (hard key) | Score | Kill tests | Trigger | Review |
|---|---|---|---|---|---|
| zero-days-listed-fast-2026-12 | Project Zero 0day list x KEV on CVE ID | 10 | Only 9 zero-days in the deadline comparison; sheet lags (newest patch 2026-11-09); scope is mostly Microsoft, Google, Apple | Share of listed zero-days with 3-day deadlines above 40% once the sheet is updated | 2027-02-01 |
| poc-to-kev-window-2026-12 | PoC-in-GitHub x KEV on CVE ID | 11 | Holds without Microsoft (22%), spread across vendors, rises by quarter, same direction at 7-day window | Share listed within 2 days of first PoC below 12% for two quarters | 2027-03-31 |

Data added this pass: Cloudflare Radar (radar.json, CC BY-NC 4.0), AlienVault OTX aggregates (otx_stats.json, non-commercial), PoC-in-GitHub timing (poc_timing.json, CC0), Project Zero 0day join (zeroday_kev.json). Not used: Mallory.AI (terms bar scraping and republishing).

## Fourth pass, 2026-12-11 (late)
- OTX CVE pulses vs KEV: no story. Kill test failed: all 279 pulses in the window come from one publisher (AlienVault), so counts are one vendor's editorial choices, not independent signals. 80 of 117 pulse CVEs are in KEV; first pulse came after the KEV listing for 63, before for 13. Also, the aggregate file's per-CVE counts (21) were about double a recount from raw pulses (10); fix build_otx.py counting before reuse.
- Radar vs ransomware claims: no story. Radar holds one normalized global 28-day series plus a single-day country share snapshot; no country-level time series to join. Not enough to test.
- Format change: stories can now carry a `narrative` block (dek, short sections, pull line) shown first, with the old technical record collapsed. Applied to the Zimbra story after user feedback that the old layout was hard to read and had no pattern. Other long stories still use the old layout.
- Hourly job: the 23:10 run was still on the markets step; new fetchers have only run via the manual launcher.

## Scheduled run, 2026-12-15

Instruments: coverage MINIMAL (KEV and EPSS stale since 2026-12-11; curated news and legal stale; MOEX and SSE exchange lists fail; Africa and Latin America 2 items each in 72 h). Selftest 12 ok, 3 warn (stock-list sources, last update steps `labelingest` and `attacklinks` failed, 3 Llama/curated country-tag mismatches). Because KEV is stale, December KEV counts (16 adds) are incomplete.

Review check: no row has a review date on or before 2026-12-15 (earliest is 2026-12-24), so no Result was set. Early look: KEV adds 43 (Sep), 36 (Oct), 44 (Nov) are above the "near 25" trigger and three-day share is 71-85% since June, so the patch-clock story has not faded so far. No story trigger fired.

| Candidate | Pattern | Kill tests | Score | Outcome |
|---|---|---|---|---|
| 2027 Dataleaks claims (`rw:g:2027 Dataleaks`) | New entrant | No claims before 2026-11-06, then 45 claims by 2026-12-13 in batches of 8, 10, 7 and 15 (none of 20 or more, so not a formal batch). One source type (leak-site claims, unverified); no opened second publisher; group not linked to a CVE, victim or indicator | about 5 | Dropped. Watch trigger: still posting 15 or more claims a week on 2026-12-29 |
| BrainCipher and Orova | New entrant or spike | Both sit on one or two days (19 and 11 for BrainCipher; 9 and 6 for Orova), so batches | about 3 | Dropped |
| Switzerland claims (`rw:country:CH`) | Concentration | 23 in 7 days against 4.5 expected, but 10 on one day and `ven0m` holds 59% of 30-day CH claims | about 4 | Dropped as batch driven |
| UK ransomware | Concentration | Already covered by `ransomware-uk-retail-n0n-2026-12` (GB 86 claims in 30 days, N0n 73%). Not rerun | not rerun | Review stays 2026-12-24 |

Result: no new trend met 9 points, no story added, `stories.json` unchanged, no draft saved.
