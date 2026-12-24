# STATUS (updated 2026-12-17, run 1 of the overnight series)

## Shipped (merged into PC main, push pending)
- First deliverable: converging signals and gaps. `build_convergence.py` -> `convergence.json` (37 signals: {'actor_cve': 0, 'choke': 16, 'cluster': 20, 'geo': 1}); `convergence.html` (filters by signal type, country, sector, date, documented only; each row opens score breakdown, evidence list and an evidence graph); Cyber hub view "Converging signals"; Data Lab tab "Converging signals".
- Wired into `update_all.py` as one optional step before the self-test (fail-soft, 120 s timeout, temp file then rename). CI file `ci/refresh-data.yml` NOT changed.
- `tests/test_convergence.py` (11 tests: rarity and hub weighting, ambiguous-name guard, fixed sample flags, no-source build failure, single-source label, "none found"). All pass. Existing tests unchanged and passing.
- docs/CONVERGENCE.md (method, weights, limits), docs/IDEAS.md (27 ideas, 5+ bold), docs/RUNLOG.md.

## Hand-check of 10 flags (against the item text held in the repo; live pages not re-opened this run)
Checked: choke Tor, T1657, T1219, T1110, T1486; cluster US, Healthcare, GB, Financial Services; geo IR. Evidence headlines do name the actors and topics claimed; counts match the ransomware aggregator rows.
False positives found and fixed: "Cobalt" (Cobalt Group) matched Cobalt Strike; "Play" matched "Universal Plug and Play"; Australian Signals Directorate (a defender) matched as an actor. This removed the only actor+CVE flag (it was the Cobalt one), so actor_cve is now 0 and shown as 0, not padded. Also fixed an unclear tool evidence title.
Remaining weaknesses: sector keyword match can pick consumer-fraud stories; US cluster is mostly baseline volume; only 8 actors have reporting in the held news window, so choke points lean on ransomware crews.

## Gaps found now (from convergence.json)
no reporting in held data 172/178; no reported country 66/178; KEV adds with no advisory item 33/69; techniques no story maps 341/515; stale: Legal items: 16 days old (limit 14 days).

## Run 2 (2026-12-17 ~04:00Z, still no PC folder)
- `build_actor_reporting.py` -> `actor_reporting.json`: items already in the repo that name each actor, with URL, date, publisher and the repo summary; "none_found" when empty. Same matching guards as the convergence builder. 3 tests. Wired into update_all.py (optional, fail-soft). Result: 8 actors with reporting, 17 articles. Not yet shown on the Actors page (next step: edit the actors page generator, not generated files).
- docs/ONTOLOGY.md draft v0.

## Work Stream A coverage table (actor intelligence): STARTED ONLY WITH EXISTING DATA
Actors with reporting from held data: 8 of 949 (17 articles); no new web research or indicators yet. Indicators 0.
Actors done 0 of 178; articles 0; indicators 0; technique links come from ATT&CK only; actors with "none found": all not yet researched.

## Run 6 (2026-12-17 ~12:10Z)
- Cleared stale git locks and old bundle temp files on the PC (delete permission granted). PC working tree still holds ~262 files of hourly-refresh data changes (plus CRLF noise); origin has a `data` branch from the refresh job. Not committed to main by this run.
- New: `build_correlations.py` -> `correlations.json` (186 inferred actor-to-actor links across 99 of 178 groups; 11 hub techniques and 5 hub tools excluded; 2 possible duplicates by alias clash). Score breakdown, sources and "inferred, not proof" on every link; build fails on fewer than 2 sources. 7 tests in tests/test_correlations.py pass. Wired into update_all.py as one optional fail-soft step (ci/refresh-data.yml unchanged). Method and limits: docs/CORRELATIONS.md.
- Skeptic pass: first scoring saturated at 100 for large groups and small tool-only pairs; fixed with an overlap coefficient, an evidence guard and a 70 cap for single-kind evidence. Not yet shown in any page.

## Run 7 (2026-12-18 ~06:15Z)
- `correlations.html` shows correlations.json: ranked inferred links, filters (name, min score, min sources, origins-conflict), expandable evidence table with rarity weights and source links, possible-duplicate list, excluded hubs. Data Lab has a new "Correlations" tab (iframe). All existing tests pass. Next step 0 is done; known gap: duplicate rows show an ID where the group has no link (names come from links only).

## Problems and decisions
- PC folder was not connected this run (no connectedFolders), so no PC STATUS/RUNLOG to resume from and no bundle merge on the PC. Worked from the GitHub clone; delivery is a git bundle attached to the session.
- selftest fails on spaceweather.json (JSONDecodeError): pre-existing on unmodified main; not touched.
- Console 404s for labels_all/index.json and agg.json: pre-existing, absent from the clone.
- apple.css defines global `.bar`, `.row`, checkbox and details styles; convergence.html uses its own class names and buttons.
- Decision: stories link to their first cited http source, not a story page, because the story page URL scheme was not verified.

## Skills worth adding
None vetted this run (no skill search was done; nothing installed).

## Next 10 steps (run 6 update: step 5 started; UI for correlations is next)
0. (Data Lab done run 7) Show correlations on the Actors page; add group names to the duplicates list.
1. Merge this branch on the PC and push. 2. Show actor_reporting.json on the Actors page. 2b. Work Stream A web research for the most active ATT&CK groups (sourced articles, summaries, indicators with URLs). 3. docs/ONTOLOGY.md and typed links in argos_entities.py. 4. Evidence panel "why are these linked" in the Data Lab graph. 5. Derived correlations builder (shared techniques/tools/CVEs with rarity). 6. Hub down-weight lists. 7. Export (STIX, MISP, Navigator, CSV) with format tests. 8. Case board in URL. 9. Skeptic mode toggle. 10. Back-test of converging signals once history exists.

## Run 19a (2026-12-19 ~06:15Z) - no code shipped
- PC HEAD d4e8e6c equals the cloud clone and the last pushed state is unknown (push still pending per earlier runs).
- PC holds UNCOMMITTED work from another session (about 04:14Z, not in RUNLOG): export.html, argos_export.js (STIX/MISP/Navigator/CSV), datalab_query.js and tests, docs/EXPORT.md, docs/CONVERGENCE.md, convergence.html, plus edits to datalab_search.js and smoke_hubs.py. Left untouched this run to avoid colliding with it. Next run: run tests/export.test.js and tests/datalab_query.test.js, then commit on a branch. Note convergence.html and docs/CONVERGENCE.md are untracked, so earlier "merged" claims for them are not true in git.
- Stale .git/index.lock (0 bytes, 04:14Z, no git process running) and argos-run19.bundle.tmp on the PC: need delete permission to clear before committing.
- Work Stream A research attempt: only 1 of 3 CISA advisory pages opened (AA24-038A, Volt Typhoon); the other two returned 4xx and the fetched text was partly a summary with an unconfirmed release date. Per the sourcing rules nothing was stored. Next: try ncsc.gov.uk, justice.gov or vendor pages and confirm dates on the page itself.

## Run 19c (2026-12-19 ~11:00Z)
- Committed and merged to PC main (fast-forward, 5770581): export.html + argos_export.js (STIX 2.1, MISP, ATT&CK Navigator, CSV; 1217 checks pass), datalab_query.js (33 checks pass), convergence.html, docs/EXPORT.md, docs/CONVERGENCE.md. This corrects the earlier note that convergence.html was untracked.
- Browser check (cloud clone, headless): export, convergence, correlations, actors pages load with no console errors; datalab.html has the two known 404s (labels_all/index.json, agg.json). jsdom is absent so page-level export tests were skipped.
- CI diff: update_all.py and ci/refresh-data.yml have no changes versus origin/main in this commit. Push is PENDING (cannot push from here; the hourly job or PUSH-TO-GITHUB.bat does it).
- Next: add export/convergence to argos_nav.js if not linked; Work Stream A research with pages opened and dates confirmed on the page.

## Run 20a (2026-12-20 ~08:15Z)
- Lock was released (2026-12-19T15:57Z); PC and clone in sync at ad56538. PC tree holds uncommitted hourly-refresh edits (argos_hero.js, argos_ux.js, datalab.html, honeypot.html, hotsheet.html, stories.json); this run touches none of them.
- Shipped on branch overnight/caseboard-1220: account-free case board (IDEAS #10, capability 7). `argos_case.js` (logic, node-testable), `case.html` (page), `tests/case.test.js` (37 checks). The case lives in the URL fragment (`#c=`) and in exported/imported JSON only; nothing is stored or sent. Guards: a "documented" link needs an http(s) source URL (otherwise use lead); leads are labelled "inferred, not proof"; hostile fragments/files are sanitized (type whitelist, length caps, http(s)-only URLs, item/link caps); suggestions come from correlations.json and are always added as lead.
- Browser check (headless Chromium): add actor/CVE, note with HTML (rendered as text), link, reopen from URL, briefing; no console errors. Quick-jump entries added in argos_nav.js for case board, converging signals and correlations. Existing tests pass (export 1217, datalab_query 79, python suites OK).
- CI: update_all.py and ci/refresh-data.yml unchanged. Push still PENDING.
- Not done: Work Stream A web research (no new sourced articles or indicators this run), coverage table unchanged. Next: "Add to case" buttons on actors/convergence pages; STIX export of a case; why-linked panel.

## Run 23a (2026-12-23 ~04:30Z)
- Merged the account-free case board (case.html, argos_case.js, 37 checks) into PC main; it had been left on branch overnight/caseboard-1220. Owner granted delete permission this session; stale index.lock cleared.
- New `trust.html` (capability 9, coverage and trust): objects, links, distinct sources, documented share, single-source share, corroborated share (2+ publishers), per-type tables, freshness and the gaps with "what would fill it". Computed in the browser from ontology.json, convergence.json, actor_reporting.json. `tests/trust.test.js` passes. Quick-jump entry added in argos_nav.js.
- Finding worth knowing: 94.9% of links are documented but 81.4% rest on one source and 0% have two publishers, because nearly all are MITRE ATT&CK. "Documented" is not "corroborated"; Work Stream A reporting is what changes that.
- Tests: all node and python tests pass except the jsdom-based ones (jsdom not installed on the PC; pre-existing).
- Push is PENDING (no push from here; hourly job or PUSH-TO-GITHUB.bat).
- Next: Work Stream A (sourced actor reporting), Actors page showing actor_reporting.json, "what changed since" view, indicator pivot.

## Run 23b (2026-12-23 ~06:20Z) - no code shipped
- Lock was released; PC HEAD 01b7cfd. Tried Work Stream A research: of three CISA advisory pages only one opened, and it was truncated with the release date not confirmed on the page; the other two failed (client error). Per the sourcing rules nothing was stored (same outcome as run 19a).
- Next: try vendor or NCSC/DOJ pages whose date is printed in full; then add a validated `actor_research.json` input (url, date, 30-400 char own-words summary) merged by build_actor_reporting.py. Push still PENDING.

## Run 23c (2026-12-23 ~08:15Z)
- Added the validated intake for Work Stream A: `actor_research.json` (`{"entries":[{actor,title,url,date,publisher,summary,opened}]}`), merged by `build_actor_reporting.py` as rows with kind "research". An entry is kept only if the actor resolves to exactly one known actor, the URL is https, the date is a real past date, the summary is 30-400 chars of own words and `opened` is true (page was read). Rejections are printed, never raised. 2 new tests; all python suites pass. No research rows exist yet (file absent), so output is unchanged.
- Branch overnight/research-intake-1223 on the PC. Push still PENDING.
- Next: research with pages whose date is printed in full (vendor blogs, NCSC, DOJ), add entries to actor_research.json; show actor_reporting.json on the Actors page.

## Run 23d (2026-12-23 ~10:20Z) - no code shipped
- Work Stream A research blocked again: the fetch of the CISA advisories list was refused by the fetch permission layer (PROVENANCE_REQUIRED), so no advisory dates could be read. Not worked around. Search results seen were from Aug 2025, outside the 12-month window. Nothing stored.
- Housekeeping for owner: branch overnight/research-intake-1223 (1ae557a) is unmerged; its index shows staged deletions of STATUS/test lines versus HEAD (stale index), so run `git reset` then review before merging. Push still PENDING.

## Run 23e (2026-12-23 ~12:25Z)
- Cleared stale .git/HEAD.lock and reset the stale index; all python suites pass; fast-forwarded main to 1ae557a (actor_research.json intake, 2 tests). Branch deleted. Push still PENDING (hourly job or PUSH-TO-GITHUB.bat).
- Work Stream A research not attempted again (fetch layer refused advisory pages in run 23d). Next: Actors page showing actor_reporting.json; research entries only from pages whose date is printed in full.

## Run 24a (2026-12-24 ~04:10-04:45Z)
### Shipped (on PC main; push PENDING, see "Blocked push")
- Work Stream A has its first researched data: `actor_research.json`, 32 reports read one by one (dates printed on each page, own-words summaries, publisher hedges kept) for 19 ATT&CK groups.
- Converging signals: first actor + exploited flaw flags backed by a report that says the actor used the flaw. 4 flags: APT28 (two flaws), Lazarus Group, Gamaredon Group. A CVE only printed on a page does not count; one was left out for that reason.
- A flag resting on one publisher plus the KEV record is now labelled single source (it was not before; the KEV record says nothing about the actor).
- Choke point score no longer flattens at 100 (it did for dozens of rows once more actors had reporting).
- Actors page shows recent reporting per actor again (it was lost in the 12/23 restore), with flaws and techniques the report lists, or "none found".
- Merged GitHub's newer main (Hunt page and the 12/23 restore) into this folder.
- tests/clean_corpus_allow.json: vendor/coldtrail/demo.js allow-listed with a reason (made-up practice logs, read and found inert).

### Hand-check of the 4 new flags (against the pages)
APT28 / two flaws: Trellix and Trend Micro state it; Trend Micro has not confirmed one of the two itself, shown in the evidence. Gamaredon: ESET states it. Lazarus: Help Net Security states it in a heading and the section below it, not one sentence. No false positives in these 4. The choke, cluster and geo rows were not re-checked.

### Coverage table (Work Stream A)
| Item | Count |
|---|---|
| ATT&CK groups with a hand-read report | 19 of 178 |
| Hand-read reports | 32 |
| Actors with any linked reporting | 24 of 949 (57 articles) |
| Actor to flaw links stated by a report | 5 links, 4 flaws, 3 actors |
| Report-listed technique IDs | 39 (2 reports, both APT28) |
| Indicators | 0 (none collected) |
| Not yet researched | 159 groups. "None found" on the page means none held here, not searched and empty |

### Blocked push: needs the owner
- hourly.bat and PUSH-TO-GITHUB.bat publish this whole folder on top of GitHub main (`reset --soft origin/main`, `add -A`). Before this run the folder had no Hunt page, so the next successful push would have deleted it from the live site. The files are now here, so a push is safe.
- The hourly and Pulse jobs stop at "SECRET PATTERN FOUND". The only hit is `_backup_nav\secscan.py`, a gitignored scanner that contains the patterns it looks for. No key was found. The check was not changed. Fix: move that file out of this folder.
- Same root cause can recur: any change made on GitHub but not in this folder is overwritten by the next hourly push. A safer script would merge origin/main first.
- update_all.py differs from the last PC version by one optional step (Hunt story list, added on GitHub). ci/refresh-data.yml unchanged.

### Problems
- Qilin is not in the actor registry, so its report was not stored. The Register refused the fetch and one Check Point page came back empty; neither was used.
- Browser check: every page loads; the only console errors are data files missing from the cloud clone and one GitHub rate limit.

### Next steps
1. More actor research (159 groups). 2. Indicators only where a linked report lists them for the actor. 3. Add missing ransomware crews (Qilin) to the registry with a source. 4. Hand-check choke, cluster and geo rows. 5. Use report-listed techniques in the ontology. 6. Make the push scripts merge first (owner's call).

## Run 24b (2026-12-24 ~06:15Z)
- Added 5 own-words entries from one ESET report (28 Oct 2026, page read) for MuddyWater, Lazarus, Gamaredon, ScarCruft, OilRig: 37 hand-read reports, 24 groups. Actors with linked reporting now 26 of 949 (62 articles). Convergence rebuilt (4 actor+flaw flags unchanged); all python and node tests pass.
- Not stored: The Record OilRig/Iraq (printed date Sep 2024) and Cyber Security News FIN7 domains (printed date Jul 2024): outside the 12-month window.
- Indicators still 0. Push still PENDING (owner: move _backup_nav/secscan.py, see run 24a).

## Run 24c (2026-12-24 ~08:15Z)
- Added 1 own-words entry (Turla, StockStay backdoor; SecurityWeek, printed date 2026-06-26, page read): 38 hand-read reports. Actors with linked reporting 26 of 949 (63 articles). Convergence and actor_reporting rebuilt; python tests pass.
- Not stored: SecurityWeek Sandworm grain-sector piece (printed Nov 2025, outside the 12-month window).
- Merged to PC main (ff, 5a64f27). Push still PENDING (owner: move _backup_nav/secscan.py; see run 24a). No push attempted; no CI file changes.
