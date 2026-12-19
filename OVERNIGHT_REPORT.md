# Overnight report: Argos Sentinel (2026-12-18)

**Reading taken:** "Goal 1" means a new analyzer page that never runs what it is given. "Goal 2" means finishing the Data Lab indicator-tag patch (it was not in the repo), then the extra features in your order. Nothing was committed or pushed. No email or message was sent for you. No honeypot, token or VM files were touched. No file was deleted.

## Unfinished or different from what you asked
- **Shareable case links** needed no new code. The existing "Copy link to this view" button already stores the query, filters and pins in the URL hash, so I tested it and left it as it was.
- **EPSS** is shown only when the local `epss.json` has that CVE (it holds 1,873 scores). Otherwise the panel says so.
- **Block list:** `rg:inc` is now blocked everywhere, including the ransomware-claims feed, because the "Inc" in company names polluted graphs. INC Ransom can still be found by its other names. To undo that, change the value in `datalab_fidelity.js` `BLOCK` to `"Ransomware claims"`.
- **Tag lookups** use `data/ioc_tags/`, which is gitignored on purpose. They work only on your PC, not on the public site.
- I could not delete my scratch files `qa_p2*.json` and `qa_ui.*.json` in the site folder because the mount refuses deletes. I added them to `.gitignore`. You can delete them.
- `stories.json` shows as modified in git. I did not edit it (probably your pipeline).

## 1. Malware analyzer (`analyze.html`)
Tabs: **File or hash** and **Script or code**. Everything runs in your browser and nothing is executed.
- **File tab:** MD5, SHA-1 and SHA-256, file type from magic bytes, entropy map, ASCII and UTF-16 strings, and URLs, IPs, domains, emails and CVE IDs.
  - It parses PE, ELF, Mach-O, ZIP, OLE and OOXML macros, and PDF JavaScript and launch actions.
  - Hashes and extracted indicators are looked up in the ARGOS-Data shards.
- **Script tab:** PowerShell, bash, batch, JS, Python, VBA/VBScript and PHP.
  - 114 rules in `analyze_rules.json`; each has an id, severity, ATT&CK link and plain explanation. Add a rule by adding a JSON entry that includes an `ex` example, because the tests check every rule's own example.
  - Decodes base64, hex, PowerShell `-enc`, URL-encoding and reversed strings up to 3 levels deep, then scans again.
  - Highlights matching lines.
- **Verdict** runs from none to highly suspicious, with a note that this is triage and not a verdict.
- **Output:** defanged IOC copy button, JSON and Markdown report downloads, and an "Explore in Data Lab" link.
- **Wiring:** a Malware analyzer tab in the cyber hub (`cyber.html`), a quick-jump entry in `argos_nav.js`, and an entry in `nav.py` and `build_hubs.py`.
- **Fixtures:** `analyze_fixtures/` has 20 harmless text samples that use only example.invalid and 192.0.2.x. They may trip antivirus.
- To try it: open `analyze.html`, pick a sample from the dropdown, or drop a file.

## 2. Data Lab
- **ARGOS-Data tags:** shard lookup for IP, domain and hash searches, with tag cards and "tagged as" graph edges.
  - Actor and family searches get a name card and "shares indicators" edges. These skip pairs that already have a documented ATT&CK edge.
  - The tagged-indicator count shows on nodes.
- **Block list:** `BLOCK` in `datalab_fidelity.js` stops common words becoming actors or malware (Inc, Azur, Eclipse, Tempest, Net, Tor, Cobalt, Silence, Chaos, Android, Linux). `pruneBlocked` also removes them from the final graph. A search for the word itself still works.
- **New: STIX 2.1 export.** The "Download STIX 2.1" button writes actors, malware, CVEs and ATT&CK techniques with relationships. It never exports IPs, domains or hashes. IDs are stable, so the same graph gives the same file.
- **New: CVE click panel.** Clicking a CVE circle shows KEV status (added and due dates, ransomware use), the EPSS score if known, and an NVD link.
- Cache-busters: `datalab_search.js?v=lab6`, `datalab_fidelity.js?v=f2`.

## Tests (all run on your PC VM with jsdom)
| Test | Result |
|---|---|
| `tests/analyze.test.js` (every rule, fixtures, parsers, decode, hostile input) | 1037 checks, 0 failures |
| `tests/analyze_ui.test.js` | 36 checks, 0 failures |
| `tests/datalab_ioc.test.js` (shards, block list, prune, STIX, CVE info) | 50 checks, 0 failures |
| `tests/datalab_fidelity.test.js` | 52 checks, 0 failures |
| `smoke_hubs.py` | 76 checks, 0 problems |
| 30-query Data Lab duplicate QA | 0 duplicates, 0 errors, no blocked names in any graph |
| Real-page UI check (STIX button and CVE panel) on CVE-2024-3400, Ivanti and APT28 | STIX bundle built; KEV panel shown |

False-positive scan of the site's own code: the remaining hits are legitimate (ExecutionPolicy Bypass, schtasks and crontab).

## Files changed
- **New:** `analyze.html`, `analyze_engine.js`, `analyze_rules.json`, `analyze_fixtures/`, `tests/analyze.test.js`, `tests/analyze_ui.test.js`, `tests/make_analyze_fixtures.py`, `tests/datalab_ioc.test.js`.
- **Edited:** `cyber.html`, `build_hubs.py`, `argos_nav.js`, `nav.py`, `smoke_hubs.py`, `datalab_search.js`, `datalab_fidelity.js`, `datalab.html`, `.gitignore`.
- **Backups:** `_backup_nav/*.bak`, plus `_backup_nav/an_bundle.tgz`. The folder is gitignored.

## Heads-up
- `build_hubs.py` lacks the existing "converge" tab, so regenerating `cyber.html` with it would drop that tab. I edited `cyber.html` by hand and did not run `build_hubs.py` or `nav.py`.
- The script that generates the rules JSON lives only in my scratch space. The JSON is the source of truth.

Say **push** when you are happy.

---

## Addendum: Malware lab upgrade (items 1, 2, 3, 5, 6)

Everything stays static, in the browser and dependency-free. Nothing runs or uploads a sample. Item 4 (your own data) was skipped by your choice. Nothing committed or pushed.

**1. Fewer false alarms.** "Why this score" breakdown, benign-context hints (11), `not`/`reject` rule fields, minified-JS downgrade, 5 ReDoS rules fixed. Every one of the 116 rules has a near-miss sample. Clean-code scan of about 3,000 files: 1 flag left (a texlive .vbs).
**2. Deeper parsing** (`analyze_formats.js`): LNK, ISO, OneNote, MSI table names, JAR/APK, .NET metadata, nested archives (3 levels, 60 MB budget), zip overlap checks.
**3. Similarity**: ssdeep-format fuzzy hash (matches ppdeep on 14 inputs), YARA-subset packs (`analyze_yara.js`, sample in `analyze_packs/`), known-good shards in `data/known_good/` plus a local list. Unsupported YARA features are listed as skipped, never reported as clean.
**5. Workflow**: compare two samples or saved reports, save and reopen reports, analyst notes, printable sheet.
**6. Engineering**: `analyze_rules.json` is now the single source of truth (formatted by `tools/format_rules.py`, gated by `tools/rule_quality.js`); Web Worker (`analyze_worker.js`) with main-thread fallback.

**Tests (all pass):** analyze 1051, extra 60, ctx 234, clean_corpus 2, ui 36, ui2 25, datalab_ioc 50, datalab_fidelity 52, smoke_hubs 86, rule_quality 0 problems.

**Limits:** MSI Binary-table payloads and CustomAction contents are not parsed. A slow user-supplied YARA regex can't be interrupted, so the page runs it in the worker. The old rules builder in the cloud is retired. `qa_p2*.json` and `qa_ui.*.json` scratch files could not be deleted by me (gitignored).

Say push when you are happy.

---

## Addendum 2: Malware lab, round two (items 2, 3, 5, 6)

Still static, in the browser and dependency-free. Nothing committed or pushed.

**2. Known-good list.** `tools/make_known_good.py` hashes a folder (`--dir`) or reads a hash list (`--list`, text or CSV) into `data/known_good/XX.json` shards. It stores MD5, SHA-1 and SHA-256 for each file, merges with what is there, has `--dry-run` and `--stats`, and refuses to write more than 8 MB in total so nothing heavy reaches git. The shard rule is tested against the page's own lookup. I removed the `data/known_good/` line I had added to `.gitignore`: a small curated list is meant to ship.
**3. More formats** (`analyze_docs.js`).
- MSI: reads the string pool and CustomAction table, so it now sees script actions, actions that start cmd or PowerShell, and runs the action text through the rules.
- RTF: decodes `\objdata` and finds embedded programs, Equation Editor objects and packaged scripts.
- Old .xls: finds Excel 4.0 macro sheets, hidden ones rated higher.
- CAB: lists the files and flags double extensions.
- ELF, Mach-O, PDF streams, OOXML templates and VBA already existed, so I left them alone. RAR and 7z listings are still not done.
**5. Rule-pack import** (`analyze_packs.js`). A downloaded pack loads only if its SHA-256 matches the hash you paste. https only, no logins in the address, 1.5 MB, 500 rules and 400-character regex limits, and warnings for slow-looking regexes. Reports now record the pack's SHA-256 and where it came from. `tools/pack_hash.py` prints the hash (and `--write` saves a sidecar). Try the flow in a real browser: it refused http, a missing hash and a wrong hash, and loaded with the right one.
**6. Accessibility and phones.** Checked in real Chromium with axe-core at desktop and 375 px wide, before and after.
- Fixed: tab pattern (arrow keys, Home/End, linked panels), drop-zone name, text contrast on the blue buttons, medium chips and error text, 44 px touch targets on phones, full-width buttons on narrow screens, visible focus ring, reduced-motion respect, and a one-sentence spoken summary instead of re-reading the whole report.
- **Real bug found and fixed:** my print sheet used the id `an-sheet`, which `argos_nav.js` also uses for a style tag, so Print could have written into the wrong element. It is now `an-triage`. A second print bug (the sheet sat inside a hidden block) is also fixed; the PDF now shows only the sheet.
- Left alone because they belong to the shared header and nav: the "Report an issue" button's contrast, its missing landmark, and the brand link's accessible name. Those show on every page.

**Tests (all pass):** analyze 1051, extra 60, ctx 234, docs 25, packs 40, make_known_good 18, clean_corpus 3, ui 36, ui2 25, ui3 28, datalab_ioc 50, datalab_fidelity 52, smoke_hubs 91, rule_quality 0 problems.

**Limits.** I ran the phone checks in an emulated 375 px Chromium, not on a real phone. The pack download only reaches hosts that allow cross-site requests; otherwise save the file and use "Load a .yar file" with the same hash.

Say push when you are happy.

---

## Addendum 3: Data Lab forecasts retrained

**What changed.** `build_datalab.py` no longer picks one of four simple methods per series from that series' own short history (most series have only 54 days). It now learns one blend of the 7, 14 and 28 day averages and the longer average per source and series type, and per recent state (surge, slump, normal), from every past week on every series whose outcome is known (about 33,000 forecast-and-outcome pairs). The 80% range comes from how large those misses were relative to each series' own recent noise. A forecast is shown only if its kind of series passed a check on dates the learning never saw (at least 100 cases, range held between 65% and 92% of the time); otherwise the page says why.

**Held-out results** (learned only from outcomes before a cut-off, scored on the 5, 8 and 12 days after; `python3 tools/forecast_eval.py` repeats this):

| | Range held (target 80%) | Typical miss vs "same as last week" |
|---|---|---|
| Old method, same cases | 62 to 64% | 1 to 4% smaller |
| New method, same cases | 77 to 79% | 0 to 8% smaller |
| New method, all series | 79 to 80% | 6 to 9% smaller |

The range is now honest. The accuracy gain is real but modest (3 to 13% by source; gdelt averages gain most, counts least). The old track record (27% inside, 47% beat naive, 15 forecasts) belongs to the earlier method; `record.by_method` now keeps it apart from the new one, which starts at zero settled forecasts.

**Limits.** Histories are short (gdelt 54 days), so the learning is repeated on every build and the numbers will move. The test period is about two weeks. The upper end of the range is missed a little more than the lower (about 12 to 15% against 10%). One source (a single ransomware average series) has too few cases and shows no forecast. "Forecasts with skill" counts forecasts whose check beat last-week by at least 3%, which is now nearly all of them, so read it with the table above.

**Files.** `build_datalab.py` (backup in `_backup_nav/build_datalab.py.pre-fc.bak`), regenerated `datalab.json` and `datalab_log.json` (backups beside it), new `tools/forecast_eval.py` and `tests/test_datalab_forecast.py` (9 tests). Nothing pushed.

## Addendum 4: Data Lab "so what", freshness badges, analyzer link

**So what.** Every finding now carries `sowhat` (what changed, how big, what to check next) and `links`, built in `build_datalab.py`. Links go only to pages that read the parameter used (`actors.html?q=` and `?cc=`, `lookup.html?q=`, `vulns.html?q=`, `relations.html?a=&b=`); `ransomware.html` and `countries.html` take no parameter, so they link without one. Each card also links to `datalab.html#s=<series id>`, a new deep link that opens the chart.

**Freshness.** Computed in the browser from each series' last non-empty day: green up to 2 days, amber up to 7, red beyond. Shown on every finding card, in a new "Last data" table column, and as a line under the page header (newest data point, and where the oldest series ends).

**Analyzer link.** New `analyze_dlctx.js`. When tagged indicators name an actor or family, a "Data Lab context" card loads `datalab.json` and shows the matching ransomware-group or KEV-vendor series: current change, age, the finding's so-what if there is one, and Plot and Search links. It says plainly when nothing matches or the file cannot be loaded. Nothing about the sample is sent anywhere.

**Tests.** `tests/datalab_sowhat.test.js` (211 checks, uses jsdom). All earlier suites still pass, and `smoke_hubs.py` passes 91 checks. In Chromium: no page errors; axe found no violations on the new finding cards, the table, or the analyzer card, at 1280 and 375 px.

**Files.** `build_datalab.py`, `datalab.json`, `datalab.html`, `analyze.html`, `analyze_dlctx.js`, `smoke_hubs.py`. Backups are `*.pre-sowhat.bak` in `_backup_nav/`.

**Limits.** Only ransomware groups and KEV vendors have daily series, so most malware families will show "no series". Nothing was committed or pushed.

## Addendum 5: Data Lab query language

New `datalab_query.js` (pure, no dependencies) and a hook at the top of `run()` in `datalab_search.js` (backup `_backup_nav/datalab_search.js.pre-query.bak`). Plain searches are unchanged; a query is recognised only when it has AND, OR, NOT, `=`, a leading `-`, brackets, or a `type:value` term.

- `A = B`: both in the same item. `A AND B`: related, meaning the two share another named object across their items (or sit in one item); the shared objects are shown as chips, and clicking one drops it. `A OR B`, `NOT A` / `-A` (for `tag:x` it drops every item carrying that tag), brackets. Precedence: NOT, `=`, AND, OR.
- Types: actor, family, group, country, cve, vendor, ip, domain, hash, tag, sector, attack. Each term chip has an ×. The page says how it read the query.
- Limits: no wildcards; at most 12 terms; the relationship diagram is not drawn for query results; `domain:` and `hash:` are matched as text.
- Tests: `tests/datalab_query.test.js` (40 checks, includes the real page with real data in jsdom).

**Addendum 5b (query language additions).** `cve:CVE-2026-*` style wildcards (at least 3 fixed characters before the `*`; the page scans item text with the pattern, then checks the object), `type:X` (keep items that contain an object of that type) and `last:30d` (d, w, m, y; undated items are left out and counted). Filters apply to the whole query and may sit anywhere, with or without AND. `tag:` means Argos topic and technique tags (for example ransomware, "credential theft"); there are no `c2`, `botnet` or `benign` tags in it, so those examples parse and run but match nothing. IOC categories (c2, botnet) come from the IOC tag shards and are not searchable this way yet. Tests: 63 checks.

**Addendum 5c (syntax guide).** The "Query language" box on Data Lab is now "Search tips and query syntax": plain searches, combining terms, typed terms, wildcards, filters, worked examples, working with results, limits. A test parses every example shown in the guide, so the guide cannot drift from the parser (97 checks in `tests/datalab_query.test.js`). axe finds no violations at 1280 and 375 px. Backup: `_backup_nav/datalab.html.pre-guide.bak`.
