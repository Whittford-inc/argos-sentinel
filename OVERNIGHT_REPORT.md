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
