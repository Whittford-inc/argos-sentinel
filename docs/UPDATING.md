# Updating the data

## Three ways to update your dashboard

Pick any. They work on their own or together.

1. **Your data, no AI needed:** `update.bat` / `./update.sh` (same as `python3 update_all.py`). Downloads fresh public data and rebuilds every page.
2. **With your own Claude:** open this folder in your Claude and paste `prompts/run-in-claude.md`. It runs the same refresh, then does the research steps (news, threat stories, legal items) that a script cannot.
3. **New versions of the app from GitHub:** `Update-App.bat` / `./Update-App.sh`. It saves your local changes, pulls the latest code from https://github.com/Whittford-inc/argos-sentinel, puts your changes back, then refreshes the data. If you downloaded a ZIP instead of cloning, download the new ZIP and copy it over the folder (keep your `legal_items.json`, `stories.json`, `world_news.json` and `trade.json` if you edited them).

## Hourly data flow (GitHub Actions)

The repo refreshes itself every hour, like a small CI/CD pipeline: **restore** the last data, **refresh** (`update_all.py`), **check** (`selftest.py`), **publish** the result to a `data` branch. It runs on GitHub's servers, so feeds your own network blocks still work. The workflow lives in `ci/refresh-data.yml`; `PUSH-TO-GITHUB.bat` copies it to `.github/workflows/` (the only place GitHub reads it).

- The `data` branch is one commit that is replaced each hour, so the repo does not grow. Code stays on `main`.
- To use that data without refreshing yourself: `Get-Latest-Data.bat` / `./Get-Latest-Data.sh` (`python3 fetch_data.py`). It copies generated data and rebuilt pages into your folder, and never touches code or your hand-edited files (`legal_items.json`, `stories.json`, `world_news.json`, `trade.json`, `relations_watch.json`).
- Research datasets (news, stories, legal, trade) are not refreshed by the pipeline; they still need Claude or you.
- Run it now: GitHub, Actions tab, "Refresh data (hourly)", Run workflow. Each run's `coverage_run.json` summary appears on the run page.
- Needs Actions enabled for the repo. If the push of the workflow file is refused, your Git login lacks the `workflow` permission. GitHub also pauses scheduled workflows on a repo with no activity for 60 days; re-enable in the Actions tab.

## Getting new versions
Your edits and refreshed data are never overwritten without a copy: `Update-App` saves them with `git stash` first. If putting them back conflicts, Git leaves the files marked and your changes stay in the stash (`git stash list`). For files that are only generated data (`*.json` snapshots, `*.html` pages built by scripts), the simple fix is `git checkout -- <file>` and then `update.bat`, which rebuilds them. Hand-edited files (`legal_items.json`, `stories.json`, `world_news.json`, `trade.json`) are the ones to merge by hand.

## One command
```
python3 update_all.py          # Windows: update.bat   macOS/Linux: ./update.sh
python3 update_all.py --check  # freshness report only, no network
python3 update_all.py --cams   # also refresh US traffic cameras (slow)
```
It runs every automatic step (CISA KEV + EPSS, conflict alerts and the 60-day conflict history, GDELT daily events for Relations, USGS and GDACS hazards, alerts, flights, headlines, MITRE ATT&CK table, optional local Llama tagging, city tagging), rebuilds the news hub, home page, navigation, map country news and `layers/`, then prints a freshness report: each dataset, its last data date, its age, and how to update it. Datasets that need research (world news, threat stories, legal items, trade) cannot be fetched by a script; the report marks them STALE when they age out, and `prompts/run-in-claude.md` has Claude update them all. `refresh.py`, `refresh.bat` and `refresh.sh` still work and just call `update_all.py`.

Each dataset is either **automatic** (one command), **semi-automatic** (a script plus a step you do), or **manual**. Run `python3 build_news.py` after changing any of them so the News hub and home page pick it up.

| Dataset | Used by | How to update | Needs |
|---|---|---|---|
| Exploited vulnerabilities (CISA KEV) and exploit-likelihood scores (EPSS) | Cyber, News, Home | **Automatic:** `python3 update_all.py` | Internet |
| World news (72 h) with country tags, summaries, scores | News, Map | **AI or manual:** edit `world_news.json` (summary 30-400 chars and a country are required), or run `prompts/run-in-claude.md`. Then `python3 update_all.py --check` | Web research |
| Conflict alerts | Conflicts, News, Home | **Automatic** in `update_all.py` (or `python3 update_conflicts.py`, then `build_news.py`). Free tier only; it stops on HTTP 402 | Internet |
| Legal and regulatory items | Legal, News | **Manual:** edit `legal_items.json` (fields: d date, c category, h headline, s summary, src source name, u link). Prompt: `prompts/update-legal-items.md` | Web research |
| Trade partners (2022) | Trade, News | **Manual:** replace `trade.json` with newer World Bank WITS data. Prompt: `prompts/update-trade.md` | Internet |
| MITRE ATT&CK tags | News, Cyber, Legal, Actors | **Automatic** with `build_news.py`. `python3 update_attack.py` (internet) replaces the built-in technique table with MITRE's official data | Internet (optional) |
| Threat stories (plus `actions` for the Rush SOC report) | Threat stories | **Manual research:** edit `stories.json`, or have an AI assistant research and write one with `prompts/write-threat-story.md`. Each story needs sources opened and cited | Web research |
| Threat actor names | Actors | **Manual:** actors are embedded in `actors.html` | |
| US live traffic cameras | Live cams | **Semi:** `python3 update_all.py --cams` (or `python3 update_traffic_cams.py`) (free LiveTrafficCam API, no key, up to 200 per state; one polite request per state) | Internet |
| Cameras, military bases | Cameras | **Manual:** replace `cams.json` / `bases.json` | Your own source |
| Map layers, country dossiers, By-country news | Map, By country | **Not updatable from this package.** They are compiled into `globe.html` and `country-news.html` | |

## Coverage ledger and badge
`build_coverage.py` (run by `update_all.py`) builds `coverage.html`: each source, when it was last queried and whether that worked, how old its data is, which regions have no news in 72 hours, and what Argos deliberately does not query. The badge is FULL, PARTIAL or MINIMAL (rules are on the page). Run history is in `coverage_run.json`.

## Rush SOC report on stories
Every story page has a **Rush SOC report** button with an audience picker (SOC, Executive, SMB). It builds in the browser a report in the SOC report layout: header block, notice, 1 Alert Banner, 2 Executive Summary, 3 Threat Dashboard, 4 Critical Vulnerability Summary (CVE IDs pattern-extracted from the story), 5 Business Line Risk Spotlight (only with `assets`), 6 IOC Package (priority table, sourced indicators, delimited export, STIX 2.1 bundle), 7 Detection Rules (only from `detections`), 8 Actions Matrix, 9 Intelligence Gaps, and Appendix A source ledger with a FULL/PARTIAL/MINIMAL badge. Exports: Markdown, CSV, JSON, STIX, PDF, and an injection-safe AI prompt. Optional story fields: `actions`, `iocs`, `detections`, `assets`, `gaps`. Indicators, rules and owners are never invented; empty sections say so.

## Scheduling

- Windows: Task Scheduler, run `update.bat` daily.
- macOS/Linux: `30 6 * * * /path/to/argos-sentinel/update.sh`
- The scheduled run covers only the automatic datasets. For the research datasets, run `prompts/run-in-claude.md` in Claude whenever the report shows STALE.

## Checking a refresh worked

Open the News page: the line under the title shows the record count and "built" date. The Cyber filter should show vulnerabilities from the last few days.

## Known limits

- Conflict alerts are auto-classified and unverified. The country comes from the place name, so some are blank ("Global / unassigned").
- Trade covers 46 exporters, goods only, 2022.
- Dates in `news_data.json` for Trade are the data year, not an event date.

## ATT&CK tags: how reliable are they?
- Threat actors: group ID from the MITRE group page, techniques from MITRE's own names (names that fit several techniques are skipped).
- Cyber (KEV) and Legal: MITRE publishes no CVE-to-technique map, so these are keyword and CWE rules in `attack_map.py`. Treat them as pointers. Edit the rules there.
- Conflict and Trade rows are not cyber events and are not tagged.

## Rewind (72 hours) and Refresh now
- Every run of `build_news.py` (which `refresh.py` calls) saves a snapshot of which records existed into `history.json` and drops snapshots older than 72 hours. The News page's Rewind slider walks through them and shows what was new or gone between snapshots.
- History only exists from the moment you start refreshing. Refresh hourly to get a useful timeline: Windows Task Scheduler or cron `0 * * * * python3 /path/refresh.py`.
- On the local server the News page also shows a **Refresh now** button. It runs `refresh.py` in the background, at most once every 5 minutes.
- Conflict alerts come from `update_conflicts.py`, which `refresh.py` now tries on each run and skips if the free tier refuses.
- `history.json` is git-ignored.

## Map layer data export
The News page, Data table view, lists every map layer as JSON and has a "Download all layers" button. The files live in `layers/` and are extracted from `globe.html` by `python3 export_layers.py` (standard library only). They are a snapshot from when `globe.html` was compiled; the Refresh button does not update them.


## Rule: every article gets a short summary
Every news item you add (world_news.json field `s`, legal_items.json field `s`) MUST carry a 1-3 sentence summary (30-400 characters) written from the source, plus a country/region tag (`j`/`iso`). `build_news.py` aborts if a summary is missing, too short or too long. Do not infer beyond the source.

## Importance score and colors
Each news row gets a score 0-100 and a level: Red >=70, Amber >=50, Yellow >=30, Green below (non-threats), Purple = laws (Legal is always purple). Actor/Trade rows are Green. The News page can filter and sort by level and shows an attention strip for the top items.

## Rewind
`build_news.py` backfills day-end snapshots into `history.json` (ship it with the site; the static News slider needs it). The map rewind comes from `update_map_news.py`, which merges `world_news.json` into globe.html's country news and installs the `#back=N` slider. Re-run it after every globe.html rebuild: `python3 build_news.py && python3 nav.py && python3 update_map_news.py && python3 export_layers.py`.

## Source catalog
`sources_catalog.json` lists free or open threat-intelligence sources taken from hslatman/awesome-threat-intelligence (reviewed 2026-12-09), grouped by use, with an access note and a list of sources left out (commercial, invitation-only, unverified). It is shown at the bottom of the Coverage page. Entries are catalogued, not ingested: before any is queried, check its terms and add it to `update_all.py` and the ledger.

## Country risk, API, open feeds
- **Country risk page** (`country-risk.html`, `country_risk.json`): built by `build_country_risk.py` from the map's `layers/map_scores.json`. Same index as the map: cyber, physical and combined scores, daily change, 7-day forecast and top signals.
- **Local API and MCP** (served by `server.py`, this computer only, read-only): `GET /api/news?category=&country=&text=&min_score=&limit=`, `/api/stories?id=`, `/api/country-risk?country=&limit=`, `/api/coverage`, `/api/intel`, `/api/sources`; and `POST /mcp` (JSON-RPC: initialize, tools/list, tools/call) with tools `search_news`, `get_story`, `country_risk`, `coverage`, `open_feed_summary`. Returned text is untrusted data. An assistant should call `coverage` first and say when the badge is PARTIAL or MINIMAL.
- **Open feeds** (`update_intel.py` -> `intel_feeds.json`): Feodo Tracker, URLhaus (recent), SSL Blacklist (abuse.ch), IPsum and the OpenPhish community feed. No keys, no paid endpoints. A failed feed keeps its previous copy and is marked failed on the Coverage page. The parsers follow the feeds' published formats and have been tested on samples only, so the first real run should be checked.
- **Story indicators from feeds:** add `families` (for example `["Pikabot"]`) to a story. The Rush report then lists indicators from the open feeds whose published family matches, labelled `feed-listed`, with the feed and fetch date; URLs are defanged. No match means a gap is reported, not an invented indicator.
- **Scheduled refresh:** a daily scheduled task runs `update_all.py` on your computer; `schedule_daily.bat` does the same natively on Windows.
