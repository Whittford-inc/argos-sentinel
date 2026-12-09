# Updating the data

Each dataset is either **automatic** (one command), **semi-automatic** (a script plus a step you do), or **manual**. Run `python3 build_news.py` after changing any of them so the News hub and home page pick it up.

| Dataset | Used by | How to update | Needs |
|---|---|---|---|
| Exploited vulnerabilities (CISA KEV) and exploit-likelihood scores (EPSS) | Cyber, News, Home | **Automatic:** `refresh.bat` / `./refresh.sh` (runs `refresh.py`) | Internet |
| Conflict alerts | Conflicts, News, Home | **Semi:** `python3 update_conflicts.py`, then `build_news.py`. Free tier only; it stops on HTTP 402 | Internet |
| Legal and regulatory items | Legal, News | **Manual:** edit `legal_items.json` (fields: d date, c category, h headline, s summary, src source name, u link). Prompt: `prompts/update-legal-items.md` | Web research |
| Trade partners (2022) | Trade, News | **Manual:** replace `trade.json` with newer World Bank WITS data. Prompt: `prompts/update-trade.md` | Internet |
| MITRE ATT&CK tags | News, Cyber, Legal, Actors | **Automatic** with `build_news.py`. `python3 update_attack.py` (internet) replaces the built-in technique table with MITRE's official data | Internet (optional) |
| Threat stories | Threat stories | **Manual research:** edit `stories.json`, or have an AI assistant research and write one with `prompts/write-threat-story.md`. Each story needs sources opened and cited | Web research |
| Threat actor names | Actors | **Manual:** actors are embedded in `actors.html` | |
| US live traffic cameras | Live cams | **Semi:** `python3 update_traffic_cams.py` (free LiveTrafficCam API, no key, up to 200 per state; one polite request per state) | Internet |
| Cameras, military bases | Cameras | **Manual:** replace `cams.json` / `bases.json` | Your own source |
| Map layers, country dossiers, By-country news | Map, By country | **Not updatable from this package.** They are compiled into `globe.html` and `country-news.html` | |

## Scheduling

- Windows: Task Scheduler, run `refresh.bat` daily.
- macOS/Linux: `30 6 * * * /path/to/argos-sentinel/refresh.sh`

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
- Signed-in users on the local server also get a **Refresh now** button on the News page. It runs `refresh.py` in the background, at most once every 5 minutes.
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
