# Argos Sentinel

A personal threat-intelligence site: a live 3D globe, a News hub that tags every item by category and region (cyber, conflict, legal, trade, threat actors), a data dump you can download, and optional accounts so each person can follow regions and topics and save articles.

It runs entirely on your own computer. Nothing is sent anywhere except the optional data refresh, which downloads public data.

## Quick start

You need **Python 3.8 or newer**. There is nothing to install: no packages, no database server.

- **Windows:** double-click `start.bat`
- **macOS / Linux:** run `./start.sh` (or `python3 server.py --open`)

Your browser opens at http://127.0.0.1:8765. To stop, close the window or press Ctrl+C.

To use a different port: set `ARGOS_PORT` (for example `ARGOS_PORT=9000 python3 server.py`).

## What you can do

| Page | What it is |
|---|---|
| Home | Headline numbers and the latest items |
| Map | 3D globe with day and night imagery and many threat layers |
| News | One feed with category chips, a region filter, search, a data-table view, and CSV or JSON download. Sub-pages: Cyber, Conflicts, Legal, Trade, Threat actors, Cameras, By country |

The site also works without the server: open `index.html` directly. Everything works that way except the Refresh button, though some browsers block data loading from `file://`, so the server is recommended.

## No accounts

There is no login. The site has no user accounts, no saved items and no database. The only server feature is the Refresh button on News (local server only).

## Refreshing the data

The package ships with a data snapshot. To update it (needs internet):

- **Windows:** double-click `refresh.bat`
- **macOS / Linux:** `./refresh.sh`

This downloads the latest CISA Known Exploited Vulnerabilities list and FIRST EPSS scores, then rebuilds `news_data.json` and the home page. To run it daily: Windows Task Scheduler (run `refresh.bat`) or cron (`30 6 * * * /path/to/argos-sentinel/refresh.sh`).

What the refresh does **not** update: conflict events (`conflicts.json`), trade figures (`trade.json`, 2022 data), the Legal items (edit the list in `legal.html`), camera and base lists, and the Map's and By-country pages' internal data. Those are snapshots from the date in `news_data.json`.

## Files

- `server.py` the web server (static files plus the Refresh endpoint) (standard library only)
- `refresh.py`, `build_news.py`, `build_brief.py` data refresh and page builders; `nav.py` rewrites the navigation bar across pages
- `*.html`, `apple.css`, `argos.js` the site
- `*.json` data snapshots

## Data sources and credits

CISA Known Exploited Vulnerabilities; FIRST EPSS; MITRE ATT&CK group names; World Bank WITS (trade, 2022); Natural Earth country shapes; NASA Blue Marble and Black Marble imagery; a US ALPR location list and a US foreign military bases list from public GitHub sources; conflict alerts from the War-Tracker free API; legal and regulatory items summarised from SEC, NYDFS, DOJ, FINRA and law-firm publications, each linking to its source.

Check each source's own terms before redistributing the data or the imagery. The conflict alerts are auto-classified and unverified. This is not legal or security advice.

## Updating the data and working with AI assistants

- `docs/UPDATING.md`: which datasets refresh automatically (`refresh.py`), which need a script (`update_conflicts.py`), and which are edited by hand (`legal_items.json`, `trade.json`).
- `docs/ARCHITECTURE.md`: how the pieces fit together.
- `prompts/`: ready-to-paste prompts for any AI coding assistant (update legal items, update trade, add a news source, security review).
- `AGENTS.md` / `CLAUDE.md`: rules an AI agent reads automatically when it opens this repo.
- `skills/argos-maintainer/SKILL.md`: a skill file for assistants that support skills.

After any data change run `python3 build_news.py`.

## Live cams (US)

Run `python3 update_traffic_cams.py` once (internet needed) to load US traffic cameras with verified live status from the free LiveTrafficCam API. Then open **Live cams** under News. Cameras link to each agency's own page.

## Rewind and refresh
News page: a **Rewind (72 h)** slider shows how the record set changed between refreshes, and signed-in local users get **Refresh now**. Schedule `refresh.py` hourly to build the timeline (see `docs/UPDATING.md`).

## Threat stories
The **Threat stories** tab (under News) holds in-depth, sourced write-ups: key takeaways, timeline, evidence, trend read, assessment and numbered sources. Add stories by editing `stories.json` or with `prompts/write-threat-story.md`.
