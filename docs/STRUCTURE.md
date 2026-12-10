# Argos Sentinel: where things live

The site is plain static files served from the repo root (`server.py`, port 8765), so pages, data
snapshots and the scripts that write them stay side by side. Pages fetch their data by relative path
and the update scripts read and write the same folder, so moving files into subfolders would break both.
This map is how the root is organised.

## Pages (root, `*.html`)
- `pulse.html` landing page (the globe wall display); `index.html` just redirects to it
- `globe.html`, `news.html`, `brief.html`, `stories.html`, `datalab.html`, `vulns.html`, `actors.html`,
  `ransomware.html`, `conflicts.html`, `hotsheet.html`, `country-risk.html`, `markets.html`, and so on
- `*_tpl.html` page templates filled in by the builder scripts (never edit the generated copy by hand)
- Shared front end: `argos_nav.js` (menu), `argos_blink.js` (page-load blink), `argos_fx.js` (motion effects),
  `apple.css`, `globe_gui.css`, `terminal.css`

## Data snapshots (root, `*.json`)
Written by the scripts below and committed by the hourly job. Large raw downloads live in folders that are
not published: `relations_events/`, `flights_hist/`, `country_news/`, `infra_src/`.
- `layers/` map layer data; `relations_by_country/`, `exchange_lists/`, `datasets_data/` per-topic data

## Scripts (root, `*.py`)
- Orchestration: `update_all.py` (runs every step in order), `refresh.py`, `fetch_data.py`, `setup.py`, `ci_data.py`
- `update_*.py` fetch a source (CISA, GDELT, NOAA, ransomware.live, markets, flights, and so on)
- `build_*.py` turn data into pages or summaries; `detect_stories.py`, `export_layers.py`, `nav.py`, `selftest.py`
- `server.py` the local web server

## Launchers (root, `*.bat` / `*.sh`)
`start`, `update`, `hourly`, `PUSH-TO-GITHUB`, `setup`, `refresh`, and a few install and run helpers. Windows
launchers `cd` to their own folder, so keep them in the root.

## Docs and agent instructions
- `README.md`, `CLAUDE.md`, `AGENTS.md` stay in the root (tools look for them there)
- `docs/` how-to, architecture, backlog, screenshots; `prompts/` ready-made prompts; `skills/` maintainer skill
- `ci/` GitHub workflow source, copied to `.github/workflows` by `PUSH-TO-GITHUB.bat`

## Not published (see `.gitignore`)
Logs, `*.bak*` backups, scratch output, local databases, `_backup_nav/` (design backups and old scratch files),
`llm_test/`, and `__pycache__/`.
