# How to make Argos Sentinel work for you

Argos Sentinel runs on your own computer. There is no hosted service, no account and nothing to pay for.
The code uses only the Python standard library, so there are **no Python packages to install**.

## 1. The 2-minute path

| You have | Do this |
|---|---|
| Windows | Download the repo (Code, Download ZIP, or `git clone`). Double-click **`setup.bat`**. It installs Python with `winget` if it is missing, downloads the latest data and runs a self-test. Then double-click **`start.bat`**. |
| macOS / Linux | `git clone https://github.com/Whittford-inc/argos-sentinel.git && cd argos-sentinel && ./setup.sh && ./start.sh` |
| Any OS with Python 3.8+ | `python setup.py --start` |

Your browser opens at <http://127.0.0.1:8765>. Close the window or press Ctrl+C to stop.

## 2. What gets installed, and what is optional

| Piece | Needed? | How it arrives |
|---|---|---|
| Python 3.8 or newer | Yes | `setup.bat` installs it on Windows (winget); `setup.sh` uses Homebrew on macOS; on Linux it tells you the one `apt`/`dnf` line |
| Python packages | None | `requirements.txt` documents that the project is standard-library only |
| Git | Only to clone and to push your own changes. The ZIP download works without it | https://git-scm.com/downloads |
| Latest data snapshot | Recommended | `setup.py` runs `fetch_data.py`, which downloads the hourly data built by GitHub Actions (no keys, no refresh wait). Needs the repo to be public |
| Free API keys (2) | Optional | `python setup.py --keys` asks for them (input hidden) and saves them to `secrets.local.json`, which is git-ignored |
| Ollama + `llama3.1:8b` | Optional (country tagging of headlines, about 5 GB) | `python setup.py --with-llm` (winget on Windows, Homebrew on macOS, a link on Linux) |
| Scheduled refresh | Optional | `python setup.py --schedule` (Windows Task Scheduler; prints a cron line elsewhere) |

### The two free keys

Without keys everything still works; those feeds show "needs key" on the Source coverage page. Nothing is invented.

- **ransomware.live PRO key** from <https://my.ransomware.live/>: ransomware claim counts, group activity, SEC 8-K cyber filings. Their fair-use policy applies: poll no more often than every 30 minutes, do not republish their raw data, do not clone their dashboards. Argos publishes counts only.
- **abuse.ch Auth-Key** from <https://auth.abuse.ch/>: ThreatFox, URLhaus, MalwareBazaar. Free under abuse.ch fair-use; commercial use needs their paid API.

You can also use environment variables instead of the file: `ARGOS_RWLIVE_KEY`, `ARGOS_ABUSECH_KEY`.

## 3. Everyday use

| Task | Command |
|---|---|
| Start the site | `start.bat` / `./start.sh` |
| Refresh everything from the internet (about 20 minutes the first time) | `update.bat` / `./update.sh` |
| Get the newest hourly data built by GitHub instead | `Get-Latest-Data.bat` / `./Get-Latest-Data.sh` |
| Get new app code | `Update-App.bat` / `./Update-App.sh` |
| See what is stale, without changing anything | `python update_all.py --check` |
| Rebuild only the navigation bar | `python nav.py` |
| Run the self-test | `python selftest.py` (results on the Status page) |

Every refresh step is optional: a failed feed keeps its previous copy and is marked on the Status and Source coverage pages. Argos does not try to get around a network that blocks a source.

## 4. How the code fits together

```mermaid
flowchart LR
  subgraph SRC[Open sources]
    S1[CISA KEV, EPSS, NVD, GitHub advisories]
    S2[GDELT events, conflict alerts, USGS, GDACS, NOAA]
    S3[abuse.ch, IPsum, OpenPhish, Shodan InternetDB]
    S4[ransomware.live PRO API, SEC 8-K]
    S5[OpenSky flights, markets, World Bank, GeoNames]
  end
  subgraph PIPE[update_all.py - one optional step per source]
    U1[build_brief.py --fetch]
    U2[update_events / update_relations / update_conflicts / update_hazards]
    U3[update_intel / update_threat / update_datasets]
    U4[update_flights / update_markets / update_wire]
  end
  subgraph DATA[JSON data files]
    D1[kev.json, conflicts.json, hazards.json]
    D2[relations_*.json, alerts.json]
    D3[ioc_index.json, threat_feeds.json]
    D4[news_data.json, country_risk.json]
  end
  subgraph BUILD[Builders]
    B1[build_news.py]
    B2[build_country_risk.py, build_predictions.py]
    B3[build_hotsheets.py, build_country_news_full.py]
    B4[update_map_news.py, update_map_rw.py, export_layers.py]
    B5[nav.py, build_coverage.py, build_feed_scores.py, selftest.py]
  end
  subgraph SITE[Static pages]
    P1[index, news, stories, legal]
    P2[globe.html map + dossier]
    P3[country-risk, hotsheet, relations, alerts]
    P4[ransomware, feeds, coverage, status]
  end
  SRC --> PIPE --> DATA --> BUILD --> SITE
  SITE --> SRV[server.py on 127.0.0.1:8765]
  SRV --> BR[Your browser]
  CI[GitHub Actions hourly] -.publishes.-> DB[(data branch)]
  DB -.fetch_data.py.-> DATA
```

- **`server.py`** serves the files and a read-only local API. It binds to your computer only.
- **`update_all.py`** is the orchestrator: a list of `step(label, script, optional, id, timeout)` lines.
- **`globe.html`** is a compiled bundle with data embedded. Never edit it by hand; `update_map_news.py`, `update_map_rw.py` and `build_infra_layers.py` rewrite it.
- **`argos_nav.js`** is the only place the menu lives. `nav.py` injects it into every page.
- More detail: `docs/ARCHITECTURE.md`, `docs/UPDATING.md`, `AGENTS.md`.

## 5. Make it update itself every hour

- **On your own computer:** `python setup.py --schedule`.
- **On GitHub (no computer needed):** the workflow in `.github/workflows/refresh-data.yml` runs hourly, restores the previous data, refreshes, and publishes the result to the single-commit `data` branch. Add your keys as repository secrets if you want the keyed feeds there. Other people (and `fetch_data.py`) then download that branch instead of refreshing themselves.

## 6. Use your own Claude on top (optional)

Open the folder in Claude Code (or a Claude chat with the repo attached) and paste `prompts/run-in-claude.md`. It starts the server, refreshes data, researches news and checks the pages. `AGENTS.md` and `CLAUDE.md` are the rules your Claude reads automatically. Everything else in this guide works without any AI.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `python` is not recognised | Run `setup.bat`, then close and reopen the window. Or install from python.org and tick "Add to PATH" |
| Page says data is missing | `python setup.py`, or `Get-Latest-Data.bat`, or `update.bat` |
| `Could not download ... data` | The repo or its `data` branch is private or does not exist yet, or you are offline. Use `update.bat` to build data locally |
| A feed says "needs key" | Run `python setup.py --keys` |
| A feed says it failed | Open Status and Source coverage. Some hosts refuse automated requests or are blocked by a work network; Argos records that honestly and does not work around it |
| Port 8765 is busy | `ARGOS_PORT=9000 python server.py` (Windows: `set ARGOS_PORT=9000`) |
| Map layer counts look small | They count map markers, not events. See the layer notes on the Source coverage page |

## 8. Ground rules

Public data only, for defence, awareness and research. Conflict and country scores are automatic and can be wrong. Respect every source's terms: keep polling within their limits, publish only what their terms allow, never commit `secrets.local.json`. Licence: Apache-2.0.
