# Architecture

```
browser  ──►  server.py  ──►  static files (html, css, js, json)
                 │
```

- **No build step for the site.** Pages are plain HTML. `globe.html` and `country-news.html` are pre-built bundles (React, compiled elsewhere); treat them as read-only.
- **`server.py`** (standard library only): serves files and one endpoint, `/api/refresh` (GET status, POST starts `refresh.py`; local binding only, 300 s cooldown). There are no accounts or logins.
- **`build_news.py`** reads `kev.json`, `conflicts.json`, `legal_items.json`, `trade.json`, `actors.html` and writes `news_data.json` (one row per item) and `index.html` (from `landing_tpl.html`). Row format: `[date, category, region, country, headline, detail, link, id]`. The id is a hash of date, category and headline, so saved articles stay stable.
- **`news.html`** (from `news_tpl.html`) reads `news_data.json`. `argos.js` holds the shared client code (escaping, item rendering, ATT&CK chips).
- **Region tags** come from the `REG` country-to-region table at the top of `build_news.py`. Add countries there.
- **`nav.py`** rewrites the top bar and News sub-bar on every page. Edit its `TOP` and `SUB` lists, run it, and rebuild.
- **`refresh.py`** = `build_brief.py --fetch` (downloads KEV and EPSS) then `build_news.py`. `brief_tpl.html` is unused by the site (the daily brief page was removed) but `build_brief.py` still does the downloading.

## Security notes

Local single-user or small-group use. Passwords: PBKDF2-SHA256, 310k iterations. No HTTPS, no email, no password reset, no admin UI. Do not expose it to the internet as is.

## Live cams
`traffic-cams.html` reads `traffic_cams.json`, written by `update_traffic_cams.py`. Cameras link out to each agency's own page (never embedded), with attribution shown. Non-US cameras: link to opencctv.org (no API or reuse terms published, so nothing is pulled from it).

## Navigation and map layers
`argos_nav.js` is the only place the menu is defined. Infrastructure data is a map layer group fed by `infra_layers.json` (built by `build_infra_layers.py`, merged into the map by `update_map_news.py`).

## Map economy layer, terminal skin, removed Trade page (2026-12-09)
- **Trade is a map layer, not a page.** `trade.html` was removed. `build_infra_layers.py` reads `trade.json` (World Bank WITS, 2022) and writes a `trade` layer (group "Economy") into `infra_layers.json`: one point per exporter plus `layers.trade.fl` (partner lines) and `.c` (centroids, ISO2). `globe_trade.js` is injected by `update_map_news.py`; it draws partner arcs and shades partner countries when the layer is on and a trade point or a country is selected. Never hand-edit `globe.html`.
- **Terminal skin.** `terminal.css` is scoped to `body.tm` (used by `markets.html`). It overrides apple.css variables only inside that class; the ticker strip is built in `markets.html` from `markets.json`.
- **Country dossier handle.** `globe_gui.js` adds a Hide/Dossier handle (`#argosDsc`) so the panel can be collapsed to see the globe.
- **Map layout switch** for the fixed-height side-by-side layout is at 1080px in `globe_gui.css` (the bundle itself goes side by side at a 1000px container).
