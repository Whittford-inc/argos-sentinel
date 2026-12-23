# Plan: state/province and county/district news for the top 35 countries (written 2026-12-10)

Goal: pick any state or province, then any county or district, in the top 35 countries and see local news. Free, keyless, standard-library Python only, respect robots.txt, fair-use limits, no commercial sources.

## Data source
GDELT DOC 2.0 (keyless) is already used for country news. Use its location-aware search. Query per place name plus country, for example `"Wake County" "North Carolina"`. The place list comes from the free GeoNames admin1/admin2 files or OSM, bundled as a static JSON (admin1 and admin2 names, codes, parent country). Download once; do not fetch at run time.

## Build order
1. Choose the top 35 countries. Start from `country_risk.json` ranking by news volume and score movement; the user to confirm the list.
2. `build_admin_places.py`: from GeoNames, write `admin_places.json` = {iso: {admin1: [{code,name,admin2:[names]}]}}. US counties first, then the other 34.
3. `update_regional_news.py`: rate-limited, one place per call, round-robin. Rank places by recent mention counts so the busiest are refreshed hourly and the rest on a slower cycle. Write `regional_news/<iso>.json` (headline, link, source, date, matched place). Cap file size. Skip on failure.
4. `regional.html`: country picker, then state or province picker, then county or district picker, with a search box over all place names. Reuse the nav and `#q=` pattern. Link each result to its original page only.
5. Add the place names to `build_search_index.py` so Data Lab search finds states and counties; add to `update_all.py` as an optional step.
6. Add a "Local news" link from each country card and the nav (World menu).

## Limits and honesty
- GDELT matches on place text, so common names (Washington, Georgia) need the country in the query; show a "may include other places with this name" note.
- Many counties will have no items. Show "nothing found" rather than padding.
- Request budget: 35 countries x about 50 states x about 100 counties is far too many for hourly refresh. Use tiers: top movers hourly, others daily.
- Local outlets as direct feeds are a later step and need robots.txt checks per site.

## Country list decision (2026-12-10)
User asked for the top 35 by geopolitical importance "as defined by the CIA". The CIA World Factbook has no single geopolitical-importance ranking. Proposed substitute, pending the user's yes: rank countries by the average of their Factbook ranks for GDP (PPP), military expenditure and population, take the top 35, and let the user add or remove countries. Fetch the Factbook rank pages (public domain) and open them before using any figure; do not write the list from memory.

## Update 2026-12-10 (later)
The CIA announced on 2026-02-04 that the World Factbook was discontinued; its rank pages no longer hold data (checked: GDP PPP, military expenditure and population pages all returned only the retirement notice). The Factbook cannot be the source. Replacement candidates, free and keyless: World Bank (GDP PPP, population), SIPRI (military expenditure). Awaiting the user's choice between this composite and a hand-picked list.

## Decision 2026-12-10: country list = composite rank (World Bank GDP PPP, World Bank population, SIPRI military expenditure), top 35. Open each source before use.

## How to get the volume (sourcing plan)
1. Tiered refresh. Tier 1 (about 5% of places, top movers by recent mention count): hourly. Tier 2: every 6 h. Tier 3: daily. Cap requests per run; spread them across the hour.
2. One broad pull, then split. Prefer a few large GDELT queries per country or state (GDELT carries a location field per article) and assign articles to counties locally by place-name match, instead of one query per county. This cuts requests by 10-100x.
3. Reuse what is held. Match existing country_news_full.json, cyber_rss and conflict_news items to places by text before making new calls.
4. Local outlet feeds: build a registry (`local_feeds.json`) of state and city newspaper RSS feeds, checking robots.txt and terms for each, added gradually from the busiest places. Keyless only, headline and link only.
5. Free public-agency feeds per place (state emergency management, police and public-safety bulletins, National Weather Service alerts for US counties, state health departments). Prefer these for counties, where newspapers are sparse.
6. Storage: one JSON per country, headlines only, 14-day window, cap per place. Keep git history small: do not commit raw pulls; keep the cache folder out of git (.gitignore) and publish only the trimmed files.
7. Language: for non-English countries search in the local language and show the original headline plus a note; no machine translation unless the user approves.
8. Budget guard in update_regional_news.py: stop at a time limit, log skipped places, show coverage per country on the Status page.

## User decisions 2026-12-10 (override earlier notes)
- Machine-translate non-English headlines. Show the original headline beside the translation and label it "machine translated".
- Keep 30 days of local news (not 14).
- Run it through the local Llama (Ollama), as update_llm_tags.py does: translation plus tags. Rules to keep: headline-only input, outputs checked against fixed lists, headlines that try to instruct the model are skipped, translations never replace the original. Batch and cap per run so the hourly job stays within its time; untranslated items are queued and shown in the original until done.
- Size: 30 days x 35 countries is large. Store per-country files, headline+link+date+place only, trimmed to 30 days, and keep them out of git history growth (consider publishing only the last 7 days to GitHub Pages and the full 30 days locally).

## Decision 2026-12-10: publish all 30 days. Use a second GitHub repo for the data.
- Proposed name: Whittford-inc/argos-sentinel-data (needs the user to create it, or the user's yes plus a token path the Push launcher already uses; do not read secrets.local.json). Main repo stays code and small files; regional_news/*.json goes to the data repo.
- The site reads the data from GitHub Pages or raw URLs of the data repo (same-origin is not possible), so check CORS and any CSP on regional.html before relying on raw.githubusercontent.com; Pages on the data repo is the safer choice.
- Keep data-repo history small: write the 30-day files as a fresh orphan commit each day (force-push the data repo only; never the main repo), so history does not grow.
- Add the data folder to the main repo's .gitignore.

## Full data migration and latency plan (2026-12-10)
Scope read as: move ALL generated data (the *.json the pages fetch, e.g. news_data, country_news, search_index, kev, alerts, history) to the data repo, not only regional news. Code and HTML stay in the main repo. Confirm with the user if only regional data was meant.
Latency design:
1. Serve from GitHub Pages of the data repo (CDN, gzip). Same-origin is lost, so add one config (`data_base.js`: `window.ARGOS_DATA="https://whittford-inc.github.io/argos-sentinel-data/"`) and load it before every page script; local mode (127.0.0.1) keeps relative paths.
2. Central fetch helper `argos_data.js` replacing the many per-page `fetch("x.json",{cache:"no-store"})` calls: base URL, ETag-friendly caching (stop using no-store; use a `?v=<manifest build id>` cache-buster), in-flight de-duplication, IndexedDB cache with stale-while-revalidate, and one retry.
3. `manifest.json` (tiny, no-cache) lists file name, size, hash and build time. Pages read it first and fetch only changed files.
4. Shard big files: search_index (6.4 MB) and search_static (3.8 MB) split by kind; regional news one file per country, then per state; load only the shard the user opens. Pre-gzip is automatic on Pages; also strip fields and use short keys.
5. Preload hints for the first screen and lazy load everything else; measure with the built-in browser (Network panel) before and after, target first useful paint under 1 s on a warm cache.
6. Workflow: the hourly job writes the data folder, pushes it to the data repo (orphan daily commit, force-push data repo only), and pushes code to the main repo. Keep the secrets scan on both. Move in stages: copy first, switch pages one at a time behind the helper, verify, then remove the files from the main repo's tracking (git rm --cached, not deletion).
Risks: cross-origin fetch needs CORS (Pages sends it); Pages deploy lag of 1-2 minutes after each push; a broken data repo must not break the site, so fall back to the last cached copy and show a banner on Status.

## Idea 2026-12-10: on-demand Dossiers (crown feature)
Enter any threat or topic, get a full context rundown. Feasible with a backend. Design notes:
- A static GitHub Pages site cannot generate on request. On the PC, server.py (127.0.0.1:8765) can add `/api/dossier?q=` that runs a pipeline; the public site would need a hosted backend (a cost and a terms question) or a request queue.
- Pipeline: classify the query (CVE, actor, malware, country, event); gather from held data first (stories, KEV, EPSS, ATT&CK, actors, IOC feeds, news, arXiv, regional news), then live keyless fetches (GDELT, NVD, MITRE, Wikipedia/Wikidata); keep every snippet with its URL; Llama writes only from those snippets with [n] citations; a checker rejects any sentence without a retrieved source; two-publisher rule applies or the section is marked "single source".
- Quality tiers: instant machine-drafted dossier (Llama, labelled), and "request a full-depth dossier" which queues the topic for a Claude-written story (the existing hourly stories task), saved to stories.json with the usual verification.
- Cache dossiers by query with a timestamp; refresh when sources change.
- Sections: summary, timeline, actors and aliases, TTPs and ATT&CK, vulnerabilities (KEV, EPSS), IOCs exactly as sourced, affected sectors and countries, local news, open questions, source ledger.

## 2026-12-10: draft top-35 saved to country_top35.json (mean of three World Bank ranks). Awaiting the user's approval. Caveats: countries missing from the military top 60 got rank 61 (Egypt, Nigeria, Ethiopia have no figure in that pull, so they are not necessarily low spenders); the SIPRI site itself was not opened, the World Bank military series was used.

## 2026-12-10: country list APPROVED as drafted (country_top35.json). build_admin_places.py written (GeoNames, CC BY: add credit on About page); not yet run. Next: run it on the PC, then update_regional_news.py.

## 2026-12-10: update_regional_news.py written and wired into update_all.py (optional step, 40 places per run; the Desktop launcher 'Run Argos regional news.bat' runs build_admin_places then 150 places). Not yet run. regional_news/*.json is currently tracked by git: move to the data repo once it exists. Translation (Llama) and regional.html still to build.

## 2026-12-10 build status
Done: admin_places.json (985 admin1, 27184 admin2), update_regional_news.py (first 150-place pull started), update_regional_translate.py (local Llama, wired into update_all.py), regional.html (pickers + place search, in World menu). Not done: add place names to search index, second data repo and migration, Llama tags for regional items, GeoNames credit on about.html, dossiers. Not pushed.

## 2026-12-10 later: added dossier.py + /api/dossier (server.py, needs restart_server.bat) + dossier.html (Dossier in nav); search index now holds place names and local headlines; About credits GeoNames and World Bank. BLOCKED: second repo could not be created from the sandbox (GitHub API 403, sessions bound to configured repo). Needs the user to create Whittford-inc/argos-sentinel-data (public, empty), then migration per the latency plan.
