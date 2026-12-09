# Argos Sentinel backlog (prioritized 2026-12-09)
Order = value to daily executive use divided by effort. Finish a tier before starting the next.

## Tier 0: in flight (today)
1. Finish Ollama install + llama3.1:8b pull (install_ollama.bat; hotspot if the download stalls). Test update_llm_tags.py on real headlines, including Jordan/Georgia cases.
2. Real data for Markets: run the updater on a network without TLS interception.
3. Visually confirm the larger map fits (hard refresh, report back).

## Tier 1: foundations (do first, they protect everything else)
4. Scheduled cloud update (GitHub Actions cron) so data no longer depends on the laptop network.
5. DONE 2026-12-09: status.html (stale-data banner, last run, sources, Llama status, self-test).
6. PARTLY DONE: atomic writes in the new scripts (selftest, update_llm_tags); still to do: the older updaters and dated backups.
7. DONE 2026-12-09: selftest.py runs at the end of every update (more checks can be added).
8. Provenance labels on every item (source, fetched time, human/rule/LLM-tagged, verified or not).
9. Source licence and terms register (licence, attribution, rate limits; exchange data is often restricted).
10. Local-server hardening check (localhost only, scripts/logs not served).

## Tier 2: biggest capability gains (build on data already collected)
11. PARTLY DONE: Llama now tags curated World/Tech/Legal news (llm_news.json) and the Markets developments use it; still to do: Conflict and KEV; hand-label ~100 headlines to measure it against keyword tagging.
12. Change view: "what is new since your last visit" (the executive one-minute read).
13. Natural-language ask box answered by the local model from Argos data, with sources cited.
14. Threat actor profile pages (MITRE techniques, campaigns, sectors, linked CVEs).
15. Exposure scoring against your own stack/vendors (match KEV and exploited CVEs).
16. Story de-duplication and clustering across feeds; source credibility weights.
17. Alerts and local watchlists (countries, vendors, actors, tickers). No accounts.

## Tier 3: new data layers
18. Internet health (outages, BGP hijacks, DNS: Cloudflare Radar, IODA, RIPE).
19. Ransomware/leak-site victim tracker (finance-sector flag).
20. Disaster and health feeds (GDACS, USGS, WHO).
21. Maritime/energy: ship tracking, ports, pipelines, undersea cables, chokepoint throughput.
22. Space layer: launches, reentries, GPS-jamming zones.
23. Supply-chain and vendor risk map.

## Tier 4: analysis and workflow
24. Brief builder (pick items, export executive/board briefing) and CSV/PDF export.
25. Cross-signal correlation engine (sanctions + currency + cyber against one country); link economic stress to threat events.
26. Early-warning country scores with trend, plus backtesting.
27. Prompt-injection test set run regularly against the Llama pipeline.
28. Framework mapping: NIST CSF, FFIEC, DORA; KRI export for TRAs.
29. Regulatory radar (SEC, NYDFS, OCC, EU) filtered to cyber and resilience.
30. Confidence ranges and a corrections log on scores and tags.

## Tier 5: polish and platform
31. Scenario / what-if mode.
32. Mobile read-only view, installable web app, offline snapshot export.
33. Shared config file, smaller data-driven bundles, performance budget, dependency pinning.
34. Documented statement keeping the project separate from employer data and systems.

## Added 2026-12-09 (Relations tab)
- DONE: relations.html (two-country comparison, tone over time, tracked pairs), update_relations.py (GDELT tone per country and per pair, accumulates history), build_relations.py, Llama tone/rel tags.
- TODO: verify update_relations.py against live GDELT on a working network (TimelineTone JSON shape is undocumented; parser is defensive). Add event markers (Red/Amber shared stories) on the tone chart. Add an in-page way to add watched pairs without editing relations_watch.json.

## Added 2026-12-09 (All countries vs all countries)
- DONE (untested on real data): `update_events.py` downloads GDELT daily event files, builds `relations_matrix.json` and `relations_by_country/<ISO>.json`; step added to `update_all.py` (optional, 300 s budget, resumable). Relations page has an "All countries" section: partner table, any-pair charts (Tone, Goldstein, Conflict share, Volume), hot pairs worldwide.
- TODO: first real run needs a network that reaches data.gdeltproject.org; about 45 daily files (3-7 MB each) are fetched over several runs.
- TODO: add GDELT DOC media-tone for any pair on demand (currently only the 12 watched pairs).
- DONE: cities. `build_city_news.py` + `cities.json` (GeoNames, CC BY 4.0) -> `city_news.json`; Cities page (country outline, city dots by story count, stories per city); globe country panel links to it. TODO: tag GDELT country headlines to cities once country_news is populated (needs network); finer places than 100k+ cities.

## Added 2026-12-09 (Conflict regions)
- DONE: click a dot on the Conflicts map for a region panel: radius (25 to 1,000 km) and time window (around the event, or latest 24h/7d/30d/all), events counted across national borders, by type and country, timeline, nearest-first list; dashed radius circle on the map and Zoom to region.
- DONE: `conflict_history.py` keeps a rolling 60-day history (`conflicts_history.json`) because War-Tracker returns about one day per run; fills blank countries from coordinates (point in country outline, else nearest within 150 km).
- TODO: the page-level "By country" list still counts blank-country events as Unknown; use the filled countries there too. Add region alerts (notify when a region's event count jumps).

## Added 2026-12-09 (alerts, trust, open-source safety)
- DONE: `build_alerts.py` + Alerts page (country surges, 100 km regional bursts across borders, pair tone drops, M6+ quakes and orange/red GDACS); watchlist in the browser, optional desktop notifications while the page is open. Needs about 3 days of conflict history for surge/burst alerts.
- DONE: About and sources page with credits; .gitignore now excludes logs, scratch, raw daily event files. Scan found no keys or tokens. PUSH-TO-GITHUB.bat publishes everything not ignored, including downloaded data (decide per source terms).
- DONE: conflict page counts use filled countries; confidence mix shown on region view and alerts; injection guard no longer flags "ignore rule on tariffs".
- UNVERIFIED LIVE: update_hazards.py (USGS, GDACS) and update_events.py parsers tested on samples only.
- NOT DONE: hourly cloud update (held at your request), true cross-source corroboration, Llama tagging of conflict/KEV items.
