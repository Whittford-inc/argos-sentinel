# Where data lives (persistent data plan)

| Store | Visibility | Holds | How it grows |
|---|---|---|---|
| `argos-sentinel` (this repo) | public | code, pages, small "latest" JSON | history is squashed when it gets large (`squash_history.bat`); old history kept as a local bundle in `C:\Argos\backups` |
| `argos-sentinel-data` | public | the live archive: new records from ~16 Argos feeds plus daily snapshots of small tables | append-only `data/YYYY/MM/DD/*.jsonl.gz`, past days never rewritten, sha256 in `manifest.json` |
| `ARGOS-Data` | private | bulk datasets, e.g. the 19.9M-article geotagged news set (Sep 11 to Dec 10, 2026) | large files are Release assets (not git history); small packs and scripts in git |
| `C:\Argos\bulk` (PC only) | not published | downloaded release files and Llama tag output | resumable; safe to delete after the derived data is archived |

## Archive (`archive_data.py`, runs hourly)
- Adds only records not seen before. Dedupe index `seen.db` is local; `python archive_data.py --rebuild` recreates it from the shards.
- `python archive_data.py --verify` re-checks every closed shard against its sha256.
- Add a source: one line in `SOURCES` (JSON list) or a function in `FUNCS` (custom extractor) in `archive_data.py`.
- Warns at 50 MB per shard and 800 MB per repo; at the warning start `argos-data-YYYY` and set `ARGOS_DATA_REPO`.
- Not archived (too bulky, regenerated): `flights_hist/` raw files, `search_index.json`, `symbols.json`.

## Bulk news tagging (`llm_retag.py`)
- Reads `C:\Argos\bulk\<category>.csv.gz` (release files, gzip CSV; Argos is standard-library Python so it uses these, not the parquet).
- GDELT's own category tags are noisy, so the local Llama re-labels headlines (cyber: incident, vuln, actor, policy, industry, not_cyber).
- Newest-first, resumable, output in `C:\Argos\bulk\tags\<category>.jsonl`. `--test N` measures speed first.
- Tags describe the headline only; they are machine-drafted and not verified reporting.
