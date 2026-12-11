# Where data lives

- **Site repo (`argos-sentinel`)**: code and the small "latest" JSON files the pages read. Raw datasets (`datasets_data/`) stay on the PC and are not published.
- **Data repo (`argos-sentinel-data`)**: the growing archive. `archive_data.py` runs in `hourly.bat`, appends only new records to `data/YYYY/MM/DD/<source>.jsonl.gz`, and updates `manifest.json`. Past days are never rewritten, so git history stays small.
- **Adding a source**: add one line to `SOURCES` in `archive_data.py` (name, file, path to the list, identifying fields).
- **Size limits**: warns at 50 MB per shard and 800 MB per repo. At the warning, start `argos-data-YYYY` and set `ARGOS_DATA_REPO`.
- **Rebuild dedupe index**: `python archive_data.py --rebuild`.
