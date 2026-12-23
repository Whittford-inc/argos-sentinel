#!/usr/bin/env python3
"""One hourly step that ingests the machine-labeled news archive. In order: (1) extract headlines and links for newly finished label row groups from the release parquet
(extract_label_urls.py, needs pyarrow, skipped without it), (2) join labels to headlines and write the in-feed slice, labels_data/ (build_labels_merge.py),
(3) write the on-demand archive, labels_all/ (build_labels_all.py, local only, not published). The later update_all steps then merge the slice into the country news archive, the
dossier feed and the All news feed, and build_labels_feed.py tags matching headlines. Writes labels_ingest_status.json. Standard library only."""
import os, sys, json, subprocess, time, glob
H = os.path.dirname(os.path.abspath(__file__)); B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"
def run(s):
    t = time.time(); r = subprocess.run([sys.executable, os.path.join(H, s)], cwd=H, capture_output=True, text=True, env=dict(os.environ, PYTHONUTF8="1"))
    out = (r.stdout.strip().splitlines() or [""])[-1] if r.returncode == 0 else ("FAILED: " + (r.stderr.strip().splitlines() or [""])[-1])
    print("  %s: %s (%.0fs)" % (s, out, time.time() - t)); return r.returncode == 0, out
parts = glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz"))
if not parts: print("ingest: no label files pulled yet in", B); sys.exit(0)
st = {"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "label_files": len(parts), "steps": {}}
for s in ("extract_label_urls.py", "build_labels_merge.py", "build_labels_all.py"):
    ok, out = run(s); st["steps"][s] = out
    if not ok and s != "extract_label_urls.py": break
json.dump(st, open(os.path.join(H, "labels_ingest_status.json"), "w", encoding="utf-8"), indent=1)
