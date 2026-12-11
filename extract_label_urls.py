#!/usr/bin/env python3
"""Incremental: reads headlines and links for newly labelled rows from the ARGOS-Data release parquet. Needs pyarrow (not part of the stdlib-only pipeline); exits quietly without it.
The parquet parts (articles_90d.parquet.part00, part01, ...) are read as ONE file without joining them. The labelling run goes through the parquet in order, one row group at a time
(chunk rg_NNN = row group NNN), so the number of finished row groups = labelled rows // rows per group. Each finished row group is written once to
<bulk>\\labels_urls_rg<NNN>.csv.gz (rows 0 and 1 already live in labels_urls_rg000_001.csv.gz). build_labels_merge.py and build_labels_all.py read every labels_urls*.csv.gz.
Env: PARQUET_DIR (default ~/Downloads), ARGOS_BULK (default C:\\Argos\\bulk). Safe to re-run."""
import io, os, sys, gzip, csv, glob, re
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; D = os.environ.get("PARQUET_DIR") or os.path.expanduser("~/Downloads")
try: import pyarrow.parquet as pq
except Exception: print("extract: pyarrow not available, skipping (headlines for new label rows stay pending)"); sys.exit(0)
parts = sorted(glob.glob(os.path.join(D, "articles_90d.parquet.part*")))
if not parts: print("extract: parquet parts not found in", D, "- skipping"); sys.exit(0)
class Cat(io.RawIOBase):
    def __init__(s, ps): s.f = [open(p, "rb") for p in ps]; s.sz = [os.path.getsize(p) for p in ps]; s.pos = 0; s.tot = sum(s.sz)
    def readable(s): return True
    def seekable(s): return True
    def tell(s): return s.pos
    def seek(s, o, w=0): s.pos = o if w == 0 else s.pos + o if w == 1 else s.tot + o; return s.pos
    def readinto(s, b):
        n = len(b); out = 0; pos = s.pos
        while out < n and pos < s.tot:
            k = 0; off = pos
            while off >= s.sz[k]: off -= s.sz[k]; k += 1
            s.f[k].seek(off); c = s.f[k].read(min(n - out, s.sz[k] - off)); b[out:out + len(c)] = c; out += len(c); pos += len(c)
        s.pos = pos; return out
pf = pq.ParquetFile(io.BufferedReader(Cat(parts), buffer_size=1 << 20)); md = pf.metadata
rows = 0
for p in glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz")):
    with gzip.open(p, "rt", encoding="utf-8") as f: rows += max(0, sum(1 for _ in f) - 1)
per = md.row_group(0).num_rows; done_groups = min(md.num_row_groups, rows // per)
have = set()
for p in glob.glob(os.path.join(B, "labels_urls*.csv.gz")):
    m = re.search(r"rg(\d+)_(\d+)", os.path.basename(p))
    if m: have.update(range(int(m.group(1)), int(m.group(2)) + 1)); continue
    m = re.search(r"rg(\d+)\.csv\.gz$", os.path.basename(p))
    if m: have.add(int(m.group(1)))
cols = ["url", "title", "published_utc", "source_domain", "primary_place", "country_code", "language", "categories"]
todo = [g for g in range(done_groups) if g not in have]
print("extract: %d labelled rows = %d finished row groups of %d; %d to extract" % (rows, done_groups, md.num_row_groups, len(todo)))
for g in todo:
    out = os.path.join(B, "labels_urls_rg%03d.csv.gz" % g); tmp = out + ".tmp"
    t = pf.read_row_group(g, columns=cols).to_pydict()
    with gzip.open(tmp, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(cols)
        for i in range(len(t["url"])): w.writerow([t[c][i] if t[c][i] is not None else "" for c in cols])
    os.replace(tmp, out); print("  row group", g, "->", os.path.basename(out), len(t["url"]), "rows")
