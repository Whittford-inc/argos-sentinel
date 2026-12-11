#!/usr/bin/env python3
"""Writes EVERY machine-labeled article that has a headline and link as small per-country chunk files for the news page to load on demand:
labels_all/<CC>_<n>.json = [[date, headline, url without scheme, domain, topic, tone], ...] newest first, CHUNK rows per file, plus labels_all/index.json.
Joins label files (ARGOS-Data/labels/progress) to labels_urls*.csv.gz by id = first 16 hex of MD5(url). Standard library only."""
import os, csv, gzip, glob, json, hashlib, re, time
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(H, "labels_all"); CHUNK = 2000
csv.field_size_limit(10**7)
lab = {}
for p in sorted(glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            try: tn = int(r["tone"])
            except Exception: tn = 0
            lab[r["id"]] = (r["topic"], tn)
if not lab: raise SystemExit("labels all: no label files")
by = {}; n = 0
for p in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            l = lab.get(hashlib.md5(r["url"].encode("utf-8")).hexdigest()[:16])
            if not l or not r.get("title") or not r.get("country_code"): continue
            by.setdefault(r["country_code"], []).append([(r.get("published_utc") or "")[:10], r["title"][:200], re.sub(r"^https?://", "", r["url"]), r.get("source_domain", ""), l[0], l[1]]); n += 1
cn = {}
try: cn = {k: v["n"] for k, v in json.load(open(os.path.join(H, "country_news_full.json"), encoding="utf-8"))["cc"].items()}
except Exception: pass
os.makedirs(OUT, exist_ok=True)
for f in glob.glob(os.path.join(OUT, "*.json")): os.replace(f, f + ".old") if False else None
idx = {}
for cc, rows in sorted(by.items()):
    rows.sort(key=lambda x: x[0], reverse=True); k = 0
    for i in range(0, len(rows), CHUNK):
        json.dump(rows[i:i + CHUNK], open(os.path.join(OUT, "%s_%d.json" % (cc, k)), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); k += 1
    idx[cc] = {"n": cn.get(cc, cc), "rows": len(rows), "chunks": k}
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "total": n, "chunk": CHUNK, "cc": idx}, open(os.path.join(OUT, "index.json"), "w", encoding="utf-8"), separators=(",", ":"))
print("labels all: %d articles in %d countries" % (n, len(idx)))
