#!/usr/bin/env python3
"""Writes EVERY machine-labeled article that has a headline and link as small per-country chunk files for the news page to load on demand:
labels_all/<CC>_<n>.json = [[date, headline, url without scheme, domain, topic, tone, subtype, confidence, entities], ...] newest first, CHUNK rows per file, plus labels_all/index.json.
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
            lab[r["id"]] = (r["topic"], tn, r.get("subtype", ""), r.get("conf", ""), (r.get("entities") or "")[:120])
if not lab: raise SystemExit("labels all: no label files")
by = {}; n = 0
for p in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            l = lab.get(hashlib.md5(r["url"].encode("utf-8")).hexdigest()[:16])
            if not l or not r.get("title") or not r.get("country_code"): continue
            by.setdefault(r["country_code"], []).append([(r.get("published_utc") or "")[:10], r["title"][:200], re.sub(r"^https?://", "", r["url"]), r.get("source_domain", ""), l[0], l[1], l[2], l[3], l[4]]); n += 1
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

# Aggregates for the Data Lab trend views (exact over every labeled article) and newest-per-topic lists for country-free filtering.
agg = {}; bytopic = {}
for cc, rows in by.items():
    for x in rows:
        k = (cc, x[4], x[0]); a = agg.setdefault(k, [0, 0]); a[0] += 1; a[1] += x[5]
        bytopic.setdefault(x[4], []).append(x[:9] + [cc])
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "cols": ["cc", "topic", "date", "n", "toneSum"], "rows": [[k[0], k[1], k[2], v[0], v[1]] for k, v in sorted(agg.items())]}, open(os.path.join(OUT, "agg.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
for t, rows in bytopic.items():
    rows.sort(key=lambda x: x[0], reverse=True)
    json.dump(rows[:3000], open(os.path.join(OUT, "t_%s.json" % t), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("labels all: aggregates %d rows, %d topic files; entities filled on %d articles" % (len(agg), len(bytopic), sum(1 for r in by.values() for x in r if x[8])))
