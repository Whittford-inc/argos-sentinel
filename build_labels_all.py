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
import tempfile, heapq
SP = os.path.join(B, "_spill_labels"); os.makedirs(SP, exist_ok=True)
for f in glob.glob(os.path.join(SP, "*.jl")):
    try: os.remove(f)
    except Exception: pass
fh = {}; cnt = {}; n = 0
agg = {}; heaps = {}; seq = 0
for p in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            l = lab.get(hashlib.md5(r["url"].encode("utf-8")).hexdigest()[:16])
            cc = r.get("country_code")
            if not l or not r.get("title") or not cc: continue
            row = [(r.get("published_utc") or "")[:10], r["title"][:200], re.sub(r"^https?://", "", r["url"]), r.get("source_domain", ""), l[0], l[1], l[2], l[3], l[4]]
            h = fh.get(cc)
            if h is None: h = fh[cc] = open(os.path.join(SP, cc + ".jl"), "w", encoding="utf-8")
            h.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"); cnt[cc] = cnt.get(cc, 0) + 1; n += 1
            k = (cc, row[4], row[0]); a = agg.setdefault(k, [0, 0]); a[0] += 1; a[1] += row[5]
            hp = heaps.setdefault(row[4], []); seq += 1; it = (row[0], seq, row[:9] + [cc])
            if len(hp) < 3000: heapq.heappush(hp, it)
            elif it > hp[0]: heapq.heapreplace(hp, it)
for h in fh.values(): h.close()
lab = None
cn = {}
try: cn = {k: v["n"] for k, v in json.load(open(os.path.join(H, "country_news_full.json"), encoding="utf-8"))["cc"].items()}
except Exception: pass
os.makedirs(OUT, exist_ok=True)
for f in glob.glob(os.path.join(OUT, "*.json")): os.replace(f, f + ".old") if False else None
idx = {}
for cc in sorted(cnt):
    rows = [json.loads(x) for x in open(os.path.join(SP, cc + ".jl"), encoding="utf-8")]
    rows.sort(key=lambda x: x[0], reverse=True); k = 0
    for i in range(0, len(rows), CHUNK):
        json.dump(rows[i:i + CHUNK], open(os.path.join(OUT, "%s_%d.json" % (cc, k)), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); k += 1
    idx[cc] = {"n": cn.get(cc, cc), "rows": len(rows), "chunks": k}
    rows = None
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "total": n, "chunk": CHUNK, "cc": idx}, open(os.path.join(OUT, "index.json"), "w", encoding="utf-8"), separators=(",", ":"))
print("labels all: %d articles in %d countries" % (n, len(idx)))

# Aggregates for the Data Lab trend views (exact over every labeled article) and newest-per-topic lists.
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "cols": ["cc", "topic", "date", "n", "toneSum"], "rows": [[k[0], k[1], k[2], v[0], v[1]] for k, v in sorted(agg.items())]}, open(os.path.join(OUT, "agg.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
for t, hp in heaps.items():
    rows = [x[2] for x in sorted(hp, reverse=True)]
    json.dump(rows, open(os.path.join(OUT, "t_%s.json" % t), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("labels all: aggregates %d rows, %d topic files" % (len(agg), len(heaps)))
