#!/usr/bin/env python3
"""Build news_top30.json: top labeled stories (high-confidence cyber, terrorism, war_conflict) from the ARGOS-Data live/ files, newest 30 days, for news.html.
Standard library only. Incremental: per-file results are cached in _top30_cache/ so reruns only read new files. Metadata only (headline, link, labels).
Usage: python3 build_top30.py [path to ARGOS-Data]   (stops after ~140 s; rerun until it prints DONE)"""
import csv, gzip, glob, json, os, sys, time, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); B = sys.argv[1] if len(sys.argv) > 1 else os.path.join(H, "..", "..", "..", "bulk", "ARGOS-Data")
CD = os.path.join(H, "_top30_cache"); os.makedirs(CD, exist_ok=True)
TOP = {"cyber", "terrorism", "war_conflict"}; PER_DAY = 300; t0 = time.time()
csv.field_size_limit(10 ** 8)
files = sorted(glob.glob(os.path.join(B, "live", "*.csv.gz"))); todo = False
for f in files:
    c = os.path.join(CD, os.path.basename(f) + ".json")
    if os.path.exists(c): continue
    if time.time() - t0 > 50: todo = True; break
    rows = []
    with gzip.open(f, "rt", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            if r.get("topic") in TOP and r.get("conf") == "high" and r.get("url", "")[:4] == "http":
                try: p = float(r.get("topic_prob") or 0)
                except ValueError: p = 0
                rows.append([r["published_utc"], r["title"], r["url"], r["source_domain"], r["country_code"], r["country_name"], r.get("region", ""), r["topic"], r.get("subtype", ""), r.get("relation", ""), r.get("tone", ""), r.get("entities", ""), round(p, 3)])
    json.dump(rows, open(c + ".tmp", "w", encoding="utf-8")); os.replace(c + ".tmp", c)
if todo: print("MORE: rerun"); sys.exit(0)
cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).strftime("%Y-%m-%d")
by, seen = {}, set()
for c in sorted(glob.glob(os.path.join(CD, "*.json"))):
    for r in json.load(open(c, encoding="utf-8")):
        d = r[0][:10]; k = (r[1][:80].lower(), r[3])
        if d < cut or r[2] in seen or k in seen: continue
        seen.add(r[2]); seen.add(k); by.setdefault(d, []).append(r)
out = []
for d in sorted(by, reverse=True):
    dom = {}; day = sorted(by[d], key=lambda r: -r[12]); pick = []
    for r in day:  # at most 6 per domain per day so no single outlet floods
        if dom.get(r[3], 0) >= 6: continue
        dom[r[3]] = dom.get(r[3], 0) + 1; pick.append(r)
        if len(pick) >= PER_DAY: break
    out += sorted(pick, key=lambda r: r[0], reverse=True)
doc = {"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "days": sorted(by), "note": "High-confidence cyber, terrorism and war_conflict articles. Machine labels, may be wrong. News metadata: GDELT Project.",
       "cols": ["published_utc", "title", "url", "domain", "cc", "country", "region", "topic", "subtype", "relation", "tone", "entities", "prob"], "rows": out}
json.dump(doc, open(os.path.join(H, "news_top30.json"), "w", encoding="utf-8", newline="\n"), ensure_ascii=False, separators=(",", ":"))
print("DONE", len(out), "rows", len(by), "days", sorted(by)[:1], sorted(by)[-1:])
