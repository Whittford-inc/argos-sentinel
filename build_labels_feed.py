#!/usr/bin/env python3
"""Stamps machine labels onto the headlines the site already shows. Reads every label file pulled from the ARGOS-Data repo, then looks up
each article URL in the site's own feeds (country news, world news, cyber RSS, Llama tags). A label id is the first 16 hex characters of
the MD5 of the article URL. Writes labels_feed.json: {scheme-less URL: [topic, relation, tone, confidence]} for the matches only, which
labels_chips.js (loaded by argos_nav.js) turns into small tags next to those headlines. Standard library only. Machine labels, may be wrong."""
import os, json, gzip, csv, glob, hashlib, time
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__))
lab = {}
for p in sorted(glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f): lab[r["id"]] = r
if not lab: raise SystemExit("labels feed: no label files pulled yet")
md5 = lambda u: hashlib.md5(u.encode("utf-8")).hexdigest()[:16]
norm = lambda u: u.split("://", 1)[-1].rstrip("/")
urls = set()
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str) and v[:4] == "http" and k in ("u", "url", "link"): urls.add(v)
            elif isinstance(k, str) and k[:4] == "http": urls.add(k); walk(v)
            else: walk(v)
    elif isinstance(o, list):
        if len(o) > 4 and isinstance(o[4], str) and "." in o[4] and "/" in o[4] and " " not in o[4]: urls.add(o[4])
        if len(o) > 2 and isinstance(o[2], str) and o[2][:4] == "http": urls.add(o[2])
        for v in o: walk(v)
    elif isinstance(o, str) and o[:4] == "http" and " " not in o: urls.add(o)
files = ["country_news_full.json", "world_news.json", "cyber_rss.json", "llm_news.json", "conflict_news.json", "science_news.json", "stories.json", "alerts.json", "city_news.json"]
files += [os.path.join("country_news", f) for f in os.listdir(os.path.join(H, "country_news")) if f.endswith(".json")] if os.path.isdir(os.path.join(H, "country_news")) else []
for f in files:
    try: walk(json.load(open(os.path.join(H, f), encoding="utf-8")))
    except Exception: pass
m = {}
for u in urls:
    for c in ([u] if u[:4] == "http" else ["https://" + u, "http://" + u]):
        r = lab.get(md5(c))
        if r:
            try: tn = int(r["tone"])
            except Exception: tn = 0
            m[norm(u)] = [r["topic"], r["relation"], tn, r["conf"]]; break
out = {"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "labelled_rows": len(lab), "urls_checked": len(urls), "matched": len(m), "m": m}
tmp = os.path.join(H, "labels_feed.json.tmp"); json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, os.path.join(H, "labels_feed.json"))
print("labels feed: checked %d site URLs against %d labels, %d matched" % (len(urls), len(lab), len(m)))
