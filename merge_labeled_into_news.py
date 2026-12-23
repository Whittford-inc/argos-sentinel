#!/usr/bin/env python3
"""Adds machine-labeled articles to the All news page's feed (news_data.json) as category "Labeled": the newest PER_COUNTRY (default 100) per country from
labels_data/c_<CC>.json. Row format as build_news.py: [date, category, region, country, headline, summary, link, id, ATT&CK ids, score, level].
Level is always G (no threat rating) with score 5, so these never reach the page's hot list. Run right after build_news.py; idempotent (earlier
"Labeled" rows are dropped first). Not added to history.json, so the 72-hour Rewind does not show them. All labeled articles remain on the News by country page.
Standard library only."""
import os, json, glob, hashlib
H = os.path.dirname(os.path.abspath(__file__)); PER_COUNTRY = int(os.environ.get("LABELED_NEWS_PER_COUNTRY", "100"))
P = os.path.join(H, "news_data.json"); d = json.load(open(P, encoding="utf-8"))
d["rows"] = [r for r in d["rows"] if r[1] != "Labeled"]; d["cats"] = [c for c in d["cats"] if c != "Labeled"]
cc = {}
try: cc = {k: v["n"] for k, v in json.load(open(os.path.join(H, "country_news_full.json"), encoding="utf-8"))["cc"].items()}
except Exception: pass
reg = {}
for r in d["rows"]:
    if r[3] and r[2] and r[2] != "Global / unassigned": reg.setdefault(r[3], r[2])
new = []
for p in sorted(glob.glob(os.path.join(H, "labels_data", "c_*.json"))):
    k = os.path.basename(p)[2:-5]; name = cc.get(k, k)
    try: rows = json.load(open(p, encoding="utf-8"))
    except Exception: continue
    for x in rows[:PER_COUNTRY]:
        if not x.get("t") or not x.get("u"): continue
        tn = x.get("tn", 0)
        s = "Machine label (draft, may be wrong): %s%s · tone %s%s · model confidence %s · %s" % (str(x.get("tp", "")).replace("_", " "), (" / " + str(x["st"]).replace("_", " ")) if x.get("st") else "", "+" if tn > 0 else "", tn, x.get("cf", "?"), x.get("s", ""))
        new.append([x.get("d", ""), "Labeled", reg.get(name, "Global / unassigned"), name, x["t"], s, x["u"], hashlib.md5(x["u"].encode()).hexdigest()[:12], [], 5, "G"])
d["rows"] += new; d["rows"].sort(key=lambda r: r[0], reverse=True)
if new: d["cats"].append("Labeled")
json.dump(d, open(P, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("news_data.json: %d labeled rows added (%d records in all, %.1f MB)" % (len(new), len(d["rows"]), os.path.getsize(P) / 1048576))
