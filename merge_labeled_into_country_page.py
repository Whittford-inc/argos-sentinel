#!/usr/bin/env python3
"""Adds the machine-labeled articles (labels_data/c_<CC>.json) into the 90-day archive compiled inside country-news.html, so that page's
headline lists, per-country totals and 90-day sparklines include them. Item format there: [days before asof, category index, source index, headline, url].
Idempotent: the URLs it added are remembered in the blob ("label_urls") and removed again before each run. Articles older than 90 days are skipped.
Run after update_map_news.py (which rewrites the rest of the page). Standard library only."""
import re, base64, zlib, json, os, glob, datetime
H = os.path.dirname(os.path.abspath(__file__)); PG = os.path.join(H, "country-news.html")
CAT = {"war_conflict": "sec", "terrorism": "sec", "geopolitics": "sec", "crime": "crm", "cyber": "cyb", "local_politics": "pol", "elections": "pol",
       "protest": "pol", "economy": "eco", "disaster": "dis", "health": "dis", "environment": "dis", "migration": "dis", "tech": "oth", "religion": "oth", "other": "oth"}
s = open(PG, encoding="utf-8").read()
m = re.search(r'I0\("([A-Za-z0-9+/=]{3000,})",(\d+)\)', s)
if not m: raise SystemExit("country page: archive blob not found")
d = json.loads(zlib.decompress(base64.b64decode(m.group(1) + "=="), -15))
asof = datetime.date.fromisoformat(d["asof"]); cats = [c[0] for c in d["cats"]]; src = d["src"]
norm = lambda u: re.sub(r"^https?://", "", u).rstrip("/").lower()
old = set(d.get("label_urls", []))
for c in d["cc"].values():
    keep = [x for x in c["it"] if norm(x[4]) not in old]
    for x in c["it"]:
        if norm(x[4]) in old and 0 <= x[0] < len(c["sp"]): c["sp"][len(c["sp"]) - 1 - x[0]] = max(0, c["sp"][len(c["sp"]) - 1 - x[0]] - 1)
    c["tot"] -= len(c["it"]) - len(keep); c["it"] = keep
new = []; sidx = {x: i for i, x in enumerate(src)}
for p in sorted(glob.glob(os.path.join(H, "labels_data", "c_*.json"))):
    cc = os.path.basename(p)[2:-5]; c = d["cc"].get(cc)
    if not c: continue
    try: rows = json.load(open(p, encoding="utf-8"))
    except Exception: continue
    seen = {norm(x[4]) for x in c["it"]}
    for r in rows:
        k = norm(r["u"])
        try: days = (asof - datetime.date.fromisoformat(r["d"])).days
        except Exception: continue
        if k in seen or not r.get("t") or days < 0 or days >= len(c["sp"]): continue
        seen.add(k); dom = r.get("s", "")
        if dom not in sidx: sidx[dom] = len(src); src.append(dom)
        c["it"].append([days, cats.index(CAT.get(r.get("tp"), "oth")), sidx[dom], r["t"][:200], re.sub(r"^https?://", "", r["u"])])
        c["tot"] += 1; c["sp"][len(c["sp"]) - 1 - days] += 1; new.append(k)
    c["it"].sort(key=lambda x: x[0])
d["label_urls"] = new
raw = json.dumps(d, ensure_ascii=True, separators=(",", ":")).encode()
co = zlib.compressobj(9, zlib.DEFLATED, -15); b = base64.b64encode(co.compress(raw) + co.flush()).decode()
s = s[:m.start()] + 'I0("%s",%d)' % (b, len(raw)) + s[m.end():]
open(PG, "w", encoding="utf-8").write(s)
print("country page: %d labeled articles added; archive now %d items, %d total" % (len(new), sum(len(v["it"]) for v in d["cc"].values()), sum(v["tot"] for v in d["cc"].values())))
