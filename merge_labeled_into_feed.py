#!/usr/bin/env python3
"""Adds the machine-labeled articles (labels_data/c_<CC>.json, built by build_labels_merge.py) into country_news_full.json, the archive that the
globe's country dossier reads, in the same item format: [date, category, domain, headline, url without scheme, relevant flag].
Run after build_country_news_full.py (which rebuilds that file from scratch), so it is idempotent. Items already in the feed (same URL) are skipped.
Topic -> feed category. The label chip itself is added later by build_labels_feed.py + labels_chips.js. Standard library only."""
import os, json, re, glob
H = os.path.dirname(os.path.abspath(__file__)); P = os.path.join(H, "country_news_full.json")
CAT = {"war_conflict": "sec", "terrorism": "sec", "geopolitics": "sec", "crime": "crm", "cyber": "cyb", "local_politics": "pol", "elections": "pol",
       "protest": "pol", "economy": "eco", "disaster": "dis", "health": "dis", "environment": "dis", "migration": "dis", "tech": "oth", "religion": "oth", "other": "oth"}
norm = lambda u: re.sub(r"^https?://", "", u).rstrip("/").lower()
f = json.load(open(P, encoding="utf-8"))
added = 0
for p in sorted(glob.glob(os.path.join(H, "labels_data", "c_*.json"))):
    cc = os.path.basename(p)[2:-5]
    rec = f["cc"].get(cc)
    if not rec: continue
    try: rows = json.load(open(p, encoding="utf-8"))
    except Exception: continue
    seen = {norm(x[4]) for x in rec["it"]}
    nm = rec["n"].lower()
    for r in rows:
        k = norm(r["u"])
        if k in seen or not r.get("t") or not r.get("d"): continue
        seen.add(k)
        rec["it"].append([r["d"], CAT.get(r.get("tp"), "oth"), r.get("s", ""), r["t"][:200], re.sub(r"^https?://", "", r["u"]), 1 if nm in r["t"].lower() else 0])
        rec["tot"] += 1; added += 1
    rec["it"].sort(key=lambda a: a[0], reverse=True)
json.dump(f, open(P, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("labeled import: %d labeled articles added to the country news archive (%d countries)" % (added, len(f["cc"])))
