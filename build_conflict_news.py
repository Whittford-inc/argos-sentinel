#!/usr/bin/env python3
"""Small file for the Conflicts page news feed: conflict_news.json.
Takes only items the existing pipeline already collected: security/conflict headlines that name the country (country_news_full.json, flag=1)
plus the curated Conflict rows in world_news.json. Headline, source domain, date and link only; nothing is written here."""
import json, re, datetime
def jl(p, d):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception: return d
cn = jl("country_news_full.json", {}); cc = cn.get("cc", {})
wn = jl("world_news.json", [])
norm = lambda t: re.sub(r"[^a-z0-9 ]", "", t.lower())[:80]
out = {"built": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ"), "asof": cn.get("asof", ""), "world": [], "cc": {}}
for r in wn:
    if r.get("c") == "Conflict" and r.get("u", "").startswith("http"):
        out["world"].append({"d": r.get("d"), "iso": r.get("iso"), "j": r.get("j"), "h": r.get("h"), "s": r.get("s"), "u": r["u"]})
seen = set()
allit = []
for iso, v in cc.items():
    items, ks = [], set()
    for a in v.get("it", []):
        if a[1] != "sec" or len(a) < 6 or a[5] != 1: continue
        k = norm(a[3])
        if k in ks: continue
        ks.add(k); items.append([a[0], a[2], a[3], "https://" + a[4]])
        if len(items) >= 10: break
    if items:
        out["cc"][iso] = items
        for it in items[:4]:
            kk = norm(it[2])
            if kk not in seen: seen.add(kk); allit.append(it + [v.get("n", iso), iso])
allit.sort(key=lambda a: a[0], reverse=True)
out["latest"] = allit[:24]
json.dump(out, open("conflict_news.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("conflict_news.json", len(out["world"]), "curated,", len(out["cc"]), "countries,", len(out["latest"]), "latest")
