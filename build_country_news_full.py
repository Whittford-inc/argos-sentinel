#!/usr/bin/env python3
"""Extracts the per-country news archive embedded in country-news.html into country_news_full.json so the map's country dossier can list the news itself.
Item: [date, category code, source domain, headline, url (no scheme)]. Dates only: the archive does not carry a time of day."""
import re, base64, zlib, json, datetime
s = open("country-news.html", encoding="utf-8").read()
m = re.search(r'"([A-Za-z0-9+/=]{3000,})"', s)
d = json.loads(zlib.decompress(base64.b64decode(m.group(1) + "=="), -15))
cats = [c[0] for c in d["cats"]]; src = d["src"]; asof = datetime.date.fromisoformat(d["asof"])
from country_aliases import AL, NOISE, is_noise
def alias_rx(iso, name):
    words = {name.lower()} | set(AL.get(iso, "").split(" ")) if False else None
    toks = [name.lower()] + [a for a in re.split(r"\s{1}", AL.get(iso, "")) if a]
    # multi-word aliases were split on spaces above; rebuild them as phrases from the dictionary text
    ph = {name.lower()}
    for chunk in AL.get(iso, "").split():
        ph.add(chunk)
    for k in ("white house","tel aviv","west bank","abu dhabi","buenos aires","addis ababa","north korean","south korean","south african","central african","sri lankan","hong kong","kim jong","xi jinping","taiwan strait","port-au-prince"):
        if k in AL.get(iso, ""): ph.add(k)
    return re.compile(r"(?<![a-z])(" + "|".join(re.escape(x) for x in sorted(ph, key=len, reverse=True)) + r")(?![a-z])", re.I)
out = {"asof": d["asof"], "cats": d["cats"], "cc": {}}
for k, v in d["cc"].items():
    its = []
    for x in v["it"]:
        try:
            its.append([(asof - datetime.timedelta(days=x[0])).isoformat(), cats[x[1]], src[x[2]], x[3][:200], x[4]])
        except Exception: pass
    rx = alias_rx(k, v["n"])
    its=[a for a in its if not is_noise(a[3])]
    for a in its: a.append(1 if (rx.search(a[3]) and not NOISE.search(a[3])) else 0)
    its.sort(key=lambda a: a[0], reverse=True)
    out["cc"][k] = {"n": v["n"], "tot": v["tot"], "it": its}
json.dump(out, open("country_news_full.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("country news: %d countries, %d items, %d relevant" % (len(out["cc"]), sum(len(v["it"]) for v in out["cc"].values()), sum(a[5] for v in out["cc"].values() for a in v["it"])))
