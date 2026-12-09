#!/usr/bin/env python3
"""Extracts the per-country news archive embedded in country-news.html into country_news_full.json so the map's country dossier can list the news itself.
Item: [date, category code, source domain, headline, url (no scheme)]. Dates only: the archive does not carry a time of day."""
import re, base64, zlib, json, datetime
s = open("country-news.html", encoding="utf-8").read()
m = re.search(r'"([A-Za-z0-9+/=]{3000,})"', s)
d = json.loads(zlib.decompress(base64.b64decode(m.group(1) + "=="), -15))
cats = [c[0] for c in d["cats"]]; src = d["src"]; asof = datetime.date.fromisoformat(d["asof"])
out = {"asof": d["asof"], "cats": d["cats"], "cc": {}}
for k, v in d["cc"].items():
    its = []
    for x in v["it"]:
        try:
            its.append([(asof - datetime.timedelta(days=x[0])).isoformat(), cats[x[1]], src[x[2]], x[3][:200], x[4]])
        except Exception: pass
    its.sort(key=lambda a: a[0], reverse=True)
    out["cc"][k] = {"n": v["n"], "tot": v["tot"], "it": its}
json.dump(out, open("country_news_full.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("country news: %d countries, %d items" % (len(out["cc"]), sum(len(v["it"]) for v in out["cc"].values())))
