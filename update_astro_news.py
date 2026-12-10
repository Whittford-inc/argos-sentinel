#!/usr/bin/env python3
"""Astronomy headlines -> astro_news.json (headline, link, source, date only; the full stories stay on the publishers' sites).
Feeds: NASA Science and NASA news RSS (US government), EarthSky RSS. Standard library only.
Fetches at most once every 55 minutes; a failing feed is skipped and the last good copy is kept."""
import json, os, time, re, urllib.request, datetime as dt
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("astro_news.json")
FEEDS = [("NASA Science", "https://science.nasa.gov/feed/"), ("NASA", "https://www.nasa.gov/feed/"), ("EarthSky", "https://earthsky.org/feed/")]
SKIP = re.compile(r"/earth/|/earth-observatory/|/climate|/humans-in-space/|/aeronautics", re.I)   # keep it to astronomy and space science
try:
    if time.time() - os.path.getmtime(OUT) < 55 * 60:
        print("astro news: fresh (< 55 min old), skipped"); raise SystemExit(0)
except OSError:
    pass
UA = {"User-Agent": "ArgosSentinel/1.0 (personal, open-source)"}
items, ok = [], []
for name, u in FEEDS:
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=25) as r:
            root = ET.fromstring(r.read())
        n = 0
        for it in root.iter("item"):
            t = (it.findtext("title") or "").strip(); l = (it.findtext("link") or "").strip()
            if not t or not l.startswith("http") or SKIP.search(l): continue
            try: d = parsedate_to_datetime(it.findtext("pubDate")).astimezone(dt.timezone.utc)
            except Exception: continue
            items.append({"t": t[:160], "u": l, "s": name, "d": d.strftime("%Y-%m-%dT%H:%MZ")}); n += 1
        ok.append("%s %d" % (name, n))
    except Exception as e:
        ok.append("%s FAILED (%s)" % (name, str(e)[:60]))
cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=21)).strftime("%Y-%m-%dT%H:%MZ")
seen, out = set(), []
for x in sorted(items, key=lambda x: x["d"], reverse=True):
    k = re.sub(r"\W+", "", x["t"].lower())[:60]
    if k in seen or x["d"] < cut: continue
    seen.add(k); out.append(x)
if not out:
    raise SystemExit("astro news: nothing fetched (" + "; ".join(ok) + "), kept the last copy")
data = {"asof": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "items": out[:14]}
tmp = OUT + ".tmp"; json.dump(data, open(tmp, "w"), separators=(",", ":")); os.replace(tmp, OUT)
print("astro news: %d items (%s)" % (len(data["items"]), "; ".join(ok)))
