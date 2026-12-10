#!/usr/bin/env python3
"""Science headlines -> science_news.json (headline, link, source, date only; the full stories stay on the publishers' sites).
Keyless public RSS feeds only. Respects each site's robots.txt for the feed URL. Standard library only.
Fetches at most once every 55 minutes; a failing or disallowed feed is skipped and the last good copy is kept.
Keeps 14 days, newest first, at most 120 items, at most 25 per source."""
import json, os, time, re, urllib.request, urllib.robotparser, urllib.parse, datetime as dt
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("science_news.json")
FEEDS = [
    ("NASA Science", "https://science.nasa.gov/feed/"),
    ("Science (AAAS) news", "https://www.science.org/rss/news_current.xml"),
    ("Nature", "https://www.nature.com/nature.rss"),
    ("Quanta Magazine", "https://api.quantamagazine.org/feed/"),
    ("ScienceDaily", "https://www.sciencedaily.com/rss/top/science.xml"),
    ("Phys.org", "https://phys.org/rss-feed/"),
]
try:
    if time.time() - os.path.getmtime(OUT) < 55 * 60:
        print("science news: fresh (< 55 min old), skipped"); raise SystemExit(0)
except OSError:
    pass
UA = "ArgosSentinel/1.0 (personal, open-source)"
_rob = {}
def allowed(u):
    p = urllib.parse.urlparse(u); base = p.scheme + "://" + p.netloc
    if base not in _rob:
        rp = urllib.robotparser.RobotFileParser()
        try:
            req = urllib.request.Request(base + "/robots.txt", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=15) as r:
                rp.parse(r.read().decode("utf-8", "replace").splitlines())
        except Exception:
            rp = None          # no readable robots.txt: treat as allowed
        _rob[base] = rp
    rp = _rob[base]
    return True if rp is None else rp.can_fetch(UA, u)
def when(it):
    for tag in ("pubDate", "{http://purl.org/dc/elements/1.1/}date", "{http://www.w3.org/2005/Atom}updated"):
        v = it.findtext(tag)
        if not v: continue
        try: return parsedate_to_datetime(v).astimezone(dt.timezone.utc)
        except Exception: pass
        try: return dt.datetime.fromisoformat(v.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
        except Exception: pass
    return None
items, ok = [], []
for name, u in FEEDS:
    try:
        if not allowed(u):
            ok.append("%s skipped (robots.txt)" % name); continue
        with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": UA}), timeout=25) as r:
            root = ET.fromstring(r.read())
        n = 0
        R = "{http://purl.org/rss/1.0/}"      # RSS 1.0 (RDF) feeds such as Nature and Science use this namespace
        for it in list(root.iter("item")) + list(root.iter(R + "item")) + list(root.iter("{http://www.w3.org/2005/Atom}entry")):
            t = re.sub(r"\s+", " ", (it.findtext("title") or it.findtext(R + "title") or it.findtext("{http://www.w3.org/2005/Atom}title") or "")).strip()
            l = (it.findtext("link") or it.findtext(R + "link") or "").strip()
            if not l:
                a = it.find("{http://www.w3.org/2005/Atom}link"); l = (a.get("href") if a is not None else "") or ""
            d = when(it)
            if not t or not l.startswith("http") or d is None: continue
            items.append({"t": t[:180], "u": l, "s": name, "d": d.strftime("%Y-%m-%dT%H:%MZ")}); n += 1
        ok.append("%s %d" % (name, n))
    except Exception as e:
        ok.append("%s FAILED (%s)" % (name, str(e)[:60]))
cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%MZ")
seen, per, out = set(), {}, []
for x in sorted(items, key=lambda x: x["d"], reverse=True):
    k = re.sub(r"\W+", "", x["t"].lower())[:60]
    if k in seen or x["d"] < cut or per.get(x["s"], 0) >= 25: continue
    seen.add(k); per[x["s"]] = per.get(x["s"], 0) + 1; out.append(x)
if not out:
    raise SystemExit("science news: nothing fetched (" + "; ".join(ok) + "), kept the last copy")
data = {"asof": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "items": out[:120], "feeds": ok}
tmp = OUT + ".tmp"; json.dump(data, open(tmp, "w"), separators=(",", ":")); os.replace(tmp, OUT)
print("science news: %d items (%s)" % (len(data["items"]), "; ".join(ok)))
