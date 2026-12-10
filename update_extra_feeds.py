#!/usr/bin/env python3
"""Extra keyless feeds for Pulse -> extra_feeds.json.
abuse.ch Feodo Tracker (botnet C2 by malware family), NASA EONET (open natural events), NOAA NHC (active tropical storms).
Each host's robots.txt allows these paths (checked 2026-12-10). Standard library only. A failing feed keeps its last good copy and is marked ok:false.
Runs at most every 25 minutes."""
import json, os, time, urllib.request, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(H, "extra_feeds.json")
try:
    if time.time() - os.path.getmtime(OUT) < 25 * 60: print("extra feeds: fresh, skipped"); raise SystemExit(0)
except OSError: pass
UA = {"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)", "Accept": "application/json"}
NOW = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40) as r: return json.loads(r.read().decode("utf-8", "replace"))
def feodo():
    j = get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    rows = j if isinstance(j, list) else j.get("blocklist", [])
    fam, online, cc = {}, 0, {}
    for r in rows:
        m = r.get("malware") or "Unknown"; fam[m] = fam.get(m, 0) + 1
        if str(r.get("status", "")).lower() == "online": online += 1
        c = r.get("country");  cc[c] = cc.get(c, 0) + 1 if c else cc.get(c, 0)
    top = sorted(fam.items(), key=lambda x: -x[1])[:8]
    return {"total": len(rows), "online": online, "families": top, "url": "https://feodotracker.abuse.ch/browse/"}
def eonet():
    j = get("https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=80")
    out = []
    for e in j.get("events", []):
        g = (e.get("geometry") or [{}])[-1]
        out.append({"t": e.get("title", ""), "u": e.get("link") or "https://eonet.gsfc.nasa.gov/", "k": ((e.get("categories") or [{}])[0].get("title", "")), "d": (g.get("date") or "")[:16]})
    out.sort(key=lambda x: x["d"], reverse=True)
    return out[:30]
def nhc():
    j = get("https://www.nhc.noaa.gov/CurrentStorms.json")
    out = []
    for s in j.get("activeStorms", []):
        out.append({"t": (s.get("classification", "") + " " + s.get("name", "")).strip(), "u": (s.get("publicAdvisory") or {}).get("url") or "https://www.nhc.noaa.gov/", "w": s.get("intensity"), "p": s.get("pressure"), "d": (s.get("lastUpdate") or "")[:16]})
    return out
def cisa_csaf():
    """CISA advisories from the cisagov/CSAF GitHub repository (cisa.gov itself refuses scripted clients). OT = ICS advisories, IT = vendor and CISA advisories."""
    base = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/"
    def raw(u):
        with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40) as r: return r.read().decode("utf-8", "replace")
    out = []
    for kind in ("OT", "IT"):
        lines = [l.replace('"', "").split(",") for l in raw(base + kind + "/white/changes.csv").splitlines() if l.strip()]
        for p in lines[:10]:
            if len(p) < 2: continue
            try:
                j = json.loads(raw(base + kind + "/white/" + p[0].strip()))
                d = j.get("document", {}); title = d.get("title") or p[0]
                ref = next((r.get("url") for r in d.get("references", []) if r.get("category") == "self" and str(r.get("url", "")).startswith("http")), "")
                slug = p[0].split("/")[-1].replace(".json", "").lower()
                url = ref or ("https://www.cisa.gov/news-events/ics-advisories/" + slug if kind == "OT" else "https://github.com/cisagov/CSAF/blob/develop/csaf_files/IT/white/" + p[0].strip())
                out.append({"t": title, "u": url, "d": (d.get("tracking", {}).get("current_release_date") or p[1])[:10], "k": "ICS" if kind == "OT" else "Advisory"})
            except Exception: continue
    if not out: raise ValueError("no CSAF items")
    out.sort(key=lambda x: x["d"], reverse=True)
    return out[:24]
def easa_czib():
    """EASA Conflict Zone Information Bulletins (official airspace warnings for EU operators), read from EASA's public listing page (no query string; robots.txt disallows only
    query-string URLs). The page carries status (Active/Withdrawn), revision date and valid-until date, so only Active bulletins are kept. Falls back to the RSS feed, which has no status."""
    import re, email.utils
    H = {"User-Agent": UA["User-Agent"], "Accept": "text/html,application/rss+xml,application/xml"}
    def fetch(u):
        with urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=40) as r: return r.read().decode("utf-8", "replace")
    def iso(x):
        try: d, m, y = x.strip().split("/"); return "%s-%s-%s" % (y, m, d)
        except Exception: return ""
    out = []
    try:
        page = fetch("https://www.easa.europa.eu/en/domains/air-operations/czibs")
        for r in re.findall(r"<tr>(.*?)</tr>", page, re.S):
            t = re.search(r'class="cz-title">(.*?)</div>', r, re.S)
            if not t: continue
            dd = dict(re.findall(r'views-field-field-easa-conflict-zone-(up-date|revdate|until)">\s*([\d/]*)', r))
            st = re.search(r'class="cz-status cz-status-([A-Za-z]+)"', r); n = re.search(r'class="czib_number">(.*?)</div>', r, re.S); h = re.search(r'href="(/en/domains/air-operations/czibs/[^"]+)"', r)
            if not (st and h): continue
            title = re.sub(r"<[^>]+>", "", t.group(1)).strip().replace("&amp;", "&")
            out.append({"t": title, "u": "https://www.easa.europa.eu" + h.group(1), "d": iso(dd.get("revdate", "")) or iso(dd.get("up-date", "")), "issued": iso(dd.get("up-date", "")), "vu": iso(dd.get("until", "")), "n": re.sub(r"<[^>]+>", "", n.group(1)).strip() if n else "", "st": st.group(1), "k": "CZIB"})
    except Exception: out = []
    if len(out) >= 3:
        act = [o for o in out if o["st"] == "Active"]
        if not act: raise ValueError("no active CZIBs parsed")
        act.sort(key=lambda a: a["d"], reverse=True)
        return act[:40]
    x = fetch("https://www.easa.europa.eu/en/domains/air-operations/czibs/feed.xml")
    out = []
    for it in re.findall(r"<item>(.*?)</item>", x, re.S):
        t = re.search(r"<title>(.*?)</title>", it, re.S); l = re.search(r"<link>(.*?)</link>", it, re.S); p = re.search(r"<pubDate>(.*?)</pubDate>", it, re.S)
        if not (t and l): continue
        try: d = email.utils.parsedate_to_datetime(p.group(1)).date().isoformat() if p else ""
        except Exception: d = ""
        out.append({"t": re.sub(r"<[^>]+>", "", t.group(1)).strip().replace("&amp;", "&"), "u": l.group(1).strip(), "d": d, "st": "Unknown", "k": "CZIB"})
    if not out: raise ValueError("no CZIB items")
    out.sort(key=lambda a: a["d"], reverse=True)
    return out[:40]
try: old = json.load(open(OUT, encoding="utf-8")).get("feeds", {})
except Exception: old = {}
res = {}
for k, name, url, fn in (("feodo", "abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/", feodo), ("eonet", "NASA EONET open events", "https://eonet.gsfc.nasa.gov/", eonet), ("nhc", "NOAA NHC active storms", "https://www.nhc.noaa.gov/", nhc), ("cisa_csaf", "CISA advisories (cisagov/CSAF on GitHub)", "https://github.com/cisagov/CSAF", cisa_csaf), ("easa_czib", "EASA conflict zone bulletins", "https://www.easa.europa.eu/en/domains/air-operations/czibs", easa_czib)):
    try: res[k] = {"name": name, "url": url, "ok": True, "fetched": NOW, "data": fn()}
    except Exception as ex:
        p = old.get(k, {}); res[k] = {"name": name, "url": url, "ok": False, "error": str(ex)[:140], "fetched": p.get("fetched"), "data": p.get("data"), "stale_copy": bool(p.get("data"))}
    print("extra feeds:", k, "ok" if res[k]["ok"] else "FAILED " + res[k]["error"])
json.dump({"fetched": NOW, "feeds": res}, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
