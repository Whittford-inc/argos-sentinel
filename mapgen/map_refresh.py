#!/usr/bin/env python3
"""Global threat map data for the Overview dashboard -> publish/map_data.json (+ publish/map_world.json basemap).
Run daily from refresh.sh (before publish/gen_dash.py + publish/rebuild_static.py).
Every layer is fetched server-side once per refresh and cached in map/cache/<layer>.json with its own fetch time.
If a fetch fails, the last good copy is reused only while it is younger than MAX_AGE_H; otherwise the layer is dropped.
No IOCs are written: abuse.ch data is aggregated to per-country counts and family names only; ransomware is counts
per country plus group names (never victim names)."""
import csv, io, json, math, os, re, time, html, urllib.request, urllib.parse, gzip
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
B = os.path.dirname(os.path.abspath(__file__))
try:
    import sys as _s0; _s0.path.insert(0, os.path.dirname(B)); import tls_fix; tls_fix.install()   # extra public roots on Windows; verification stays on
except Exception: pass
M = f"{B}/map"; C = f"{M}/cache"; os.makedirs(C, exist_ok=True); os.makedirs(f"{B}/publish", exist_ok=True)
try:
    from zoneinfo import ZoneInfo; ET = ZoneInfo("America/New_York")
except Exception:
    ET = timezone(timedelta(hours=-5))
NOW = datetime.now(timezone.utc); MAX_AGE_H = 36
UA = {"User-Agent": "Mozilla/5.0 (threat-intel-osint-map; daily refresh)", "Accept": "application/json, application/rss+xml, application/xml, text/xml, text/csv, */*"}
def et(ts):
    t = ts.astimezone(ET); return t.strftime("%b ") + str(t.day) + ", " + str(int(t.strftime("%I"))) + t.strftime(":%M %p ET")
def get(url, timeout=90, tries=1, wait=0):
    timeout = min(timeout, int(os.environ.get("MAP_MAX_TIMEOUT", "9999")))
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                b = r.read()
                if r.headers.get("Content-Encoding") == "gzip": b = gzip.decompress(b)
                return b
        except Exception as e:
            last = e; time.sleep(wait or 0)
    raise last
STATUS = {}
import sys as _sys
FAST = "--fast" in _sys.argv
SKIP_FETCH = {x for x in os.environ.get("MAP_SKIP", "").split(",") if x}
if FAST:  # fast mode: slow layers use cache only
    SKIP_FETCH |= {"ransomware", "gdelt", "firms", "osmcams", "tcams", "milbases", "nuclear", "gpsjam", "cableroutes", "cables"}  # e.g. MAP_SKIP=osmcams,milbases,gdelt uses cache only
def layer(key, fn):
    """Run fn() -> dict; cache it; on failure reuse a cache younger than MAX_AGE_H, else None."""
    p = f"{C}/{key}.json"
    try:
        if key in SKIP_FETCH: raise RuntimeError("fetch skipped this run (MAP_SKIP)")
        v = fn(); v["fetched"] = NOW.isoformat(); json.dump(v, open(p, "w")); STATUS[key] = "ok"; return v
    except Exception as e:
        STATUS[key] = f"failed: {type(e).__name__}: {str(e)[:100]}"
        if os.path.exists(p):
            v = json.load(open(p)); age = (NOW - datetime.fromisoformat(v["fetched"])).total_seconds() / 3600
            if age <= MAX_AGE_H: STATUS[key] += f" (using cache {age:.0f}h old)"; return v
        return None

def weekly(key, fn):
    p = f"{C}/{key}.json"
    if os.path.exists(p):
        v = json.load(open(p))
        if (NOW - datetime.fromisoformat(v["fetched"])).days < 7: STATUS[key] = "weekly cache"; return v
    if key in SKIP_FETCH:
        STATUS[key] = "fetch skipped this run (MAP_SKIP)"
        return json.load(open(p)) if os.path.exists(p) else None
    return layer(key, fn)

# ---------------- basemap + country lookup (Natural Earth 1:110m, public domain) ----------------
W, LAT0, LAT1 = 1280, 84.0, -58.0; K = W / 360.0; H = round((LAT0 - LAT1) * K)
def px(lon, lat): return ((lon + 180) * K, (LAT0 - lat) * K)
NE = json.load(open(f"{M}/ne_110m_admin_0_countries.geojson"))["features"]
CTRY = {}  # iso2 -> dict(name, lx, ly, fips, polys)
def iso_of(p):
    for k in ("ISO_A2_EH", "ISO_A2", "WB_A2"):
        v = p.get(k)
        if v and v != "-99": return v
    return None
for f in NE:
    p = f["properties"]; iso = iso_of(p)
    if not iso or p.get("NAME") == "Antarctica": continue
    g = f["geometry"]; polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
    CTRY[iso] = {"name": p.get("NAME"), "lon": p.get("LABEL_X"), "lat": p.get("LABEL_Y"), "fips": p.get("FIPS_10"), "polys": polys,
                 "alt": {p.get(k) for k in ("NAME", "NAME_LONG", "ADMIN", "NAME_EN", "FORMAL_EN", "NAME_SORT") if p.get(k)}}
FIPS = {v["fips"]: k for k, v in CTRY.items() if v["fips"] and v["fips"] != "-99"}
def pip(lon, lat, ring):
    ins = False; n = len(ring); j = n - 1
    for i in range(n):
        xi, yi = ring[i][0], ring[i][1]; xj, yj = ring[j][0], ring[j][1]
        if (yi > lat) != (yj > lat) and lon < (xj - xi) * (lat - yi) / ((yj - yi) or 1e-12) + xi: ins = not ins
        j = i
    return ins
def country_at(lon, lat):
    for iso, c in CTRY.items():
        for poly in c["polys"]:
            if pip(lon, lat, poly[0]) and not any(pip(lon, lat, h) for h in poly[1:]): return iso
    return None
def dp(pts, eps):
    if len(pts) < 3: return pts
    a, b = pts[0], pts[-1]; dx, dy = b[0] - a[0], b[1] - a[1]; L = math.hypot(dx, dy) or 1e-9
    dmax, idx = 0, 0
    for i in range(1, len(pts) - 1):
        d = abs(dy * pts[i][0] - dx * pts[i][1] + b[0] * a[1] - b[1] * a[0]) / L
        if d > dmax: dmax, idx = d, i
    if dmax > eps: return dp(pts[:idx + 1], eps)[:-1] + dp(pts[idx:], eps)
    return [a, b]
def world():
    out = {}
    for iso, c in CTRY.items():
        segs = []
        for poly in c["polys"]:
            ring = [px(x, max(LAT1, min(LAT0, y))) for x, y in poly[0]]
            mid = len(ring) // 2; s = dp(ring[:mid + 1], 0.9)[:-1] + dp(ring[mid:], 0.9); q = []
            for x, y in s:
                t = (round(x), round(y))
                if not q or q[-1] != t: q.append(t)
            if len(q) < 4: continue
            segs.append("M" + " ".join(f"{x} {y}" for x, y in q) + "Z")
        if segs: out[iso] = "".join(segs)
    return out
WORLD = world()
NAMES = {iso: c["name"] for iso, c in CTRY.items() if iso in WORLD}
json.dump({"w": W, "h": H, "paths": WORLD, "names": NAMES}, open(f"{B}/publish/map_world.json", "w"), separators=(",", ":"))

# country-name matcher for headlines (Natural Earth names plus common demonyms / capitals)
EXTRA = {"US": ["U.S.", "United States", "Washington"], "GB": ["UK", "U.K.", "Britain", "British", "London"], "RU": ["Russia", "Russian", "Moscow", "Kremlin"],
 "CN": ["China", "Chinese", "Beijing"], "KP": ["North Korea", "North Korean", "DPRK", "Pyongyang"], "KR": ["South Korea", "South Korean", "Seoul"],
 "IR": ["Iran", "Iranian", "Tehran"], "UA": ["Ukraine", "Ukrainian", "Kyiv", "Kharkiv", "Odesa", "Donetsk", "Zaporizhzhia"], "IL": ["Israel", "Israeli"],
 "PS": ["Gaza", "West Bank", "Palestinian", "Hamas"], "LB": ["Lebanon", "Lebanese", "Hezbollah", "Beirut"], "SY": ["Syria", "Syrian", "Damascus"],
 "YE": ["Yemen", "Houthi", "Houthis"], "IN": ["India", "Indian", "New Delhi", "Kashmir"], "PK": ["Pakistan", "Pakistani", "Islamabad"],
 "AF": ["Afghanistan", "Afghan", "Taliban", "Kabul"], "SD": ["Sudan", "Sudanese", "Khartoum", "Darfur", "RSF"], "SS": ["South Sudan"],
 "CD": ["DR Congo", "DRC", "Democratic Republic of the Congo", "Kinshasa", "M23", "Goma"], "SO": ["Somalia", "Somali", "al-Shabaab", "Mogadishu"],
 "ML": ["Mali", "Malian", "Bamako"], "BF": ["Burkina Faso"], "NE": ["Niger"], "NG": ["Nigeria", "Nigerian", "Boko Haram"], "ET": ["Ethiopia", "Ethiopian"],
 "MM": ["Myanmar", "Burmese"], "TW": ["Taiwan", "Taiwanese", "Taipei"], "JP": ["Japan", "Japanese", "Tokyo"], "DE": ["Germany", "German", "Berlin"],
 "FR": ["France", "French", "Paris"], "IT": ["Italy", "Italian"], "ES": ["Spain", "Spanish"], "PL": ["Poland", "Polish"], "NL": ["Netherlands", "Dutch"],
 "TR": ["Turkey", "Turkish", "Türkiye", "Ankara"], "SA": ["Saudi Arabia", "Saudi"], "AE": ["UAE", "United Arab Emirates", "Dubai"], "IQ": ["Iraq", "Iraqi", "Baghdad"],
 "VN": ["Vietnam", "Vietnamese"], "BR": ["Brazil", "Brazilian"], "MX": ["Mexico", "Mexican", "cartel"], "CA": ["Canada", "Canadian"], "AU": ["Australia", "Australian"],
 "BY": ["Belarus", "Belarusian"], "VE": ["Venezuela", "Venezuelan"], "CO": ["Colombia", "Colombian"], "HT": ["Haiti", "Haitian"], "PH": ["Philippines", "Philippine", "Filipino"],
 "ID": ["Indonesia", "Indonesian"], "TH": ["Thailand", "Thai"], "BD": ["Bangladesh", "Bangladeshi"], "KE": ["Kenya", "Kenyan"], "EG": ["Egypt", "Egyptian"], "LY": ["Libya", "Libyan"]}
SKIP = {"Niger": "Nigeria"}
TERMS = []
for iso, c in CTRY.items():
    for n in c["alt"]:
        if n and len(n) > 3: TERMS.append((n, iso))
for iso, l in EXTRA.items():
    if iso in CTRY or iso == "PS":
        for n in l: TERMS.append((n, iso))
TERMS.sort(key=lambda t: -len(t[0]))
TRX = [(re.compile(r"(?<![A-Za-z])" + re.escape(n) + r"(?![A-Za-z])", 0 if n.isupper() or "." in n else re.I), iso) for n, iso in TERMS]
def countries_in(text):
    found, t = [], text
    for rx, iso in TRX:
        if rx.search(t):
            if iso not in found: found.append(iso)
            t = rx.sub(" ", t)
    return found
def cpt(iso):
    c = CTRY.get(iso)
    if c: return round(c["lon"], 2), round(c["lat"], 2)
    if iso == "PS": return 34.4, 31.45
    return None
def cname(iso): return (CTRY.get(iso) or {}).get("name") or {"PS": "Palestine"}.get(iso, iso)
def clean(s, n=160):
    s = html.unescape(re.sub(r"<[^>]+>", " ", s or "")); s = re.sub(r"\s+", " ", s).strip().replace("\u2014", "-").replace("\u2013", "-")
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"
PTS = []   # [layer, lon, lat, sev(1-3), title, summary, url, iso, date]
def add(layer_, lon, lat, sev, title, summ, url, iso=None, date=""):
    if lon is None or lat is None or lat < LAT1 or lat > LAT0: return
    PTS.append([layer_, round(lon, 2), round(lat, 2), sev, clean(title, 90), clean(summ, 170), url, iso or "", date])
LAYERS = {}
def meta(key, label, kind, fetched, srcs, n):
    LAYERS[key] = {"label": label, "kind": kind, "asof": et(datetime.fromisoformat(fetched)), "src": srcs, "n": n}

# ================= CYBER =================
# 1. Ransomware claims by victim country, last 30 days (ransomware.live, counts + group names only)
def f_rw():
    v = json.loads(get("https://data.ransomware.live/victims.json", timeout=240)); cut = (NOW - timedelta(days=30)).isoformat()[:10]
    c, g = Counter(), defaultdict(Counter); tot = 0
    for x in v:
        if (x.get("discovered") or "")[:10] >= cut:
            tot += 1; k = (x.get("country") or "").upper()
            if len(k) == 2: c[k] += 1; g[k][x.get("group_name") or "unknown"] += 1
    return {"total": tot, "by": [[k, n, [a for a, _ in g[k].most_common(3)]] for k, n in c.most_common(60)]}
rw = layer("ransomware", f_rw)
if rw:
    for iso, n, groups in rw["by"]:
        p = cpt(iso)
        if not p: continue
        add("rw", p[0], p[1], 3 if n >= 50 else 2 if n >= 10 else 1, f"{cname(iso)}: {n} ransomware claims (30d, unverified)",
            "Leak-site claims, unverified. Most active groups: " + ", ".join(groups) + ".", "https://www.ransomware.live/", iso)
    meta("rw", "Ransomware claims by country", "cyber", rw["fetched"], [["ransomware.live", "https://www.ransomware.live/"]], len(rw["by"]))

# 2. abuse.ch: Feodo Tracker C2 hosting by country (counts + families only). Other abuse.ch exports need an Auth-Key.
AB_KEY = None  # keyless sources only (policy): ThreatFox / URLhaus / MalwareBazaar exports need an Auth-Key and are not used
def f_feodo():
    rows = json.loads(get("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))
    c, fam, on = Counter(), defaultdict(Counter), Counter()
    for r in rows:
        k = r.get("country") or ""; c[k] += 1; fam[k][r.get("malware") or "unknown"] += 1
        if r.get("status") == "online": on[k] += 1
    return {"listed": len(rows), "by": [[k, n, on[k], [a for a, _ in fam[k].most_common(3)]] for k, n in c.most_common()]}
fe = layer("feodo", f_feodo)
def f_tf():  # ThreatFox recent IOCs (Auth-Key only) -> family counts + country of reporter-agnostic tags not available; families only
    if not AB_KEY: raise RuntimeError("no ABUSECH_AUTH_KEY")
    req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=json.dumps({"query": "get_iocs", "days": 1}).encode(),
                                 headers={**UA, "Auth-Key": AB_KEY})
    d = json.loads(urllib.request.urlopen(req, timeout=90).read()); data = d.get("data") or []
    return {"n": len(data), "fam": Counter(x.get("malware_printable") or "unknown" for x in data).most_common(10)}
tf = layer("threatfox", f_tf) if AB_KEY else None
if fe:
    for iso, n, on, fams in fe["by"]:
        p = cpt(iso)
        if not p: continue
        add("c2", p[0], p[1], 2 if on else 1, f"{cname(iso)}: {n} botnet C2 listed ({on} online)",
            "abuse.ch Feodo Tracker, hosting country of listed botnet C2 servers. Families: " + ", ".join(fams) + ".", "https://feodotracker.abuse.ch/browse/", iso)
    meta("c2", "Botnet C2 hosting (abuse.ch)", "cyber", fe["fetched"], [["abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/"]], len(fe["by"]))
AB = {"feodo": ({"listed": fe["listed"], "asof": et(datetime.fromisoformat(fe["fetched"]))} if fe else None),
      "keyless_only": not AB_KEY, "tf": tf and {"n": tf["n"], "fam": tf["fam"], "asof": et(datetime.fromisoformat(tf["fetched"]))}}
try:  # SSLBL (keyless, already fetched by abusech_refresh.py): family trend counts only
    a = json.load(open(f"{B}/abusech.json")); s = a.get("sslbl") or {}
    AB["sslbl"] = {"d7": s.get("d7"), "d30": s.get("d30"), "fam": [[f[0], f[2]] for f in (s.get("families") or [])[:6]], "asof": a.get("generated_et")}
except Exception: pass

# 3. Threat actor attributed origin (MITRE ATT&CK group descriptions, for actors tracked in actors.json)
def f_actors():
    acts = json.load(open(f"{B}/actors.json"))["items"]; mitre = json.load(open(f"{B}/raw/enterprise-attack.json"))["objects"]
    groups = {o["name"].lower(): o for o in mitre if o.get("type") == "intrusion-set" and not o.get("revoked")}
    for o in list(groups.values()):
        for a in o.get("aliases", []): groups.setdefault(a.lower(), o)
    ORG = [("North Korea", "KP"), ("North Korean", "KP"), ("Russia", "RU"), ("Russian", "RU"), ("China", "CN"), ("Chinese", "CN"), ("Iran", "IR"), ("Iranian", "IR")]
    out = []
    for a in acts:
        o = None
        for n in [a["name"]] + a.get("aliases", []):
            o = groups.get(n.lower())
            if o: break
        if not o: continue
        d = o.get("description", "")[:600]; iso = next((i for w, i in ORG if re.search(r"attributed to " + w + r"|" + w + r"[\w\s-]{0,40}(?:state|government|intelligence|GRU|military|sponsored)", d)), None)
        if iso: out.append([a["name"], iso, clean(re.sub(r"\(Citation:[^)]*\)|\[([^\]]+)\]\([^)]*\)", r"\1", d), 160), o["external_references"][0]["url"]])
    return {"items": out}
ac = layer("actors", f_actors)
if ac:
    for name, iso, d, url in ac["items"]:
        p = cpt(iso); add("act", p[0], p[1], 3, f"{name}: attributed origin {cname(iso)}", "Per MITRE ATT&CK: " + d, url, iso)
    meta("act", "Tracked actor attributed origin", "cyber", ac["fetched"], [["MITRE ATT&CK Groups", "https://attack.mitre.org/groups/"]], len(ac["items"]))

# 4. Countries named in cyber news (pipeline RSS + OSINT pack, last 7 days)
def f_cnews():
    arts, seen = [], set(); cut = NOW - timedelta(days=7)
    for fn in sorted(os.listdir(f"{B}/raw")):
        if not (fn.startswith("rss_") or fn.startswith("osint_")) or not fn.endswith(".xml"): continue
        s = open(f"{B}/raw/{fn}", encoding="utf-8", errors="ignore").read(); src = fn.split("_", 1)[1][:-4].replace("_", " ")
        for it in re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", s, re.S):
            t = re.search(r"<title[^>]*>(.*?)</title>", it, re.S); l = re.search(r"<link[^>]*?(?:href=\"([^\"]+)\"[^>]*/?>|>(.*?)</link>)", it, re.S)
            d = re.search(r"<(?:pubDate|published|updated|dc:date)>(.*?)</", it, re.S)
            if not (t and l): continue
            title = clean(re.sub(r"<!\[CDATA\[|\]\]>", "", t.group(1)), 200); link = (l.group(1) or l.group(2) or "").strip()
            link = re.sub(r"<!\[CDATA\[|\]\]>", "", link).strip()
            try:
                dd = d.group(1).strip(); ts = parsedate_to_datetime(dd) if "," in dd else datetime.fromisoformat(dd.replace("Z", "+00:00"))
                if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
            except Exception: continue
            if ts < cut or title in seen or not link.startswith("http"): continue
            seen.add(title); arts.append([title, link, src, ts.isoformat()[:10]])
    by = defaultdict(list)
    for a in arts:
        for iso in countries_in(a[0]): by[iso].append(a)
    return {"n": len(arts), "by": [[k, len(v), v[:3]] for k, v in sorted(by.items(), key=lambda kv: -len(kv[1]))[:40]]}
cn = layer("cybernews", f_cnews)
if cn:
    for iso, n, top in cn["by"]:
        p = cpt(iso)
        if not p: continue
        tp = [t for t in top if "github" not in (str(t[0]) + str(t[1])).lower()]  # Page rule: no code-hosting mentions
        if not tp: continue
        add("cnews", p[0], p[1], 3 if n >= 8 else 2 if n >= 3 else 1, f"{cname(iso)}: named in {n} cyber news items (7d)",
            "Latest: " + tp[0][0] + " (" + tp[0][2] + ")", tp[0][1], iso, tp[0][3])
    meta("cnews", "Named in cyber news (origin or target)", "cyber", cn["fetched"], [["Pipeline security RSS feeds (CISA, vendor research, trade press)", "https://www.cisa.gov/news-events/cybersecurity-advisories"]], len(cn["by"]))

# ================= PHYSICAL =================
# 5. GDELT DOC 2.0 API (GEO 2.0 API returns 404, retired). Conflict / protest / terror coverage, 24h, geotagged by country in headline.
GQ = [("conflict", "(airstrike OR shelling OR clashes OR \"drone strike\" OR \"missile strike\" OR offensive OR militants OR insurgents)"),
      ("unrest", "(protest OR protesters OR riot OR \"tear gas\" OR curfew OR unrest)"),
      ("terror", "(\"suicide bomber\" OR \"terror attack\" OR \"terrorist attack\" OR bombing OR \"car bomb\" OR hostage)")]
def f_gdelt():
    out = {}
    for i, (k, q) in enumerate(GQ):
        if i: time.sleep(20)
        u = "https://api.gdeltproject.org/api/v2/doc/doc?" + urllib.parse.urlencode({"query": q + " sourcelang:english", "mode": "artlist", "maxrecords": 250, "timespan": "24h", "format": "json", "sort": "hybridrel"})
        b = get(u, timeout=90, tries=3, wait=20); out[k] = json.loads(b or b"{}").get("articles", [])
    if not any(out.values()): raise RuntimeError("no GDELT articles")
    return {"arts": out}
gd = layer("gdelt", f_gdelt)
if gd:
    nn = 0
    for k, arts in gd["arts"].items():
        by = defaultdict(list)
        for a in arts:
            cs = countries_in(a.get("title", ""))
            if cs: by[cs[0]].append(a)
        for iso, v in by.items():
            p = cpt(iso)
            if not p: continue
            n = len(v); nn += 1; a = v[0]; dt_ = a.get("seendate", "")[:8]
            add("g_" + k, p[0], p[1], 3 if n >= 10 else 2 if n >= 3 else 1, f"{cname(iso)}: {n} {k} reports (24h)",
                "Top: " + a.get("title", "") + " (" + a.get("domain", "") + ")", a.get("url"), iso, f"{dt_[:4]}-{dt_[4:6]}-{dt_[6:8]}" if dt_ else "")
        meta("g_" + k, {"conflict": "Armed conflict reporting", "unrest": "Protest and unrest reporting", "terror": "Terrorism reporting"}[k], "physical",
             gd["fetched"], [["GDELT DOC 2.0 API", "https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/"]], len(by))

# 6. USGS earthquakes (M4.5+ past day, significant past week)
def f_usgs():
    f = {}
    for u in ("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson", "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/significant_week.geojson"):
        for x in json.loads(get(u))["features"]: f[x["id"]] = x
    return {"f": list(f.values())}
us = layer("usgs", f_usgs)
if us:
    for x in us["f"]:
        p = x["properties"]; lon, lat = x["geometry"]["coordinates"][:2]; m = p.get("mag") or 0
        d = datetime.fromtimestamp(p["time"] / 1000, timezone.utc)
        add("quake", lon, lat, 3 if m >= 6.5 or p.get("alert") in ("orange", "red") else 2 if m >= 5.5 else 1, p.get("title") or f"M{m}",
            f"Magnitude {m}, {et(d)}" + (f", PAGER {p['alert']}" if p.get("alert") else "") + (", tsunami flag" if p.get("tsunami") else ""), p.get("url"), country_at(lon, lat), d.isoformat()[:10])
    meta("quake", "Earthquakes M4.5+", "physical", us["fetched"], [["USGS Earthquake Hazards", "https://earthquake.usgs.gov/earthquakes/map/"]], len(us["f"]))

# 7. GDACS disaster alerts
def f_gdacs(): return {"f": json.loads(get("https://www.gdacs.org/gdacsapi/api/events/geteventlist/EVENTS4APP", timeout=120, tries=2, wait=5))["features"]}
ga = layer("gdacs", f_gdacs)
TYP = {"EQ": "Earthquake", "TC": "Tropical cyclone", "FL": "Flood", "VO": "Volcano", "DR": "Drought", "WF": "Wildfire"}
if ga:
    for x in ga["f"]:
        p = x["properties"]; lon, lat = x["geometry"]["coordinates"][:2]; lv = p.get("alertlevel", "Green")
        add("gdacs", lon, lat, {"Red": 3, "Orange": 2}.get(lv, 1), p.get("name") or TYP.get(p.get("eventtype"), "Event"),
            f"GDACS {lv} alert, {TYP.get(p.get('eventtype'), p.get('eventtype'))}, {p.get('fromdate','')[:10]} to {p.get('todate','')[:10]}",
            (p.get("url") or {}).get("report"), (p.get("affectedcountries") or [{}])[0].get("iso2"), p.get("fromdate", "")[:10])
    meta("gdacs", "GDACS disaster alerts", "physical", ga["fetched"], [["GDACS (UN / EC JRC)", "https://www.gdacs.org/"]], len(ga["f"]))

# 8. NASA EONET open natural events (14d)
def f_eonet(): return {"e": json.loads(get("https://eonet.gsfc.nasa.gov/api/v3/events?status=open&days=14"))["events"]}
eo = layer("eonet", f_eonet)
if eo:
    for e in eo["e"]:
        g = (e.get("geometry") or [])[-1:]
        if not g or g[0].get("type") != "Point": continue
        lon, lat = g[0]["coordinates"][:2]; src = (e.get("sources") or [{}])[0]
        add("eonet", lon, lat, 2 if e["categories"][0]["id"] in ("severeStorms", "volcanoes") else 1, e["title"],
            f"NASA EONET {e['categories'][0]['title']}, last update {g[0]['date'][:10]}" + (f", {g[0]['magnitudeValue']} {g[0]['magnitudeUnit']}" if g[0].get("magnitudeValue") else ""),
            src.get("url") or e.get("link"), country_at(lon, lat), g[0]["date"][:10])
    meta("eonet", "NASA EONET natural events", "physical", eo["fetched"], [["NASA EONET", "https://eonet.gsfc.nasa.gov/"]], sum(1 for p in PTS if p[0] == "eonet"))

# 9. NASA FIRMS active fires (VIIRS NOAA-20, 24h, public CSV) aggregated to 2-degree cells, high confidence only
def f_firms():
    t = get("https://firms.modaps.eosdis.nasa.gov/data/active_fire/noaa-20-viirs-c2/csv/J1_VIIRS_C2_Global_24h.csv", timeout=180).decode()
    cell = defaultdict(lambda: [0, 0.0, 0.0, 0.0]); n = 0
    for r in csv.DictReader(io.StringIO(t)):
        if r.get("confidence") != "high": continue
        la, lo = float(r["latitude"]), float(r["longitude"]); k = (math.floor(la / 2), math.floor(lo / 2)); c = cell[k]
        c[0] += 1; c[1] += float(r.get("frp") or 0); c[2] += la; c[3] += lo; n += 1
    top = sorted(cell.values(), key=lambda c: -c[0])[:45]
    return {"n": n, "cells": [[round(c[3] / c[0], 2), round(c[2] / c[0], 2), c[0], round(c[1])] for c in top]}
fi = layer("firms", f_firms)
if fi:
    for lon, lat, n, frp in fi["cells"]:
        add("fire", lon, lat, 3 if n >= 300 else 2 if n >= 80 else 1, f"{n} high-confidence fire detections",
            f"NASA FIRMS VIIRS (NOAA-20), past 24h, 2-degree cell, total radiative power {frp} MW", "https://firms.modaps.eosdis.nasa.gov/map/", country_at(lon, lat))
    meta("fire", "Active fire clusters", "physical", fi["fetched"], [["NASA FIRMS", "https://firms.modaps.eosdis.nasa.gov/"]], len(fi["cells"]))

# 10. ReliefWeb (UN OCHA): API needs a pre-approved appname (403), so the public RSS feeds are used.
def rss_items(u):
    s = get(u).decode("utf-8", "ignore"); out = []
    for it in re.findall(r"<item>.*?</item>", s, re.S):
        g = lambda tag: (re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", it, re.S) or [None, ""])[1]
        out.append({"title": html.unescape(g("title")).strip(), "link": g("link").strip(), "date": g("pubDate"), "desc": html.unescape(g("description"))})
    return out
def f_rw_relief():
    _saved = dict(UA); UA.clear(); UA["User-Agent"] = "curl/8.14.1"
    try: return {"dis": rss_items("https://reliefweb.int/disasters/rss.xml"), "ocha": rss_items("https://reliefweb.int/updates/rss.xml?source=1503")}
    finally: UA.clear(); UA.update(_saved)
rf = layer("reliefweb", f_rw_relief)
NONEN = re.compile(r"[éèàçóíáñúêô]| du | des | de la | del | los | las | en bref", re.I)
if rf:
    nd = no = 0; cut = NOW - timedelta(days=21)
    for x in rf["dis"]:
        m = re.search(r"Affected countr(?:y|ies): ([^<]+)", x["desc"]); cs = countries_in(m.group(1) if m else x["title"].split(":")[0])
        try: d = parsedate_to_datetime(x["date"])
        except Exception: d = None
        if not cs: continue
        p = cpt(cs[0]); typ = x["title"].split(":", 1)[-1].split(" - ")[0].strip()
        add("rw_dis", p[0], p[1], 2, x["title"], f"ReliefWeb disaster, {typ}" + (f", since {d.date()}" if d else ""), x["link"], cs[0], d.isoformat()[:10] if d else ""); nd += 1
    for x in rf["ocha"]:
        try: d = parsedate_to_datetime(x["date"])
        except Exception: continue
        if d < cut or NONEN.search(x["title"]) or x["title"].startswith("World:"): continue
        m = re.search(r"Countr(?:y|ies): ([^<]+)", x["desc"]); cs = countries_in(x["title"].split(":")[0]) or countries_in(m.group(1) if m else "")
        if not cs: continue
        p = cpt(cs[0]); typ = "Flash update" if re.search(r"flash update", x["title"], re.I) else "Situation report" if re.search(r"situation report|sitrep", x["title"], re.I) else "OCHA update"
        add("rw_ocha", p[0], p[1], 2 if typ != "OCHA update" else 1, x["title"], f"{typ}, UN OCHA, {d.date()}", x["link"], cs[0], d.isoformat()[:10]); no += 1
    meta("rw_dis", "ReliefWeb current disasters", "physical", rf["fetched"], [["ReliefWeb disasters (RSS)", "https://reliefweb.int/disasters"]], nd)
    meta("rw_ocha", "UN OCHA situation reports and flash updates", "physical", rf["fetched"], [["ReliefWeb, UN OCHA updates (RSS)", "https://reliefweb.int/organization/ocha"]], no)

# 11. State Department travel advisories (choropleth) from cadataapi.state.gov
def f_adv(): return {"a": json.loads(get("https://cadataapi.state.gov/api/TravelAdvisories", timeout=90))}
ad = layer("advisories", f_adv)
ADV = {}
if ad:
    for x in ad["a"]:
        m = re.search(r"Level (\d)", x.get("Title", ""))
        if not m: continue
        for code in x.get("Category") or []:
            iso = FIPS.get(code)
            if iso and iso in WORLD:
                summ = clean(re.sub(r"(?i)^(exercise|do not|reconsider)[^<]*?<", "<", x.get("Summary", "")), 110)
                ADV[iso] = [int(m.group(1)), (x.get("Updated") or x.get("Published") or "")[:10], clean(x["Title"], 90), summ, x.get("Link")]
    meta("adv", "Travel advisory levels (choropleth)", "physical", ad["fetched"], [["U.S. State Dept Consular Affairs API", "https://cadataapi.state.gov/"]], len(ADV))

# ================= MILITARY AIRCRAFT (public ADS-B, snapshot) =================
def f_air():
    seen, used = {}, []
    for name, u in (("adsb.lol", "https://api.adsb.lol/v2/mil"), ("adsb.fi", "https://opendata.adsb.fi/api/v2/mil"), ("airplanes.live", "https://api.airplanes.live/v2/mil")):
        try: d = json.loads(get(u, timeout=40))
        except Exception: continue
        used.append(name)
        for a in d.get("ac") or d.get("aircraft") or []:
            if a.get("lat") is None or a.get("alt_baro") == "ground": continue
            k = a.get("hex")
            if k not in seen: seen[k] = a
    if not seen: raise RuntimeError("no ADS-B source answered")
    ac = [[round(a["lon"], 2), round(a["lat"], 2), round(a.get("track") or a.get("true_heading") or 0), (a.get("flight") or "").strip() or "no callsign",
           (a.get("desc") or a.get("t") or "type n/a")[:34], a.get("alt_baro") if isinstance(a.get("alt_baro"), (int, float)) else a.get("alt_geom"), round(a.get("gs") or 0)]
          for a in seen.values()]
    return {"ac": ac, "used": used}
air = layer("adsb", f_air)
if air:
    URLS = {"adsb.lol": "https://api.adsb.lol/", "adsb.fi": "https://adsb.fi/", "airplanes.live": "https://airplanes.live/"}
    meta("air", "Military aircraft (public ADS-B)", "air", air["fetched"], [[n, URLS[n]] for n in air["used"]], len(air["ac"]))

# ================= CONTEXT =================
def f_cables():
    f = json.loads(get("https://www.submarinecablemap.com/api/v3/landing-point/landing-point-geo.json"))["features"]; s = set()
    for x in f:
        lon, lat = x["geometry"]["coordinates"]; s.add((round(lon), round(lat)))
    return {"n": len(f), "pts": sorted(s)}
cb = layer("cables", f_cables)
if cb: meta("cab", "Submarine cable landing points", "context", cb["fetched"], [["TeleGeography Submarine Cable Map", "https://www.submarinecablemap.com/"]], cb["n"])
def f_ioda():
    u = f"https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?from={int((NOW - timedelta(days=2)).timestamp())}&until={int(NOW.timestamp())}&limit=500"
    d = json.loads(get(u))["data"]; by = defaultdict(list)
    for x in d:
        if x["location"].startswith("country/"): by[x["location"].split("/")[1]].append(x)
    return {"by": [[k, len(v), sorted({x["datasource"] for x in v}), min(x["start"] for x in v)] for k, v in by.items()]}
io_ = layer("ioda", f_ioda)
if io_:
    for iso, n, ds, st in io_["by"]:
        p = cpt(iso)
        if not p: continue
        add("outage", p[0], p[1], 2, f"{cname(iso)}: national internet outage signal", f"IODA, {n} outage event(s) overlapping the last 48h; signals: {', '.join(ds)}; since {datetime.fromtimestamp(st, timezone.utc).date()}",
            f"https://ioda.inetintel.cc.gatech.edu/country/{iso}", iso)
    meta("outage", "Internet outages (country level)", "context", io_["fetched"], [["IODA (Georgia Tech)", "https://ioda.inetintel.cc.gatech.edu/"]], len(io_["by"]))
def f_kp():
    k = json.loads(get("https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json"))[-1]
    if isinstance(k, list): k = {"time_tag": k[0], "Kp": float(k[1])}
    return {"kp": k["Kp"], "t": k["time_tag"]}
kp = layer("kp", f_kp)

# ================= NEWS TICKER: CNBC Top News RSS =================
def f_cnbc():
    s = get("https://search.cnbc.com/rs/search/combinedcms/view.xml?partnerId=wrss01&id=100003114").decode("utf-8", "ignore"); out = []
    for it in re.findall(r"<item>.*?</item>", s, re.S):
        g = lambda tag: re.sub(r"<!\[CDATA\[|\]\]>", "", (re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", it, re.S) or [None, ""])[1]).strip()
        try: d = parsedate_to_datetime(g("pubDate")).astimezone(timezone.utc).isoformat()
        except Exception: d = ""
        out.append([clean(html.unescape(g("title")), 140), g("link"), d])
    if not out: raise RuntimeError("empty CNBC feed")
    return {"items": out[:30]}
cnbc = layer("cnbc", f_cnbc)
NEWS = []
if cnbc:
    for t, l, d in cnbc["items"]:
        NEWS.append([t, l, et(datetime.fromisoformat(d)) if d else ""])
        cs = countries_in(t)
        if len(cs) == 1 and cpt(cs[0]):  # only when the headline clearly names exactly one country
            p = cpt(cs[0]); add("news", p[0], p[1], 1, t, "CNBC Top News headline naming " + cname(cs[0]) + ".", l, cs[0], d[:10])
    meta("news", "CNBC headlines naming a country", "context", cnbc["fetched"], [["CNBC Top News RSS", "https://www.cnbc.com/"]], sum(1 for p in PTS if p[0] == "news"))

# ================= MARKETS + CENTRAL BANK / POLICY NEWS (keyless RSS) =================
MKT = [("BBC Business", "https://feeds.bbci.co.uk/news/business/rss.xml"), ("The Guardian Business", "https://www.theguardian.com/business/rss"),
       ("MarketWatch", "https://feeds.marketwatch.com/marketwatch/topstories/"), ("Fortune", "https://fortune.com/feed/"),
       ("Business Insider", "https://feeds.businessinsider.com/custom/all")]
CB = [("Federal Reserve", "https://www.federalreserve.gov/feeds/press_all.xml", (-77.05, 38.89), "Washington"),
      ("Federal Reserve", "https://www.federalreserve.gov/feeds/speeches.xml", (-77.05, 38.89), "Washington"),
      ("ECB", "https://www.ecb.europa.eu/rss/press.html", (8.70, 50.11), "Frankfurt"),
      ("Bank of England", "https://www.bankofengland.co.uk/rss/news", (-0.09, 51.51), "London"),
      ("Bank of England", "https://www.bankofengland.co.uk/rss/speeches", (-0.09, 51.51), "London"),
      ("Bank of Japan", "https://www.boj.or.jp/en/rss/whatsnew.xml", (139.77, 35.69), "Tokyo")]
def feed(u):
    s = get(u, timeout=40).decode("utf-8", "ignore"); out = []
    for it in re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", s, re.S):
        g = lambda rx: re.sub(r"<!\[CDATA\[|\]\]>", "", (re.search(rx, it, re.S) or [None, ""])[1] or "").strip()
        t = clean(html.unescape(g(r"<title[^>]*>(.*?)</title>")), 150)
        l = g(r"<link[^>]*>(.*?)</link>") or g(r"<link[^>]*href=\"([^\"]+)\"") or g(r"<guid[^>]*>(https?://.*?)</guid>")
        d = g(r"<(?:pubDate|published|updated|dc:date)>(.*?)</")
        try:
            ts = parsedate_to_datetime(d) if "," in d else datetime.fromisoformat(d.replace("Z", "+00:00"))
            if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
        except Exception: ts = None
        if t and l.startswith("http"): out.append([t, html.unescape(l), ts])
    if not out: raise RuntimeError("no items")
    return out
def nurl(u): return re.sub(r"[?#].*$", "", u.lower()).rstrip("/").replace("://www.", "://")
def ntitle(t): return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()
def f_macro():
    res = {"mkt": [], "cb": [], "dead": []}; seen = set(); cut = NOW - timedelta(days=10)
    for kind, lst in (("mkt", MKT), ("cb", CB)):
        for row in lst:
            src, u = row[0], row[1]
            try: items = feed(u)
            except Exception as e: res["dead"].append([src, u, f"{type(e).__name__}: {str(e)[:60]}"]); continue
            for t, l, ts in items[:25]:
                if ts and ts < cut: continue
                k1, k2 = nurl(l), ntitle(t)
                if k1 in seen or k2 in seen: continue
                seen.add(k1); seen.add(k2)
                res[kind].append([t, l, src, ts.isoformat() if ts else "", list(row[2]) if kind == "cb" else None, row[3] if kind == "cb" else ""])
    for k in ("mkt", "cb"): res[k].sort(key=lambda x: x[3], reverse=True)
    if not (res["mkt"] or res["cb"]): raise RuntimeError("all macro feeds failed")
    return res
mac = layer("macro", f_macro)
MACRO = {"mkt": [], "cb": [], "dead": []}
if mac:
    MACRO["dead"] = mac["dead"]
    for t, l, src, ts, pt, city in mac["mkt"][:40]: MACRO["mkt"].append([t, l, src, et(datetime.fromisoformat(ts)) if ts else ""])
    for t, l, src, ts, pt, city in mac["cb"][:40]:
        MACRO["cb"].append([t, l, src, et(datetime.fromisoformat(ts)) if ts else "", city])
        add("macro", pt[0], pt[1], 1, src + ": " + t, f"{src}, {city}, " + (et(datetime.fromisoformat(ts)) if ts else "date n/a"), l, "", ts[:10])
    MACRO["asof"] = et(datetime.fromisoformat(mac["fetched"]))
    meta("macro", "Central bank and policy releases", "context", mac["fetched"], [[n, u] for n, u, *_ in CB], len(MACRO["cb"]))

# ================= TRAFFIC CAMERAS (official DOT / 511 feeds, US) and OSM SURVEILLANCE CAMERAS =================
# Camera locations come from the open traffic-camera-sources catalog (LiveTrafficCam aggregation of state DOT / 511 feeds);
# each camera keeps its agency attribution and official page. Clustered to ~0.5 degree cells; no images are embedded.
def f_tcams():
    f = json.loads(get("https://raw.githubusercontent.com/bzsasson/traffic-camera-sources/main/data/cameras.geojson", timeout=90))["features"]
    cell = defaultdict(list)
    for x in f:
        lon, lat = x["geometry"]["coordinates"][:2]; cell[(math.floor(lon), math.floor(lat))].append(x)
    out = []
    for v in cell.values():
        lo = sum(x["geometry"]["coordinates"][0] for x in v) / len(v); la = sum(x["geometry"]["coordinates"][1] for x in v) / len(v)
        live = [x for x in v if x["properties"].get("live_status") == "live"] or v
        smp = [[clean(x["properties"].get("name"), 70), x["properties"].get("official_url") or x["properties"].get("state_page"), (x["properties"].get("attribution") or "").replace("Camera: ", "")] for x in live[:1]]
        out.append([round(lo, 2), round(la, 2), len(v), sum(1 for x in v if x["properties"].get("live_status") == "live"), smp])
    ag = sorted({(x["properties"].get("attribution") or "").replace("Camera: ", "") for x in f} - {""})
    return {"n": len(f), "cl": out, "agencies": ag}
tc = layer("tcams", f_tcams)
if tc:
    meta("tcam", "Traffic cameras (official DOT / 511, US)", "context", tc["fetched"], [["State DOT and 511 camera feeds (" + str(len(tc["agencies"])) + " agencies)", "https://livetrafficcam.com/"]], tc["n"])
METROS = [("London", (51.28, -0.51, 51.70, 0.33)), ("New York", (40.49, -74.26, 40.92, -73.70)), ("Washington DC", (38.79, -77.12, 39.0, -76.91)),
          ("Paris", (48.81, 2.22, 48.91, 2.47)), ("Berlin", (52.34, 13.09, 52.68, 13.76)), ("Tokyo", (35.53, 139.56, 35.82, 139.92)), ("Singapore", (1.22, 103.6, 1.47, 104.05))]
def f_osm():
    out, ok = [], []
    for i, (name, bb) in enumerate(METROS):
        if i: time.sleep(5)
        q = f'[out:json][timeout:40];node["man_made"="surveillance"]({bb[0]},{bb[1]},{bb[2]},{bb[3]});out skel qt;'
        try:
            req = urllib.request.Request("https://maps.mail.ru/osm/tools/overpass/api/interpreter", data=urllib.parse.urlencode({"data": q}).encode(), headers=UA)
            el = json.loads(urllib.request.urlopen(req, timeout=45).read())["elements"]
        except Exception: continue
        cell = Counter((round(e["lon"] * 40) / 40, round(e["lat"] * 40) / 40) for e in el if "lat" in e)
        out.append([name, len(el), [[k[0], k[1], n] for k, n in cell.items()]]); ok.append(name)
    if not out: raise RuntimeError("Overpass unavailable")
    return {"metros": out}
osm = weekly("osmcams", f_osm)
if osm:
    meta("osm", "Surveillance cameras (OSM, " + str(len(osm["metros"])) + " metros)", "context", osm["fetched"], [["© OpenStreetMap contributors (Overpass API)", "https://www.openstreetmap.org/copyright"]], sum(m[1] for m in osm["metros"]))

# ================= GPS INTERFERENCE (GPSJam daily H3 data, public) =================
def f_gpsjam():
    import h3
    man = get("https://gpsjam.org/data/manifest.csv").decode().strip().splitlines()
    day = [l.split(",")[0] for l in man[1:] if l.strip()][-1]
    rows = csv.DictReader(io.StringIO(get(f"https://gpsjam.org/data/{day}-h3_4.csv").decode()))
    out = []
    for r in rows:
        g, b = int(r["count_good_aircraft"]), int(r["count_bad_aircraft"]); n = g + b
        if n < 3: continue
        pct = b / n
        if pct < 0.10: continue
        la, lo = h3.cell_to_latlng(r["hex"]); out.append([round(lo, 1), round(la, 1), 2, round(pct * 100)])
    return {"day": day, "cells": out}
gj = layer("gpsjam", f_gpsjam)
if gj:
    meta("gps", "GPS interference (" + gj["day"] + ")", "context", gj["fetched"], [["GPSJam", "https://gpsjam.org/"]], len(gj["cells"]))
# ================= SUBMARINE CABLE ROUTES (TeleGeography) =================
def f_cableroutes():
    f = json.loads(get("https://www.submarinecablemap.com/api/v3/cable/cable-geo.json", timeout=90))["features"]; segs = []
    for x in f:
        g = x["geometry"]; lines = g["coordinates"] if g["type"] == "MultiLineString" else [g["coordinates"]]
        for ln in lines:
            q = []
            for X, Y in dp([px(a, max(LAT1, min(LAT0, b))) for a, b in ln], 2.5):
                t_ = (round(X), round(Y))
                if not q or q[-1] != t_: q.append(t_)
            if len(q) >= 2: segs.append("M" + " ".join(f"{a} {b}" for a, b in q))
    return {"n": len(f), "d": "".join(segs)}
cr = layer("cableroutes", f_cableroutes)
if cr: meta("cabr", "Submarine cable routes", "context", cr["fetched"], [["TeleGeography Submarine Cable Map", "https://www.submarinecablemap.com/"]], cr["n"])

# ================= STATIC REFERENCE: NUCLEAR SITES + MILITARY BASES (open public sources) =================
def f_nuke():
    rows = csv.DictReader(io.StringIO(get("https://raw.githubusercontent.com/cristianst85/GeoNuclearData/master/data/csv/denormalized/nuclear_power_plants.csv").decode("utf-8", "ignore")))
    plants = defaultdict(list)
    for r in rows:
        try: la, lo = float(r["Latitude"]), float(r["Longitude"])
        except Exception: continue
        plants[(re.sub(r"[- ]\d+[A-Z]?$", "", r["Name"]).strip(), r["Country"])].append((lo, la, r["Status"], r["ReactorType"]))
    out = []
    for (nm, cty), v in plants.items():
        st = Counter(x[2] for x in v); ty = sorted({x[3] for x in v if x[3]})
        out.append([round(v[0][0], 2), round(v[0][1], 2), nm, cty, ", ".join(f"{n} {k.lower()}" for k, n in st.most_common()), "/".join(ty)])
    return {"plants": out, "reactors": sum(len(v) for v in plants.values())}
nk = weekly("nuclear", f_nuke)
if nk: meta("nuke", "Nuclear power plants", "context", nk["fetched"], [["GeoNuclearData (open, from IAEA PRIS / WNA)", "https://www.iaea.org/pris/"]], len(nk["plants"]))
REG = [("Americas N", (5, -170, 72, -50)), ("Americas S", (-56, -95, 5, -30)), ("Europe", (34, -25, 72, 45)), ("Africa", (-36, -20, 34, 55)),
       ("Middle East / C Asia", (5, 45, 55, 90)), ("East Asia", (5, 90, 55, 150)), ("Oceania / SE Asia", (-50, 90, 5, 180)), ("Russia N", (55, 45, 78, 180))]
def f_bases():
    cells = defaultdict(list); ok = 0
    for i, (nm, bb) in enumerate(REG):
        if i: time.sleep(5)
        q = f'[out:json][timeout:55];nwr["military"~"^(base|airfield|naval_base)$"]["name"]({bb[0]},{bb[1]},{bb[2]},{bb[3]});out center tags qt;'
        try:
            req = urllib.request.Request("https://maps.mail.ru/osm/tools/overpass/api/interpreter", data=urllib.parse.urlencode({"data": q}).encode(), headers=UA)
            el = json.loads(urllib.request.urlopen(req, timeout=60).read())["elements"]; ok += 1
        except Exception: continue
        for e in el:
            c = e.get("center") or e
            if "lat" not in c: continue
            tg = e.get("tags", {}); nm2 = tg.get("name:en") or tg.get("name")
            cells[(math.floor(c["lon"]), math.floor(c["lat"]))].append([round(c["lon"], 2), round(c["lat"], 2), clean(nm2, 60), tg["military"].replace("_", " ")])
    if not ok: raise RuntimeError("Overpass unavailable")
    out = []
    for v in cells.values():
        lo = sum(x[0] for x in v) / len(v); la = sum(x[1] for x in v) / len(v); iso = country_at(lo, la)
        out.append([round(lo, 2), round(la, 2), len(v), cname(iso) if iso else "", [[x[2], x[3]] for x in v[:4]]])
    return {"cells": out, "n": sum(c[2] for c in out), "regions_ok": ok}
mb = weekly("milbases", f_bases)
if mb: meta("base", "Military bases (OSM)", "context", mb["fetched"], [["© OpenStreetMap contributors (Overpass API)", "https://www.openstreetmap.org/copyright"]], mb["n"])

# ================= NWS severe/extreme alerts, NHC active storms, SWPC alerts =================
def f_nws():
    d = json.loads(get("https://api.weather.gov/alerts/active?severity=Severe,Extreme&status=actual", timeout=60)); out = []
    for x in d.get("features", []):
        g = x.get("geometry"); p = x["properties"]
        if not g: continue
        ring = g["coordinates"][0] if g["type"] == "Polygon" else g["coordinates"][0][0]
        lo = sum(c[0] for c in ring) / len(ring); la = sum(c[1] for c in ring) / len(ring)
        out.append([round(lo, 2), round(la, 2), p.get("event"), p.get("severity"), p.get("areaDesc", "")[:120], (p.get("sent") or "")[:16], p.get("@id") or p.get("id")])
    return {"a": out}
nw = layer("nws", f_nws)
if nw:
    for lo, la, ev, sev, area, sent, url in nw["a"]:
        add("nws", lo, la, 3 if sev == "Extreme" else 2, f"{ev} ({sev})", f"NWS alert for {area}. Issued {sent} UTC.", "https://alerts.weather.gov/", "US", sent[:10])
    meta("nws", "NWS severe and extreme alerts (US)", "physical", nw["fetched"], [["NOAA National Weather Service", "https://www.weather.gov/alerts"]], len(nw["a"]))
def f_nhc():
    d = json.loads(get("https://www.nhc.noaa.gov/CurrentStorms.json")); return {"s": d.get("activeStorms", [])}
nh = layer("nhc", f_nhc)
if nh and nh["s"]:
    for x in nh["s"]:
        try: add("nhc", float(x.get("longitudeNumeric")), float(x.get("latitudeNumeric")), 3, f"{x.get('classification','')} {x.get('name','')}",
                 f"NHC: intensity {x.get('intensity','')} kt, pressure {x.get('pressure','')} mb, moving {x.get('movementDir','')} deg at {x.get('movementSpeed','')} mph",
                 (x.get("publicAdvisory") or {}).get("url") or "https://www.nhc.noaa.gov/", None, (x.get("lastUpdate") or "")[:10])
        except Exception: pass
    meta("nhc", "NHC active tropical cyclones", "physical", nh["fetched"], [["NOAA National Hurricane Center", "https://www.nhc.noaa.gov/"]], len(nh["s"]))
import wx_build
WXC = layer("wx", lambda: wx_build.build(get, NOW))   # tropical cyclone tracks (NHC, JTWC) + IMERG precipitation snapshot
if WXC:
    _jt = [x for x in WXC.get("s", []) if x.get("ag") == "JTWC"]
    for x in _jt:
        try: add("nhc", x["p"][0], x["p"][1], 3 if x["w"] >= 64 else 2, x["n"] + " (JTWC)",
                 f"JTWC warning #{x.get('wn','')}: max sustained {x['w']} kt, moving {x.get('mv','')}. Forecast: " + "; ".join(f"+{f[2]}h {f[3]} kt" for f in x["fc"][:5]) + ". Issued " + x["t"] + ".", x["u"], None, x["t"][:10])
        except Exception: pass
    _ncy = (len(nh["s"]) if nh else 0) + len(_jt)
    if _ncy: meta("nhc", "Tropical cyclones (NHC, JTWC)", "physical", (nh or WXC)["fetched"], [["NOAA National Hurricane Center", "https://www.nhc.noaa.gov/"], ["Joint Typhoon Warning Center (public warning feed)", "https://www.metoc.navy.mil/jtwc/jtwc.html"]], _ncy)
    _tr = [x for x in WXC.get("s", []) if x.get("fc")]
    if _tr: meta("tcf", "Cyclone forecast tracks and cones (NHC, JTWC)", "physical", WXC["fetched"], [["NOAA National Hurricane Center forecast track and cone", "https://www.nhc.noaa.gov/gis/"], ["Joint Typhoon Warning Center warnings", "https://www.metoc.navy.mil/jtwc/jtwc.html"]], len(_tr))
    if WXC.get("prn"): meta("prc", "Precipitation, last 30 minutes (satellite, global)", "physical", WXC["fetched"], [["NASA GIBS: IMERG Precipitation Rate 30 min", "https://gibs.earthdata.nasa.gov/"]], WXC["prn"])
def f_swpc():
    a = json.loads(get("https://services.swpc.noaa.gov/products/alerts.json"))
    cut = (NOW - timedelta(days=2)).strftime("%Y-%m-%d"); out = []
    for x in a:
        if (x.get("issue_datetime") or "")[:10] < cut: continue
        m = re.search(r"(ALERT|WARNING|WATCH|SUMMARY|EXTENDED WARNING):\s*([^\r\n]+)", x.get("message", ""))
        if m: out.append([x["issue_datetime"][:16], m.group(1).title() + ": " + clean(m.group(2), 90)])
    return {"a": out[:5]}
sw = layer("swpc", f_swpc)

# ================= CYBER CONTEXT PANEL: CISA advisories, EPSS, SANS ISC, OpenPhish (aggregates only) =================
def f_cyctx():
    o = {}
    try:
        x = get("https://www.cisa.gov/cybersecurity-advisories/all.xml", timeout=60).decode("utf-8", "ignore"); it = []
        for m in re.findall(r"<item>.*?</item>", x, re.S)[:8]:
            t = re.search(r"<title>(.*?)</title>", m, re.S); l = re.search(r"<link>(.*?)</link>", m, re.S); d = re.search(r"<pubDate>(.*?)</pubDate>", m, re.S)
            if t and l: it.append([clean(html.unescape(t.group(1)), 120), l.group(1).strip(), et(parsedate_to_datetime(d.group(1))) if d else ""])
        o["cisa"] = it
    except Exception: pass
    try:
        e = json.loads(get("https://api.first.org/data/v1/epss?order=!epss&limit=8&days=7"))["data"]
        o["epss"] = [[x["cve"], round(float(x["epss"]), 3), x.get("date")] for x in e]
    except Exception: pass
    try:
        o["infocon"] = json.loads(get("https://isc.sans.edu/api/infocon?json"))["status"]
        tp = json.loads(get("https://isc.sans.edu/api/topports/records/8?json"))
        o["ports"] = [[v["targetport"], v["records"]] for k, v in tp.items() if isinstance(v, dict) and "targetport" in v]
    except Exception: pass
    try: o["phish"] = sum(1 for l in get("https://openphish.com/feed.txt").decode().splitlines() if l.strip())
    except Exception: pass
    if not o: raise RuntimeError("all cyber context feeds failed")
    return o
cx = layer("cyctx", f_cyctx)
# ================= CDC travel health notices, NetBlocks disruption reports, FAA NAS status =================
def f_cdc(): return {"i": rss_items("https://wwwnc.cdc.gov/travel/rss/notices.xml")}
cd = layer("cdc", f_cdc)
if cd:
    for x in cd["i"]:
        cs = countries_in(x["title"])
        if len(cs) != 1 or not cpt(cs[0]): continue
        p = cpt(cs[0]); lvl = re.search(r"Level (\d)", x["title"])
        try: d = parsedate_to_datetime(x["date"]).date().isoformat()
        except Exception: d = ""
        add("health", p[0], p[1], int(lvl.group(1)) if lvl and int(lvl.group(1)) <= 3 else 1, x["title"], "CDC travel health notice" + (f", {d}" if d else ""), x["link"], cs[0], d)
    meta("health", "CDC travel health notices", "physical", cd["fetched"], [["CDC Travelers' Health", "https://wwwnc.cdc.gov/travel/notices"]], sum(1 for q in PTS if q[0] == "health"))
def f_nb(): return {"i": rss_items("https://netblocks.org/feed")}
nb = layer("netblocks", f_nb)
if nb:
    for x in nb["i"]:
        cs = countries_in(x["title"])
        if len(cs) != 1 or not cpt(cs[0]): continue
        try: d = parsedate_to_datetime(x["date"])
        except Exception: continue
        if d < NOW - timedelta(days=30): continue
        p = cpt(cs[0]); add("netblk", p[0], p[1], 2, x["title"], f"NetBlocks report, {d.date()}", x["link"], cs[0], d.date().isoformat())
    meta("netblk", "NetBlocks disruption reports (30d)", "context", nb["fetched"], [["NetBlocks", "https://netblocks.org/"]], sum(1 for q in PTS if q[0] == "netblk"))
def f_faa():
    x = get("https://nasstatus.faa.gov/api/airport-status-information").decode("utf-8", "ignore")
    ap = weekly("ourairports", lambda: {"a": {r["iata_code"]: [float(r["longitude_deg"]), float(r["latitude_deg"]), r["name"]] for r in csv.DictReader(io.StringIO(get("https://davidmegginson.github.io/ourairports-data/airports.csv", timeout=120).decode("utf-8", "ignore"))) if r.get("iata_code") and r.get("iso_country") == "US"}})
    out = []
    for blk_ in re.findall(r"<Delay_type>.*?</Delay_type>", x, re.S):
        nm = (re.search(r"<Name>(.*?)</Name>", blk_) or [None, "Delay"])[1]
        for a in re.findall(r"<(?:Program|Ground_Delay|Ground_Stop|Delay|Airport)>(.*?)</(?:Program|Ground_Delay|Ground_Stop|Delay|Airport)>", blk_, re.S):
            code = (re.search(r"<ARPT>(\w+)</ARPT>", a) or [None, None])[1]
            reason = clean((re.search(r"<Reason>(.*?)</Reason>", a) or [None, ""])[1], 80)
            avg = clean((re.search(r"<(?:Avg|Max|End_Time|Reopen)>(.*?)</", a) or [None, ""])[1], 40)
            if code and ap and code in ap["a"]: out.append([code, nm, reason, avg] + ap["a"][code][:3])
    upd = (re.search(r"<Update_Time>(.*?)</Update_Time>", x) or [None, ""])[1]
    return {"d": out, "upd": upd}
fa = layer("faa", f_faa)
if fa:
    for code, nm, reason, avg, lo, la, apn in fa["d"]:
        add("faa", lo, la, 2 if "Stop" in nm or "Closure" in nm else 1, f"{code}: {nm}", f"{apn}. {reason}" + (f" ({avg})" if avg else "") + f". FAA update {fa['upd']}.", "https://nasstatus.faa.gov/", "US")
    meta("faa", "FAA airport delays and closures (US)", "physical", fa["fetched"], [["FAA NAS Status", "https://nasstatus.faa.gov/"]], len(fa["d"]))

# ================= PHASE 2 (map_phase2.py): satellites, MeteoAlarm, OONI, prediction markets =================
import sys as _sys; _sys.path.insert(0, B); import map_phase2
try:
    P2 = map_phase2.run({"NOW": NOW, "layer": layer, "get": get, "add": add, "meta": meta, "et": et, "cpt": cpt, "cname": cname, "countries_in": countries_in, "weekly": weekly, "C": C, "B": B, "M": M, "UA": UA, "FAST": FAST})
except Exception as e:
    print("phase2 failed:", type(e).__name__, str(e)[:200]); P2 = {}

# ================= HOTSPOTS =================
CY = {"rw", "c2", "act", "cnews", "outage", "netblk"}; PHY = {"health", "faa", "g_conflict", "g_unrest", "g_terror", "quake", "gdacs", "eonet", "fire", "rw_dis", "rw_ocha", "nws", "nhc"}
hc, hp = Counter(), Counter()
for p in PTS:
    if not p[7]: continue
    if p[0] in CY: hc[p[7]] += p[3]
    elif p[0] in PHY: hp[p[7]] += p[3]
for iso, a in ADV.items():
    if a[0] >= 3: hp[iso] += a[0] - 2
HOT = sorted(({"iso": i, "name": cname(i), "c": hc[i], "p": hp[i]} for i in set(hc) | set(hp)), key=lambda x: -(x["c"] + x["p"]))[:12]

out = {"asof": et(NOW), "asofZ": NOW.strftime("%Y-%m-%d %H:%MZ"), "layers": LAYERS, "pts": PTS, "adv": ADV,
       "air": (air or {}).get("ac", []), "cab": [list(x) for x in (cb or {}).get("pts", [])],
       "hot": [[h["iso"], h["name"], h["c"], h["p"]] for h in HOT], "kp": kp and [kp["kp"], kp["t"]], "swpc": (sw or {}).get("a", []), "cyctx": cx and {k: v for k, v in cx.items() if k != "fetched"}, "cyctxAsof": cx and et(datetime.fromisoformat(cx["fetched"])), "ab": AB,
       "kev": None, "news": NEWS, "macro": MACRO, "tcam": (tc or {}).get("cl", []), "gps": (gj or {}).get("cells", []), "cabr": (cr or {}).get("d", ""), "nuke": (nk or {}).get("plants", []), "base": (mb or {}).get("cells", []), "osm": [[m[0], m[1], m[2]] for m in (osm or {}).get("metros", [])]}
try:
    s = json.load(open(f"{B}/snapshot.json")); out["kev"] = [sum(1 for i in s["items"] if i.get("kevRecent")), sum(1 for i in s["items"] if i.get("kevRecent") and i.get("ransomware"))]
except Exception: pass
try:
    SC = map_phase2.scores({"NOW": NOW, "B": B, "M": M, "cname": cname}, P2, PTS, ADV)
except Exception as e:
    print("scores failed:", type(e).__name__, str(e)[:200]); SC = None
out.update({"sat": P2.get("sat"), "satAsof": P2.get("satAsof"), "fl": P2.get("fl"), "pm": P2.get("pm", []), "pmAsof": P2.get("pmAsof"), "scores": SC})
json.dump(out, open(f"{B}/publish/map_data.json", "w"), ensure_ascii=False, separators=(",", ":"))
try:
    if WXC: json.dump({"tc": [x for x in WXC.get("s", []) if x.get("fc") or x.get("cone")], "pr": WXC.get("pr", ""), "prt": WXC.get("prt", ""), "prn": WXC.get("prn", 0)}, open(f"{B}/publish/wx.json", "w"), separators=(",", ":"))
except Exception as _e: print("wx.json skipped:", _e)
json.dump({"generated": NOW.isoformat(), "status": STATUS}, open(f"{M}/map_status.json", "w"), indent=1)
print("map_refresh:", {k: v["n"] for k, v in LAYERS.items()}, "pts", len(PTS), "air", len(out["air"]))
for k, v in STATUS.items(): print(" ", k, v)
