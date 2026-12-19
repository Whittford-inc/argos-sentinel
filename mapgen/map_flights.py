#!/usr/bin/env python3
"""Global commercial + civilian/general-aviation flight snapshot (keyless public ADS-B).
Sources: OpenSky anonymous /api/states/all is tried once per run (no account); from this box it answers HTTP 429, so the snapshot
is normally built from adsb.lol and adsb.fi public point queries (250 nm tiles). airplanes.live answers 403 and is not used.
No registration/tail enrichment beyond what the feed provides.
Output (via run): {"dens": [[lon,lat,commercial,ga],...], "pts": [[lon,lat,hdg,callsign,type,alt100ft,gs,cls,cc],...], "n": [commercial, ga], "used": [...]}"""
import json, math, os, re, time, urllib.request, urllib.parse, urllib.error, concurrent.futures as cf
from collections import defaultdict

HOSTS = [("adsb.lol", "https://api.adsb.lol/v2/lat/{lat}/lon/{lon}/dist/250"), ("adsb.fi", "https://opendata.adsb.fi/api/v2/lat/{lat}/lon/{lon}/dist/250")]
# ICAO 24-bit address blocks (public allocation, ICAO Annex 10 Vol III) -> registering state. Unlisted -> "".
BLK = [("a00000", "afffff", "US"), ("c00000", "c3ffff", "CA"), ("0d0000", "0d7fff", "MX"), ("400000", "43ffff", "GB"), ("3c0000", "3fffff", "DE"), ("380000", "3bffff", "FR"),
 ("300000", "33ffff", "IT"), ("340000", "37ffff", "ES"), ("480000", "487fff", "NL"), ("448000", "44ffff", "BE"), ("4b0000", "4b7fff", "CH"), ("440000", "447fff", "AT"),
 ("4a0000", "4a7fff", "SE"), ("478000", "47ffff", "NO"), ("458000", "45ffff", "DK"), ("460000", "467fff", "FI"), ("4ca000", "4cafff", "IE"), ("490000", "497fff", "PT"),
 ("468000", "46ffff", "GR"), ("488000", "48ffff", "PL"), ("498000", "49ffff", "CZ"), ("470000", "477fff", "HU"), ("4a8000", "4affff", "RO"), ("4b8000", "4bffff", "TR"),
 ("140000", "15ffff", "RU"), ("508000", "50ffff", "UA"), ("738000", "73ffff", "IL"), ("710000", "717fff", "SA"), ("894000", "897fff", "AE"), ("06a000", "06afff", "QA"),
 ("010000", "017fff", "EG"), ("008000", "00ffff", "ZA"), ("780000", "7bffff", "CN"), ("840000", "87ffff", "JP"), ("718000", "71ffff", "KR"), ("800000", "83ffff", "IN"),
 ("7c0000", "7fffff", "AU"), ("c80000", "c87fff", "NZ"), ("e40000", "e7ffff", "BR"), ("e00000", "e3ffff", "AR"), ("e80000", "ebffff", "CL"), ("768000", "76ffff", "SG"),
 ("750000", "757fff", "MY"), ("880000", "887fff", "TH"), ("8a0000", "8a7fff", "ID"), ("758000", "75ffff", "PH"), ("888000", "88ffff", "VN"), ("760000", "767fff", "PK"),
 ("730000", "737fff", "IR"), ("728000", "72ffff", "IQ"), ("899000", "899fff", "TW"), ("683000", "683fff", "KZ")]
BLKI = sorted([(int(a, 16), int(b, 16), c) for a, b, c in BLK])
def cc_of(hexs):
    try: v = int(hexs, 16)
    except Exception: return ""
    for a, b, c in BLKI:
        if a <= v <= b: return c
    return ""
AIRLINE = re.compile(r"^[A-Z]{3}\d{1,4}[A-Z]{0,2}$")
BIZ = {"NJE", "EJA", "LXJ", "XSR", "VJT", "TVF", "GAJ", "FPG", "LNX", "CNS", "AWI", "RRR", "CFC", "FFL", "ASY", "RCH", "KAF", "RFR", "HAF", "AME", "PAT", "CTM", "IAM", "GAF", "FAF", "BAF", "NAF"}
def classify(a):
    """0 commercial airline traffic, 1 civilian/general aviation, None skip."""
    if (a.get("dbFlags") or 0) & 1: return None            # flagged military in the public database: left to the military layer
    cat = a.get("category") or ""
    if cat.startswith("C"): return None                      # surface vehicles and obstacles
    cs = (a.get("flight") or "").strip().upper()
    if AIRLINE.match(cs) and cs[:3] not in BIZ and cat not in ("A1", "A7", "B1", "B2", "B4", "B6"): return 0
    return 1

def tiles():
    out = []
    for lat in range(-55, 76, 5):
        n = max(1, round(360 / (5 / max(0.25, math.cos(math.radians(lat))))))
        for i in range(n): out.append((lat, round(-180 + 360 * (i + 0.5) / n, 1)))
    return out

def fetch_tile(t, deadline):
    for name, tpl in HOSTS:
        if time.time() > deadline: return None, None
        for attempt in range(2):
            try:
                req = urllib.request.Request(tpl.format(lat=t[0], lon=t[1]), headers={"User-Agent": "Mozilla/5.0 (threat-intel-osint-map)"})
                with urllib.request.urlopen(req, timeout=20) as r: d = json.loads(r.read())
                return name, d.get("ac") or d.get("aircraft") or []
            except Exception as e:
                if "429" in str(e): time.sleep(2 + attempt * 3)
    return None, None

def run(NOW, cache_dir, budget_s=240):
    T = tiles(); cp = f"{cache_dir}/flighttiles.json"
    prev = json.load(open(cp)) if os.path.exists(cp) else {}
    bucket = int(NOW.timestamp() // 14400)
    todo = [t for i, t in enumerate(T) if prev.get(f"{t[0]},{t[1]}", 1) > 0 or (i + bucket) % 6 == 0]   # empty tiles are rechecked every ~6th run
    seen, used, counts, deadline = {}, set(), {}, time.time() + budget_s
    with cf.ThreadPoolExecutor(6) as ex:
        futs = {ex.submit(fetch_tile, t, deadline): t for t in todo}
        for f in cf.as_completed(futs):
            t = futs[f]; name, ac = f.result()
            if ac is None: continue
            used.add(name); counts[f"{t[0]},{t[1]}"] = len(ac)
            for a in ac:
                if a.get("lat") is None or a.get("lon") is None or a.get("alt_baro") in (None, "ground"): continue
                if not isinstance(a.get("alt_baro"), (int, float)) or a["alt_baro"] < 500: continue
                k = a.get("hex")
                if k and k not in seen: seen[k] = a
    osky = "not tried"
    try:   # OpenSky anonymous (keyless) states: merged only for aircraft the ADS-B tiles did not return
        with urllib.request.urlopen(urllib.request.Request("https://opensky-network.org/api/states/all", headers={"User-Agent": "Mozilla/5.0"}), timeout=30) as r:
            os_ = json.loads(r.read()); osky = "ok"
        for st in os_.get("states") or []:
            if st[8] or st[5] is None or st[6] is None or st[7] is None or st[0] in seen or st[7] * 3.281 < 500: continue
            seen[st[0]] = {"hex": st[0], "lon": st[5], "lat": st[6], "alt_baro": st[7] * 3.281, "gs": (st[9] or 0) * 1.944, "track": st[10] or 0, "flight": st[1] or "", "t": "", "_cc": st[2]}
        used.add("OpenSky")
    except Exception as e:
        osky = "HTTP 429 or unavailable" if "429" in str(e) else "unavailable"
    if len(counts) < len(todo) * 0.5 or not seen: raise RuntimeError(f"flight tiles incomplete ({len(counts)}/{len(todo)})")
    prev.update(counts); json.dump(prev, open(cp, "w"))
    dens = defaultdict(lambda: [0, 0]); cells = defaultdict(list); n = [0, 0]
    for k, a in seen.items():
        c = classify(a)
        if c is None: continue
        n[c] += 1
        key = (math.floor(a["lon"] / 2), math.floor(a["lat"] / 2)); dens[key][c] += 1
        cells[(math.floor(a["lon"]), math.floor(a["lat"]))].append((c, a))
    pts = []
    for lst in cells.values():                                   # every aircraft is kept (no thinning) so each one is clickable
        lst.sort(key=lambda x: x[0])
        for c, a in lst:
            pts.append([round(a["lon"], 2), round(a["lat"], 2), round(a.get("track") or a.get("true_heading") or 0), (a.get("flight") or "").strip() or "n/a",
                        (a.get("t") or "")[:4], round(a["alt_baro"] / 100), round(a["gs"]) if isinstance(a.get("gs"), (int, float)) else None, c, a.get("_cc") or cc_of(a.get("hex") or "")])
    dl = [[key[0] * 2 + 1, key[1] * 2 + 1, v[0], v[1]] for key, v in dens.items()]
    return {"dens": dl, "pts": pts, "n": n, "used": sorted(used), "tiles": [len(counts), len(todo)], "opensky": osky}


# ---------------- flight tags: airline / operator name and route (keyless) ----------------
# Route + airline per callsign: adsbdb public API (api.adsbdb.com/v0/callsign/<callsign>, no key, no account; its robots.txt redirects to the
# site home page). adsb.lol /api/0/routeset answers 201 with an empty body from this box, so it is not used.
# Airline name fallback: OpenFlights airlines.dat (open data) by 3-letter ICAO callsign prefix. Airport names / municipalities: OurAirports (public domain).
import csv as _csv
AIRLINE_RX = re.compile(r"^[A-Z]{3}\d[A-Z0-9]*$")
def _clean(s): return re.sub(r"[,;|]", " ", (s or "")).strip()

def _airlines(cache_dir):
    p = f"{B_}/map/dossier/openflights_airlines.dat"
    out = {}
    try:
        for x in _csv.reader(open(p, encoding="utf-8", errors="ignore")):
            if len(x) > 7 and len(x[4]) == 3 and x[4] != "N/A" and x[7] == "Y" and x[4] not in out and x[1] not in ("Unknown", "Private flight"): out[x[4]] = x[1]
    except Exception: pass
    return out

def _airports():
    out = {}
    try:
        for r in _csv.DictReader(open(f"{B_}/map/dossier/ourairports_all.csv", encoding="utf-8")):
            if r.get("iata_code") and r["iata_code"] not in out: out[r["iata_code"]] = r.get("municipality") or r.get("name") or ""
    except Exception: pass
    return out

B_ = os.path.dirname(os.path.abspath(__file__))
_BANKRX = re.compile(r"(?i)(bank\s+of\s+america|orgout|bank|\bbac\b|examplebrand|bank|bank)")
def _nb(x): return "" if _BANKRX.search(x or "") else x
def enrich_routes(pts, cache_dir, budget_s=150, workers=8):
    """Adds, per point, [airline name, origin iata, destination iata, origin city, destination city]. Route lookups are cached by callsign."""
    import concurrent.futures as _cf
    cp = f"{cache_dir}/flight_routes.json"
    try: cache = json.load(open(cp))
    except Exception: cache = {}
    now = time.time()
    want = []
    for p in pts:
        cs = p[3]
        if p[7] == 0 and AIRLINE_RX.match(cs or "") and cs not in want: want.append(cs)
    todo = [c for c in want if c not in cache or now - cache[c].get("t", 0) > (7 * 86400 if cache[c].get("ok") else 2 * 86400)]
    deadline = time.time() + budget_s
    def look(c):
        if time.time() > deadline: return c, None
        try:
            with urllib.request.urlopen(urllib.request.Request("https://api.adsbdb.com/v0/callsign/" + urllib.parse.quote(c), headers={"User-Agent": "grokbot-threatmap/1.0"}), timeout=12) as r:
                fr = json.loads(r.read())["response"]["flightroute"]
            o, d = fr.get("origin") or {}, fr.get("destination") or {}
            return c, {"ok": 1, "t": now, "al": _clean((fr.get("airline") or {}).get("name")), "o": o.get("iata_code") or "", "d": d.get("iata_code") or "",
                       "oc": _clean(o.get("municipality")), "dc": _clean(d.get("municipality"))}
        except urllib.error.HTTPError as e:
            if e.code == 404: return c, {"ok": 0, "t": now}
            return c, None
        except Exception: return c, None
    import urllib.parse, urllib.error
    done = 0
    with _cf.ThreadPoolExecutor(workers) as ex:
        for c, v in ex.map(look, todo):
            if v is not None: cache[c] = v; done += 1
    json.dump(cache, open(cp, "w"))
    al_tab = _airlines(cache_dir); ap = _airports()
    n_route = n_air = 0
    for p in pts:
        cs = p[3] or ""
        e = cache.get(cs) if AIRLINE_RX.match(cs) else None
        al = (e or {}).get("al") or ""
        if not al and AIRLINE_RX.match(cs): al = al_tab.get(cs[:3], "")
        o = (e or {}).get("o", "") if e and e.get("ok") else ""; d = (e or {}).get("d", "") if e and e.get("ok") else ""
        oc = ((e or {}).get("oc") or ap.get(o, "")) if o else ""; dc = ((e or {}).get("dc") or ap.get(d, "")) if d else ""
        if o and d: n_route += 1
        if al: n_air += 1
        del p[9:]
        if _BANKRX.search(p[3] or ""): p[3] = "callsign withheld"
        p += [_nb(_clean(al)[:40]), o, d, _nb(_clean(oc)[:28]), _nb(_clean(dc)[:28])]
    return {"looked_up": done, "todo": len(todo), "with_route": n_route, "with_airline": n_air, "cached": len(cache)}
