#!/usr/bin/env python3
"""Keeps the Map's and Pulse's live layers current, every run (hourly on GitHub).
Runs the original map data pipeline (mapgen/map_refresh.py, wx_build.py, map_phase2.py, map_sats.py, crime_build.py) and
writes what it fetched into the snapshot blobs inside globe.html, which export_layers.py then publishes to layers/*.json
(what Pulse, search and the dossier read). Layers Argos maintains itself (ransomware, actor origin, cyber news, flights,
country scores) are left alone. A layer that fails keeps its previous copy; nothing is invented.
Refreshed hourly: conflict/unrest/terror reporting (GDELT), earthquakes, GDACS, NASA EONET, fires (FIRMS), ReliefWeb/OCHA,
travel advisories, military aircraft, internet outages, Kp and SWPC alerts, CNBC headlines, markets newswire and central-bank
releases, NWS alerts, NHC/JTWC cyclones and tracks, IMERG precipitation, CDC travel health notices, NetBlocks, FAA delays,
MeteoAlarm, OONI, prediction markets, the cyber context panel, botnet C2, and the wanted / sanctions lists.
Satellites (full catalog) and the wanted / sanctions lists refresh every 6 hours. Standard library only."""
import base64, json, os, re, subprocess, sys, time, zlib, datetime as dt
from collections import Counter
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
MG = os.path.join(D, "mapgen"); CACHE = os.path.join(MG, "map", "cache"); PUB = os.path.join(MG, "publish")
os.makedirs(CACHE, exist_ok=True); os.makedirs(PUB, exist_ok=True)
def age_h(f):
    p = os.path.join(CACHE, f + ".json")
    return (time.time() - os.path.getmtime(p)) / 3600 if os.path.exists(p) else 1e9
# Argos maintains these itself, or they are static reference sets refreshed weekly at most
skip = {"ransomware", "flights", "flighttiles", "flight_routes", "actors", "cybernews", "osmcams", "tcams", "milbases", "nuclear", "cableroutes", "cables"}
if age_h("satellites") < 6: skip.add("satellites")
skip.add("gpsjam")   # GPSJam cells need the h3 library (not standard library): the map keeps its last GPS layer
env = dict(os.environ, MAP_SKIP=",".join(sorted(skip)), MAP_MAX_TIMEOUT="60", PYTHONUTF8="1")
t0 = time.time()
NOFETCH = os.environ.get("MAPLIVE_NOFETCH") == "1"
if NOFETCH: t0 -= 3600
r = None if NOFETCH else subprocess.run([sys.executable, os.path.join(MG, "map_refresh.py")], env=env, timeout=600, capture_output=True, text=True)
if r: print((r.stdout or "")[-3000:]); print((r.stderr or "")[-1500:])
cj = os.path.join(PUB, "crime.json")   # wanted and sanctions lists change slowly: every 6 hours is enough
crime_due = not os.path.exists(cj) or os.path.getsize(cj) < 1000 or (time.time() - os.path.getmtime(cj)) > 6 * 3600
r2 = None if (NOFETCH or not crime_due) else subprocess.run([sys.executable, os.path.join(MG, "crime_build.py")], env=env, timeout=300, capture_output=True, text=True)
if r2: print("crime:", (r2.stdout or "")[-600:], (r2.stderr or "")[-600:])
def L(p):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception: return None
new = L(os.path.join(PUB, "map_data.json")); wx = L(os.path.join(PUB, "wx.json")); crime = L(os.path.join(PUB, "crime.json"))
fresh = lambda p: os.path.exists(p) and os.path.getmtime(p) >= t0 - 5
if not fresh(os.path.join(PUB, "map_data.json")): new = None
if not fresh(os.path.join(PUB, "wx.json")): wx = None
if not fresh(os.path.join(PUB, "crime.json")): crime = None
if not (new or wx or crime): raise SystemExit("map live: nothing fetched this run; the map keeps its previous data")

GP = "globe.html"; s = open(GP, encoding="utf-8").read()
RX = re.compile(r'(\w+)=(JSON\.parse\()?se\("([A-Za-z0-9+/=]+)",(\d+)\)')
def blobs():
    out = {}
    for m in RX.finditer(s):
        raw = zlib.decompress(base64.b64decode(m.group(3) + "=="), -15)
        if len(raw) != int(m.group(4)): continue
        out[m.group(1)] = (m, raw)
    return out
def enc(raw):
    co = zlib.compressobj(9, zlib.DEFLATED, -15); return base64.b64encode(co.compress(raw) + co.flush()).decode(), len(raw)
def put(name, raw, is_json=True):
    global s
    m = blobs()[name][0]; b, n = enc(raw)
    s = s[:m.start()] + '%s=%sse("%s",%d)' % (name, "JSON.parse(" if m.group(2) else "", b, n) + s[m.end():]
B = blobs()
def find(test):
    for k, (m, raw) in B.items():
        try: o = json.loads(raw)
        except Exception: continue
        if test(o): return k, o
    return None, None
J = lambda o: json.dumps(o, ensure_ascii=True, separators=(",", ":")).encode()
done = []
# ---- 1. layer blob
tk, T = find(lambda o: isinstance(o, dict) and "layers" in o and "pts" in o)
if new and tk:
    EXCL = {"rw", "act", "cnews"}
    TOP = {"adv": "adv", "air": "air", "gps": "gps", "news": "news", "macro": "macro", "cab": "cab", "cabr": "cabr", "nuke": "nuke", "base": "base", "osm": "osm", "tcam": "tcam"}
    keys = [k for k in new.get("layers", {}) if k not in EXCL and k != "sat"]
    for k in keys:
        T["layers"][k] = new["layers"][k]
        T["pts"] = [p for p in T["pts"] if p[0] != k] + [p for p in new.get("pts", []) if p[0] == k]
        if k in TOP and new.get(TOP[k]) not in (None, [], {}, ""): T[TOP[k]] = new[TOP[k]]
    for k in ("kp", "swpc", "cyctx", "cyctxAsof", "ab", "pm", "pmAsof"):
        if new.get(k) not in (None, [], {}, ""): T[k] = new[k]
    sat = new.get("sat")
    if sat and sat.get("el") and "Ju" in B and "sat" in new.get("layers", {}):
        put("Ju", base64.b64decode(sat["el"]), False); T["sat"] = {k: v for k, v in sat.items() if k != "el"}; T["satAsof"] = new.get("satAsof") or T.get("satAsof")
        T["layers"]["sat"] = new["layers"]["sat"]; done.append("satellites %d" % sat.get("total", 0))
    # hotspots from the merged points (same rule as the pipeline)
    CY = {"rw", "c2", "act", "cnews", "outage", "netblk"}; PHY = {"health", "faa", "g_conflict", "g_unrest", "g_terror", "quake", "gdacs", "eonet", "fire", "rw_dis", "rw_ocha", "nws", "nhc"}
    hc, hp = Counter(), Counter()
    for p in T["pts"]:
        if not p[7]: continue
        if p[0] in CY: hc[p[7]] += p[3]
        elif p[0] in PHY: hp[p[7]] += p[3]
    for iso, a in (T.get("adv") or {}).items():
        if a and a[0] >= 3: hp[iso] += a[0] - 2
    names = {h[0]: h[1] for h in T.get("hot", [])}
    names.update({k: v.get("n") or v.get("name") or k for k, v in ((T.get("scores") or {}).get("byIso") or {}).items() if isinstance(v, dict)})
    T["hot"] = [[i, names.get(i, i), hc[i], hp[i]] for i in sorted(set(hc) | set(hp), key=lambda i: -(hc[i] + hp[i]))[:12]]
    if len(set(keys) - {"osm", "nuke", "cab", "cabr", "base", "tcam", "gps"}) >= 5:   # only call the snapshot current when the live layers came in
        T["asof"] = new.get("asof", T.get("asof")); T["asofZ"] = new.get("asofZ", T.get("asofZ"))
    put(tk, J(T)); done.append("%d layers" % len(keys))
# ---- 2. weather blob (precipitation, cyclone tracks)
wk, W = find(lambda o: isinstance(o, dict) and "pr" in o and "prt" in o)
if wx and wk and (wx.get("prn") or wx.get("tc")):
    if wx.get("prn"): W["pr"], W["prt"], W["prn"] = wx["pr"], wx["prt"], wx["prn"]
    W["tc"] = wx.get("tc", W.get("tc", []))
    put(wk, J(W)); done.append("precipitation %s cells, %d cyclone tracks" % (W.get("prn"), len(W["tc"])))
# ---- 3. wanted, groups and sanctions
ck, P = find(lambda o: isinstance(o, dict) and "fbi" in o and "rankl" in o)
if crime and ck:
    for k, v in crime.items():
        if v not in (None, [], {}, ""): P[k] = v
    put(ck, J(P)); done.append("wanted/sanctions")
open(GP, "w", encoding="utf-8").write(s)
print("map live:", "; ".join(done) or "nothing merged", "| skipped this run:", ",".join(sorted(skip)))
