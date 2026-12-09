#!/usr/bin/env python3
"""Hourly flight snapshot for the map's Rewind slider.
One keyless OpenSky request per run (anonymous /api/states/all, a few credits of the daily allowance). Saves flights_hist/YYYYMMDDHH.json in the
same shape as the map's flights layer (dens, pts, n) and keeps the last 72 hours. Runs at most once per UTC hour. Local only: not published."""
import json, math, os, sys, time, re, urllib.request
from datetime import datetime, timezone, timedelta
HERE = os.path.dirname(os.path.abspath(__file__)); D = os.path.join(HERE, "flights_hist"); os.makedirs(D, exist_ok=True)
now = datetime.now(timezone.utc); key = now.strftime("%Y%m%d%H"); out = os.path.join(D, key + ".json")
if os.path.exists(out) and "--force" not in sys.argv:
    print("flights: this hour already saved"); sys.exit(0)
req = urllib.request.Request("https://opensky-network.org/api/states/all", headers={"User-Agent": "Mozilla/5.0 (Argos Sentinel personal dashboard)"})
try:
    with urllib.request.urlopen(req, timeout=60) as r: st = json.loads(r.read()).get("states") or []
except Exception as e:
    print("flights: OpenSky unavailable (%s); keeping earlier snapshots" % e); sys.exit(0)
AL = re.compile(r"^[A-Z]{3}\d{1,4}[A-Z]{0,2}$")
dens = {}; n = [0, 0]; pts = []
for s in st:
    if s[8] or s[5] is None or s[6] is None or s[7] is None or s[7] * 3.281 < 500: continue
    cs = (s[1] or "").strip().upper(); c = 0 if AL.match(cs) else 1; n[c] += 1
    k = (math.floor(s[5] / 2), math.floor(s[6] / 2)); dens.setdefault(k, [0, 0])[c] += 1
    try: h = int(s[0], 16)
    except Exception: h = 0
    if c == 1 and h % 3: continue
    pts.append("%d,%d,%d,%s,,%d,%d,%d,,,,,," % (round(s[5] * 100), round(s[6] * 100), round(s[10] or 0), cs or "n/a", round(s[7] * 3.281 / 100), round((s[9] or 0) * 1.944), c))
if len(pts) < 500:
    print("flights: only %d aircraft returned; not saved" % len(pts)); sys.exit(0)
json.dump({"t": now.isoformat(timespec="minutes"), "dens": [[k[0] * 2 + 1, k[1] * 2 + 1, v[0], v[1]] for k, v in dens.items()], "n": n, "pts": ";".join(pts)}, open(out, "w"), separators=(",", ":"))
keep = sorted(f for f in os.listdir(D) if re.match(r"^\d{10}\.json$", f))
cut = (now - timedelta(hours=75)).strftime("%Y%m%d%H") + ".json"
for f in keep:
    if f < cut: os.remove(os.path.join(D, f))
keep = [f[:-5] for f in sorted(os.listdir(D)) if re.match(r"^\d{10}\.json$", f)]
json.dump(keep, open(os.path.join(D, "index.json"), "w"))
print("flights: saved %d aircraft for %s; %d hourly snapshots kept" % (len(pts), key, len(keep)))
