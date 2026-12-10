#!/usr/bin/env python3
"""U.S. Naval Observatory: current Moon phase and illuminated fraction -> moon.json.
Free, keyless US government data (https://aa.usno.navy.mil/data/api). Standard library only.
Location-neutral on purpose (Greenwich coordinates): the phase is the same everywhere to within a percent.
One request, and at most once every 6 hours."""
import json, os, time, urllib.request, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("moon.json")
try:
    if time.time() - os.path.getmtime(OUT) < 6 * 3600:
        print("moon: fresh (< 6 h old), skipped"); raise SystemExit(0)
except OSError:
    pass
today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
u = "https://aa.usno.navy.mil/api/rstt/oneday?date=%s&coords=51.48,0.0&tz=0" % today
req = urllib.request.Request(u, headers={"User-Agent": "ArgosSentinel/1.0 (personal, open-source)"})
with urllib.request.urlopen(req, timeout=25) as r:
    d = json.load(r)
p = d.get("properties", {}).get("data", d.get("data", {})) or {}
cur, frac = p.get("curphase"), p.get("fracillum")
if not cur or frac is None:
    raise SystemExit("moon: unexpected response shape")
out = {"asof": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "date": today,
       "phase": cur, "illum": int(str(frac).strip("% ")), "closest": (lambda c: "%s, %s, %s" % (c.get("phase"), c.get("date"), c.get("time")) if isinstance(c, dict) else c)(p.get("closestphase")),
       "src": "https://aa.usno.navy.mil/data/api", "credit": "U.S. Naval Observatory"}
tmp = OUT + ".tmp"; json.dump(out, open(tmp, "w"), separators=(",", ":")); os.replace(tmp, OUT)
print("moon: %s, %s%% lit (USNO)" % (cur, out["illum"]))
