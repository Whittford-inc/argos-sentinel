#!/usr/bin/env python3
"""NOAA Space Weather Prediction Center: planetary Kp index and R/S/G storm scales -> spaceweather.json.
Public-domain US government data. Standard library only. One request each, once an hour at most."""
import json, os, urllib.request, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
UA = {"User-Agent": "ArgosSentinel/1.0 (personal, open-source)"}
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=25) as r: return json.load(r)
out = {"asof": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "src": "https://www.swpc.noaa.gov/"}
kp = get("https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json")
rows = [r for r in kp if isinstance(r, dict) and r.get("Kp") is not None][-16:]
out["kp"] = [[r["time_tag"], round(float(r["Kp"]), 2)] for r in rows]
try:
    sc = get("https://services.swpc.noaa.gov/products/noaa-scales.json"); cur = sc.get("0") or {}
    out["scales"] = {k: {"scale": (cur.get(k) or {}).get("Scale"), "text": (cur.get(k) or {}).get("Text")} for k in "RSG"}
except Exception as e: out["scales_error"] = str(e)[:120]
tmp = P("spaceweather.json.tmp"); json.dump(out, open(tmp, "w"), separators=(",", ":")); os.replace(tmp, P("spaceweather.json"))
print("spaceweather: latest Kp %s, scales %s" % (out["kp"][-1][1] if out["kp"] else "?", out.get("scales")))
