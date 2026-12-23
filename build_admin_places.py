#!/usr/bin/env python3
"""Argos Sentinel: state/province and county/district names for the approved top-35 countries -> admin_places.json.
Source: GeoNames admin1CodesASCII.txt and admin2Codes.txt (https://download.geonames.org/export/dump/), free, CC BY 4.0:
credit "GeoNames" on the About page. Standard library only. Downloads once, then reuses geonames_cache/ (stays out of git).
Run: python build_admin_places.py   (needs network, so run on the PC)."""
import json, os, urllib.request, time
P = lambda n: os.path.join(os.path.dirname(os.path.abspath(__file__)), n)
ISO2 = "CN US IN RU JP DE BR GB ID FR TR IT MX KR ES PK SA CA VN PL IR NG PH BD TH CO UA DZ AU EG NL ZA AR SG IQ".split()
os.makedirs(P("geonames_cache"), exist_ok=True)
def get(name):
    f = P("geonames_cache/" + name)
    if not os.path.exists(f) or time.time() - os.path.getmtime(f) > 90 * 86400:
        req = urllib.request.Request("https://download.geonames.org/export/dump/" + name, headers={"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"})
        open(f, "wb").write(urllib.request.urlopen(req, timeout=120).read())
    return open(f, encoding="utf-8").read().splitlines()
out = {c: {} for c in ISO2}
for ln in get("admin1CodesASCII.txt"):
    a = ln.split("\t")
    if len(a) < 2: continue
    cc, a1 = a[0].split(".", 1)[0], a[0].split(".", 1)[1]
    if cc in out: out[cc][a1] = {"name": a[1], "admin2": []}
n2 = 0
for ln in get("admin2Codes.txt"):
    a = ln.split("\t")
    if len(a) < 2: continue
    p = a[0].split(".")
    if len(p) == 3 and p[0] in out and p[1] in out[p[0]]:
        out[p[0]][p[1]]["admin2"].append(a[1]); n2 += 1
json.dump({"source": "GeoNames (CC BY 4.0)", "built": time.strftime("%Y-%m-%d"), "countries": out}, open(P("admin_places.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("admin places:", sum(len(v) for v in out.values()), "admin1,", n2, "admin2")
