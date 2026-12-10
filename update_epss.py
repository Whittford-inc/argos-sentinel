#!/usr/bin/env python3
"""EPSS (FIRST.org, free, keyless) -> epss.json: exploit-probability scores for every CVE in kev.json plus the 100 highest overall. Standard library only. Once a day."""
import json, os, re, gzip, io, time, urllib.request, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("epss.json")
try:
    if time.time() - os.path.getmtime(OUT) < 20 * 3600: print("epss: fresh, skipped"); raise SystemExit(0)
except OSError: pass
U = "https://epss.cyentia.com/epss_scores-current.csv.gz"
req = urllib.request.Request(U, headers={"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"})
try:
    raw = gzip.decompress(urllib.request.urlopen(req, timeout=60).read()).decode("utf-8", "replace")
except Exception as e:
    print("epss: fetch failed:", e); raise SystemExit(0)
try: kev = set(re.findall(r"CVE-\d{4}-\d{4,}", open(P("kev.json"), encoding="utf-8").read()))
except Exception: kev = set()
rows, asof = {}, ""
for ln in raw.splitlines():
    if ln.startswith("#"):
        m = re.search(r"score_date:([0-9T:\-\.Z]+)", ln); asof = m.group(1) if m else asof; continue
    a = ln.split(",")
    if len(a) < 3 or not a[0].startswith("CVE-"): continue
    try: rows[a[0]] = (float(a[1]), float(a[2]))
    except ValueError: pass
top = sorted(rows, key=lambda c: -rows[c][0])[:100]
keep = {c: {"epss": rows[c][0], "pct": rows[c][1]} for c in set(top) | (kev & set(rows))}
json.dump({"asof": asof, "fetched": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "source": "FIRST EPSS (https://www.first.org/epss/)", "n": len(keep), "scores": keep}, open(OUT, "w"), separators=(",", ":"))
print("epss:", len(keep), "scores, as of", asof)
