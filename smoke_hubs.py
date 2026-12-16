"""Smoke test for the hub pages and menu. Needs the local server running (python server.py). Standard library only.
Checks: every hub and tab target loads, every menu and redirect target exists, key data files parse."""
import json, re, os, sys, urllib.request
B = "http://127.0.0.1:8765/"; H = os.path.dirname(os.path.abspath(__file__))
bad = []; n = 0
def get(p):
    return urllib.request.urlopen(B + p, timeout=20)
def ok(p, minsize=300, js=False):
    global n; n += 1
    try:
        d = get(p).read()
        if len(d) < minsize: bad.append(f"{p}: only {len(d)} bytes"); return None
        if js: json.loads(d)
        return d
    except Exception as e:
        bad.append(f"{p}: {e}"); return None
hubs = ["system","today","world","cyber","maplayers","research","analysis"]
for h in hubs:
    d = ok(h + ".html")
    if d:
        m = re.search(rb"const VIEWS=(\[.*?\]);", d)
        if not m: bad.append(h + ".html: no VIEWS list"); continue
        for v in json.loads(m.group(1)): ok(v[2])
for p in ["candidates.html","news.html","reports.html","countries.html","datalab.html","dossier.html","globe.html","pulse.html"]: ok(p, 100)
nav = open(os.path.join(H, "argos_nav.js"), encoding="utf-8").read()
for t in sorted(set(re.findall(r'"([a-z0-9_-]+\.html)(?:[#?][^"]*)?"', nav))): ok(t, 100)
for j in ["story_candidates.json","actor_links.json","country_risk.json","search_index.json","stories.json"]: ok(j, 20, js=True)
print(f"{n} checks, {len(bad)} problem(s)")
for b in bad: print("  FAIL", b)
print("PASS" if not bad else "FAIL")
sys.exit(1 if bad else 0)
