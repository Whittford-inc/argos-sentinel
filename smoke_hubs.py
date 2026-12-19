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
hubs = ["system","today","world","cyber","research"]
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
for j in ["data/tags.json","data/definitions.json","data/glossary.json"]: ok(j, 20, js=True)
for j in ["argos_tags.js","datalab_link.js","datalab_search.js","datalab_3d.js","datalab_suggest.js","datalab_ux.js"]: ok(j, 500)
cy = ok("cyber.html")
if cy and b"honeypot" not in cy: bad.append("cyber.html: no honeypot tab")
if cy and b"lookup" not in cy: bad.append("cyber.html: no lookup tab")
# analyzer: page, engine, rules file (parses, 100+ rules), fixtures, tab in the cyber hub
ok("analyze.html", 2000); ok("analyze_engine.js", 5000)
for f_ in ["analyze_fuzzy.js","analyze_yara.js","analyze_formats.js","analyze_docs.js","analyze_packs.js","analyze_dlctx.js","datalab_query.js","analyze_extra.js","analyze_worker.js","analyze_packs/argos_sample.yar"]: ok(f_, 200)
ar = ok("analyze_rules.json", 1000, js=True)
if ar and len(json.loads(ar).get("rules", [])) < 100: bad.append("analyze_rules.json: fewer than 100 rules")
ok("analyze_fixtures/expected.json", 50, js=True)
if cy and b"analyze.html" not in cy: bad.append("cyber.html: no malware analyzer tab")
if b"analyze.html" not in nav.encode() and "v=analyze" not in nav: bad.append("argos_nav.js: no analyzer link")
import shutil
if shutil.which("node"):
    import subprocess
    for tf in ["tests/analyze.test.js", "tests/analyze_extra.test.js", "tests/analyze_ctx.test.js", "tests/clean_corpus.test.js", "tests/analyze_docs.test.js", "tests/analyze_packs.test.js", "tests/make_known_good.test.js", "tools/rule_quality.js"]:
        if os.path.exists(os.path.join(H, tf)):
            n += 1
            x = subprocess.run(["node", tf], capture_output=True, text=True, cwd=H)
            if x.returncode: bad.append(tf + ": " + (x.stdout.strip().splitlines() or ["failed"])[-1][:200])
# Data Lab: ARGOS-Data tags, block list, STIX export, CVE enrichment (needs jsdom; skipped when it is not installed)
ds = open(os.path.join(H, "datalab_search.js"), encoding="utf-8").read()
for needle in ["function iocLinks", "function stixBundle", "function cveInfo", "function pruneBlocked", "sx-dstix"]:
    n += 1
    if needle not in ds: bad.append("datalab_search.js: missing " + needle)
n += 1
if "BLOCK" not in open(os.path.join(H, "datalab_fidelity.js"), encoding="utf-8").read(): bad.append("datalab_fidelity.js: no block list")
if shutil.which("node") and os.path.exists(os.path.join(H, "tests", "datalab_ioc.test.js")):
    import subprocess
    env = dict(os.environ)
    jd = env.get("JSDOM_DIR") or os.path.join(os.path.expanduser("~"), "t")
    has = subprocess.run(["node", "-e", "require('jsdom')"], capture_output=True, cwd=H).returncode == 0 or os.path.isdir(os.path.join(jd, "node_modules", "jsdom"))
    if has:
        n += 1
        env["JSDOM_DIR"] = jd
        x = subprocess.run(["node", "tests/datalab_ioc.test.js"], capture_output=True, text=True, cwd=H, env=env)
        if x.returncode: bad.append("tests/datalab_ioc.test.js: " + (x.stdout.strip().splitlines() or ["failed"])[-1][:200])
    else:
        print("note: jsdom not installed, Data Lab jsdom test skipped")
r = os.path.join(H, "test_tags.py")
if os.path.exists(r):
    import subprocess
    n += 1
    x = subprocess.run([sys.executable, r], capture_output=True, text=True, cwd=H)
    if x.returncode: bad.append("test_tags.py: " + (x.stdout.strip().splitlines() or ["failed"])[-1][:200])
print(f"{n} checks, {len(bad)} problem(s)")
for b in bad: print("  FAIL", b)
print("PASS" if not bad else "FAIL")
sys.exit(1 if bad else 0)
