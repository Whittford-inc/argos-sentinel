#!/usr/bin/env python3
"""Hourly story detector (standard library only). Scans data Argos already holds and writes story_candidates.json:
things that look like a story, whether a written story already covers them, and when each was first seen.
It never writes prose conclusions: each candidate is facts plus a link to the data. A person or assistant writes the sourced story."""
import json, os, re, datetime as dt, collections
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
NOW = dt.datetime.now(dt.timezone.utc); TODAY = NOW.date(); STAMP = NOW.strftime("%Y-%m-%dT%H:%MZ")
def load(f, d=None):
    try: return json.load(open(P(f), encoding="utf-8"))
    except Exception: return d
stories = (load("stories.json", {}) or {}).get("stories", [])
COVERS = {c for s in stories for c in s.get("covers", [])}
corpus = " ".join((s.get("title", "") + " " + " ".join(s.get("takeaways", [])) + " " + json.dumps(s.get("sections", ""))) for s in stories).lower()
def covered(*terms):
    return any(t and len(t) > 3 and t.lower() in corpus for t in terms)
C = []
def add(i, kind, sev, title, summary, facts, link, terms=()):
    C.append({"id": i, "kind": kind, "severity": sev, "title": title, "summary": summary, "facts": facts[:5], "link": link, "covered": (i in COVERS) or covered(*terms)})
# 1) KEV clusters: vendor with 2+ additions in 3 days, or any addition with known ransomware use
kev = (load("kev.json", {}) or {}).get("vulnerabilities", [])
cut = (TODAY - dt.timedelta(days=3)).isoformat(); rec = [x for x in kev if x.get("dateAdded", "") >= cut]
by = collections.defaultdict(list)
for x in rec: by[x.get("vendorProject", "?")].append(x)
for v, xs in by.items():
    rw = [x for x in xs if x.get("knownRansomwareCampaignUse") == "Known"]
    if len(xs) >= 2 or rw:
        prods = sorted({x.get("product", "") for x in xs})
        add("kev:%s:%s" % (v, max(x["dateAdded"] for x in xs)), "kev", "High" if rw or len(xs) >= 4 else "Medium", "%s: %d exploited flaw%s added to CISA KEV in 3 days" % (v, len(xs), "" if len(xs) == 1 else "s"),
            "%s. %s" % ("At least one is tied to ransomware use" if rw else "Several flaws from one vendor added together", "Products: " + ", ".join(prods[:4])),
            ["%s (due %s)" % (x["cveID"], x.get("dueDate", "?")) for x in xs], "vulns.html", [v] + prods)
# 2) Data Lab adverse findings
dl = load("datalab.json", {}) or {}
for f in (dl.get("findings") or []):
    if f.get("adverse") and f.get("score", 0) >= 2.5:
        add("dl:" + f["id"], "trend", "High" if f["score"] >= 4 else "Medium", f["label"], f["text"], ([f["pred"]] if f.get("pred") else []), "datalab.html", [f["label"].split(",")[-1].strip()])
# 3) Large earthquakes
for q in (load("hazards.json", {}) or {}).get("quakes", []):
    try: mag, place, tm = float(q[2]), q[3], q[4]
    except Exception: continue
    if mag >= 6.0 and tm[:10] >= (TODAY - dt.timedelta(days=2)).isoformat():
        add("quake:%s:%s" % (place, tm[:10]), "hazard", "High" if mag >= 7 else "Medium", "M%.1f earthquake: %s" % (mag, place), "USGS-reported event at %s UTC." % tm, [q[5]] if len(q) > 5 and q[5] else [], "globe.html", [place.split(",")[-1].strip()])
# 4) High-level alerts, one candidate per country group
al = (load("alerts.json", {}) or {}).get("alerts", [])
hi = [a for a in al if a.get("level") == "high"]
for a in hi[:6]:
    add("alert:" + a["id"], "alert", "Medium", a["title"], a.get("detail", "")[:240], [], "alerts.html", [c for c in (a.get("countries") or [])][:0] + [a["title"].split(" ")[0]])
# state: first_seen, keep three days after last seen
old = {c["id"]: c for c in (load("story_candidates.json", {}) or {}).get("candidates", [])}
seen = set(); out = []
for c in C:
    seen.add(c["id"]); o = old.get(c["id"], {}); c["first_seen"] = o.get("first_seen", STAMP); c["last_seen"] = STAMP; c["new"] = c["id"] not in old; out.append(c)
for i, o in old.items():
    if i not in seen and o.get("last_seen", "") >= (NOW - dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%MZ"): out.append(o)
RK = {"High": 0, "Medium": 1, "Low": 2}
out.sort(key=lambda c: (c["covered"], RK.get(c["severity"], 9), c["first_seen"]), reverse=False)
need = [c for c in out if not c["covered"] and c.get("last_seen") == STAMP]
res = {"updated": STAMP, "candidates": out[:40], "uncovered": len(need), "new_this_run": sum(1 for c in out if c.get("new"))}
tmp = P("story_candidates.json.tmp"); json.dump(res, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, P("story_candidates.json"))
print("stories: %d candidates, %d without a written story, %d new this run" % (len(out), len(need), res["new_this_run"]))
for c in need[:8]: print("  -", c["severity"], c["title"][:100])
