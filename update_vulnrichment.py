#!/usr/bin/env python3
"""CISA Vulnrichment (CC0-1.0, github.com/cisagov/vulnrichment) -> vulnrichment.json.
For each CVE in kev.json plus the top EPSS CVEs: CISA's SSVC decision points (Exploitation, Automatable,
Technical Impact), CWE and CVSS where CISA added them. Cached per CVE, refreshed after 7 days,
at most 120 fetches per run, polite delay. Standard library only. Failures never stop the pipeline."""
import json, os, re, time, urllib.request, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("vulnrichment.json")
UA = "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"
BASE = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/"
MAXF, MAXAGE = 120, 7 * 86400
def load(f, d):
    try: return json.load(open(P(f), encoding="utf-8"))
    except Exception: return d
old = load("vulnrichment.json", {}).get("cves", {})
kev = load("kev.json", {}).get("vulnerabilities", [])
ep = load("epss.json", {}).get("scores", {})
order = [k["cveID"] for k in sorted(kev, key=lambda k: k.get("dateAdded", ""), reverse=True) if re.fullmatch(r"CVE-\d{4}-\d{4,}", k.get("cveID", ""))]
order += [c for c in sorted(ep, key=lambda c: -ep[c].get("epss", 0)) if c not in order]
def url(c):
    y, n = c.split("-")[1], int(c.split("-")[2])
    return f"{BASE}{y}/{n // 1000}xxx/{c}.json"
def parse(d):
    r = {"t": int(time.time())}
    for a in d.get("containers", {}).get("adp", []):
        if "CISA" not in json.dumps(a.get("providerMetadata", {})) and "CISA" not in a.get("title", ""): continue
        for m in a.get("metrics", []):
            o = m.get("other") or {}
            if o.get("type") == "ssvc":
                for opt in o.get("content", {}).get("options", []):
                    for k, v in opt.items(): r[k.lower().replace(" ", "_")] = str(v).lower()
            if "cvssV3_1" in m: r["cvss"] = m["cvssV3_1"].get("baseScore")
        for p in a.get("problemTypes", []):
            for x in p.get("descriptions", []):
                if x.get("cweId"): r["cwe"] = x["cweId"]
    return r
now = time.time(); fetched = 0; out = dict(old)
for c in order:
    if c in out and now - out[c].get("t", 0) < MAXAGE: continue
    if fetched >= MAXF: break
    fetched += 1
    try:
        d = json.loads(urllib.request.urlopen(urllib.request.Request(url(c), headers={"User-Agent": UA}), timeout=20).read())
        out[c] = parse(d)
    except Exception:
        out[c] = {"t": int(now) - MAXAGE + 6 * 3600, "missing": True}
    time.sleep(0.25)
keep = set(order)
live = {c: v for c, v in out.items() if c in keep}
def cnt(k, val): return sum(1 for v in live.values() if v.get(k) == val)
summ = {"exploitation_active": cnt("exploitation", "active"), "exploitation_poc": cnt("exploitation", "poc"),
        "automatable_yes": cnt("automatable", "yes"), "impact_total": cnt("technical_impact", "total"),
        "enriched": sum(1 for v in live.values() if "exploitation" in v), "tracked": len(live)}
json.dump({"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"),
           "source": "CISA Vulnrichment (CC0-1.0) https://github.com/cisagov/vulnrichment",
           "summary": summ, "cves": live}, open(OUT, "w"), separators=(",", ":"))
print("vulnrichment:", fetched, "fetched;", summ)
