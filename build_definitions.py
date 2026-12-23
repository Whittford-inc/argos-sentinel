#!/usr/bin/env python3
"""Builds data/definitions.json: short, sourced definitions the Data Lab and link graph can show on demand.

Sources (keyless, free, Apache-2.0 compatible; nothing is machine-written):
  CVE            CISA KEV shortDescription (kev.json, already downloaded by the pipeline); CVEs seen on the site but not in
                 KEV come from the NVD API at its keyless limit (5 requests per 30 s, we send 1 per 6.5 s), cached in data/nvd_cache.json
  Actor/malware  MITRE ATT&CK Enterprise STIX bundle (intrusion-set, malware, tool); every alias resolves to its entry.
                 Conditional GET (ETag / Last-Modified): if the bundle is unchanged it is not downloaded again.
  Glossary       data/glossary.json, hand-maintained.
Output: {"_meta":{...}, "entries":{id:{id,type,label,definition,source_name,source_url,updated,machine_written}}, "alias":{normalized name:id}}
A failing source is reported and skipped; the previous entries for it are kept. Standard library only.
  python3 build_definitions.py [--no-nvd] [--nvd-max N]"""
import json, os, re, sys, time, glob, datetime, urllib.request, urllib.error
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
OUT = "data/definitions.json"; CACHE = "data/definitions_cache.json"; NVDC = "data/nvd_cache.json"
UA = {"User-Agent": "ArgosSentinel/1.0 (open-source threat intel; definitions builder)"}
TODAY = datetime.date.today().isoformat()
NVD_GAP = 6.5            # seconds between NVD calls: 5 requests per 30 s is the keyless limit
NVD_RETRY_MISS_DAYS = 14
NVD_MAX = 30
if "--nvd-max" in sys.argv:
    try: NVD_MAX = int(sys.argv[sys.argv.index("--nvd-max") + 1])
    except Exception: pass
os.makedirs("data", exist_ok=True)

def jl(f, d=None):
    try: return json.load(open(f, encoding="utf-8"))
    except Exception: return d
def norm(s): return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")
def clean(t, n=2, cap=420):
    t = re.sub(r"\(Citation:[^)]*\)", "", t or "")
    t = re.sub(r"\[([^\]]+)\]\((?:[^)]*)\)", r"\1", t)          # markdown links -> text
    t = re.sub(r"<[^>]+>", "", t); t = re.sub(r"\s+", " ", t).strip()
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", t)
    o = " ".join(parts[:n]).strip()
    if len(o) > cap: o = o[:cap].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    return o
def entry(typ, label, definition, sname, surl, key=None):
    return {"id": key or typ + ":" + norm(label), "type": typ, "label": label, "definition": definition,
            "source_name": sname, "source_url": surl, "updated": TODAY, "machine_written": False}

old = jl(OUT, {}) or {}
E = dict(old.get("entries", {})); AL = dict(old.get("alias", {}))
status = {}

# ---- glossary (hand-maintained) ----
try:
    g = jl("data/glossary.json", {}) or {}
    for k in [k for k, v in E.items() if v.get("type") == "glossary"]: del E[k]
    for t in g.get("terms", []):
        e = entry("glossary", t["label"], t["definition"], t.get("source_name", "Argos Sentinel"), t.get("source_url", "datalab.html"))
        E[e["id"]] = e
        for a in [t["label"]] + t.get("aliases", []): AL.setdefault("g:" + norm(a), e["id"])
    status["glossary"] = "ok (%d)" % len(g.get("terms", []))
except Exception as ex: status["glossary"] = "failed: %s" % ex

# ---- CVEs from KEV ----
kev_ids = set()
try:
    kev = jl("kev.json", {}) or {}
    for v in kev.get("vulnerabilities", []):
        c = v.get("cveID"); d = (v.get("shortDescription") or "").strip()
        if not c or not d: continue
        kev_ids.add(c.upper())
        e = entry("cve", c.upper(), d, "CISA Known Exploited Vulnerabilities catalog", "https://nvd.nist.gov/vuln/detail/" + c.upper())
        e["label"] = c.upper() + (" · " + v["vulnerabilityName"] if v.get("vulnerabilityName") else "")
        E[e["id"]] = e; AL[norm(c)] = e["id"]
    status["kev"] = "ok (%d)" % len(kev_ids)
except Exception as ex: status["kev"] = "failed: %s" % ex

# ---- ATT&CK actors, malware, tools (conditional GET; reuse old entries on 304) ----
cache = jl(CACHE, {}) or {}
U = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
try:
    h = dict(UA)
    if cache.get("etag"): h["If-None-Match"] = cache["etag"]
    elif cache.get("lastmod"): h["If-Modified-Since"] = cache["lastmod"]
    have = any(v.get("type") in ("actor", "malware") for v in E.values())
    if not have: h.pop("If-None-Match", None); h.pop("If-Modified-Since", None)
    try:
        r = urllib.request.urlopen(urllib.request.Request(U, headers=h), timeout=120)
        objs = json.load(r)["objects"]
        cache["etag"] = r.headers.get("ETag"); cache["lastmod"] = r.headers.get("Last-Modified")
        for k in [k for k, v in E.items() if v.get("type") in ("actor", "malware")]: del E[k]
        for k in [k for k in AL if k.startswith("a:")]: del AL[k]
        n = 0
        for o in objs:
            t = o.get("type")
            if t not in ("intrusion-set", "malware", "tool") or o.get("revoked") or o.get("x_mitre_deprecated"): continue
            typ = "actor" if t == "intrusion-set" else "malware"
            d = clean(o.get("description", ""))
            if not d: continue
            ref = next((x for x in o.get("external_references", []) if x.get("source_name") == "mitre-attack" and x.get("url")), {})
            e = entry(typ, o["name"], d, "MITRE ATT&CK", ref.get("url", "https://attack.mitre.org/"))
            if e["id"] in E: e["id"] += "-" + norm(ref.get("external_id", "x"))
            E[e["id"]] = e; n += 1
            names = [o["name"]] + o.get("aliases", []) + o.get("x_mitre_aliases", [])
            for a in names:
                k = "a:" + norm(a)
                if k not in AL or typ == "actor": AL[k] = e["id"]
        status["attack"] = "ok (%d entries)" % n
    except urllib.error.HTTPError as ex:
        if ex.code == 304: status["attack"] = "unchanged (not downloaded)"
        else: raise
except Exception as ex: status["attack"] = "failed, kept previous: %s" % ex

# ---- CVEs seen on the site but not in KEV: NVD, at its keyless rate limit, cached ----
nvd = jl(NVDC, {}) or {}
if "--no-nvd" not in sys.argv:
    seen = set()
    for f in ("stories.json", "search_index.json", "story_candidates.json"):
        try: seen |= set(m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", open(f, encoding="utf-8", errors="ignore").read(), re.I))
        except Exception: pass
    cutoff = (datetime.date.today() - datetime.timedelta(days=NVD_RETRY_MISS_DAYS)).isoformat()
    todo = [c for c in sorted(seen - kev_ids) if not (nvd.get(c) and (nvd[c].get("def") or nvd[c].get("t", "") >= cutoff))]
    done = fail = 0
    for c in todo[:NVD_MAX]:
        try:
            r = urllib.request.urlopen(urllib.request.Request("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + c, headers=UA), timeout=30)
            vs = json.load(r).get("vulnerabilities", [])
            ds = [d["value"] for v in vs for d in v.get("cve", {}).get("descriptions", []) if d.get("lang") == "en"]
            nvd[c] = {"t": TODAY, "def": clean(ds[0], 2, 500) if ds else None}; done += 1
        except urllib.error.HTTPError as ex:
            if ex.code in (403, 429): print("NVD asked us to slow down (HTTP %d); stopping for this run" % ex.code); break
            nvd[c] = {"t": TODAY, "def": None}; fail += 1
        except Exception as ex:
            print("NVD unreachable (%s); stopping for this run" % ex); break
        time.sleep(NVD_GAP)
    status["nvd"] = "looked up %d, not found/errors %d, still waiting %d" % (done, fail, max(0, len(todo) - NVD_MAX))
for c, v in nvd.items():
    if v.get("def") and c not in kev_ids:
        e = entry("cve", c, v["def"], "NVD (NIST National Vulnerability Database)", "https://nvd.nist.gov/vuln/detail/" + c)
        e["updated"] = v.get("t", TODAY); E[e["id"]] = e; AL[norm(c)] = e["id"]

out = {"_meta": {"built": datetime.datetime.now().isoformat(timespec="seconds"), "counts": {t: sum(1 for v in E.values() if v["type"] == t) for t in ("cve", "actor", "malware", "glossary")},
       "status": status, "note": "alias keys: bare normalized id for CVEs, 'a:' prefix for actor and malware names, 'g:' for glossary terms. Nothing here is machine-written."},
       "entries": E, "alias": AL}
json.dump(out, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
json.dump(cache, open(CACHE, "w", encoding="utf-8")); json.dump(nvd, open(NVDC, "w", encoding="utf-8"), separators=(",", ":"))
print(json.dumps(out["_meta"], indent=1)); print("wrote", OUT, "%.0f KB" % (os.path.getsize(OUT) / 1024))
