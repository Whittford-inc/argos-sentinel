#!/usr/bin/env python3
"""Adds extra names (synonyms) from the MISP galaxy project to the ATT&CK actor and software records in actor_links.json,
so one actor reported under many names becomes one node in the Data Lab.
Source: github.com/MISP/misp-galaxy (CC0 1.0 and 2-clause BSD). Stdlib only. Network: raw.githubusercontent.com, cached 7 days.
Safety rules: a MISP cluster is used only if it matches exactly ONE ATT&CK record by name; a synonym is added only if no other ATT&CK
record already uses it and no other MISP cluster maps it to a different record. Added names are listed separately (field 'am') so the
page can show where a name came from. Original ATT&CK names and aliases are never removed or changed."""
import json, os, re, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "actor_links.json")
CACHE = os.path.join(HERE, "misp_cache")
BASE = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/"
FILES = {"threat-actor.json": "groups", "tool.json": "soft"}
CAP = 12            # most MISP names added to one record
MAXBYTES = 25_000_000
STOP = {"apt", "group", "team", "unknown", "actor", "threat", "malware", "tool", "rat", "loader", "backdoor", "bot", "botnet", "trojan", "stealer", "ransomware"}

def norm(s): return re.sub(r"[^a-z0-9]+", " ", str(s).lower()).strip()

def get(fn):
    os.makedirs(CACHE, exist_ok=True)
    p = os.path.join(CACHE, fn)
    if os.path.exists(p) and time.time() - os.path.getmtime(p) < 7 * 86400:
        return json.load(open(p, encoding="utf-8"))
    req = urllib.request.Request(BASE + fn, headers={"User-Agent": "argos-sentinel-aliases/1.0 (open-source personal project)"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read(MAXBYTES + 1)
    if len(raw) > MAXBYTES: raise RuntimeError("file too large: " + fn)
    d = json.loads(raw.decode("utf-8"))
    tmp = p + ".tmp"
    open(tmp, "wb").write(raw); os.replace(tmp, p)
    return d

def names_of(cl):
    m = cl.get("meta") or {}
    out = [cl.get("value", "")]
    for k in ("synonyms", "aliases"):
        v = m.get(k)
        if isinstance(v, list): out += [x for x in v if isinstance(x, str)]
    seen, res = set(), []
    for x in out:
        x = x.strip()
        if x and norm(x) not in seen: seen.add(norm(x)); res.append(x)
    return res

def usable(a):
    n = norm(a)
    if len(n.replace(" ", "")) < 4 or n in STOP or n.replace(" ", "").isdigit(): return False
    return len(a) <= 60

def augment(path=OUT, verbose=True):
    AL = json.load(open(path, encoding="utf-8"))
    stats = {}
    for fn, key in FILES.items():
        try: gal = get(fn)
        except Exception as e:
            print("MISP", fn, "unavailable:", type(e).__name__, e); continue
        recs = AL[key]
        owner = {}                      # normalized name -> set of record indexes (ATT&CK side)
        for i, r in enumerate(recs):
            for nm in [r["n"]] + list(r.get("a") or []):
                owner.setdefault(norm(nm), set()).add(i)
        want = {}                       # record index -> {norm: original}
        claim = {}                      # normalized MISP name -> set of record indexes it would go to
        used = amb = nomatch = 0
        for cl in gal.get("values", []):
            names = names_of(cl)
            hits = set()
            for nm in names: hits |= owner.get(norm(nm), set())
            if not hits: nomatch += 1; continue
            if len(hits) > 1: amb += 1; continue
            used += 1
            i = next(iter(hits))
            for nm in names:
                k = norm(nm)
                if k in owner or not usable(nm): continue     # already known (to this or another record), or unsafe
                claim.setdefault(k, set()).add(i)
                want.setdefault(i, {})[k] = nm
        added = 0
        for i, kv in want.items():
            keep = [nm for k, nm in kv.items() if len(claim[k]) == 1][:CAP]
            if not keep: continue
            r = recs[i]
            r["a"] = list(r.get("a") or []) + [x for x in keep if x not in (r.get("a") or [])]
            r["am"] = keep
            added += len(keep)
        stats[key] = {"clusters": len(gal.get("values", [])), "matched_one": used, "ambiguous_skipped": amb, "no_match": nomatch, "names_added": added, "records_extended": sum(1 for r in recs if r.get("am"))}
    AL["misp"] = {"asof": time.strftime("%Y-%m-%d"), "src": "MISP galaxy (github.com/MISP/misp-galaxy), CC0 1.0 and BSD-2-Clause", "stats": stats}
    if "MISP galaxy" not in AL.get("src", ""): AL["src"] = AL.get("src", "") + "; extra alias names from the MISP galaxy project (CC0)"
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: f.write(json.dumps(AL, separators=(",", ":"), ensure_ascii=False))
    os.replace(tmp, path)
    if verbose: print(json.dumps(stats, indent=1))
    return stats

if __name__ == "__main__":
    augment(); sys.exit(0)
