#!/usr/bin/env python3
"""Argos Sentinel: news tone per entity and per pair of entities -> tone_edges.json (stdlib only, built to scale to 20M+ articles).

How it scales
  * Streaming: reads each CSV(.gz) row by row and keeps only running totals, never the articles (memory depends on the number of
    distinct entities and pairs, not on the number of articles).
  * Fast matching: names are looked up by word n-grams in a dictionary, gated by a first-word index, not by one huge regex.
  * Sharded and cached: every input file is processed on its own (in parallel) and its totals are cached in ARGOS_BULK/tone_cache,
    keyed by file name, size and modified time. Add new shard files (for example one per month) and only those are processed.
    Totals are kept per month, so the merge only adds numbers and "recent" means the newest month present.
  * Bounded output: pairs seen once are dropped while counting, and the output keeps the top pairs by article count, so the page
    always loads a file of limited size however large the archive gets.
Inputs: ARGOS_BULK/cyber.csv.gz plus any files named in ARGOS_TONE_SRC (path-separated list or glob). Needs columns
title, snippet, published_utc, tone. Tone is the news dataset's own score (about -10 to +10); it describes how coverage reads,
not severity or certainty. Keys match the Data Lab node keys (ac:, mw:, vd:, rg:, cve:).

Fidelity rules (shared with the Data Lab through argos_entities.py):
  * One key per thing: every name goes through the same registry as the page, so "LockBit 2.0" and "LockBit 3.0" are one key and a
    leak-site brand shares a key with its ransomware family. A file built before this change used one key per spelling.
  * A one-word leak-site brand that is also an everyday word (Pear, Aurora, Everest) counts only when the text has ransomware wording.
  * Copies of one article count once: a headline already seen in the same input file is skipped before anything is counted.
ARGOS_TONE_OUT overrides the output file (used by tests/test_build_tone_edges.py)."""
import csv, glob, gzip, hashlib, itertools, json, math, os, re, sys, datetime
from multiprocessing import Pool
import argos_entities as AE
HERE = os.path.dirname(os.path.abspath(__file__))
BULK = os.environ.get("ARGOS_BULK", r"C:\Argos\bulk")
OUT = os.environ.get("ARGOS_TONE_OUT") or os.path.join(HERE, "tone_edges.json")
CACHE = os.path.join(BULK, "tone_cache")
TOK = re.compile(r"[A-Za-z0-9]+")
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
APT = re.compile(r"\b(APT\s?\d{1,2}|UNC\d{3,4}|FIN\d{1,2}|Storm-\d{4}|DEV-\d{4})\b")
STOP = set("software vulnerabilities access remote tools group threat windows linux network system research security average control play safe cloak hunters lynx mind".split())
DENY = {"expand", "progress"}   # ordinary words that are also a tool or vendor name
CW = set("Empire Spark Cannon Mythic Sliver Rover Ghost Carbon Machete Strider Fighter Bumble".split())
MAXPAIRS = 6_000_000       # prune pairs seen once when a shard holds more than this
OUTPAIRS = 40_000          # pairs kept in the published file
OUTENT = 20_000
def jl(n): return json.load(open(os.path.join(HERE, n), encoding="utf-8"))
def vocab():
    AL = jl("actor_links.json"); cs, ci = {}, {}; REG = AE.Registry.load(HERE)
    def add(d, name, key):
        t = TOK.findall(name)
        if t: d[" ".join(t) if d is cs else " ".join(t).lower()] = key
    for g in AL["groups"]:
        for a in [g["n"]] + g["a"]:
            a = str(a).strip()
            if len(a) < 4 or a.lower() in STOP or a in CW: continue
            if not re.search(r"[\d\s-]", a) and len(a) < 6: continue
            add(cs, a, REG.key("ac", g["n"]))
    for s in AL["soft"]:
        for a in [s["n"]] + s["a"]:
            a = str(a).strip()
            if len(a) < 6 or a.lower() in STOP or a.lower() in DENY or a in CW or not re.match(r"[A-Z0-9]", a) or (s["k"] == "tool" and re.match(r"[a-z]", a)): continue
            add(cs, a, REG.key("mw", s["n"]))
    for v in jl("kev.json")["vulnerabilities"]:
        n = str(v.get("vendorProject", ""))
        if len(n) >= 4 and n.lower() not in DENY: add(ci, n, REG.key("vd", n))
    try:
        for i in jl("threat_feeds.json")["feeds"]["ransomware"]["items"]:
            g = str(i.get("g") or "")
            if len(g) >= 3 and g.lower() not in STOP: add(ci, g, REG.key("rg", g))
    except Exception as e: print("ransomware names skipped:", e)
    first = set(); L = 1
    for d in (cs, ci):
        for k in d:
            w = k.split(); first.add(w[0].lower()); L = max(L, len(w))
    return cs, ci, first, L, REG
def ents_of(x, cs, ci, first, L, REG=None):
    toks = TOK.findall(x); es = set()
    low = [t.lower() for t in toks]; n = len(toks)
    for i in range(n):
        if low[i] not in first: continue
        for l in range(1, min(L, n - i) + 1):
            k = cs.get(" ".join(toks[i:i + l]))
            if k: es.add(k)
            k = ci.get(" ".join(low[i:i + l]))
            if k and (l > 1 or toks[i][0].isupper()):             # a one-word vendor or group must be capitalised, so the plain word "progress" is not a vendor
                if l == 1 and k[:3] == "rg:" and not AE.name_ok("rg", toks[i], x, True): continue   # an everyday word needs ransomware wording around it
                es.add(k)
    for m in CVE.finditer(x): es.add("cve:" + m.group(0).upper())
    for m in APT.finditer(x): es.add(REG.key("ac", m.group(1).replace(" ", "")) if REG else "ac:" + m.group(1).replace(" ", "").lower())
    return es
def vkey(): return hashlib.sha1(json.dumps([os.path.getmtime(os.path.join(HERE, n)) for n in ("actor_links.json", "argos_entities.py")] + ["v4"]).encode()).hexdigest()[:8]
def shard(path):
    st = os.stat(path); name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path))
    cp = os.path.join(CACHE, "%s.%d.%d.%s.json" % (name, st.st_size, int(st.st_mtime), vkey()))
    if os.path.exists(cp):
        return path, json.load(open(cp, encoding="utf-8")), True
    cs, ci, first, L, REG = vocab()
    base = {}; ent = {}; pairs = {}; seen = set(); copies = 0
    op = gzip.open if path.endswith(".gz") else open
    csv.field_size_limit(10**7); rows = 0
    with op(path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
        for r in csv.DictReader(fh):
            try: t = float(r["tone"]); mo = r["published_utc"][:7]
            except Exception: continue
            dk = hash(AE.dup_key(r.get("title") or "", r.get("url") or ""))
            if dk in seen: copies += 1; continue                    # a copy of a headline already counted
            seen.add(dk); rows += 1
            b = base.get(mo)
            if b is None: b = base[mo] = [0, 0.0, 0.0]
            b[0] += 1; b[1] += t; b[2] += t * t
            es = ents_of((r.get("title") or "") + " . " + (r.get("snippet") or ""), cs, ci, first, L, REG)
            if not es: continue
            es = sorted(es)[:12]
            de = ent.setdefault(mo, {}); dp = pairs.setdefault(mo, {})
            for k in es:
                v = de.get(k)
                if v is None: de[k] = [1, t]
                else: v[0] += 1; v[1] += t
            for a, c in itertools.combinations(es, 2):
                k = a + "|" + c; v = dp.get(k)
                if v is None: dp[k] = [1, t]
                else: v[0] += 1; v[1] += t
            if rows % 200000 == 0 and sum(len(x) for x in pairs.values()) > MAXPAIRS:
                for mm in pairs: pairs[mm] = {k: v for k, v in pairs[mm].items() if v[0] > 1}
    for mm in pairs: pairs[mm] = {k: v for k, v in pairs[mm].items() if v[0] > 1}
    res = {"rows": rows, "copies": copies, "base": base, "ent": ent, "pairs": pairs}
    os.makedirs(CACHE, exist_ok=True)
    tmp = cp + ".tmp"; json.dump(res, open(tmp, "w", encoding="utf-8"), separators=(",", ":")); os.replace(tmp, cp)
    return path, res, False
def sources():
    s = [os.path.join(BULK, "cyber.csv.gz")]
    for part in re.split(os.pathsep + "|;", os.environ.get("ARGOS_TONE_SRC", "")):
        if part.strip(): s += glob.glob(part.strip())
    return [p for p in dict.fromkeys(s) if os.path.exists(p)]
def main():
    src = sources()
    if not src: print("no input files"); return 1
    jobs = int(os.environ.get("ARGOS_JOBS", "0")) or min(4, os.cpu_count() or 1)
    if len(src) > 1 and jobs > 1:
        with Pool(jobs) as p: res = p.map(shard, src)
    else: res = [shard(s) for s in src]
    base = {}; ent = {}; pairs = {}; rows = 0; copies = 0
    for path, r, cached in res:
        print(("cached " if cached else "built  ") + os.path.basename(path), r["rows"], "rows,", r.get("copies", 0), "copies skipped")
        rows += r["rows"]; copies += r.get("copies", 0)
        for mo, b in r["base"].items():
            x = base.setdefault(mo, [0, 0.0, 0.0])
            for i in range(3): x[i] += b[i]
        for kind, tgt in (("ent", ent), ("pairs", pairs)):
            for mo, d in r[kind].items():
                t = tgt.setdefault(mo, {})
                for k, v in d.items():
                    z = t.get(k)
                    if z is None: t[k] = [v[0], v[1]]
                    else: z[0] += v[0]; z[1] += v[1]
    n = sum(b[0] for b in base.values()); s1 = sum(b[1] for b in base.values()); s2 = sum(b[2] for b in base.values())
    if not n: print("no rows"); return 1
    bm = s1 / n; bs = math.sqrt(max(0, s2 / n - bm * bm)); months = sorted(base); latest = months[-1]
    def fold(t, mn, cap):
        tot = {}
        for mo, d in t.items():
            for k, v in d.items():
                z = tot.get(k)
                if z is None: tot[k] = [v[0], v[1], 0, 0.0, mo]
                else: z[0] += v[0]; z[1] += v[1]; z[4] = max(z[4], mo)
        for k, v in (t.get(latest) or {}).items():
            tot[k][2] = v[0]; tot[k][3] = v[1]
        keep = sorted(((k, v) for k, v in tot.items() if v[0] >= mn), key=lambda kv: -kv[1][0])[:cap]
        return {k: [v[0], round(v[1] / v[0], 2), v[2], round(v[3] / v[2], 2) if v[2] else None, v[4]] for k, v in keep}
    out = {"built": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ"), "articles": n, "copies_skipped": copies, "keys": "canonical-1", "months": [months[0], latest],
           "base": {"mean": round(bm, 2), "sd": round(bs, 2)},
           "note": "Tone is the news dataset's own score per article (about -10 very negative to +10 very positive). Cyber coverage is mostly negative, so Argos compares each entity or pair with the average for all cyber articles. Fields: [articles, mean tone, articles in the newest month, mean tone in the newest month, newest month]. Only pairs named together in at least 3 articles are kept.",
           "ent": fold(ent, 3, OUTENT), "pairs": fold(pairs, 3, OUTPAIRS)}
    tmp = OUT + ".tmp"; json.dump(out, open(tmp, "w", encoding="utf-8"), separators=(",", ":"), ensure_ascii=False); os.replace(tmp, OUT)
    print("wrote tone_edges.json:", len(out["ent"]), "entities,", len(out["pairs"]), "pairs,", os.path.getsize(OUT) // 1024, "KB; articles", n, "baseline", out["base"])
    return 0
if __name__ == "__main__": sys.exit(main())
