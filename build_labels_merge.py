#!/usr/bin/env python3
"""Folds the machine labels from the ARGOS-Data repo (labels/progress/*.csv.gz) into one small site file, labels_merge.json.
Label id = first 16 hex characters of the MD5 of the article URL (checked against the repo's sample CSVs), so labels join to any article list that has the URL.
Output: counts by topic/relation/tone, country-to-country relation counts (actor -> target), top entities, and for the
rows we can match locally (the repo's sample CSVs and the local cyber tags) a few example headlines with links.
Standard library only. Machine labels, not verified facts."""
import os, gzip, csv, json, glob, hashlib, time, collections as C
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(B, "ARGOS-Data")
parts = sorted(glob.glob(os.path.join(D, "labels", "progress", "labels_progress_*_part*.csv.gz")))
if not parts: raise SystemExit("labels: no label files found under " + D)
sha = lambda u: hashlib.md5(u.encode("utf-8")).hexdigest()[:16]
lab = {}                      # id -> row; later parts override earlier ones
for p in parts:
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f): lab[r["id"]] = r
top = C.Counter(); sub = C.Counter(); rel = C.Counter(); tone = C.Counter(); conf = C.Counter(); pair = C.defaultdict(C.Counter); ent = C.Counter()
byc = C.defaultdict(C.Counter)
for r in lab.values():
    top[r["topic"]] += 1; conf[r["conf"]] += 1
    if r["subtype"]: sub[r["subtype"]] += 1
    try: tone[int(r["tone"])] += 1
    except Exception: pass
    a, t, rl = r["actor_country"], r["target_country"], r["relation"]
    if rl:
        rel[rl] += 1
        if a and t and a != "XX" and t != "XX": pair[(a, t)][rl] += 1
        for c in (a, t):
            if c and c != "XX": byc[c][rl] += 1
    for e in (r["entities"] or "").split(";"):
        e = e.strip()
        if e: ent[e] += 1
# examples: match ids against local article lists
ex = {}
def add(i, t, u, d):
    if i in lab and i not in ex: ex[i] = {"t": t, "u": u, "d": d}
for fp in glob.glob(os.path.join(D, "claude_pack", "sample_*.csv")):
    try:
        with open(fp, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f): add(sha(r["url"]), r.get("title", ""), r["url"], (r.get("published_utc") or "")[:10])
    except Exception: pass
tf = os.path.join(B, "tags", "cyber.jsonl")
cyber_match = 0
if os.path.exists(tf):
    for line in open(tf, encoding="utf-8"):
        try: r = json.loads(line)
        except Exception: continue
        k = sha(r["u"])
        if k in lab: cyber_match += 1
        add(k, r["t"], r["u"], r["p"][:10])
pairs = sorted(({"a": a, "b": b, "n": sum(v.values()), "rel": dict(v.most_common(3))} for (a, b), v in pair.items() if sum(v.values()) >= 5), key=lambda x: -x["n"])[:400]
exs = [dict(id=i, topic=lab[i]["topic"], relation=lab[i]["relation"], a=lab[i]["actor_country"], b=lab[i]["target_country"], **v) for i, v in ex.items() if lab[i]["relation"]][:300]
out = {"built": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "files": [os.path.basename(p) for p in parts], "labelled": len(lab),
       "note": "Machine labels from article headlines and metadata (topic, subtype, relation, tone -5..+5). Expect mistakes. Counts only; most rows have no local headline.",
       "topics": dict(top.most_common()), "subtypes": dict(sub), "relations": dict(rel.most_common()), "tone": {str(k): v for k, v in sorted(tone.items())},
       "confidence": dict(conf), "country_pairs": pairs, "country_relations": {c: dict(v.most_common(4)) for c, v in byc.items() if sum(v.values()) >= 20},
       "entities": ent.most_common(100), "examples": exs, "matched_cyber_tags": cyber_match}
tmp = os.path.join(H, "labels_merge.json.tmp"); json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, os.path.join(H, "labels_merge.json"))
print("labels: %d rows from %d file(s); %d country pairs; %d examples; %d match local cyber tags" % (len(lab), len(parts), len(pairs), len(exs), cyber_match))
