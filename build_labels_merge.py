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
# matched headlines: any row in the repo's sample CSVs (and local cyber tags) whose MD5 id has a label
ex = {}
def add(i, t, u, d, cc, dom, pl="", lg=""):
    if i in lab and i not in ex: ex[i] = (t, u, d, cc, dom, pl, lg)
for fp in glob.glob(os.path.join(D, "claude_pack", "sample_*.csv")):
    try:
        with open(fp, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f): add(sha(r["url"]), r.get("title", ""), r["url"], (r.get("published_utc") or "")[:10], r.get("country_code") or "", r.get("source_domain") or "", r.get("primary_place") or "", r.get("language") or "")
    except Exception: pass
csv.field_size_limit(10**8)
for fp in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(fp, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f): add(sha(r["url"]), r.get("title", ""), r["url"], (r.get("published_utc") or "")[:10], r.get("country_code") or "", r.get("source_domain") or "", r.get("primary_place") or "", r.get("language") or "")
cz = os.path.join(B, "cyber.csv.gz")
if os.path.exists(cz):
    csv.field_size_limit(10**8)
    with gzip.open(cz, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f): add(sha(r["url"]), r.get("title", ""), r["url"], (r.get("published_utc") or "")[:10], r.get("country_code") or "", r.get("source_domain") or "", r.get("primary_place") or "", r.get("language") or "")
tf = os.path.join(B, "tags", "cyber.jsonl")
cyber_match = 0
if os.path.exists(tf):
    for line in open(tf, encoding="utf-8"):
        try: r = json.loads(line)
        except Exception: continue
        k = sha(r["u"])
        if k in lab: cyber_match += 1
        add(k, r["t"], r["u"], r["p"][:10], r.get("c") or "", r.get("d") or "")
status = {}
for sp in sorted(glob.glob(os.path.join(D, "labels", "progress", "STATUS_*.md"))):
    for line in open(sp, encoding="utf-8"):
        line = line.strip()
        if line.startswith("- ") and ":" in line:
            k, v = line[2:].split(":", 1); status[k.strip().lower().replace(" ", "_")] = v.strip()
sd = os.path.join(H, "labels_data"); os.makedirs(sd, exist_ok=True)
byc_rows = C.defaultdict(list)
for i, (t, u, d, cc, dom, pl, lg) in ex.items():
    r = lab[i]
    try: tn = int(r["tone"])
    except Exception: tn = 0
    byc_rows[cc or "XX"].append({"t": t[:220], "u": u, "d": d, "s": dom, "tp": r["topic"], "st": r["subtype"], "rl": r["relation"], "tn": tn, "cf": r["conf"], "p": r["topic_prob"][:5], "pl": pl[:60], "lg": lg})
shards = {}; totals = {}
CAP = int(os.environ.get("LABELS_CAP", "150"))
for cc, rows in byc_rows.items():
    rows.sort(key=lambda x: x["d"], reverse=True)
    totals[cc] = len(rows); rows = rows[:CAP]
    json.dump(rows, open(os.path.join(sd, "c_%s.json" % cc), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    shards[cc] = len(rows)
out = {"built": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "files": [os.path.basename(p) for p in parts], "labelled": len(lab), "status": status,
       "note": "Machine labels from article headlines and metadata (topic, subtype, relation, tone -5..+5). Expect mistakes. Counts cover every labelled row; headlines are shown only for rows that also appear in the repo's public sample files.",
       "topics": dict(top.most_common()), "subtypes": dict(sub), "relations": dict(rel.most_common()), "tone": {str(k): v for k, v in sorted(tone.items())},
       "confidence": dict(conf), "entities": ent.most_common(100), "shown": sum(shards.values()), "matched_total": len(ex), "per_country_cap": CAP, "totals": totals, "shards": dict(sorted(shards.items(), key=lambda x: -x[1])), "matched_cyber_tags": cyber_match}
tmp = os.path.join(H, "labels_merge.json.tmp"); json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, os.path.join(H, "labels_merge.json"))
print("labels: %d rows from %d file(s); %d have a headline; %d shown (newest %d per country) in %d country files" % (len(lab), len(parts), len(ex), sum(shards.values()), CAP, len(shards)))
