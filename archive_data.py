#!/usr/bin/env python3
"""Argos archiver: appends NEW records from the live feeds into a separate data repo (../argos-sentinel-data),
one compressed file per source per day:  data/YYYY/MM/DD/<source>.jsonl.gz
Past days are never rewritten (git history stays small). Standard library only.
Dedupe uses data/../seen.db (local, rebuilt from shards if missing). A manifest.json lists every shard.
Run:  python archive_data.py            (hourly via hourly.bat)
      python archive_data.py --rebuild  (rebuild seen.db + manifest from shards)"""
import os, sys, json, gzip, hashlib, sqlite3, time, datetime as dt, glob
H = os.path.dirname(os.path.abspath(__file__))
D = os.environ.get("ARGOS_DATA_REPO") or os.path.join(os.path.dirname(H), "argos-sentinel-data")
SHARD_WARN = 50 * 1024 * 1024      # GitHub warns above 50 MB per file
REPO_WARN = 800 * 1024 * 1024      # time to start a new data repo (argos-data-YYYY)
# name, file, path to the record list, fields that identify a record (first present wins)
SOURCES = [
 ("cyber_rss", "cyber_rss.json", ["items"], ["u"]),
 ("science_news", "science_news.json", ["items"], ["u", "url", "link"]),
 ("astro_news", "astro_news.json", ["items"], ["u", "url", "link"]),
 ("wire_log", "wire_log.json", ["items"], ["u", "url", "id"]),
 ("alerts", "alerts.json", ["alerts"], ["id", "u", "url", "t"]),
 ("stories", "stories.json", ["stories"], ["id", "u", "url", "title", "t"]),
 ("kev", "kev.json", ["vulnerabilities"], ["cveID"]),
 ("arxiv_cs_cr", "arxiv_cs_cr.json", ["papers"], ["id", "u", "url", "link"]),
 ("news_data", "news_data.json", ["rows"], []),
]
def J(p, dflt=None):
    try:
        with open(os.path.join(H, p), encoding="utf-8") as f: return json.load(f)
    except Exception: return dflt
def dig(d, path):
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
        if d is None: return []
    return d if isinstance(d, list) else []
def key(rec, fields):
    if isinstance(rec, dict):
        for f in fields:
            if rec.get(f): return str(rec[f]).split("#")[0].rstrip("/")
    return hashlib.sha1(json.dumps(rec, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
def regional():
    out = []
    for f in sorted(glob.glob(os.path.join(H, "regional_news", "*.json"))):
        try: pl = (json.load(open(f, encoding="utf-8")) or {}).get("places", {})
        except Exception: continue
        for pid, p in pl.items():
            for i in p.get("items", []):
                if i.get("u"): out.append(dict(i, place=p.get("name", pid), file=os.path.basename(f)))
    return out
def main():
    if not os.path.isdir(os.path.join(D, ".git")) and not os.path.isdir(D):
        os.makedirs(D, exist_ok=True)
    os.makedirs(os.path.join(D, "data"), exist_ok=True)
    if "--rebuild" in sys.argv: return rebuild()
    db = sqlite3.connect(os.path.join(D, "seen.db"))
    db.execute("create table if not exists s(src text, k text, primary key(src,k)) without rowid")
    now = dt.datetime.now(dt.timezone.utc); day = now.strftime("%Y/%m/%d"); stamp = now.strftime("%Y-%m-%dT%H:%MZ")
    work = [(n, dig(J(f, {}), p), fl) for n, f, p, fl in SOURCES] + [("regional_news", regional(), ["u"])]
    total = 0
    for name, recs, fl in work:
        new = []
        for r in recs:
            k = key(r, fl)
            if db.execute("select 1 from s where src=? and k=?", (name, k)).fetchone(): continue
            db.execute("insert or ignore into s values(?,?)", (name, k)); new.append(r)
        if not new: continue
        d = os.path.join(D, "data", day); os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name + ".jsonl.gz")
        with gzip.open(p, "ab", compresslevel=9) as g:
            for r in new:
                g.write((json.dumps(dict(r, _a=stamp) if isinstance(r, dict) else {"v": r, "_a": stamp}, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        total += len(new)
        if os.path.getsize(p) > SHARD_WARN: print("WARN shard over 50 MB:", p)
        print("  %-14s +%d" % (name, len(new)))
    db.commit(); db.close()
    manifest()
    print("archive: %d new records -> %s" % (total, D))
def manifest():
    files = []; size = 0
    for p in sorted(glob.glob(os.path.join(D, "data", "*", "*", "*", "*.jsonl.gz"))):
        rel = os.path.relpath(p, D).replace(os.sep, "/"); parts = rel.split("/")
        files.append({"path": rel, "source": parts[4][:-9], "date": "-".join(parts[1:4]), "bytes": os.path.getsize(p)}); size += os.path.getsize(p)
    m = {"updated": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "format": "jsonl.gz, one JSON record per line, _a = archived time (UTC)",
         "files": len(files), "bytes": size, "note": "Past days are immutable. Records are published by their sources; verify before relying on them.", "shards": files}
    tmp = os.path.join(D, "manifest.json.tmp")
    json.dump(m, open(tmp, "w", encoding="utf-8"), separators=(",", ":")); os.replace(tmp, os.path.join(D, "manifest.json"))
    if size > REPO_WARN: print("WARN data repo over 800 MB: start a new data repo (argos-data-YYYY) and point ARGOS_DATA_REPO at it")
def rebuild():
    db = sqlite3.connect(os.path.join(D, "seen.db")); db.execute("create table if not exists s(src text, k text, primary key(src,k)) without rowid")
    fl = {n: f for n, _, _, f in SOURCES}; fl["regional_news"] = ["u"]
    for p in glob.glob(os.path.join(D, "data", "*", "*", "*", "*.jsonl.gz")):
        n = os.path.basename(p)[:-9]
        with gzip.open(p, "rt", encoding="utf-8") as g:
            for line in g:
                r = json.loads(line); r.pop("_a", None); db.execute("insert or ignore into s values(?,?)", (n, key(r, fl.get(n, []))))
    db.commit(); db.close(); manifest(); print("rebuilt")
if __name__ == "__main__": main()
