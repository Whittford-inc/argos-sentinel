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
def feeds_items(fn):
    out = []
    for fk, f in (J(fn, {}) or {}).get("feeds", {}).items():
        if isinstance(f, dict):
            for i in f.get("items", []) or []:
                out.append(dict(i, feed=fk) if isinstance(i, dict) else {"v": i, "feed": fk})
    return out
def hist_rows():
    return [{"id": k, "v": v} for k, v in ((J("history.json", {}) or {}).get("rows", {}) or {}).items()]
def conflict_rows():
    return [{"v": r} for r in ((J("conflicts_history.json", {}) or {}).get("r", []) or [])]
def country_news():
    out = []
    for f in sorted(glob.glob(os.path.join(H, "country_news", "*.json"))):
        try: d = json.load(open(f, encoding="utf-8"))
        except Exception: continue
        if not isinstance(d, dict): continue
        for i in d.get("items", []) or []:
            if isinstance(i, list) and len(i) >= 3: out.append({"cc": d.get("iso"), "d": i[0], "t": i[1], "u": i[2]})
    return out
def dossiers():
    out = []
    for f in sorted(glob.glob(os.path.join(H, "dossier_cache", "*.json"))):
        try: d = json.load(open(f, encoding="utf-8"))
        except Exception: continue
        if not d.get("summary_error"): out.append({"id": d.get("query", "") + "|" + d.get("built", ""), "dossier": d})
    return out
def llm_tags():
    out = []; td = os.path.join(os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk", "tags")
    if os.path.isdir(td):
        for f in sorted(os.listdir(td)):
            if f.endswith(".jsonl"):
                for line in open(os.path.join(td, f), encoding="utf-8"):
                    try: r = json.loads(line); r["cat"] = f[:-6]; out.append(r)
                    except Exception: pass
    return out
def flights():
    out = []
    for f in sorted(glob.glob(os.path.join(H, "flights_hist", "*.json"))):
        out.append({"id": os.path.basename(f), "v": os.path.getsize(f)})  # index only; bulky raw files stay local
    return out
def safe(fn):
    try: return fn() or []
    except Exception as e:
        print("  skipped (%s): %s" % (getattr(fn, "__name__", "src"), str(e)[:80])); return []
FUNCS = [("threat_feeds", lambda: feeds_items("threat_feeds.json"), ["u", "value", "id"]),
         ("intel_feeds", lambda: feeds_items("intel_feeds.json"), ["value", "u", "id"]),
         ("history_rows", hist_rows, ["id"]), ("conflicts_history", conflict_rows, []),
         ("country_news", country_news, ["u"]), ("dossiers", dossiers, ["id"]), ("llm_news_tags", llm_tags, ["h"])]
# whole-file daily snapshots (first run of each UTC day only): small tables whose past values are otherwise lost on overwrite
SNAPS = ["kev.json", "epss.json", "markets.json", "country_risk.json", "hotsheets.json", "spaceweather.json", "predictions.json", "precursors.json", "coverage.json", "conflicts.json", "relations_matrix.json"]
def snapshots(day):
    d = os.path.join(D, "data", day); n = 0
    for f in SNAPS:
        src = os.path.join(H, f); dst = os.path.join(d, "snap_" + f + ".gz")
        if not os.path.exists(src) or os.path.exists(dst): continue
        os.makedirs(d, exist_ok=True)
        with open(src, "rb") as a, gzip.open(dst, "wb", compresslevel=9) as g: g.write(a.read())
        n += 1
    return n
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
    if "--verify" in sys.argv: return sys.exit(1 if verify() else 0)
    db = sqlite3.connect(os.path.join(D, "seen.db"))
    db.execute("create table if not exists s(src text, k text, primary key(src,k)) without rowid")
    now = dt.datetime.now(dt.timezone.utc); day = now.strftime("%Y/%m/%d"); stamp = now.strftime("%Y-%m-%dT%H:%MZ")
    work = [(n, dig(J(f, {}), p), fl) for n, f, p, fl in SOURCES] + [("regional_news", regional(), ["u"])] + [(n, safe(fn), fl) for n, fn, fl in FUNCS]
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
    ns = snapshots(day); db.commit(); db.close()
    if ns: print("  snapshots      +%d" % ns)
    manifest()
    print("archive: %d new records -> %s" % (total, D))
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()
def manifest():
    old = {}
    try: old = {x["path"]: x for x in json.load(open(os.path.join(D, "manifest.json"), encoding="utf-8")).get("shards", [])}
    except Exception: pass
    today = time.strftime("%Y-%m-%d", time.gmtime()); files = []; size = 0
    for p in sorted(glob.glob(os.path.join(D, "data", "*", "*", "*", "*.gz"))):
        rel = os.path.relpath(p, D).replace(os.sep, "/"); parts = rel.split("/"); b = os.path.getsize(p); date = "-".join(parts[1:4])
        o = old.get(rel); h = o.get("sha256") if o and o.get("bytes") == b and date != today else None
        if date != today and not h: h = sha(p)
        files.append({"path": rel, "source": parts[4].replace(".jsonl.gz", "").replace(".gz", ""), "date": date, "bytes": b, **({"sha256": h} if h else {})}); size += b
    m = {"updated": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "format": "jsonl.gz (one JSON record per line, _a = archived time UTC) and snap_*.json.gz (whole-file daily snapshots)",
         "files": len(files), "bytes": size, "note": "Past days are immutable (sha256 recorded). Records come from their public sources; verify before relying on them.", "shards": files}
    tmp = os.path.join(D, "manifest.json.tmp")
    json.dump(m, open(tmp, "w", encoding="utf-8"), separators=(",", ":")); os.replace(tmp, os.path.join(D, "manifest.json"))
    if size > REPO_WARN: print("WARN data repo over 800 MB: start a new data repo (argos-data-YYYY) and point ARGOS_DATA_REPO at it")
def verify():
    bad = 0; m = json.load(open(os.path.join(D, "manifest.json"), encoding="utf-8"))
    for x in m["shards"]:
        p = os.path.join(D, x["path"])
        if not os.path.exists(p): print("MISSING", x["path"]); bad += 1
        elif x.get("sha256") and sha(p) != x["sha256"]: print("CHANGED", x["path"]); bad += 1
    print("verify: %d shards, %d problems" % (len(m["shards"]), bad)); return bad
def rebuild():
    db = sqlite3.connect(os.path.join(D, "seen.db")); db.execute("create table if not exists s(src text, k text, primary key(src,k)) without rowid")
    fl = {n: f for n, _, _, f in SOURCES}; fl["regional_news"] = ["u"]; fl.update({n: f for n, _, f in FUNCS})
    for p in [x for x in glob.glob(os.path.join(D, "data", "*", "*", "*", "*.jsonl.gz"))]:
        n = os.path.basename(p)[:-9]
        with gzip.open(p, "rt", encoding="utf-8") as g:
            for line in g:
                r = json.loads(line); r.pop("_a", None); db.execute("insert or ignore into s values(?,?)", (n, key(r, fl.get(n, []))))
    db.commit(); db.close(); manifest(); print("rebuilt")
if __name__ == "__main__": main()
