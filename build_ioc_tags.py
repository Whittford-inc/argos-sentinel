#!/usr/bin/env python3
"""Tagged indicators from ARGOS-Data/iocs for the Argos indicator lookup (standard library only).

Reads the IOC cache published in the ARGOS-Data repository (the CSV files with actor, malware family, ATT&CK,
CVE, source and confidence columns) and keeps only the rows that carry at least one tag. Writes:

  data/ioc_tags/XX.json      the tagged rows, split into 256 shards by a hash of the value (the lookup page
                             fetches one shard, never the whole set)
  data/ioc_tag_index.json    one entry per actor and malware family (counts, types, sample indicators)
  data/ioc_tags_meta.json    when it was built, from which pull, row counts, source names and licences

Where the files come from: a local clone of ARGOS-Data (../../../bulk/ARGOS-Data/iocs, or --src DIR, or
$ARGOS_IOC_DIR) when it is as new as the published copy; otherwise they are downloaded from GitHub into
_ioc_cache/ (about 70 MB, only when the published pull changed). No keys or accounts are used.

  python build_ioc_tags.py            build when the published pull is newer than the last build
  python build_ioc_tags.py --force    build again anyway
"""
import csv, glob, gzip, hashlib, json, os, re, shutil, sys, time, urllib.request

H = os.path.dirname(os.path.abspath(__file__))
RAW = "https://raw.githubusercontent.com/Whittford-inc/ARGOS-Data/main/iocs/"
API = "https://api.github.com/repos/Whittford-inc/ARGOS-Data/contents/iocs"
OUT = os.path.join(H, "data", "ioc_tags")
CACHE = os.path.join(H, "_ioc_cache")
csv.field_size_limit(10 ** 7)


def get(url, binary=False, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "argos-sentinel/ioc-tags"})
    tok = os.environ.get("GITHUB_TOKEN")
    if tok and "api.github.com" in url:
        req.add_header("Authorization", "Bearer " + tok)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = r.read()
    return d if binary else d.decode("utf-8", "replace")


def fnv(s):
    h = 0x811C9DC5
    for b in s.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def shard_of(v):
    return "%02x" % (fnv(v) & 0xFF)


def local_dir(argv):
    for i, a in enumerate(argv):
        if a == "--src" and i + 1 < len(argv):
            return argv[i + 1]
    for c in (os.environ.get("ARGOS_IOC_DIR"), os.path.join(H, "..", "..", "..", "bulk", "ARGOS-Data", "iocs"),
              os.path.join(H, "..", "ARGOS-Data", "iocs")):
        if c and os.path.isdir(c) and glob.glob(os.path.join(c, "ioc_*_part*.csv.gz")):
            return os.path.abspath(c)
    return None


def built_of(stats_text):
    try:
        return json.loads(stats_text).get("built_utc", "")
    except Exception:
        return ""


def pick_source(argv):
    """Returns (directory, built_utc). Local clone if it is current, else a download into _ioc_cache."""
    loc = local_dir(argv)
    loc_built = ""
    if loc and os.path.exists(os.path.join(loc, "stats.json")):
        loc_built = built_of(open(os.path.join(loc, "stats.json"), encoding="utf-8").read())
    remote_built = ""
    try:
        remote_built = built_of(get(RAW + "stats.json"))
    except Exception as e:
        print("   could not reach GitHub (%s); using the local copy if there is one" % str(e)[:80])
    if loc and (not remote_built or loc_built >= remote_built):
        return loc, loc_built
    if not remote_built:
        return None, ""
    os.makedirs(CACHE, exist_ok=True)
    cached = os.path.join(CACHE, "stats.json")
    if os.path.exists(cached) and built_of(open(cached, encoding="utf-8").read()) == remote_built and glob.glob(os.path.join(CACHE, "ioc_*_part*.csv.gz")):
        return CACHE, remote_built
    names = [x["name"] for x in json.loads(get(API)) if re.match(r"ioc_.+_part\d+\.csv\.gz$", x["name"])]
    for n in names + ["README.md", "stats.json"]:
        print("   downloading", n, flush=True)
        d = get(RAW + n, binary=True, timeout=300)
        tmp = os.path.join(CACHE, n + ".tmp")
        open(tmp, "wb").write(d)
        os.replace(tmp, os.path.join(CACHE, n))
    return CACHE, remote_built


def source_table(d):
    """Source id -> name, licence, url, read from the README table."""
    out = {}
    try:
        for line in open(os.path.join(d, "README.md"), encoding="utf-8"):
            m = re.match(r"\|\s*([a-z0-9_]+)\s*\|\s*\[([^\]]+)\]\(([^)]+)\)\s*\|\s*([^|]+?)\s*\|", line)
            if m:
                out[m.group(1)] = {"n": m.group(2), "u": m.group(3), "l": m.group(4)}
    except Exception:
        pass
    return out


def parts(s):
    return [x.strip() for x in str(s or "").split(";") if x.strip() and x.strip().lower() != "unknown"]


def main(argv):
    force = "--force" in argv
    meta_path = os.path.join(H, "data", "ioc_tags_meta.json")
    src, built = pick_source(argv)
    if not src:
        print("   no IOC source found (no local clone, GitHub not reachable); nothing built")
        return 1
    try:
        old = json.load(open(meta_path, encoding="utf-8"))
    except Exception:
        old = {}
    if not force and old.get("source_built") == built and os.path.isdir(OUT) and os.listdir(OUT):
        print("   ARGOS-Data IOC pull %s is already built; nothing to do" % built)
        return 0
    t0 = time.time()
    shards = {}
    idx_a, idx_f, gid = {}, {}, {}
    counts, total, kept = {}, 0, 0
    srcs = source_table(src)

    def bump(idx, name, ty, val, conf, row):
        e = idx.setdefault(name.lower(), {"name": name, "n": 0, "t": {}, "top": [], "g": {}, "src": {}, "x": {}, "first": "", "last": ""})
        e["n"] += 1
        e["t"][ty] = e["t"].get(ty, 0) + 1
        for g in parts(row.get("attack_group_id")) + parts(row.get("attack_software_id")):
            e["g"][g] = e["g"].get(g, 0) + 1
        for s in parts(row.get("sources")):
            e["src"][s] = e["src"].get(s, 0) + 1
        other = parts(row.get("malware_family")) if idx is idx_a else parts(row.get("threat_actor"))
        for o in other:
            e["x"][o] = e["x"].get(o, 0) + 1
        for k, f in (("first", "first_seen"), ("last", "last_seen")):
            v = (row.get(f) or "").strip()
            if re.match(r"\d{4}-\d{2}-\d{2}", v):
                v = v[:10]
                if not e[k] or (k == "first" and v < e[k]) or (k == "last" and v > e[k]):
                    e[k] = v
        t = e["top"]
        t.append((conf, ty, val))
        if len(t) > 40:
            t.sort(key=lambda x: -x[0])
            del t[12:]

    for f in sorted(glob.glob(os.path.join(src, "ioc_*_part*.csv.gz"))):
        for row in csv.DictReader(gzip.open(f, "rt", encoding="utf-8", errors="replace")):
            ty = row.get("ioc_type") or ""
            total += 1
            counts[ty] = counts.get(ty, 0) + 1
            acts, fams = parts(row.get("threat_actor")), parts(row.get("malware_family"))
            gids, sids = parts(row.get("attack_group_id")), parts(row.get("attack_software_id"))
            tq, cv = parts(row.get("attack_techniques")), parts(row.get("cves"))
            if not (acts or fams or gids or sids or tq or cv):
                continue
            val = (row.get("value") or "").strip().lower()
            if not val:
                continue
            kept += 1
            fp = (row.get("fp_flag") or "").strip()
            r = {"t": ty, "c": row.get("category") or ""}
            for k, v in (("f", ";".join(fams)), ("a", ";".join(acts)), ("g", ";".join(gids)), ("s", ";".join(sids)), ("q", ";".join(tq)),
                         ("v", ";".join(cv)), ("k", row.get("cve_kev") or ""), ("st", row.get("status") or ""), ("fs", (row.get("first_seen") or "")[:10]),
                         ("ls", (row.get("last_seen") or "")[:10]), ("so", row.get("sources") or ""), ("cc", row.get("country") or ""),
                         ("as", row.get("asn") or ""), ("an", (row.get("as_name") or "")[:60]), ("rf", row.get("reference_url") or ""),
                         ("rt", (row.get("related_to") or "")[:160]), ("nt", (row.get("notes") or "")[:120])):
                if v:
                    r[k] = v
            try:
                r["cf"] = int(row.get("confidence") or 0)
            except ValueError:
                r["cf"] = 0
            try:
                r["n"] = int(row.get("n_sources") or 1)
            except ValueError:
                r["n"] = 1
            if fp and fp.lower() != "none":
                r["fp"] = fp
            shards.setdefault(shard_of(val), {})[val] = r
            for a in acts:
                bump(idx_a, a, ty, val, r["cf"], row)
            for fm in fams:
                bump(idx_f, fm, ty, val, r["cf"], row)
            if gids and acts:
                for g in gids:
                    gid[g.lower()] = acts[0].lower()

    def final(idx):
        out = {}
        for k, e in idx.items():
            e["top"].sort(key=lambda x: -x[0])
            e["top"] = [[x[1], x[2]] for x in e["top"][:10]]
            e["g"] = [g for g, _ in sorted(e["g"].items(), key=lambda x: -x[1])[:8]]
            e["src"] = [s for s, _ in sorted(e["src"].items(), key=lambda x: -x[1])[:5]]
            e["x"] = [s for s, _ in sorted(e["x"].items(), key=lambda x: -x[1])[:6]]
            out[k] = e
        return out

    os.makedirs(OUT, exist_ok=True)
    for old_f in glob.glob(os.path.join(OUT, "*.json")):
        if os.path.basename(old_f)[:-5] not in shards:
            os.remove(old_f)
    for k, rows in shards.items():
        p = os.path.join(OUT, k + ".json")
        s = json.dumps(rows, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
        if not os.path.exists(p) or open(p, encoding="utf-8").read() != s:
            open(p, "w", encoding="utf-8").write(s)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump({"built": now, "source_built": built, "actors": final(idx_a), "families": final(idx_f), "gid": gid},
              open(os.path.join(H, "data", "ioc_tag_index.json"), "w", encoding="utf-8"), separators=(",", ":"), ensure_ascii=False)
    json.dump({"built": now, "source_built": built, "source": "https://github.com/Whittford-inc/ARGOS-Data/tree/main/iocs",
               "rows_total": total, "rows_tagged": kept, "by_type": counts, "shards": len(shards), "sources": srcs,
               "note": "Only indicators that carry a tag (actor, malware family, ATT&CK id, technique or CVE) are included here. Each row keeps its sources and licences."},
              open(meta_path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print("   %d of %d indicators carry a tag; %d actors, %d families, %d shards, %.0f s" % (kept, total, len(idx_a), len(idx_f), len(shards), time.time() - t0))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
