#!/usr/bin/env python3
"""Build the Argos analyzer's known-good hash shards (data/known_good/XX.json).

A match on the analyzer page only adds a green "known-good" banner. It never hides findings.
Standard library only. Nothing is uploaded; files are read and hashed locally.

Examples
  python3 tools/make_known_good.py --dir "/path/to/software" --source "my workstation baseline"
  python3 tools/make_known_good.py --list hashes.csv --source "vendor hash list"
  python3 tools/make_known_good.py --dir apps --ext exe,dll,msi --dry-run
  python3 tools/make_known_good.py --stats

Input forms
  --dir PATH     hash every file under PATH (MD5, SHA-1 and SHA-256 are all stored, so any of them matches)
  --list FILE    text or CSV with one hash per line, an optional name after it (any of MD5, SHA-1, SHA-256)
Shards use the same rule as the indicator tags: FNV-1a 32-bit of the lower-case hash, low byte, two hex digits.
Existing shards are merged unless --replace is given. A size guard (default 8 MB in total) keeps git small.
"""
import argparse, hashlib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.dirname(HERE)
OUT = os.path.join(SITE, "data", "known_good")
HEX = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")


def fnv(s):
    h = 0x811C9DC5
    for b in s.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def shard_of(v):
    return "%02x" % (fnv(v) & 0xFF)


def hash_file(path, limit):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            n += len(b)
            if n > limit:
                return None
            md5.update(b); sha1.update(b); sha256.update(b)
    return [md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()]


def from_dir(root, exts, limit_mb, name_prefix):
    out, skipped = {}, 0
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if exts and os.path.splitext(f)[1].lower().lstrip(".") not in exts:
                continue
            if os.path.islink(p):
                continue
            try:
                hs = hash_file(p, limit_mb * 1024 * 1024)
            except OSError:
                skipped += 1
                continue
            if hs is None:
                skipped += 1
                continue
            name = name_prefix + os.path.relpath(p, root).replace(os.sep, "/")
            for h in hs:
                out[h] = name
    return out, skipped


def from_list(path, name_prefix):
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.lstrip().startswith("#"):
                continue
            hs = [m.group(1).lower() for m in HEX.finditer(line)]
            if not hs:
                continue
            rest = HEX.sub("", line)
            rest = re.sub(r"[\",;\t]+", " ", rest).strip()
            name = name_prefix + (rest[:120] if rest else "listed as known-good")
            for h in hs:
                out[h] = name
    return out


def load_shards():
    d = {}
    if os.path.isdir(OUT):
        for f in os.listdir(OUT):
            if re.fullmatch(r"[0-9a-f]{2}\.json", f):
                try:
                    d[f[:2]] = json.load(open(os.path.join(OUT, f), encoding="utf-8"))
                except (OSError, ValueError):
                    pass
    return d


def total_bytes(shards):
    return sum(len(json.dumps(v, separators=(",", ":"))) for v in shards.values())


def main(argv=None):
    global OUT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", action="append", default=[], help="folder of files you trust (repeatable)")
    ap.add_argument("--list", action="append", default=[], help="text/CSV file of trusted hashes (repeatable)")
    ap.add_argument("--source", default="my own list", help="label shown in the banner")
    ap.add_argument("--ext", default="", help="only hash these extensions, comma separated (for --dir)")
    ap.add_argument("--max-file-mb", type=int, default=200, help="skip files larger than this (default 200)")
    ap.add_argument("--max-total-mb", type=float, default=8.0, help="refuse to write more than this in total (default 8)")
    ap.add_argument("--replace", action="store_true", help="start from empty instead of merging with existing shards")
    ap.add_argument("--dry-run", action="store_true", help="show what would be written and write nothing")
    ap.add_argument("--stats", action="store_true", help="show what is stored now and exit")
    ap.add_argument("--out", default=OUT, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    OUT = a.out
    cur = load_shards()
    if a.stats or not (a.dir or a.list):
        n = sum(len(v) for v in cur.values())
        print("%d hashes in %d shards, %.2f MB" % (n, len(cur), total_bytes(cur) / 1048576.0))
        return 0
    exts = set(x.strip().lower().lstrip(".") for x in a.ext.split(",") if x.strip())
    found, skipped = {}, 0
    for d in a.dir:
        if not os.path.isdir(d):
            print("not a folder: " + d, file=sys.stderr); return 2
        o, s = from_dir(d, exts, a.max_file_mb, "")
        found.update(o); skipped += s
    for l in a.list:
        if not os.path.isfile(l):
            print("not a file: " + l, file=sys.stderr); return 2
        found.update(from_list(l, ""))
    shards = {} if a.replace else cur
    added = 0
    for h, name in found.items():
        sh = shards.setdefault(shard_of(h), {})
        if h not in sh:
            added += 1
        sh[h] = {"n": name, "s": a.source}
    size = total_bytes(shards)
    print("%d hashes read (%d files skipped), %d new, %d total in %d shards, %.2f MB" % (
        len(found), skipped, added, sum(len(v) for v in shards.values()), len(shards), size / 1048576.0))
    if size > a.max_total_mb * 1048576:
        print("refusing to write: over the %.1f MB guard. Raise --max-total-mb only if you mean to commit that much." % a.max_total_mb, file=sys.stderr)
        return 3
    if a.dry_run:
        print("dry run: nothing written"); return 0
    os.makedirs(OUT, exist_ok=True)
    for sh, d in shards.items():
        with open(os.path.join(OUT, sh + ".json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f, sort_keys=True, separators=(",", ":"))
    print("wrote " + OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
