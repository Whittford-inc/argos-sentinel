#!/usr/bin/env python3
"""Keeps analyze_rules.json tidy and checks it. The JSON file is the single source of truth: edit it directly.

    python tools/format_rules.py            rewrite the file in the canonical layout (keys in a fixed order, one blank-free style)
    python tools/format_rules.py --check    only check; exit 1 if the file would change or has a problem

Checks: every rule has the required fields, ids are unique and use only a-z, 0-9 and _, severity and ATT&CK ids are valid,
the example is short (so a test cannot run away), and there are no stray keys. Standard library only."""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "..", "analyze_rules.json")
ORDER = ["id", "title", "cat", "sev", "attack", "lang", "re", "flags", "not", "reject", "why", "ex", "near"]
SEV = {"info", "low", "medium", "high", "critical"}
REQUIRED = {"id", "title", "cat", "sev", "attack", "re", "why", "ex"}


def tidy(rule):
    out = {k: rule[k] for k in ORDER if k in rule}
    for k in rule:
        if k not in out:
            out[k] = rule[k]
    return out


def problems(cfg):
    bad, seen = [], set()
    for r in cfg.get("rules", []):
        rid = r.get("id", "?")
        missing = REQUIRED - set(r)
        if missing:
            bad.append("%s: missing %s" % (rid, ", ".join(sorted(missing))))
            continue
        if rid in seen:
            bad.append("%s: duplicate id" % rid)
        seen.add(rid)
        if not re.fullmatch(r"[a-z0-9_]+", rid):
            bad.append("%s: id must use a-z, 0-9 and _ only" % rid)
        if r["sev"] not in SEV:
            bad.append("%s: bad severity %r" % (rid, r["sev"]))
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", r["attack"]):
            bad.append("%s: bad ATT&CK id %r" % (rid, r["attack"]))
        if len(r["ex"]) >= 400:
            bad.append("%s: example is 400 characters or longer" % rid)
        if "lang" in r and not isinstance(r["lang"], list):
            bad.append("%s: lang must be a list" % rid)
        extra = set(r) - set(ORDER)
        if extra:
            bad.append("%s: unknown keys %s" % (rid, ", ".join(sorted(extra))))
    return bad


def main():
    check = "--check" in sys.argv
    with open(PATH, encoding="utf-8", newline="") as f:
        raw = f.read()
    cfg = json.loads(raw)
    cfg["rules"] = [tidy(r) for r in cfg.get("rules", [])]
    text = json.dumps(cfg, ensure_ascii=False, indent=1)
    bad = problems(cfg)
    for b in bad:
        print("PROBLEM", b)
    if check:
        if text != raw.rstrip("\n"):
            print("analyze_rules.json is not in the canonical layout (run tools/format_rules.py)")
            bad.append("layout")
        print("%d rules, %d problem(s)" % (len(cfg["rules"]), len(bad)))
        sys.exit(1 if bad else 0)
    with open(PATH, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    print("%d rules written, %d problem(s)" % (len(cfg["rules"]), len(bad)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
