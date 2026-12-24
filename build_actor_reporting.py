#!/usr/bin/env python3
"""actor_reporting.json: for each actor, the items already in this repo that name it (whole-word, with the same guards as
build_convergence.py), newest first. Each row has title, date, URL, publisher and, for news items, the repo's own 1-3 sentence summary.
Co-mention is not attribution: every row is a lead ("reported, not proof"). Nothing is fetched, nothing is invented.
Indicators are not touched here. Stdlib only. Usage: python3 build_actor_reporting.py [--dry-run] [--asof YYYY-MM-DD]"""
import json, os, re, sys, datetime
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
import build_convergence as bc

def load_research(path, acts, today):
    """Validated hand-researched rows (actor_research.json). An entry is kept only if: actor resolves to exactly one known actor id/name,
    https URL, ISO date not in the future, title present, own-words summary 30-400 chars, and "opened" is true (the page was read).
    Returns (rows_by_actor_id, rejected list of (index, reason)). Never raises on bad input."""
    try:
        with open(path, encoding="utf-8") as f: doc = json.load(f)
    except (OSError, ValueError): return {}, []
    return validate_research(doc, acts, today)

def validate_research(doc, acts, today):
    """Optional per entry: "cves" (only those the page itself says this actor used), "techniques" (ATT&CK IDs printed on the page as this
    actor's), "cve_note" (the publisher's own caveat, short). A malformed ID rejects the entry."""
    byname = {}
    for a in acts:
        for nm in [a["id"], a["n"]] + [n for n in a["names"]]: byname.setdefault(nm.lower(), set()).add(a["id"])
    known = {a["id"] for a in acts}
    out, bad = {}, []
    for i, e in enumerate(doc.get("entries", []) if isinstance(doc, dict) else []):
        def no(r): bad.append((i, r))
        if not isinstance(e, dict): no("not an object"); continue
        key = str(e.get("actor", "")).strip()
        ids = {key} if key in known else byname.get(key.lower(), set())  # an exact actor id always wins over an alias
        if len(ids) != 1: no("actor unknown or ambiguous"); continue
        u = str(e.get("url", ""))
        if not u.startswith("https://") or " " in u: no("url must be https"); continue
        try: d = datetime.date.fromisoformat(str(e.get("date", "")))
        except ValueError: no("bad date"); continue
        if d > today: no("date in future"); continue
        t, sm = str(e.get("title", "")).strip(), str(e.get("summary", "")).strip()
        if not t: no("no title"); continue
        if not 30 <= len(sm) <= 400: no("summary must be 30-400 chars"); continue
        if e.get("opened") is not True: no("page not marked opened"); continue
        cv, tt = e.get("cves") or [], e.get("techniques") or []
        if not all(isinstance(c, str) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", c) for c in cv): no("bad CVE id"); continue
        if not all(isinstance(c, str) and re.fullmatch(r"T\d{4}(\.\d{3})?", c) for c in tt): no("bad technique id"); continue
        row = {"t": t[:200], "d": d.isoformat(), "u": u, "p": str(e.get("publisher") or bc.pub(u)), "k": "research", "s": sm}
        if cv: row["cv"] = sorted(set(cv))
        if tt: row["tt"] = sorted(set(tt))
        if e.get("cve_note"): row["cn"] = str(e["cve_note"])[:160]
        out.setdefault(next(iter(ids)), []).append(row)
    return out, bad

def build(inp, today, research=None):
    acts = bc.actor_table(inp)
    items = bc.items_from(inp)
    summ = {x.get("u"): x.get("s", "") for x in inp.get("wn") or [] if x.get("u")}
    by_a, _ = bc.mentions(items, acts)
    out = {}
    for a in acts:
        idx = sorted(by_a.get(a["id"], []), key=lambda i: items[i]["d"], reverse=True)
        seen, rows = set(), []
        for i in idx:
            it = items[i]
            if it["u"] in seen or not it["u"].startswith("http"): continue
            seen.add(it["u"])
            r = {"t": it["h"][:200], "d": it["d"], "u": it["u"], "p": bc.pub(it["u"]), "k": it["kind"]}
            s = summ.get(it["u"])
            if s: r["s"] = s
            rows.append(r)
        have = {r["u"] for r in rows}
        for r in (research or {}).get(a["id"], []):
            if r["u"] not in have: rows.append(r); have.add(r["u"])
        rows.sort(key=lambda r: r["d"], reverse=True)
        out[a["id"]] = {"n": a["n"], "att": a["att"], "articles": rows, "techniques": sorted(a["t"]) if a["att"] else [],
                        "reported_origin": sorted(a["cc"]), "reported_sponsor": sorted(a["sp"]), "attack_url": a["u"],
                        "none_found": not rows}
    return out

def main():
    today = datetime.date.today()
    if "--asof" in sys.argv: today = datetime.date.fromisoformat(sys.argv[sys.argv.index("--asof") + 1])
    inp = bc.load_inputs()
    if not inp["links"] or not inp["wn"]: print("inputs missing; nothing built"); return 0
    research, bad = load_research(os.path.join(H, "actor_research.json"), bc.actor_table(inp), today)
    for i, r in bad: print("actor_research.json entry %d rejected: %s" % (i, r))
    res = build(inp, today, research)
    n = sum(1 for v in res.values() if v["articles"])
    print("actors:", len(res), "with reporting:", n, "articles:", sum(len(v["articles"]) for v in res.values()))
    if "--dry-run" in sys.argv: return 0
    doc = {"built": today.isoformat(), "note": "Items already in this repo that name the actor. Reported, not proof. Empty list = none found in the held data.",
           "actors": {k: v for k, v in res.items() if v["articles"] or v["att"]}}
    tmp = os.path.join(H, "actor_reporting.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f: json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, os.path.join(H, "actor_reporting.json")); print("wrote actor_reporting.json")
    return 0
if __name__ == "__main__": sys.exit(main())
