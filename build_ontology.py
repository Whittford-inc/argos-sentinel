#!/usr/bin/env python3
"""ontology.json: one typed object graph over data already held in the repo (nothing fetched, nothing invented).
Objects: actor, alias, tool (malware/tool), technique, country, article. Links: uses, aliased-as, originates-from, sponsored-by,
reported-in, shares-with. Every link has a kind (documented | reported | lead | inferred), at least one source URL and a rule.
 documented = a primary source states it (ATT&CK/MISP); reported = a source says so, not proof (country, sponsor);
 lead = whole-word co-mention in a held article; inferred = derived by us (correlations), never promoted to documented.
Build fails (exit 1) if a link has no http source. Stdlib only. Usage: python3 build_ontology.py [--dry-run]"""
import json, os, sys, datetime
H = os.path.dirname(os.path.abspath(__file__))
KINDS = ("documented", "reported", "lead", "inferred")

def build(links, origin, reporting, corr, today):
    objs, idx, out = [], {}, []
    def obj(typ, key, name, **kw):
        k = typ + ":" + key
        if k not in idx:
            idx[k] = len(objs); objs.append(dict({"id": k, "type": typ, "name": name}, **kw))
        return idx[k]
    def link(a, b, typ, kind, srcs, rule, **kw):
        out.append(dict({"a": a, "b": b, "type": typ, "kind": kind, "src": srcs, "rule": rule}, **kw))
    att_src = (links.get("src") or "MITRE ATT&CK")[:80]
    tech_name = links.get("tech") or {}
    tools = {s["n"]: s for s in links.get("soft") or []}
    og = origin.get("groups") or {}
    for g in links.get("groups") or []:
        gu = g.get("u") or ""
        ai = obj("actor", g["id"], g["n"], url=gu, att=True)
        for al in g.get("a") or []:
            link(ai, obj("alias", al.lower(), al), "aliased-as", "documented", [gu], "ATT&CK/MISP alias list")
        for t in g.get("t") or []:
            link(ai, obj("technique", t, tech_name.get(t, t), url="https://attack.mitre.org/techniques/%s/" % t.replace(".", "/")),
                 "uses", "documented", [gu], "ATT&CK group page lists technique")
        for s in g.get("s") or []:
            su = (tools.get(s) or {}).get("u") or ""
            link(ai, obj("tool", s.lower(), s, url=su), "uses", "documented", [x for x in (gu, su) if x], "ATT&CK group page lists software")
        o = og.get(g["id"]) or {}
        for cc in o.get("cc") or []:
            link(ai, obj("country", cc, cc), "originates-from", "reported", [gu], "reported country of origin (MISP/ThreatActor.info); not proof")
        for cc in o.get("sp") or []:
            link(ai, obj("country", cc, cc), "sponsored-by", "reported", [gu], "state said to sponsor (MISP/CFR); not proof")
    for aid, r in (reporting.get("actors") or {}).items():
        ai = idx.get("actor:" + aid)
        if ai is None: continue
        for a in r.get("articles") or []:
            if not str(a.get("u", "")).startswith("http"): continue
            link(ai, obj("article", a["u"], a.get("t", "")[:200], url=a["u"], date=a.get("d")), "reported-in", "lead", [a["u"]],
                 "whole-word co-mention in a held item; not attribution", date=a.get("d"))
    for c in corr.get("links") or []:
        a, b = idx.get("actor:" + c["a"]), idx.get("actor:" + c["b"])
        srcs = sorted({i.get("u") for p in c.get("parts") or [] for i in p.get("items") or [] if str(i.get("u", "")).startswith("http")})
        if a is None or b is None or not srcs: continue
        link(a, b, "shares-with", "inferred", srcs[:6], c.get("rule", "rarity-weighted overlap"), score=c.get("score"))
    for o in objs: o["deg"] = 0
    for l in out: objs[l["a"]]["deg"] += 1; objs[l["b"]]["deg"] += 1
    kc = {k: sum(1 for l in out if l["kind"] == k) for k in KINDS}
    tc = {}
    for o in objs: tc[o["type"]] = tc.get(o["type"], 0) + 1
    n = len(out)
    return {"built": today.isoformat(), "note": "Typed object graph over data held in this repo. Reported and lead links are not proof; inferred links are never documented.",
            "method": "docs/ONTOLOGY.md", "objects": objs, "links": out,
            "stats": {"objects": len(objs), "links": n, "by_type": tc, "by_kind": kc,
                      "documented_share": round(kc["documented"] / n, 3) if n else 0,
                      "isolated_actors": sum(1 for o in objs if o["type"] == "actor" and o["deg"] == 0)}}

def check(r):
    for i, l in enumerate(r["links"]):
        if l["kind"] not in KINDS: raise ValueError("link %d bad kind" % i)
        if not l["src"] or not all(str(s).startswith("http") for s in l["src"]): raise ValueError("link %d has no source URL: %s" % (i, l["type"]))
        if l["kind"] == "documented" and l["type"] in ("originates-from", "sponsored-by", "reported-in", "shares-with"): raise ValueError("lead promoted to documented")
        if not (0 <= l["a"] < len(r["objects"]) and 0 <= l["b"] < len(r["objects"])): raise ValueError("link %d dangling" % i)

def main():
    def jl(n):
        try: return json.load(open(os.path.join(H, n), encoding="utf-8"))
        except Exception: return {}
    links = jl("actor_links.json")
    if not links.get("groups"): print("inputs missing; nothing built"); return 0
    r = build(links, jl("actor_origin.json"), jl("actor_reporting.json"), jl("correlations.json"), datetime.date.today())
    try: check(r)
    except ValueError as e: print("BUILD FAILED:", e); return 1
    print(json.dumps(r["stats"]))
    if "--dry-run" in sys.argv: return 0
    p = os.path.join(H, "ontology.json"); tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(r, f, separators=(",", ":"), ensure_ascii=False)
    os.replace(tmp, p); print("wrote ontology.json", os.path.getsize(p), "bytes"); return 0

if __name__ == "__main__": sys.exit(main())
