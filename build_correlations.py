#!/usr/bin/env python3
"""Derived actor-to-actor correlations. Standard library only. Writes correlations.json.

  python3 build_correlations.py            build from the repo's own data files
  python3 build_correlations.py --dry-run  build and print a summary, write nothing

Every link here is INFERRED, NOT PROOF. Two groups that share techniques or tools are not the same operator and may
not be related at all. Each link carries a score with its full breakdown, the evidence (source URL per shared item)
and the rule that produced it. Method, weights and limits: docs/CORRELATIONS.md.

Score = 100 x overlap coefficient (shared rarity weight / smaller group's weight) times an evidence guard min(1, shared/15), so size alone does not score and a tiny overlap cannot score high + 5 points per shared article (max 3).
Components (all weights are rarity weights, ln(N/df), so a thing every group uses counts for almost nothing):
  technique   ATT&CK technique both groups use. Hub techniques (used by >30% of groups) are excluded and listed.
  tool        ATT&CK software both groups use, weighted 1.5x (tools are more specific than techniques). Hub tools (>=10% of groups) excluded.
  article     the same linked article names both groups (from actor_reporting.json). A lead, weighted lightly.
  origin      same reported country or sponsor. Reported, not proof. Context only: never creates a link on its own.
A pair becomes a link only with >=3 shared non-hub techniques or >=1 shared non-hub tool or a shared article.
Pairs where one group's name is an alias of the other are shown as possible duplicates, never scored as a link.
"""
import json, math, os, sys, datetime, collections, itertools
H = os.path.dirname(os.path.abspath(__file__))

LABEL = "Inferred from shared reporting and ATT&CK usage, not proof of a common operator."
TECH_HUB_SHARE = 0.30
TOOL_HUB_SHARE = 0.10
TOOL_W = 1.5
ART_W = 1.0
MIN_TECH = 3
ART_PTS = 5.0         # points per shared article (max 3)
MIN_SCORE = 35.0
EVID_FULL = 15.0      # shared rarity weight at which the evidence guard reaches 1
PER_ACTOR = 4         # keep the top links per actor, so the file stays small and the graph readable
MAX_EVID = 6


def jl(name, default=None):
    try:
        with open(os.path.join(H, name), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def idf(n, df):
    return math.log(n / df) if df and n and df <= n else 0.0


def tech_url(t):
    return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"


def norm(s):
    return " ".join(str(s).lower().split())


def build(inp, today):
    groups = (inp.get("links") or {}).get("groups", [])
    soft = {s["n"]: s.get("u", "") for s in (inp.get("links") or {}).get("soft", [])}
    org = (inp.get("origin") or {}).get("groups", {})
    rep = (inp.get("reporting") or {}).get("actors", {})
    N = len(groups)
    if not N:
        return {"links": [], "hubs": {"techniques": [], "tools": []}, "duplicates": [], "stats": {"groups": 0}}
    tdf = collections.Counter(t for g in groups for t in set(g.get("t", [])))
    sdf = collections.Counter(s for g in groups for s in set(g.get("s", [])))
    hub_t = {t for t, c in tdf.items() if c / N > TECH_HUB_SHARE}
    hub_s = {s for s, c in sdf.items() if c / N >= TOOL_HUB_SHARE}
    # possible duplicates: one group's name is an alias of another's. Never scored as a link.
    names = {}
    for g in groups:
        for nm in [g["n"]] + list(g.get("a", [])):
            names.setdefault(norm(nm), set()).add(g["id"])
    dups = []
    dup_pairs = set()
    for nm, ids in names.items():
        if len(ids) > 1:
            for a, b in itertools.combinations(sorted(ids), 2):
                if (a, b) not in dup_pairs:
                    dup_pairs.add((a, b))
                    dups.append({"a": a, "b": b, "why": "both groups list the name '%s'" % nm, "action": "possible duplicate: review, not merged"})
    by_id = {g["id"]: g for g in groups}
    arts = {}
    for gid, v in rep.items():
        if isinstance(v, dict):
            arts[gid] = {a["u"]: a for a in v.get("articles", []) if a.get("u")}
    # inverted indexes so we only compare groups that share something
    inv_t = collections.defaultdict(list); inv_s = collections.defaultdict(list); inv_a = collections.defaultdict(list)
    for g in groups:
        for t in set(g.get("t", [])):
            if t not in hub_t: inv_t[t].append(g["id"])
        for s in set(g.get("s", [])):
            if s not in hub_s: inv_s[s].append(g["id"])
    for gid, d in arts.items():
        for u in d: inv_a[u].append(gid)
    cand = set()
    for inv in (inv_t, inv_s, inv_a):
        for ids in inv.values():
            if len(ids) <= 60:
                for a, b in itertools.combinations(sorted(ids), 2): cand.add((a, b))
    links = []
    for a, b in sorted(cand):
        if (a, b) in dup_pairs: continue
        ga, gb = by_id.get(a), by_id.get(b)
        if not ga or not gb: continue
        st = sorted((set(ga.get("t", [])) & set(gb.get("t", []))) - hub_t)
        ss = sorted((set(ga.get("s", [])) & set(gb.get("s", []))) - hub_s)
        sa = sorted(set(arts.get(a, {})) & set(arts.get(b, {})))
        if len(st) < MIN_TECH and not ss and not sa: continue
        comp = []
        if len(st) >= MIN_TECH:
            comp.append({"type": "technique", "n": len(st), "raw": round(sum(idf(N, tdf[t]) for t in st), 2),
                         "items": [{"id": t, "df": tdf[t], "w": round(idf(N, tdf[t]), 2), "u": tech_url(t)} for t in sorted(st, key=lambda t: -idf(N, tdf[t]))[:MAX_EVID]]})
        if ss:
            comp.append({"type": "tool", "n": len(ss), "raw": round(TOOL_W * sum(idf(N, sdf[s]) for s in ss), 2),
                         "items": [{"id": s, "df": sdf[s], "w": round(TOOL_W * idf(N, sdf[s]), 2), "u": soft.get(s, "")} for s in sorted(ss, key=lambda s: -idf(N, sdf[s]))[:MAX_EVID]]})
        if sa:
            comp.append({"type": "article", "n": len(sa), "raw": 0.0,
                         "items": [{"id": arts[a][u].get("t", "")[:120], "d": arts[a][u].get("d", ""), "w": ART_W, "u": u} for u in sa[:MAX_EVID]]})
        # normalise by size: weighted Jaccard on rarity weights, so two big groups do not score high only because they use many things
        def mass(g, kinds):
            m = 0.0
            if kinds in ("t", "ts"): m += sum(idf(N, tdf[t]) for t in set(g.get("t", [])) - hub_t)
            if kinds in ("s", "ts"): m += TOOL_W * sum(idf(N, sdf[x]) for x in set(g.get("s", [])) - hub_s)
            return m
        sh = sum(c["raw"] for c in comp if c["type"] != "article")
        union = min(mass(ga, "ts"), mass(gb, "ts"))  # smaller group's weight: overlap coefficient, so a subset group scores high
        wj = (sh / union if union > 0 else 0.0) * min(1.0, sh / EVID_FULL)  # guard: little shared weight cannot score high
        for c in comp:
            c["pts"] = round(ART_PTS * min(c["n"], 3), 1) if c["type"] == "article" else round(100 * wj * c["raw"] / sh, 1) if sh else 0.0
        cap = 100.0 if len({c["type"] for c in comp}) > 1 else 70.0  # one kind of evidence alone never scores above 70
        score = round(min(cap, sum(c["pts"] for c in comp)), 1)
        raw = round(sum(c["pts"] for c in comp), 1)
        if score < MIN_SCORE: continue
        oa, ob = org.get(a, {}), org.get(b, {})
        ctx = []
        sc = sorted((set(oa.get("cc", [])) | set(oa.get("sp", []))) & (set(ob.get("cc", [])) | set(ob.get("sp", []))))
        if sc: ctx.append({"type": "origin", "note": "both reported as based in or sponsored by " + ", ".join(sc) + " (reported, not proof)"})
        elif (oa.get("cc") or oa.get("sp")) and (ob.get("cc") or ob.get("sp")):
            ctx.append({"type": "origin_conflict", "note": "reported origins differ: %s vs %s" % ("/".join(sorted(set(oa.get("cc", [])) | set(oa.get("sp", [])))), "/".join(sorted(set(ob.get("cc", [])) | set(ob.get("sp", [])))))})
        srcs = [ga.get("u", ""), gb.get("u", "")] + [i["u"] for c in comp for i in c["items"] if i.get("u")]
        srcs = [u for u in dict.fromkeys(srcs) if u.startswith("http")]
        top = max(comp, key=lambda c: c["raw"])
        parts = ", ".join("%d shared %s%s" % (c["n"], c["type"], "" if c["n"] == 1 else "s") for c in comp)
        links.append({"a": a, "b": b, "an": ga["n"], "bn": gb["n"], "type": "shares-with", "kind": "inferred", "label": LABEL,
                      "score": score, "raw": raw, "norm": {"shared_weight": round(sh, 2), "smaller_group_weight": round(union, 2), "overlap_x_evidence": round(wj, 3)}, "rule": "rarity-weighted shared " + "/".join(c["type"] for c in comp),
                      "why": "%s and %s share %s. The strongest signal is the shared %s. Shared usage is not proof of the same operator." % (ga["n"], gb["n"], parts, top["type"]),
                      "parts": comp, "context": ctx, "sources": srcs, "n_sources": len(srcs),
                      "conf": "medium" if score >= 60 and sum(c["n"] for c in comp) >= 8 else "low"})
    # keep the top PER_ACTOR links per actor (a link survives if it is in either side's top list)
    links.sort(key=lambda l: -l["score"])
    keep = set(); cnt = collections.Counter()
    for i, l in enumerate(links):
        if cnt[l["a"]] < PER_ACTOR or cnt[l["b"]] < PER_ACTOR:
            keep.add(i); cnt[l["a"]] += 1; cnt[l["b"]] += 1
    links = [l for i, l in enumerate(links) if i in keep]
    return {"links": links, "duplicates": dups,
            "hubs": {"techniques": sorted(hub_t), "tools": sorted(hub_s), "rule": "technique used by >%d%% of groups, tool by >=%d%%: excluded from scoring" % (TECH_HUB_SHARE * 100, TOOL_HUB_SHARE * 100)},
            "stats": {"groups": N, "links": len(links), "candidate_pairs": len(cand), "hub_techniques": len(hub_t), "hub_tools": len(hub_s), "possible_duplicates": len(dups),
                      "linked_groups": len({x for l in links for x in (l["a"], l["b"])}), "documented": 0, "inferred": len(links)}}


def check(res):
    """The build fails if a link has fewer than two sources or a breakdown that does not add up."""
    for l in res["links"]:
        if l["n_sources"] < 2: raise SystemExit("link %s-%s has fewer than 2 sources" % (l["a"], l["b"]))
        if abs(sum(c["pts"] for c in l["parts"]) - l["raw"]) > 0.15: raise SystemExit("breakdown does not add up for %s-%s" % (l["a"], l["b"]))
        if l["kind"] != "inferred": raise SystemExit("a derived link must be labelled inferred")


def main():
    args = sys.argv[1:]
    inp = {"links": jl("actor_links.json", {}), "origin": jl("actor_origin.json", {}), "reporting": jl("actor_reporting.json", {})}
    if not inp["links"]: print("inputs missing; nothing built"); return 0
    res = build(inp, datetime.date.today()); check(res)
    out = {"built": datetime.date.today().isoformat(), "label": LABEL, "method": "docs/CORRELATIONS.md", **res}
    print("stats:", res["stats"])
    for l in res["links"][:5]: print(" ", l["score"], l["an"], "<->", l["bn"], "|", ", ".join("%d %s" % (c["n"], c["type"]) for c in l["parts"]))
    if "--dry-run" in args: return 0
    tmp = os.path.join(H, "correlations.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f: json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, os.path.join(H, "correlations.json"))
    print("wrote correlations.json (%d KB)" % (os.path.getsize(os.path.join(H, "correlations.json")) // 1024))
    return 0


if __name__ == "__main__":
    sys.exit(main())
