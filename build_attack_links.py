#!/usr/bin/env python3
"""Argos Sentinel: MITRE ATT&CK groups, software and techniques -> actor_links.json.
Keyless public data (github.com/mitre-attack/attack-stix-data). Runs at most once a day.
Gives the Data Lab diagram real relationships (group uses software / technique) and actor aliases.
ATT&CK(R) is a registered trademark of The MITRE Corporation; data used under its published terms of use."""
import json, os, sys, time, datetime, urllib.request
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "actor_links.json")

from attack_origin import attrib

def main():
    force = "--force" in sys.argv
    if not force and os.path.exists(OUT) and time.time() - os.path.getmtime(OUT) < 20 * 3600:
        print("actor_links.json is fresh; skipping"); return 0
    req = urllib.request.Request(URL, headers={"User-Agent": "ArgosSentinel/1.0 (open-source personal threat intel)"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.loads(r.read().decode("utf-8"))
    objs = [o for o in data.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by = {o["id"]: o for o in objs}
    def ext(o):
        for e in o.get("external_references", []):
            if e.get("source_name") == "mitre-attack" and e.get("external_id"):
                return e["external_id"], e.get("url", "")
        return None, ""
    groups, soft, tech, tac = {}, {}, {}, {}
    for o in objs:
        t = o.get("type"); i, u = ext(o)
        if not i: continue
        if t == "intrusion-set":
            al = [a for a in o.get("aliases", []) if a != o["name"]]
            og = attrib(o.get("description", ""))
            groups[o["id"]] = {"id": i, "n": o["name"], "a": al, "t": [], "s": [], "u": u, "o": sorted(og), "oe": og}
        elif t in ("malware", "tool"):
            al = [a for a in o.get("x_mitre_aliases", []) if a != o["name"]]
            soft[o["id"]] = {"id": i, "n": o["name"], "a": al, "k": t, "t": [], "u": u}
        elif t == "attack-pattern":
            tech[o["id"]] = {"id": i, "n": o["name"], "p": sorted({k.get("phase_name") for k in o.get("kill_chain_phases", []) if k.get("kill_chain_name") == "mitre-attack" and k.get("phase_name")})}
        elif t == "x-mitre-tactic":
            tac[o.get("x_mitre_shortname")] = {"id": i, "n": o["name"], "s": o.get("x_mitre_shortname"), "u": u}
    for o in objs:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses": continue
        s, t = o.get("source_ref"), o.get("target_ref")
        if s in groups and t in tech: groups[s]["t"].append(tech[t]["id"])
        elif s in groups and t in soft: groups[s]["s"].append(soft[t]["n"])
        elif s in soft and t in tech: soft[s]["t"].append(tech[t]["id"])
    # Tactic layer: technique -> tactics (documented), then tactic -> actors DERIVED through techniques.
    # Score = sum over the actor's techniques in the tactic of idf (rare techniques count more; phishing/valid
    # accounts are used by almost everyone and would otherwise make every tactic list the same actors).
    import math
    tt = {v["id"]: v["p"] for v in tech.values() if v["p"]}
    gl = list(groups.values()); N = max(len(gl), 1)
    df = {}
    for g in gl:
        for x in set(g["t"]): df[x] = df.get(x, 0) + 1
    def base(x): return x.split(".")[0]
    ta = {}
    for sh, T in tac.items():
        rows = []
        for g in gl:
            ts = sorted({x for x in g["t"] if sh in tt.get(x, [])})
            if not ts: continue
            sc = sum(math.log(1 + N / df.get(x, 1)) for x in ts)
            rows.append({"g": g["id"], "n": len(ts), "sc": round(sc, 2), "t": ts[:6]})
        rows.sort(key=lambda r: (-r["sc"], -r["n"], r["g"]))
        ta[sh] = rows[:30]
    out = {
        "asof": datetime.date.today().isoformat(),
        "src": "MITRE ATT&CK Enterprise (attack.mitre.org), public STIX data",
        "groups": sorted(({**g, "t": sorted(set(g["t"])), "s": sorted(set(g["s"]))} for g in groups.values()), key=lambda g: g["id"]),
        "soft": sorted(({**s, "t": sorted(set(s["t"]))} for s in soft.values()), key=lambda s: s["id"]),
        "tech": {v["id"]: v["n"] for v in tech.values()},
        "tac": sorted(tac.values(), key=lambda x: x["id"]),
        "tt": tt,
        "ta": ta,
    }
    text = json.dumps(out, separators=(",", ":"), ensure_ascii=False)
    if os.path.exists(OUT):
        try:
            old = json.load(open(OUT, encoding="utf-8"))
            if {k: v for k, v in old.items() if k != "asof"} == {k: v for k, v in out.items() if k != "asof"}:
                os.utime(OUT, None); print("no change"); return 0
        except Exception:
            pass
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: f.write(text)
    os.replace(tmp, OUT)
    print("wrote", OUT, len(out["groups"]), "groups", len(out["soft"]), "software", len(out["tech"]), "techniques", len(text) // 1024, "KB")
    try:  # extra alias names from the MISP galaxy project (CC0); skipped quietly if GitHub is unreachable
        import build_misp_aliases; build_misp_aliases.augment(OUT, verbose=False)
    except Exception as e: print("MISP aliases skipped:", type(e).__name__, e)
    return 0

if __name__ == "__main__":
    sys.exit(main())
