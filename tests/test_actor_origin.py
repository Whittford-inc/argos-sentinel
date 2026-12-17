"""Tests for build_actor_origin.py: country parsing, the NC-SA skip, and the shape of actor_origin.json.
Run from the repo root: python3 tests/test_actor_origin.py"""
import json, os, re, sys, tempfile
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import build_actor_origin as B

fails = []
def ck(name, ok):
    if not ok: fails.append(name)

# parsing
ck("plain", B.parse_country("China") == (["CN"], [], False))
ck("quoted list", B.parse_country('"[\\"Russia\\"]"')[0] == ["RU"])
ck("two countries", B.parse_country('"[\\"USA\\", \\"Israel\\"]"')[0] == ["US", "IL"])
ck("unknown flagged", B.parse_country('"[\\"[Unknown]\\"]"') == ([], [], True))
ck("unmapped reported", B.parse_country("Atlantis") == ([], ["Atlantis"], False))

# NC-SA records are skipped, others kept
d = tempfile.mkdtemp()
def rec(fn, lic, c="Iran", mid=None):
    t = 'name: "X%s"\naliases: ["X%s"]\ncountry: %s\n' % (fn, fn, c)
    if lic: t += 'source_license: "%s"\n' % lic
    if mid: t += 'mitre_id: "%s"\n' % mid
    open(os.path.join(d, fn + ".yml"), "w").write(t)
rec("a", "CC BY-NC-SA 3.0"); rec("b", ""); rec("c", "CC BY 4.0", "North Korea", "G0001"); rec("d", "", "Unknown")
recs, nc, unm, unk = B.load_ta(d)
ck("nc-sa skipped", nc == 1 and all(r["n"] != "Xa" for r in recs))
ck("safe kept", {r["n"] for r in recs} == {"Xb", "Xc"})
ck("id read", [r["id"] for r in recs if r["n"] == "Xc"] == ["G0001"])
ck("unknown counted", unk == 1)

# output shape
o = json.load(open(os.path.join(HERE, "actor_origin.json"), encoding="utf-8"))
ids = {g["id"] for g in json.load(open(os.path.join(HERE, "actor_links.json"), encoding="utf-8"))["groups"]}
ck("group ids exist", set(o["groups"]) <= ids)
ck("iso codes", all(re.fullmatch(r"[A-Z]{2}", c) for e in o["groups"].values() for c in e["cc"]) and
   all(re.fullmatch(r"[A-Z]{2}", c) for e in o["other"] for c in e["cc"]))
ck("no NC-SA source", all(set(e["s"]) <= {"misp", "ta"} for e in o["groups"].values()))
ck("counts match", o["counts"]["groups_with_country"] == sum(1 for e in o["groups"].values() if e["cc"]))
ck("sponsor codes", all(re.fullmatch(r"[A-Z]{2}", c) for e in o["groups"].values() for c in e.get("sp", [])))
ck("sponsor count", o["counts"]["groups_with_sponsor"] == sum(1 for e in o["groups"].values() if e.get("sp")))
ck("sandworm not iran", o["groups"].get("G0034", {}).get("cc") == ["RU"])     # IRIDIUM name clash must not leak in
ck("sponsor mapping", B.iso_from_name("Iran (Islamic Republic of)") == "IR" and B.iso_from_name("Korea (Democratic People's Republic of)") == "KP")
ck("unknown sponsor skipped", B.iso_from_name("Unknown") is None)
print("%d failures" % len(fails), fails if fails else "")
sys.exit(1 if fails else 0)
