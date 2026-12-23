import sys, os, datetime, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import build_correlations as bc
T = datetime.date(2026, 12, 17)

def groups():
    gs = []
    # 20 filler groups: all use the hub technique T1078 and the hub tool Mimikatz; each has one unique technique
    for i in range(20):
        gs.append({"id": "F%d" % i, "n": "Filler%d" % i, "a": [], "t": ["T1078", "T9%03d" % i], "s": ["Mimikatz"], "u": "https://attack.mitre.org/groups/F%d" % i})
    rare = ["T1001", "T1002", "T1003.001", "T1004"]
    gs.append({"id": "A", "n": "Alpha", "a": [], "t": ["T1078"] + rare, "s": ["Mimikatz", "RareRAT"], "u": "https://attack.mitre.org/groups/A"})
    gs.append({"id": "B", "n": "Bravo", "a": [], "t": ["T1078"] + rare, "s": ["Mimikatz", "RareRAT"], "u": "https://attack.mitre.org/groups/B"})
    gs.append({"id": "C", "n": "Charlie", "a": [], "t": ["T1078"], "s": ["Mimikatz"], "u": "https://attack.mitre.org/groups/C"})  # shares only hubs with A
    gs.append({"id": "D", "n": "Delta", "a": ["Alpha"], "t": ["T1001", "T1002", "T1003.001"], "s": [], "u": "https://attack.mitre.org/groups/D"})  # alias clash with A
    return gs

def inp():
    return {"links": {"groups": groups(), "soft": [{"n": "RareRAT", "u": "https://attack.mitre.org/software/S9"}]},
            "origin": {"groups": {"A": {"cc": ["CN"], "sp": []}, "B": {"cc": ["RU"], "sp": []}}}, "reporting": {}}

class T_(unittest.TestCase):
    def test_hubs_excluded(self):
        r = bc.build(inp(), T)
        self.assertIn("T1078", r["hubs"]["techniques"]); self.assertIn("Mimikatz", r["hubs"]["tools"])
        pair = {(l["a"], l["b"]) for l in r["links"]}
        self.assertNotIn(("A", "C"), pair); self.assertNotIn(("B", "C"), pair)   # only hubs shared: no link
    def test_rare_pair_links(self):
        r = bc.build(inp(), T); bc.check(r)
        l = next(l for l in r["links"] if (l["a"], l["b"]) == ("A", "B"))
        self.assertEqual(l["kind"], "inferred"); self.assertIn("not proof", l["label"])
        self.assertGreaterEqual(l["n_sources"], 2); self.assertTrue(all(i["u"].startswith("http") for p in l["parts"] for i in p["items"]))
        self.assertTrue(any(c["type"] == "origin_conflict" for c in l["context"]))    # CN vs RU shown, not hidden
    def test_rarity_weighting(self):
        self.assertGreater(bc.idf(100, 2), bc.idf(100, 50)); self.assertEqual(bc.idf(100, 100), 0.0)
    def test_alias_clash_is_duplicate_not_link(self):
        r = bc.build(inp(), T)
        self.assertTrue(any({d["a"], d["b"]} == {"A", "D"} for d in r["duplicates"]))
        self.assertFalse(any({l["a"], l["b"]} == {"A", "D"} for l in r["links"]))
    def test_breakdown_adds_up(self):
        for l in bc.build(inp(), T)["links"]:
            self.assertAlmostEqual(sum(c["pts"] for c in l["parts"]), l["raw"], delta=0.15)
    def test_single_kind_capped(self):
        gs = inp(); gs["links"]["groups"][-2]["s"] = ["Mimikatz"]; gs["links"]["groups"][-3]["s"] = ["Mimikatz"]
        for l in bc.build(gs, T)["links"]:
            if len(l["parts"]) == 1: self.assertLessEqual(l["score"], 70.0)
    def test_empty_input(self):
        self.assertEqual(bc.build({"links": {}}, T)["links"], [])
if __name__ == "__main__": unittest.main()
