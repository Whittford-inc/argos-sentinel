import sys, os, datetime, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import build_ontology as bo
T = datetime.date(2026, 12, 21)
L = {"src": "MITRE", "tech": {"T1": "Tech One"}, "soft": [{"n": "Rat", "u": "https://attack.mitre.org/software/S1"}],
     "groups": [{"id": "G1", "n": "Alpha", "a": ["Al"], "t": ["T1"], "s": ["Rat"], "u": "https://attack.mitre.org/groups/G1"},
                {"id": "G2", "n": "Bravo", "a": [], "t": [], "s": [], "u": "https://attack.mitre.org/groups/G2"}]}
O = {"groups": {"G1": {"cc": ["CN"], "sp": ["CN"]}}}
R = {"actors": {"G1": {"articles": [{"t": "Alpha hits X", "d": "2026-12-01", "u": "https://ex.org/a"}, {"t": "nourl", "u": "x"}]}}}
C = {"links": [{"a": "G1", "b": "G2", "rule": "r", "score": 50, "parts": [{"items": [{"u": "https://attack.mitre.org/techniques/T1/"}]}]},
               {"a": "G1", "b": "G2", "parts": []}]}
class T_(unittest.TestCase):
    def setUp(self): self.r = bo.build(L, O, R, C, T); bo.check(self.r)
    def test_kinds(self):
        k = self.r["stats"]["by_kind"]
        self.assertEqual(k["documented"], 3); self.assertEqual(k["reported"], 2); self.assertEqual(k["lead"], 1); self.assertEqual(k["inferred"], 1)
    def test_unsourced_dropped(self):
        self.assertEqual(sum(1 for l in self.r["links"] if l["type"] == "shares-with"), 1)   # second has no source URL
        self.assertEqual(sum(1 for l in self.r["links"] if l["type"] == "reported-in"), 1)   # non-http dropped
    def test_check_rejects(self):
        self.r["links"][0]["src"] = []
        with self.assertRaises(ValueError): bo.check(self.r)
    def test_no_promotion(self):
        l = next(l for l in self.r["links"] if l["type"] == "originates-from"); l["kind"] = "documented"
        with self.assertRaises(ValueError): bo.check(self.r)
    def test_isolated(self): self.assertEqual(self.r["stats"]["isolated_actors"], 0)
if __name__ == "__main__": unittest.main()
