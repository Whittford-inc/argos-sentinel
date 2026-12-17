import sys, os, datetime, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_actor_reporting as ar
from test_convergence import sample

class T(unittest.TestCase):
    def test_links_and_summary(self):
        inp = sample(); inp["wn"][0]["s"] = "A short summary of the source."
        r = ar.build(inp, datetime.date(2026, 12, 16))
        g = r["G1"]; self.assertEqual(len(g["articles"]), 1); self.assertEqual(g["articles"][0]["s"], "A short summary of the source.")
        self.assertTrue(g["articles"][0]["u"].startswith("http")); self.assertFalse(g["none_found"])
    def test_none_found_and_guards(self):
        r = ar.build(sample(), datetime.date(2026, 12, 16))
        self.assertTrue(r["X0"]["none_found"]); self.assertTrue(r["G4"]["none_found"]); self.assertTrue(r["G5"]["none_found"])  # Play / Cobalt guards
    def test_every_row_has_link(self):
        for v in ar.build(sample(), datetime.date(2026, 12, 16)).values():
            for a in v["articles"]: self.assertTrue(a["u"].startswith("http") and a["d"])
if __name__ == "__main__": unittest.main()
