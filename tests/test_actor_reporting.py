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
    def _w(self, entries):
        import tempfile, json
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8"); json.dump({"entries": entries}, f); f.close(); return f.name
    def test_research_validation(self):
        inp = sample(); acts = ar.bc.actor_table(inp); today = datetime.date(2026, 12, 16)
        good = {"actor": "G1", "title": "Report", "url": "https://example.org/r", "date": "2026-12-01", "summary": "An own-words summary that is long enough.", "opened": True}
        cases = [dict(good), dict(good, opened=False), dict(good, url="http://x.org/a"), dict(good, date="2027-01-01"), dict(good, summary="short"),
                 dict(good, actor="nobody"), dict(good, date="12/01/2026")]
        ok, bad = ar.load_research(self._w(cases), acts, today)
        self.assertEqual(len(ok.get("G1", [])), 1); self.assertEqual(len(bad), 6)
        self.assertEqual(ar.load_research("/no/such/file.json", acts, today), ({}, []))
    def test_research_merged_with_link(self):
        inp = sample(); today = datetime.date(2026, 12, 16)
        rs = {"G1": [{"t": "R", "d": "2026-12-01", "u": "https://example.org/r", "p": "example.org", "k": "research", "s": "x" * 40}]}
        g = ar.build(inp, today, rs)["G1"]
        self.assertIn("https://example.org/r", [a["u"] for a in g["articles"]])
        self.assertEqual([a["d"] for a in g["articles"]], sorted([a["d"] for a in g["articles"]], reverse=True))
    def test_research_ids(self):
        inp = sample(); acts = ar.bc.actor_table(inp); today = datetime.date(2026, 12, 16)
        g = {"actor": "G1", "title": "Report", "url": "https://example.org/r", "date": "2026-12-01", "summary": "An own-words summary that is long enough.", "opened": True}
        ok, bad = ar.validate_research({"entries": [dict(g, cves=["CVE-2026-1111"], techniques=["T1059.001"]), dict(g, cves=["cve 1"]), dict(g, techniques=["1059"])]}, acts, today)
        self.assertEqual(ok["G1"][0]["cv"], ["CVE-2026-1111"]); self.assertEqual(ok["G1"][0]["tt"], ["T1059.001"]); self.assertEqual(len(bad), 2)
        acts[1]["names"] = acts[1]["names"] + ["G1"]  # another actor lists this id as an alias
        ok, bad = ar.validate_research({"entries": [dict(g)]}, acts, today); self.assertEqual(list(ok), ["G1"]); self.assertEqual(bad, [])
if __name__ == "__main__": unittest.main()
