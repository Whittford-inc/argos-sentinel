#!/usr/bin/env python3
"""Tests for build_convergence.py: scoring, hub and rarity weighting, matching guards, a fixed sample, and the no-source rule."""
import sys, os, datetime, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import build_convergence as bc

T = datetime.date(2026, 12, 16)

def sample():
    groups = [{"id": "G1", "n": "Foxtrot Bear", "a": ["FB"], "t": ["T1190", "T1078"], "s": ["Mimikatz"], "u": "https://attack.mitre.org/groups/G1"},
              {"id": "G2", "n": "Delta Panda", "a": [], "t": ["T1190", "T1078"], "s": ["Mimikatz"], "u": "https://attack.mitre.org/groups/G2"},
              {"id": "G3", "n": "Echo Tiger", "a": [], "t": ["T1190", "T1078"], "s": ["Mimikatz"], "u": "https://attack.mitre.org/groups/G3"},
              {"id": "G4", "n": "Play", "a": [], "t": ["T1078"], "s": [], "u": ""},
              {"id": "G5", "n": "Cobalt Group", "a": ["Cobalt"], "t": ["T1078"], "s": [], "u": ""}] + \
             [{"id": "X%d" % i, "n": "Filler Group %d" % i, "a": [], "t": ["T1078"], "s": [], "u": ""} for i in range(12)]
    wn = [{"d": "2026-12-14", "c": "Cyber", "iso": "US", "h": "Foxtrot Bear exploits CVE-2026-1111 in edge devices", "s": "", "u": "https://www.cisa.gov/a1"},
          {"d": "2026-12-15", "c": "Cyber", "iso": "US", "h": "Delta Panda and Echo Tiger hit by CVE-2026-1111 campaign", "s": "", "u": "https://vendor.example/a2"},
          {"d": "2026-12-15", "c": "Cyber", "iso": "US", "h": "Echo Tiger reuses tooling", "s": "", "u": "https://news.example/a3"},
          {"d": "2026-12-15", "c": "Cyber", "iso": "US", "h": "Windows Universal Plug and Play flaw; Cobalt Strike disrupted", "s": "", "u": "https://news.example/a4"}]
    return {"links": {"groups": groups, "tech": {"T1190": "Exploit", "T1078": "Valid Accounts"}, "asof": "2026-12-16"}, "origin": {"groups": {}, "other": [], "asof": "2026-12-16"},
            "kev": {"vulnerabilities": [{"cveID": "CVE-2026-1111", "vendorProject": "Acme", "product": "Edge", "dateAdded": "2026-12-10"}], "dateReleased": "2026-12-16"},
            "vuln": {"cves": {"CVE-2026-1111": {"exploitation": "active"}}}, "wn": wn, "rss": {"items": []}, "stories": {"stories": []}, "legal": [], "feeds": {"feeds": {}}}

class T_(unittest.TestCase):
    def test_idf_rarity(self):
        self.assertAlmostEqual(bc.idf(100, 100), 0)
        self.assertGreater(bc.idf(100, 5), bc.idf(100, 50))

    def test_rare_technique_outscores_common(self):
        self.assertGreater(bc.score_choke(4, 5, 100)[0], bc.score_choke(4, 60, 100)[0])
        self.assertEqual(bc.score_choke(4, 100, 100)[0], 0)  # everyone uses it: no signal

    def test_hub_cve_downweighted(self):
        a, _ = bc.score_actor_cve(True, True, 2, 3, 5, 2, False)
        b, bd = bc.score_actor_cve(True, True, 2, 3, 5, 8, False)
        self.assertLess(b, a); self.assertIn("Hub down-weight", [x[0] for x in bd])

    def test_roundup_downweighted(self):
        self.assertLess(bc.score_actor_cve(True, False, 1, 3, 5, 1, True)[0], bc.score_actor_cve(True, False, 1, 3, 5, 1, False)[0])

    def test_no_kev_no_points(self):
        self.assertEqual(bc.score_actor_cve(False, False, 0, 99, None, 0, False)[0], 3 * 0 + 3)

    def test_ambiguous_names_need_context(self):
        acts = bc.actor_table(sample()); items = bc.items_from(sample())
        _, bi = bc.mentions(items, acts)
        names = {acts[[a["id"] for a in acts].index(x)]["n"] for s in bi.values() for x in s}
        self.assertNotIn("Play", names); self.assertNotIn("Cobalt Group", names)

    def test_fixed_sample_flags(self):
        r = bc.build(sample(), T); bc.check(r)
        ids = {s["id"] for s in r["signals"]}
        self.assertIn("ac:G1:CVE-2026-1111", ids); self.assertIn("ac:G2:CVE-2026-1111", ids)
        self.assertIn("ck:cve:CVE-2026-1111", ids)           # three actors, two items
        self.assertIn("ck:technique:T1190", ids)             # 3 of 17 groups use it: rare enough
        self.assertNotIn("ck:technique:T1078", ids)          # used by nearly everyone: no signal
        g1 = next(s for s in r["signals"] if s["id"] == "ac:G1:CVE-2026-1111")
        self.assertEqual(g1["basis"], "documented")          # cisa.gov is a primary publisher
        self.assertTrue(all(s["label"].startswith("A lead for review") for s in r["signals"]))

    def test_every_signal_has_source_links(self):
        r = bc.build(sample(), T)
        for s in r["signals"]: self.assertTrue(s["evidence"] and all(e["u"].startswith("http") for e in s["evidence"]))

    def test_check_fails_without_source(self):
        with self.assertRaises(SystemExit): bc.check({"signals": [{"id": "x", "evidence": []}]})

    def test_single_source_label(self):
        r = bc.build(sample(), T)
        self.assertTrue(all(s["single_source"] == (s["sources"] <= 1) for s in r["signals"] if s["type"] != "actor_cve"))
        for s in r["signals"]:  # stricter for actor_cve: the KEV record says nothing about the actor
            if s["type"] == "actor_cve": self.assertEqual(s["single_source"], len({e["p"] for e in s["evidence"] if e["u"] != bc.KEV_URL}) <= 1)

    def test_none_found_not_padded(self):
        g = bc.build(sample(), T)["gaps"]
        self.assertTrue(all(("note" in v) == (v["n"] == 0) for v in g.values() if v["n"] is not None))

    def test_research_flag_only_for_stated_cve(self):
        inp = sample(); inp["wn"] = []; today = datetime.date(2026, 12, 16)
        e = {"actor": "G1", "title": "Report that prints CVE-2026-1111 in its title", "url": "https://example.org/r", "date": "2026-06-01", "summary": "An own-words summary that is long enough.", "opened": True}
        inp["research"] = {"entries": [e]}
        self.assertEqual([s for s in bc.build(inp, today)["signals"] if s["type"] == "actor_cve"], [])  # printed is not tied
        inp["research"] = {"entries": [dict(e, cves=["CVE-2026-1111"])]}
        f = [s for s in bc.build(inp, today)["signals"] if s["type"] == "actor_cve"]
        self.assertEqual(len(f), 1); self.assertTrue(f[0]["single_source"]); self.assertIn("not proof", f[0]["why"])  # KEV record does not corroborate the actor
        inp["research"] = {"entries": [dict(e, cves=["CVE-2026-1111"], date="2025-11-01")]}
        self.assertEqual([s for s in bc.build(inp, today)["signals"] if s["type"] == "actor_cve"], [])  # older than 12 months
if __name__ == "__main__":
    unittest.main()
