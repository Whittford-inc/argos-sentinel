"""Tests for the pooled forecast: the built file's invariants, and the learning method on synthetic data with a known answer.
Run from the site folder:  python3 tests/test_datalab_forecast.py"""
import json, os, random, sys, unittest, datetime as dt, importlib.util
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("forecast_eval", os.path.join(H, "tools", "forecast_eval.py")); FE = importlib.util.module_from_spec(spec); spec.loader.exec_module(FE)

def pois(rng, lam):
    L, k, p = pow(2.718281828459045, -lam), 0, 1.0
    if lam > 30: return max(0, int(round(rng.gauss(lam, lam ** .5))))
    while True:
        p *= rng.random()
        if p <= L: return k
        k += 1

class BuiltFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.d = json.load(open(os.path.join(H, "datalab.json"), encoding="utf-8"))
    def test_check_block_present_and_sane(self):
        c = self.d["summary"]["fc_check"]; self.assertIn("all", c)
        self.assertGreaterEqual(c["all"]["n"], 1000); self.assertTrue(.7 <= c["all"]["cover"] <= .9, c["all"])
    def test_every_shown_forecast_is_gated_by_its_check(self):
        c = self.d["summary"]["fc_check"]; shown = [(i, r["fc"]) for i, r in self.d["res"].items() if r.get("fc", {}).get("status") == "ok"]
        self.assertGreater(len(shown), 50)
        for i, f in shown:
            k = self.d["series"][i]["dom"] + ":" + self.d["series"][i]["kind"]
            self.assertIn(k, c, i); self.assertGreaterEqual(c[k]["n"], 100, k); self.assertTrue(.65 <= c[k]["cover"] <= .92, (k, c[k]))
            self.assertEqual((f["skill"], f["cover"], f["n_bt"]), (c[k]["skill"], c[k]["cover"], c[k]["n"]), i)
    def test_ranges_are_ordered_and_counts_not_negative(self):
        for i, r in self.d["res"].items():
            f = r.get("fc")
            if not f or f.get("status") != "ok": continue
            self.assertLessEqual(f["lo"], f["hi"], i); self.assertTrue(0 <= f["pup"] <= 1, i)
            if self.d["series"][i]["kind"] == "count": self.assertGreaterEqual(f["lo"], 0, i)
    def test_ungated_kinds_say_why(self):
        for i, r in self.d["res"].items():
            f = r.get("fc")
            if f and f.get("status") != "ok": self.assertTrue(f["status"].startswith(("not calibrated", "not shown", "insufficient")), f)
    def test_method_text_describes_the_check(self):
        self.assertIn("most recent", self.d["method"]["forecast"]); self.assertNotIn("rolling-origin", self.d["method"]["forecast"])

class LearningOnKnownData(unittest.TestCase):
    def synth(self, seed=7, n_series=80, days=100):
        rng = random.Random(seed); S = {}
        for k in range(n_series):
            base = rng.choice([2, 5, 12, 40]); v = []
            for d in range(days):
                lvl = base * (1 + .5 * (1 if (d // 21) % 2 else 0)) * (1.6 if d % 7 in (1, 2) else 1)     # slow level changes plus a weekly pattern
                v.append(pois(rng, lvl))
            S[f"s{k}"] = {"kind": "count", "dom": "x", "s": "2026-08-01", "v": v}
        return S
    def test_range_holds_about_80_percent_on_later_dates(self):
        S = self.synth(); allp = FE.pairs(S); self.assertGreater(len(allp), 4000)
        end = max(p["day"] for p in allp) + dt.timedelta(days=FE.HZ); t0 = end - dt.timedelta(days=FE.HZ + 14)
        par = FE.learn([p for p in allp if p["day"] + dt.timedelta(days=FE.HZ) < t0]); hit = n = 0
        for p in allp:
            if p["day"] < t0: continue
            r = FE.predict(par, p)
            if r: n += 1; hit += r[1] <= p["act"] <= r[2]
        self.assertGreater(n, 800); self.assertTrue(.72 <= hit / n <= .88, hit / n)
    def test_learning_is_deterministic(self):
        S = self.synth(seed=3, n_series=30); a = FE.learn(FE.pairs(S)); b = FE.learn(FE.pairs(S)); self.assertEqual(a, b)
    def test_flat_zero_series_do_not_divide_by_zero(self):
        S = {"z": {"kind": "count", "dom": "x", "s": "2026-08-01", "v": [0] * 80}}; ps = FE.pairs(S)
        self.assertTrue(ps and all(p["f"]["sc"] > 0 and p["act"] == 0 for p in ps))
    def test_too_few_cases_gives_no_parameters(self):
        S = self.synth(n_series=2, days=45); self.assertEqual(FE.learn(FE.pairs(S), minn=10 ** 6), {})

if __name__ == "__main__": unittest.main(verbosity=1)
