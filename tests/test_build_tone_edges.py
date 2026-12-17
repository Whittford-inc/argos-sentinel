#!/usr/bin/env python3
"""Runs build_tone_edges.py on a small made-up archive and checks the fidelity rules. Standard library only.
Run from the repo root:  python3 tests/test_build_tone_edges.py     (exits 1 on a failure). It does not touch tone_edges.json."""
import csv, gzip, json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, ROOT)
import argos_entities as AE
def main():
    R = AE.Registry.load(ROOT); AL = json.load(open(os.path.join(ROOT, "actor_links.json"), encoding="utf-8"))
    soft = [s["n"] for s in AL["soft"] if s["n"] in ("LockBit 2.0", "LockBit 3.0")]
    if len(soft) < 2: print("skipped: ATT&CK data no longer lists LockBit 2.0 and 3.0"); return 0
    k_lb = R.key("mw", "LockBit 3.0"); k_ms = R.key("vd", "Microsoft"); rows = []
    for i in range(4): rows.append(("LockBit 3.0 builder used against Microsoft Exchange servers, report %d" % i, "Researchers describe the intrusion.", "2026-11-%02d" % (i + 1), -4.0))
    for i in range(3): rows.append(("LockBit 2.0 affiliates return with Microsoft exploit, part %d" % i, "The ransomware crew is back.", "2026-12-%02d" % (i + 1), -2.0))
    for i in range(6): rows.append(("LockBit 3.0 builder used against Microsoft Exchange servers, report 0", "Syndicated copy %d." % i, "2026-11-01", -4.0))   # copies of one headline
    for i in range(5): rows.append(("Climbers reach Everest base camp, day %d" % i, "A mountaineering story with Microsoft sponsorship.", "2026-12-%02d" % (i + 1), 3.0))
    for i in range(40): rows.append(("Unrelated cyber item %d" % i, "Nothing named here.", "2026-12-%02d" % (i % 15 + 1), -1.0))
    tmp = tempfile.mkdtemp(prefix="argos_tone_test_"); out = os.path.join(tmp, "tone_edges.json")
    with gzip.open(os.path.join(tmp, "cyber.csv.gz"), "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(["title", "snippet", "published_utc", "tone"])
        for t, s, d, tone in rows: w.writerow([t, s, d + "T00:00:00Z", tone])
    r = subprocess.run([sys.executable, os.path.join(ROOT, "build_tone_edges.py")], env=dict(os.environ, ARGOS_BULK=tmp, ARGOS_TONE_OUT=out, ARGOS_JOBS="1"), capture_output=True, text=True)
    if r.returncode or not os.path.exists(out): print(r.stdout[-1500:], r.stderr[-3000:]); return 1
    T = json.load(open(out, encoding="utf-8")); bad = []
    def ok(name, cond, extra=None):
        if not cond: bad.append((name, extra))
    e = T["ent"].get(k_lb)
    ok("LockBit 2.0 and 3.0 share one key", e and e[0] == 7, (k_lb, e, [k for k in T["ent"] if "lockbit" in k]))
    ok("copies of one headline count once", T.get("copies_skipped") == 6 and T["articles"] == len(rows) - 6, (T.get("copies_skipped"), T["articles"]))
    pk = "|".join(sorted([k_lb, k_ms])); p = T["pairs"].get(pk)
    ok("pair keyed by the shared identities", p and p[0] == 7 and abs(p[1] - (-22.0 / 7)) < 0.01, (pk, p, list(T["pairs"])[:5]))
    ok("an everyday word without ransomware wording is not a leak-site brand", not any(k.startswith("rg:everest") for k in T["ent"]), [k for k in T["ent"] if "everest" in k])
    ok("file says its keys are canonical", T.get("keys") == "canonical-1")
    print(r.stdout.strip().splitlines()[-1][:200] if r.stdout.strip() else "")
    print("%d rows in the made-up archive; %d failures" % (len(rows), len(bad)))
    for b in bad: print("  FAIL", b)
    return 1 if bad else 0
if __name__ == "__main__": sys.exit(main())
