#!/usr/bin/env python3
"""Runs build_graph.py on a small made-up archive and checks the fidelity rules. Standard library only.
Run from the repo root:  python3 tests/test_build_graph.py      (exits 1 on a failure)
The real archive lives on the owner's PC (ARGOS_BULK), so this is the only check that runs anywhere else. It does not touch graph/."""
import csv, gzip, hashlib, json, os, random, subprocess, sys, tempfile, datetime
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
def make(bulk):
    rnd = random.Random(7); rows = []      # (url, title, entities, topic, date, cc)
    day0 = datetime.date(2026, 9, 7)
    def add(site, title, ents, i, topic="geopolitics", cc="US"):
        rows.append(("https://%s/a/%d" % (site, len(rows)), title, ";".join(ents), topic, (day0 + datetime.timedelta(days=i % 84)).isoformat(), cc))
    for i in range(30): add("site%d.example.com" % (i % 7), "Alpha and Beta story number %d" % i, ["Alpha Group", "Beta Corp"], i * 2)            # a real pair, 30 separate articles
    for i, form in enumerate(["al-Qaeda", "Al-Qaeda", "AL QAEDA", "al-Qaeda", "Al Qaeda", "al-Qaeda"]): add("news%d.example.org" % i, "Report %d on the network" % i, [form, "Gamma Front"], i * 9)   # one thing, five spellings
    for i in range(20): add("wire%d.example.net" % i, "Delta signs pact with Epsilon", ["Delta Union", "Epsilon Bloc"], 10)                           # one headline on 20 sites
    for i in range(4): add("other%d.example.net" % i, "Delta background piece %d" % i, ["Delta Union"], 20 + i); add("more%d.example.net" % i, "Epsilon background piece %d" % i, ["Epsilon Bloc"], 30 + i)
    for i in range(6): add("dailyplanet.com", "Planet exclusive %d" % i, ["Daily Planet", "Alpha Group"], 40 + i)                                    # the outlet names itself
    for i in range(4): add("rival%d.example.com" % i, "Rival cites the paper, item %d" % i, ["Daily Planet", "Beta Corp"], 50 + i)                   # others name the outlet
    for i in range(1500):                                                                                                                             # two very common names that rarely meet
        both = i < 60; e = ["Big Country"] if i % 2 == 0 else ["Big Company"]
        if both: e = ["Big Country", "Big Company"]
        add("bg%d.example.com" % (i % 40), "Background item %d %s" % (i, rnd.random()), e + ["Filler %d" % (i % 300)], i)
    os.makedirs(os.path.join(bulk, "ARGOS-Data", "labels", "progress"))
    with gzip.open(os.path.join(bulk, "ARGOS-Data", "labels", "progress", "labels_progress_test_part1.csv.gz"), "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(["id", "entities", "topic", "tone", "url", "title"])
        for url, title, ents, topic, d, cc in rows: w.writerow([hashlib.md5(url.encode()).hexdigest()[:16], ents, topic, "0", url, title])
    with gzip.open(os.path.join(bulk, "labels_urls_test.csv.gz"), "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(["url", "published_utc", "country_code", "title"])
        for url, title, ents, topic, d, cc in rows: w.writerow([url, d + "T00:00:00Z", cc, title])
    return len(rows)
def main():
    tmp = tempfile.mkdtemp(prefix="argos_graph_test_"); bulk = os.path.join(tmp, "bulk"); out = os.path.join(tmp, "graph"); n = make(bulk)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "build_graph.py")], env=dict(os.environ, ARGOS_BULK=bulk, ARGOS_GRAPH_OUT=out), capture_output=True, text=True)
    if r.returncode: print(r.stdout[-2000:], r.stderr[-3000:]); return 1
    E = json.load(open(os.path.join(out, "entities.json"), encoding="utf-8")); P = json.load(open(os.path.join(out, "pairs.json"))); IX = json.load(open(os.path.join(out, "index.json")))
    by = {e[0]: e for e in E}; idx = {e[0]: i for i, e in enumerate(E)}; pm = {}
    for x in P["pairs"]: pm[(E[x[0]][0], E[x[1]][0])] = x; pm[(E[x[1]][0], E[x[0]][0])] = x
    def nb(name): return json.load(open(os.path.join(out, "nb", by[name][6] + ".json"), encoding="utf-8"))
    bad = []
    def ok(name, cond, extra=None):
        if not cond: bad.append((name, extra))
    qa = [e for e in by if e.lower().replace(" ", "").replace("-", "") == "alqaeda"]
    ok("spellings merged into one entity", len(qa) == 1 and by[qa[0]][1] == 6, qa and [(q, by[q][1]) for q in qa])
    ok("shown under the commonest spelling", qa == ["al-Qaeda"], qa)
    ok("other spellings recorded", qa and set(nb(qa[0]).get("aka", [])) >= {"Al-Qaeda", "AL QAEDA"}, qa and nb(qa[0]).get("aka"))
    ok("copies of one headline count once", ("Delta Union", "Epsilon Bloc") not in pm and by.get("Delta Union", [0, 0])[1] == 5, by.get("Delta Union"))
    ok("copies reported", IX.get("copies_skipped") == 19, IX.get("copies_skipped"))
    ok("an outlet is not an entity in its own article", by.get("Daily Planet", [0, 0])[1] == 4 and ("Alpha Group", "Daily Planet") not in pm, by.get("Daily Planet"))
    ok("an outlet named by others is kept", ("Beta Corp", "Daily Planet") in pm)
    ok("below-chance pair dropped", ("Big Country", "Big Company") not in pm and IX.get("pairs_below_chance_dropped", 0) >= 1, IX.get("pairs_below_chance_dropped"))
    ab = pm.get(("Alpha Group", "Beta Corp"))
    ok("real pair kept with a q-value", ab and ab[2] == 30 and len(ab) >= 6 and ab[5] is not None and ab[5] < 0.05 and ab[3] > 1, ab)
    bd = pm.get(("Beta Corp", "Daily Planet"))
    ok("a pair under the minimum is not tested", bd and bd[2] == 4 and bd[5] is None, bd)
    la = [l for l in nb("Alpha Group")["links"] if l[0] == "Beta Corp"]
    ok("neighbour row keeps old fields and appends q and weekly counts", la and la[0][1] == 30 and isinstance(la[0][2], list) and len(la[0]) >= 9 and la[0][7] is not None and isinstance(la[0][8], dict) and sum(la[0][8].values()) == 30, la and la[0][7:])
    ok("weekly keys are Mondays", la and all(datetime.date.fromisoformat(w).weekday() == 0 for w in la[0][8]))
    ok("index reports the method", IX.get("pairs_tested", 0) >= 1 and IX.get("fdr") == 0.05 and IX.get("min_articles_to_test") == 5 and IX.get("articles") == n - 19, IX)
    print(r.stdout.strip().splitlines()[-3] if r.stdout.strip() else "")
    print("%d rows in the made-up archive; %d entities, %d pairs written; %d failures" % (n, len(E), len(P["pairs"]), len(bad)))
    for b in bad: print("  FAIL", b)
    return 1 if bad else 0
if __name__ == "__main__": sys.exit(main())
