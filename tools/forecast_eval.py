#!/usr/bin/env python3
"""Held-out check of the Data Lab forecasts. Standard library only; reads datalab.json and changes nothing.

It replays 7-day forecasts at many past dates on every series, learns the blend and the 80% range ONLY from outcomes that were already
known before a cut-off date, then scores them on the weeks after the cut-off. It prints how often the range held (target 80%) and how much
smaller the typical miss was than a plain "same as last week" forecast, next to the previous method where that method can run.

    python3 tools/forecast_eval.py [path/to/datalab.json]
"""
import json, math, sys, os, itertools, collections, datetime as dt
HZ = 7
H = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(H), "datalab.json")
def mean(x): return sum(x) / len(x) if x else 0.0
def D(s): return dt.date.fromisoformat(s)
def clean(v):
    o, last = [], None
    for x in v:
        if x is not None: last = x
        o.append(last)
    return [x for x in o if x is not None]
def vals(s):
    if s["kind"] == "count": return [x or 0 for x in s["v"]], 0
    lead = 0
    for x in s["v"]:
        if x is not None: break
        lead += 1
    return clean(s["v"]), lead

def old_method(v, kind):                 # the method used before the pooled blend (kept only for comparison)
    n = len(v)
    if n < 42: return None
    sm = kind == "count"; M = {}
    if sm:
        M["last7"] = lambda x: sum(x[-7:]); M["mean14"] = lambda x: mean(x[-14:]) * 7; M["mean28"] = lambda x: mean(x[-28:]) * 7
        def ew(x, al=.25):
            e = mean(x[:7]) if len(x) >= 7 else mean(x)
            for a in x: e = al * a + (1 - al) * e
            return e * 7
        M["ewma"] = ew
    else: M["last7"] = lambda x: mean(x[-7:]); M["mean14"] = lambda x: mean(x[-14:]); M["mean28"] = lambda x: mean(x[-28:])
    agg = sum if sm else mean; origins = list(range(max(28, n - 120), n - HZ + 1, 3))
    if len(origins) < 6: return None
    err = {k: [] for k in M}
    for t in origins:
        act = agg(v[t:t + HZ])
        for k, f in M.items(): err[k].append(act - f(v[:t]))
    mae = {k: mean([abs(e) for e in err[k]]) for k in M}; best = min(mae, key=lambda k: mae[k]); pt = M[best](v); es = sorted(err[best])
    q = lambda p: es[min(len(es) - 1, max(0, int(round(p * (len(es) - 1)))))]
    lo, hi = pt + q(.10), pt + q(.90)
    return (max(0, pt), max(0, lo), max(0, hi)) if sm else (pt, lo, hi)

GRID = [w for w in itertools.product([i / 5 for i in range(6)], repeat=4) if abs(sum(w) - 1) < 1e-9]
def feats(x, kind):
    m7, m14, m28, ml = mean(x[-7:]), mean(x[-14:]), mean(x[-28:]), mean(x[-90:])
    d28 = x[-28:]; mu = mean(d28); sd = math.sqrt(sum((a - mu) ** 2 for a in d28) / max(1, len(d28) - 1))
    eps = 0.3 if kind == "count" else 0.01 * abs(m28) + 1e-6
    z = (m7 - m28) / (sd / math.sqrt(7) + eps); k = 7 if kind == "count" else 1
    sc = (sd * math.sqrt(7) if kind == "count" else sd / math.sqrt(7)) + eps * k
    return {"comp": (m7 * k, m14 * k, m28 * k, ml * k), "state": "surge" if z > 1.5 else "slump" if z < -1.5 else "norm", "sc": sc, "prev": m7 * 7 if kind == "count" else m7}
def pairs(S):
    out = []
    for i, s in S.items():
        v, lead = vals(s); n = len(v)
        if n < 28 + HZ: continue
        d0 = D(s["s"]) + dt.timedelta(days=lead)
        for t in range(28, n - HZ + 1):
            f = feats(v[:t], s["kind"])
            if f["sc"] <= 1e-9: continue
            w = v[t:t + HZ]; out.append({"id": i, "dom": s["dom"], "kind": s["kind"], "day": d0 + dt.timedelta(days=t - 1), "f": f, "act": sum(w) if s["kind"] == "count" else mean(w), "v": v, "t": t})
    return out
def learn(train, cap=2000, minn=150):
    g = collections.defaultdict(list)
    for p in train:
        st = p["f"]["state"]; g[(p["dom"], p["kind"], st)].append(p); g[("*", p["kind"], st)].append(p)
    par = {}
    for key, ps in g.items():
        if len(ps) < minn: continue
        ps.sort(key=lambda p: (p["day"], p["id"])); ps = ps[::max(1, len(ps) // cap)]
        rows = [(p["act"], p["f"]["comp"], p["f"]["sc"]) for p in ps]; best, bw = None, None
        for w in GRID:
            e = sum(abs(a - sum(x * y for x, y in zip(w, c))) / sc for a, c, sc in rows)
            if best is None or e < best: best, bw = e, w
        zs = sorted((a - sum(x * y for x, y in zip(bw, c))) / sc for a, c, sc in rows)
        q = lambda r: zs[min(len(zs) - 1, max(0, int(round(r * (len(zs) - 1)))))]
        par[key] = {"w": bw, "q10": q(.10), "q90": q(.90)}
    return par
def predict(par, p):
    pr = par.get((p["dom"], p["kind"], p["f"]["state"])) or par.get(("*", p["kind"], p["f"]["state"]))
    if not pr: return None
    pt = sum(x * y for x, y in zip(pr["w"], p["f"]["comp"])); sc = p["f"]["sc"]; lo, hi = pt + pr["q10"] * sc, pt + pr["q90"] * sc
    return (max(0, pt), max(0, lo), max(0, hi)) if p["kind"] == "count" else (pt, lo, hi)
def score(rows):
    if not rows: return "no cases"
    cover = mean([1.0 if lo <= a <= hi else 0.0 for a, pt, lo, hi, pv, sc in rows])
    e1 = mean([abs(a - pt) / sc for a, pt, lo, hi, pv, sc in rows]); e0 = mean([abs(a - pv) / sc for a, pt, lo, hi, pv, sc in rows])
    return "%5d cases | range held %3d%% (target 80%%) | miss vs last-week %+d%% (plus = smaller)" % (len(rows), round(cover * 100), round((1 - e1 / e0) * 100) if e0 else 0)

def main():
    S = json.load(open(SRC, encoding="utf-8"))["series"]; allp = pairs(S)
    if not allp: print("no series with enough history"); return 1
    end = max(p["day"] for p in allp) + dt.timedelta(days=HZ)
    print("%d series, %d past forecasts replayed, newest outcome %s\n" % (len(S), len(allp), end))
    for W in (5, 8, 12):
        t0 = end - dt.timedelta(days=HZ + W - 1)
        par = learn([p for p in allp if p["day"] + dt.timedelta(days=HZ) < t0]); rows = collections.defaultdict(list); old = []
        for p in allp:
            if p["day"] < t0: continue
            r = predict(par, p)
            if not r: continue
            row = (p["act"], r[0], r[1], r[2], p["f"]["prev"], p["f"]["sc"]); rows["all series"].append(row); rows[p["dom"] + " " + p["kind"]].append(row)
            if len(p["v"]) >= 78 and p["t"] >= 50:
                b = old_method(p["v"][:p["t"]], p["kind"])
                if b: old.append((p["act"], b[0], b[1], b[2], p["f"]["prev"], p["f"]["sc"])); rows["same cases, NEW"].append(row)
        print("Learned only from outcomes before %s, scored on the %d days after:" % (t0, W))
        for k in sorted(rows): print("  %-18s %s" % (k, score(rows[k])))
        print("  %-18s %s\n" % ("same cases, OLD", score(old)))
    return 0
if __name__ == "__main__": sys.exit(main())
