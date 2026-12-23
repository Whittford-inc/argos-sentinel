#!/usr/bin/env python3
"""Argos Data Lab engine (standard library only). Reads data Argos already holds and writes datalab.json:
  * a catalog of daily time series (CISA KEV, ransomware claim counts, GDELT country and country-pair tone and volume),
  * for every series: a level-shift test (recent window vs baseline), a Mann-Kendall trend test with Sen slope, a CUSUM change-point test,
  * Benjamini-Hochberg false-discovery control within each test family, so 'significant' is not luck from running 1,000 tests,
  * 7-day forecasts chosen by rolling-origin backtest, shown only with their measured skill against a naive forecast,
  * country convergence (cyber and diplomatic signals moving together),
  * a plain-language findings list, and a forecast track record (datalab_log.json) that settles old forecasts against what happened.
Nothing is invented: a series with too little data is marked, not forecast. Statistics describe data, not causes."""
import json, os, math, glob, random, zlib, datetime as dt, collections, statistics, sys
H = os.path.dirname(os.path.abspath(__file__)); P = lambda *f: os.path.join(H, *f)
NOW = dt.datetime.now(dt.timezone.utc); TODAY = NOW.date()
def load(f, d=None):
    try: return json.load(open(P(f), encoding="utf-8"))
    except Exception: return d
def D(s): return dt.date.fromisoformat(s)
def ds(d): return d.isoformat()
# ---------- statistics ----------
def ncdf(z): return .5 * (1 + math.erf(z / math.sqrt(2)))
def p2(z): return 2 * (1 - ncdf(abs(z)))
def betacf(a, b, x):
    qab, qap, qam = a + b, a + 1, a - 1; c = 1.0; d = 1 - qab * x / qap
    d = 1e-30 if abs(d) < 1e-30 else d; d = 1 / d; h = d
    for m in range(1, 200):
        m2 = 2 * m; aa = m * (b - m) * x / ((qam + m2) * (a + m2)); d = 1 + aa * d; d = 1e-30 if abs(d) < 1e-30 else d
        c = 1 + aa / c; c = 1e-30 if abs(c) < 1e-30 else c; d = 1 / d; h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)); d = 1 + aa * d; d = 1e-30 if abs(d) < 1e-30 else d
        c = 1 + aa / c; c = 1e-30 if abs(c) < 1e-30 else c; d = 1 / d; de = d * c; h *= de
        if abs(de - 1) < 3e-9: break
    return h
def betai(a, b, x):
    if x <= 0: return 0.0
    if x >= 1: return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x))
    return bt * betacf(a, b, x) / a if x < (a + 1) / (a + b + 2) else 1 - bt * betacf(b, a, 1 - x) / b
def t_p2(t, df): return betai(df / 2, .5, df / (df + t * t)) if df > 0 else 1.0
def pois_sf(k, lam):  # P(X >= k)
    if k <= 0: return 1.0
    s = 0.0; term = math.exp(-lam)
    for i in range(k): s += term; term *= lam / (i + 1)
    return max(0.0, 1 - s)
def pois_cdf(k, lam):  # P(X <= k)
    s = 0.0; term = math.exp(-lam)
    for i in range(k + 1): s += term; term *= lam / (i + 1)
    return min(1.0, s)
def mean(x): return sum(x) / len(x) if x else 0.0
def sd(x):
    if len(x) < 2: return 0.0
    m = mean(x); return math.sqrt(sum((a - m) ** 2 for a in x) / (len(x) - 1))
def mk(v):
    n = len(v)
    if n < 8: return None
    S = 0
    for i in range(n - 1):
        for j in range(i + 1, n): S += (v[j] > v[i]) - (v[j] < v[i])
    cnt = collections.Counter(v); vr = (n * (n - 1) * (2 * n + 5) - sum(t * (t - 1) * (2 * t + 5) for t in cnt.values() if t > 1)) / 18
    if vr <= 0: return None
    z = (S - (S > 0) + (S < 0)) / math.sqrt(vr)
    sl = sorted((v[j] - v[i]) / (j - i) for i in range(n - 1) for j in range(i + 1, n))
    return {"tau": S / (n * (n - 1) / 2), "p": p2(z), "sen": sl[len(sl) // 2]}
def cusum(v, seed, min_seg=7, perms=150):
    n = len(v)
    if n < 2 * min_seg + 2 or sd(v) == 0: return None
    def best(x):
        m = mean(x); c = 0.0; bk, bv = 0, 0.0
        for k in range(n - 1):
            c += x[k] - m
            if min_seg <= k + 1 <= n - min_seg and abs(c) > bv: bv, bk = abs(c), k + 1
        return bk, bv
    k, obs = best(v); rng = random.Random(seed); ge = 0; w = list(v)
    for _ in range(perms):
        rng.shuffle(w)
        if best(w)[1] >= obs: ge += 1
    a, b = mean(v[:k]), mean(v[k:])
    return {"k": k, "p": (ge + 1) / (perms + 1), "before": a, "after": b}
def bh(ps):  # Benjamini-Hochberg q-values
    idx = sorted(range(len(ps)), key=lambda i: ps[i]); m = len(ps); q = [1.0] * m; prev = 1.0
    for rank in range(m, 0, -1):
        i = idx[rank - 1]; prev = min(prev, ps[i] * m / rank); q[i] = prev
    return q
# ---------- series catalog ----------
S = {}
def add(i, label, dom, kind, start, vals, unit="", extra=None):
    S[i] = {"l": label, "dom": dom, "kind": kind, "s": ds(start), "v": vals, "u": unit}
    if extra: S[i].update(extra)
def daily(counter, start, end):
    n = (end - start).days + 1; return [counter.get(ds(start + dt.timedelta(days=i)), 0) for i in range(n)]
# KEV
kev = load("kev.json", {}).get("vulnerabilities", [])
if kev:
    first = D(min(x["dateAdded"] for x in kev)); last = D(max(x["dateAdded"] for x in kev)); end = min(last, TODAY)
    allc = collections.Counter(x["dateAdded"] for x in kev)
    add("kev:total", "CISA KEV additions (all)", "kev", "count", first, daily(allc, first, end), "per day")
    s2 = max(first, end - dt.timedelta(days=539))
    add("kev:ransomware", "KEV additions flagged as used by ransomware", "kev", "count", s2, daily(collections.Counter(x["dateAdded"] for x in kev if x.get("knownRansomwareCampaignUse") == "Known"), s2, end), "per day")
    vc = collections.Counter(x.get("vendorProject") for x in kev if x["dateAdded"] >= ds(s2)); cw = collections.Counter(c for x in kev if x["dateAdded"] >= ds(s2) for c in (x.get("cwes") or []))
    for v, n in vc.most_common(30):
        if n >= 8 and v: add("kev:v:" + v, "KEV additions, vendor " + v, "kev", "count", s2, daily(collections.Counter(x["dateAdded"] for x in kev if x.get("vendorProject") == v), s2, end), "per day")
    for c, n in cw.most_common(20):
        if n >= 8: add("kev:cwe:" + c, "KEV additions, weakness " + c, "kev", "count", s2, daily(collections.Counter(x["dateAdded"] for x in kev if c in (x.get("cwes") or [])), s2, end), "per day")
# Ransomware (aggregate counts only; raw rows never leave threat_private.json)
rw = (load("threat_private.json", {}) or {}).get("rw", {}); rows = list(rw.values()) if isinstance(rw, dict) else list(rw)
rows = [r for r in rows if r.get("d")]
try:
    import datalab_links as LK
    rows = LK.resolve_rows(rows)
except Exception as e:
    LK = None; print("datalab: relationship layer unavailable (%s), running without it" % e)
if rows:
    dmax = min(max(D(r["d"]) for r in rows), TODAY - dt.timedelta(days=1)); dmin = max(min(D(r["d"]) for r in rows), dmax - dt.timedelta(days=89))
    rows = [r for r in rows if dmin <= D(r["d"]) <= dmax]
    add("rw:total", "Ransomware leak-site claims (all)", "rw", "count", dmin, daily(collections.Counter(r["d"] for r in rows), dmin, dmax), "per day")
    for key, lab, mn in (("g", "group", 20), ("country", "country", 20), ("sector", "sector", 25)):
        tc = collections.Counter(r.get(key) for r in rows if r.get(key))
        for v, n in tc.most_common(45):
            if n < mn: break
            add("rw:%s:%s" % (key, v), "Ransomware claims, %s %s" % (lab, v), "rw", "count", dmin, daily(collections.Counter(r["d"] for r in rows if r.get(key) == v), dmin, dmax), "per day", {"iso": v} if key == "country" else None)
    by = collections.defaultdict(set); n_days = (dmax - dmin).days + 1
    for r in rows: by[r["d"]].add(r.get("g"))
    act = []
    for i in range(n_days):
        win = set()
        for j in range(max(0, i - 6), i + 1): win |= by.get(ds(dmin + dt.timedelta(days=j)), set())
        act.append(len(win))
    add("rw:active", "Distinct ransomware groups posting (7-day window)", "rw", "mean", dmin, act, "groups")
# GDELT relations
evf = sorted(glob.glob(P("relations_events", "2*.json")))
if len(evf) >= 20:
    days = [json.load(open(f)) for f in evf]; d0 = D(days[0]["d"]); d1 = D(days[-1]["d"]); n = (d1 - d0).days + 1; pos = {x["d"]: (D(x["d"]) - d0).days for x in days}
    pair = collections.defaultdict(lambda: [[None] * n, [None] * n, 0]); out = collections.defaultdict(lambda: [[0.0] * n, [0.0] * n, [0] * n, [0] * n]); inn = collections.defaultdict(lambda: [[0.0] * n, [0.0] * n, [0] * n, [0] * n])
    for x in days:
        i = pos[x["d"]]
        for k, v in x["p"].items():
            a, b = k.split(">"); ev, m, st, sg, cf = v
            if m <= 0 or ev <= 0: continue
            pr = pair[k]; pr[0][i] = round(st / m, 3); pr[1][i] = ev; pr[2] += ev
            for tbl, c in ((out, a), (inn, b)):
                t = tbl[c]; t[0][i] += st; t[1][i] += m; t[2][i] += ev; t[3][i] += cf
    nm = {}
    try: nm = json.load(open(P("layers", "country_boundaries.json"), encoding="utf-8")).get("names", {})
    except Exception: pass
    cn = lambda i: nm.get(i, i)
    top = sorted(pair.items(), key=lambda kv: -kv[1][2])[:140]
    for k, (tone, evs, tot) in top:
        if sum(1 for t in tone if t is not None) < 35: continue
        a, b = k.split(">"); add("g:tone:" + k, "Tone, %s toward %s" % (cn(a), cn(b)), "gdelt", "mean", d0, tone, "tone", {"iso": a, "iso2": b})
        add("g:ev:" + k, "Events, %s toward %s" % (cn(a), cn(b)), "gdelt", "count", d0, [e or 0 for e in evs], "events/day", {"iso": a, "iso2": b})
    for tbl, tag, lab in ((out, "out", "acting toward others"), (inn, "in", "as the target")):
        for c, (st, mm, ev, cf) in tbl.items():
            if sum(ev) < 2500 or not c: continue
            tone = [round(st[i] / mm[i], 3) if mm[i] > 0 else None for i in range(n)]
            if sum(1 for t in tone if t is not None) < 35: continue
            add("g:ctone:%s:%s" % (tag, c), "Tone, %s %s" % (cn(c), lab), "gdelt", "mean", d0, tone, "tone", {"iso": c})
            add("g:cev:%s:%s" % (tag, c), "Event volume, %s %s" % (cn(c), lab), "gdelt", "count", d0, ev, "events/day", {"iso": c})
            add("g:ccf:%s:%s" % (tag, c), "Conflict-event share, %s %s" % (cn(c), lab), "gdelt", "mean", d0, [round(cf[i] / ev[i] * 100, 2) if ev[i] > 0 else None for i in range(n)], "% of events", {"iso": c})
# ---------- analysis ----------
WIN = {"kev": (14, 90, 52), "rw": (7, 28, 12), "gdelt": (7, 30, 6)}  # recent days, baseline days, trend weeks
def clean(v):  # forward-fill gaps for change-point work
    o, last = [], None
    for x in v:
        if x is not None: last = x
        o.append(last)
    return [x for x in o if x is not None]
def analyze(i, s):
    v = list(s["v"]); rec_n, base_n, tw = WIN[s["dom"]]; res = {"id": i}
    if s["kind"] == "count": v = [x or 0 for x in v]
    n = len(v)
    if n < rec_n + 14: return None
    if s["kind"] == "count":
        rec = v[-rec_n:]; base = v[-(rec_n + base_n):-rec_n]; b = mean(base); phi = max(1.0, (sd(base) ** 2) / b) if b > 0 else 1.0; exp = b * rec_n; rs = sum(rec)
        res["sparse"] = b < 0.15
        if exp < 4: p = min(1, 2 * min(pois_sf(rs, max(exp, .05)), pois_cdf(rs, max(exp, .05))))
        else: p = p2((rs - exp) / math.sqrt(exp * phi))
        res.update({"rec": rs, "exp": round(exp, 2), "ratio": round((rs / rec_n) / b, 2) if b > 0 else None, "dir": 1 if rs > exp else -1 if rs < exp else 0, "p": p, "rn": rec_n, "bn": base_n, "phi": round(phi, 2), "eff": (rs - exp) / max(exp, 1)})
    else:
        rec = [x for x in v[-rec_n:] if x is not None]; base = [x for x in v[-(rec_n + base_n):-rec_n] if x is not None]
        if len(rec) < 4 or len(base) < 14: return None
        sb, sr = sd(base), sd(rec); se = math.sqrt(sb * sb / len(base) + sr * sr / len(rec)); res["sparse"] = False
        if se == 0: return None
        t = (mean(rec) - mean(base)) / se; dfw = (sb * sb / len(base) + sr * sr / len(rec)) ** 2 / ((sb * sb / len(base)) ** 2 / (len(base) - 1) + (sr * sr / len(rec)) ** 2 / (len(rec) - 1) + 1e-12)
        res.update({"rec": round(mean(rec), 3), "exp": round(mean(base), 3), "ratio": None, "dir": 1 if t > 0 else -1, "p": t_p2(t, max(2, dfw)), "rn": rec_n, "bn": base_n, "d": round((mean(rec) - mean(base)) / (sb or 1), 2), "eff": (mean(rec) - mean(base)) / (sb or 1)})
    # trend
    if s["kind"] == "count":
        wk = [sum(v[j:j + 7]) for j in range(n - 7 * min(tw, n // 7), n - 6, 7)] if n >= 56 else []
        unit = "wk"
    else: wk = [x for x in clean(v)[-45:]]; unit = "day"
    m = mk(wk) if len(wk) >= 8 else None
    if m: res.update({"tau": round(m["tau"], 2), "tp": m["p"], "sen": m["sen"], "tu": unit, "tn": len(wk), "tpct": round(100 * m["sen"] / mean(wk), 1) if mean(wk) else None})
    return res
results = {}; fam = collections.defaultdict(list)
for i, s in S.items():
    r = analyze(i, s)
    if r: r["dom"] = s["dom"]; r["kind"] = s["kind"]; results[i] = r; fam[(s["dom"], s["kind"])].append(i)
for k, ids in fam.items():
    ts = [i for i in ids if not results[i].get("sparse")]
    for key, pk in (("q", "p"), ("tq", "tp")):
        pp = [(i, results[i][pk]) for i in ts if pk in results[i]]
        if pp:
            for (i, _), q in zip(pp, bh([p for _, p in pp])): results[i][key] = q
for i, r in results.items():  # change point only where something is already hinting
    if r.get("p", 1) < .2 or r.get("tp", 1) < .2:
        s = S[i]; v = clean([x or 0 for x in s["v"]] if s["kind"] == "count" else s["v"])[-90:]
        c = cusum(v, zlib.crc32(i.encode()))
        if c and c["p"] <= .02:
            st = D(s["s"]) + dt.timedelta(days=len(s["v"]) - len(v) + c["k"]); r["cp"] = {"d": ds(st), "a": round(c["before"], 2), "b": round(c["after"], 2), "p": round(c["p"], 3)}
# ---------- forecasts (7-day horizon) with backtest skill ----------
HZ = 7
def f_methods(v, kind):
    def last_n(n): return v[-n:]
    M = {}
    if kind == "count":
        M["last7"] = lambda x: sum(x[-7:]); M["mean14"] = lambda x: mean(x[-14:]) * 7; M["mean28"] = lambda x: mean(x[-28:]) * 7
        def ew(x, al=.25):
            e = mean(x[:7]) if len(x) >= 7 else mean(x)
            for a in x: e = al * a + (1 - al) * e
            return e * 7
        M["ewma"] = ew
    else:
        M["last7"] = lambda x: mean(x[-7:]); M["mean14"] = lambda x: mean(x[-14:]); M["mean28"] = lambda x: mean(x[-28:])
    return M
def forecast(i, s):
    v = clean(s["v"]) if s["kind"] == "mean" else [x or 0 for x in s["v"]]; n = len(v)
    if n < 42: return {"status": "insufficient history (%d days)" % n}
    M = f_methods(v, s["kind"]); agg = (lambda x: sum(x)) if s["kind"] == "count" else (lambda x: mean(x))
    lo = max(28, n - 120); origins = list(range(lo, n - HZ + 1, 3)); err = {k: [] for k in M}; sgn = {k: [] for k in M}
    for t in origins:
        act = agg(v[t:t + HZ]); naive = M["last7"](v[:t])
        for k, f in M.items():
            e = act - f(v[:t]); err[k].append(e); sgn[k].append(((act - naive) > 0) == ((f(v[:t]) - naive) > 0) if k != "last7" else None)
    if len(origins) < 6: return {"status": "insufficient backtest (%d origins)" % len(origins)}
    mae = {k: mean([abs(e) for e in err[k]]) for k in M}; best = min(mae, key=lambda k: mae[k]); nv = mae["last7"] or 1e-9
    skill = 1 - mae[best] / nv if nv > 0 else 0.0; pt = M[best](v); es = sorted(err[best]); q = lambda p: es[min(len(es) - 1, max(0, int(round(p * (len(es) - 1)))))]
    lo10, hi90 = pt + q(.10), pt + q(.90)
    if s["kind"] == "count": pt, lo10, hi90 = max(0, pt), max(0, lo10), max(0, hi90)
    prev = agg(v[-HZ:]); sg = statistics.pstdev(err[best]) or 1e-9; pup = 1 - ncdf((prev - pt) / sg)
    return {"status": "ok", "method": best, "point": round(pt, 2), "lo": round(lo10, 2), "hi": round(hi90, 2), "prev": round(prev, 2), "pup": round(pup, 2), "skill": round(skill, 2), "mae": round(mae[best], 2), "n_bt": len(origins), "cover": round(sum(1 for e in err[best] if q(.10) <= e <= q(.90)) / len(err[best]), 2),
            "asof": ds(D(s["s"]) + dt.timedelta(days=len(s["v"]) - 1)), "agg": "sum" if s["kind"] == "count" else "mean"}
for i, r in results.items():
    if r.get("sparse"): continue
    flagged = r.get("q", 1) < .2 or r.get("tq", 1) < .2 or i in ("kev:total", "rw:total", "rw:active")
    if flagged: r["fc"] = forecast(i, S[i])
# ---------- findings ----------
def fmt(x, nd=1): return ("%d" % round(x)) if abs(x - round(x)) < 1e-9 or abs(x) >= 100 else ("%.*f" % (nd, x))
def score(r):
    q = min(r.get("q", 1), r.get("tq", 1)); return -math.log10(max(q, 1e-6)) * min(3, abs(r.get("eff", 0)) + .3)
sig = [(i, r) for i, r in results.items() if not r.get("sparse") and (r.get("q", 1) < .05 or r.get("tq", 1) < .05)]
sig.sort(key=lambda kv: -score(kv[1])); finds = []; used = set()
for i, r in sig:
    s = S[i]; key = (s["dom"], s.get("iso") or i.split(":")[1] if ":" in i else i)
    if s["dom"] == "gdelt" and key in used and len([1 for f in finds if f["dom"] == "gdelt"]) >= 3 and s["kind"] == "mean": pass
    if key in used and s["dom"] != "kev": continue
    used.add(key); parts = []; adverse = False
    if r.get("q", 1) < .05:
        w = "last %d days" % r["rn"]
        if s["kind"] == "count": parts.append("%s %s in the %s versus about %s expected from the prior %d days (%sx), q=%.3f." % (fmt(r["rec"]), {"rw":"claims","gdelt":"events","kev":"additions"}[s["dom"]], w, fmt(r["exp"]), r["bn"], fmt(r["ratio"], 1) if r.get("ratio") else "n/a", r["q"]))
        else: parts.append("Average %s over the %s was %s against %s over the prior %d days (%+.1f standard deviations), q=%.3f." % (s["l"].split(",")[0].lower() if s["dom"]=="gdelt" else s["u"], w, fmt(r["rec"], 2), fmt(r["exp"], 2), r["bn"], r["d"], r["q"]))
        adverse = (r["dir"] > 0 and (s["kind"] == "count" or "conflict" in s["l"].lower())) or (r["dir"] < 0 and s["u"] == "tone")
    if r.get("tq", 1) < .05 and r.get("tpct") is not None: parts.append("Trend over %d %ss: %s%.1f%% per %s (Mann-Kendall tau %.2f, q=%.3f)." % (r["tn"], r["tu"], "+" if r["tpct"] >= 0 else "", r["tpct"], r["tu"], r["tau"], r["tq"]) if s["kind"] == "count" else "Trend over %d days: tau %.2f (q=%.3f)." % (r["tn"], r["tau"], r["tq"]))
    if r.get("cp"): parts.append("A shift is detected around %s: average moved from %s to %s per day (permutation p=%.3f)." % (r["cp"]["d"], fmt(r["cp"]["a"], 2), fmt(r["cp"]["b"], 2), r["cp"]["p"]))
    f = r.get("fc"); pred = None
    if f and f.get("status") == "ok":
        pred = "Next 7 days: about %s %s (80%% range %s to %s). Backtest: %s than a simple last-week forecast by %d%% over %d tests." % (fmt(f["point"], 1), "in total" if f["agg"] == "sum" else "on average", fmt(f["lo"], 1), fmt(f["hi"], 1), "better" if f["skill"] > 0 else "no better", abs(round(f["skill"] * 100)), f["n_bt"]) if f["skill"] > 0 else "Next 7 days: about %s (80%% range %s to %s). No forecast skill over a simple last-week forecast in the backtest, so treat this as persistence only." % (fmt(f["point"], 1), fmt(f["lo"], 1), fmt(f["hi"], 1))
    finds.append({"id": i, "label": s["l"], "dom": s["dom"], "text": " ".join(parts), "pred": pred, "adverse": adverse, "score": round(score(r), 2)})
    if len(finds) >= (60 if LK else 18): break
aside = []; graph = {"links": [], "audit": []}; CTX = {"sd": sd, "p2": p2, "pois_sf": pois_sf, "pois_cdf": pois_cdf, "t_p2": t_p2}
NAMES = (load("layers/country_boundaries.json", {}) or {}).get("names", {})
if LK:
    try: finds, aside, graph = LK.refine(finds, S, results, rows, kev, CTX, bh, NAMES)
    except Exception as e: print("datalab: relationship layer failed (%r), findings left unfiltered" % e); LK = None
finds = finds[:18]; aside = aside[:25]
# ---------- convergence ----------
conv_ok = {}
conv = collections.defaultdict(lambda: {"flags": []})
for i, r in results.items():
    s = S[i]
    if r.get("sparse") or s["dom"] == "kev" or r.get("q", 1) >= .1: continue
    isos = [x for x in (s.get("iso"), s.get("iso2")) if x]
    if not isos: continue
    pr = i.startswith("g:tone:") or i.startswith("g:ev:")
    if s["kind"] == "count": bad = r["dir"] > 0
    elif s.get("u") == "tone": bad = r["dir"] < 0
    else: bad = r["dir"] > 0 and "Conflict" in s["l"]
    if bad and LK and not LK.convergence_flags_ok(i, s, r, rows, CTX, conv_ok): continue
    if bad:
        for iso in isos: conv[iso]["flags"].append({"dom": s["dom"], "id": i, "l": s["l"], "q": round(r["q"], 3), "ratio": r.get("ratio")})
convl = []
for iso, c in conv.items():
    doms = {f["dom"] for f in c["flags"]}
    ind = LK.independent(c["flags"]) if LK else len(c["flags"])
    if len(doms) >= 2 or ind >= 3:
        c["flags"].sort(key=lambda f: f["q"])
        how = (LK.cross_source(S, iso, CTX) if len(doms) >= 2 else "%d separate signals from one source. They share a country, which alone does not connect them." % ind) if LK else ""
        convl.append({"how": how, "iso": iso, "name": nm.get(iso, iso) if 'nm' in dir() else iso, "domains": sorted(doms), "n": ind, "flags": c["flags"][:8]})
convl.sort(key=lambda x: (-len(x["domains"]), -x["n"]))
# ---------- forecast track record ----------
logf = P("datalab_log.json"); log = load("datalab_log.json", {"items": []}); items = log.get("items", []); today = ds(TODAY)
have = {(x["id"], x["made"]) for x in items}
for f in finds[:40]:
    fc = results[f["id"]].get("fc")
    if fc and fc.get("status") == "ok" and (f["id"], today) not in have:
        end = ds(D(fc["asof"]) + dt.timedelta(days=HZ)); items.append({"id": f["id"], "made": today, "start": ds(D(fc["asof"]) + dt.timedelta(days=1)), "end": end, "point": fc["point"], "lo": fc["lo"], "hi": fc["hi"], "agg": fc["agg"], "prev": fc["prev"], "method": fc["method"], "actual": None})
settled = 0
for x in items:
    if x["actual"] is None and x["id"] in S:
        s = S[x["id"]]; s0 = D(s["s"]); lastd = s0 + dt.timedelta(days=len(s["v"]) - 1)
        if lastd >= D(x["end"]):
            a = (D(x["start"]) - s0).days; w = s["v"][a:a + HZ]
            if len(w) == HZ and all(t is not None for t in w) or (s["kind"] == "count" and len(w) == HZ):
                w = [t or 0 for t in w]; x["actual"] = round(sum(w) if x["agg"] == "sum" else mean(w), 2); settled += 1
items = items[-600:]; json.dump({"items": items}, open(logf, "w"), separators=(",", ":"))
done = [x for x in items if x["actual"] is not None]
rec = {"n": len(done), "inside": round(mean([1.0 if x["lo"] <= x["actual"] <= x["hi"] else 0.0 for x in done]), 2) if done else None,
       "beat_naive": round(mean([1.0 if abs(x["actual"] - x["point"]) < abs(x["actual"] - x["prev"]) else 0.0 for x in done]), 2) if done else None, "open": len([x for x in items if x["actual"] is None])}
# ---------- output ----------
keep = {i: S[i] for i in S}
out = {"built": NOW.strftime("%Y-%m-%dT%H:%MZ"), "series": keep, "res": {i: {k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()} for i, r in results.items()},
       "findings": finds, "set_aside": aside, "graph": graph, "convergence": convl[:25], "record": rec,
       "summary": {"series": len(S), "tested": len(results), "sig_level": sum(1 for r in results.values() if r.get("q", 1) < .05 and not r.get("sparse")), "sig_trend": sum(1 for r in results.values() if r.get("tq", 1) < .05 and not r.get("sparse")), "forecasts": sum(1 for r in results.values() if r.get("fc", {}).get("status") == "ok"), "skilled": sum(1 for r in results.values() if r.get("fc", {}).get("status") == "ok" and r["fc"]["skill"] > 0)},
       "method": {"level": "Recent window vs the preceding baseline. Counts: overdispersion-adjusted normal test (exact Poisson when fewer than 4 expected). Means: Welch t-test.", "trend": "Mann-Kendall test with Sen slope on weekly sums (counts) or daily values (means).", "shift": "CUSUM change-point with a 150-draw permutation p-value, run only on series already showing a signal.", "fdr": "Benjamini-Hochberg q-values within each source and series type, so q<0.05 means about 5% of such flags are expected to be false alarms.", "forecast": "7-day horizon. Candidate methods compared by rolling-origin backtest; the best is shown with its skill against a last-7-days forecast. Intervals come from backtest errors.", "windows": WIN, "limits": "Counts of claims and events reflect reporting, not ground truth. GDELT tone is media-derived. Short histories give weak tests. Correlation is not cause."}}
tmp = P("datalab.json.tmp"); json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, P("datalab.json"))
print("datalab: %d series, %d tested, %d level-significant, %d trend-significant, %d forecasts (%d skilled), %d findings, %d convergence, settled %d, %.0f KB" % (len(S), len(results), out["summary"]["sig_level"], out["summary"]["sig_trend"], out["summary"]["forecasts"], out["summary"]["skilled"], len(finds), len(convl), settled, os.path.getsize(P("datalab.json")) / 1024))
# ---------- relationship graph (entities, paths, new links, scorecard) ----------
try:
    import datalab_graph; datalab_graph.main()
except Exception as e: print("datalab: relationship graph failed (%r); the rest of the Data Lab is unaffected" % e)
