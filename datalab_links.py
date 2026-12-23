"""Relationship layer for the Data Lab (standard library only; imported by build_datalab.py).

Modelled on the way Palantir's Ontology relates data:
  objects   - ransomware groups, countries, sectors, vendors, weakness classes
  links     - a typed relationship between two objects, kept only with evidence (count, days seen, lift, q-value)
  resolution- spellings of one object are merged, and two findings that are one event become one finding
  search around - a finding is opened up along its links to see which object actually produced it
Anything that only shares a label, sits on one day or comes from one actor's dump is set aside with the reason, not deleted.
"""
import math, re, random, datetime as dt, collections as C
JUNK = {"", "not found", "other", "unknown", "n/a", "none", "nvd-cwe-noinfo", "nvd-cwe-other"}
MIN_N, MIN_DAYS, MIN_LIFT, MAX_Q = 5, 3, 1.5, 0.05

def _key(s): return re.sub(r"[^a-z0-9]", "", str(s or "").casefold())
def _date(s): return dt.date.fromisoformat(s).strftime("%b %d").replace(" 0", " ")

def resolve_rows(rows, fields=("g",)):
    """Merge case/punctuation variants of a name onto its most common spelling."""
    out = [dict(r) for r in rows]
    for f in fields:
        seen = C.defaultdict(C.Counter)
        for r in out:
            if r.get(f) and _key(r[f]): seen[_key(r[f])][r[f]] += 1
        for r in out:
            if r.get(f) and _key(r[f]): r[f] = seen[_key(r[f])].most_common(1)[0][0]
    return out

def _hyper_sf(k, N, K, n):
    """P(X >= k) for a hypergeometric draw (one-sided Fisher exact test)."""
    lc = lambda a, b: math.lgamma(a + 1) - math.lgamma(b + 1) - math.lgamma(a - b + 1)
    den = lc(N, n)
    return min(1.0, sum(math.exp(lc(K, i) + lc(N - K, n - i) - den) for i in range(k, min(K, n) + 1) if n - i <= N - K))

def affinity_links(records, ta, tb, rel, source, bh):
    """records: (a, b, day). Test every observed a-b pair against chance co-occurrence."""
    records = [(a, b, d) for a, b, d in records if str(a or "").casefold() not in JUNK and str(b or "").casefold() not in JUNK]
    N = len(records)
    A = C.Counter(a for a, _, _ in records); B = C.Counter(b for _, b, _ in records)
    AB = C.Counter((a, b) for a, b, _ in records); days = C.defaultdict(set)
    for a, b, d in records: days[(a, b)].add(d)
    cand = [(p, n) for p, n in AB.items() if n >= 3]
    qs = bh([_hyper_sf(n, N, A[p[0]], B[p[1]]) for p, n in cand]) if cand else []
    kept, drop = [], C.Counter(); drop["fewer than 3 records"] = len(AB) - len(cand)
    for (p, n), q in zip(cand, qs):
        lift = n * N / (A[p[0]] * B[p[1]])
        if q > MAX_Q or lift < MIN_LIFT: drop["no more often than chance"] += 1
        elif n < MIN_N: drop["too few records to publish"] += 1
        elif len(days[p]) < MIN_DAYS: drop["seen on fewer than 3 days (likely one dump)"] += 1
        else: kept.append({"a": p[0], "ta": ta, "b": p[1], "tb": tb, "rel": rel, "n": n, "of": A[p[0]], "days": len(days[p]), "lift": round(lift, 1), "q": round(q, 4), "src": source})
    kept.sort(key=lambda x: (x["q"], -x["n"]))
    return kept, {"rel": rel, "seen": len(AB), "kept": len(kept), "dropped": {k: v for k, v in drop.items() if v}}

def _count_test(rec, base, ctx):
    rn, bn = len(rec), len(base); b = sum(base) / bn
    phi = max(1.0, (ctx["sd"](base) ** 2) / b) if b > 0 else 1.0
    exp = b * rn; rs = sum(rec)
    if exp < 4: p = min(1, 2 * min(ctx["pois_sf"](rs, max(exp, .05)), ctx["pois_cdf"](rs, max(exp, .05))))
    else: p = ctx["p2"]((rs - exp) / math.sqrt(exp * phi))
    return rs, exp, p

def _holds(rec, base, ctx):
    rs, exp, p = _count_test(rec, base, ctx)
    return rs >= MIN_N and rs >= 1.5 * max(exp, .5) and p < .05, rs, exp

def examine(i, s, r, rows, ctx):
    """For a count series that jumped, ask what produced the jump. Returns None or {verdict, note}."""
    if s["kind"] != "count" or r.get("q", 1) >= .05 or r.get("dir") != 1 or s["dom"] == "kev": return None
    rn, bn = r["rn"], r["bn"]; v = [x or 0 for x in s["v"]]; rec, base = v[-rn:], v[-(rn + bn):-rn]
    d0 = dt.date.fromisoformat(s["s"]); r0 = d0 + dt.timedelta(days=len(v) - rn); tot = sum(rec)
    if not tot: return None
    ti = max(range(rn), key=lambda j: rec[j]); peak = rec[ti]; day = _date((r0 + dt.timedelta(days=ti)).isoformat())
    noun = "claims" if s["dom"] == "rw" else "events"
    parts = i.split(":", 2)
    if s["dom"] == "rw" and len(parts) == 3 and parts[1] in ("country", "sector"):
        f, val = parts[1], parts[2]
        mine = [x for x in rows if x.get(f) == val]
        rc = C.Counter(x.get("g") for x in mine if x["d"] >= r0.isoformat())
        if rc:
            g, gn = rc.most_common(1)[0]
            if g and gn / tot >= .25:
                ser = C.Counter(x["d"] for x in mine if x.get("g") != g)
                w = [ser.get((d0 + dt.timedelta(days=j)).isoformat(), 0) for j in range(len(v))]
                ok, rs, exp = _holds(w[-rn:], w[-(rn + bn):-rn], ctx)
                if not ok:
                    return {"verdict": "one actor", "driver": "rw:g:" + g, "note": "%d of the %d claims were posted by one group, %s. Without that group there are %d against about %.1f expected, which is not a significant rise, so there is no good evidence of a wider one." % (gn, tot, g, rs, exp)}
                v2rec = w[-rn:]; j = max(range(rn), key=lambda k: v2rec[k]); trimmed = list(v2rec); trimmed[j] = sorted(v2rec)[rn // 2]
                if not _holds(trimmed, w[-(rn + bn):-rn], ctx)[0]:
                    return {"verdict": "one-day burst", "driver": "rw:g:" + g, "note": "%d of the %d claims were posted by %s, and what is left depends on a single day. Treat it as a posting burst until it repeats." % (gn, tot, g)}
                return {"verdict": "holds", "driver": "rw:g:" + g, "note": "%s posted %d of the %d claims, but the rise remains without that group: %d against about %.1f expected." % (g, gn, tot, rs, exp)}
    trimmed = list(rec); trimmed[ti] = sorted(rec)[rn // 2]
    if not _holds(trimmed, base, ctx)[0]:
        return {"verdict": "one-day burst", "note": "%d of the %d %s landed on %s. With that day set to a typical day the rise is no longer significant." % (peak, tot, noun, day)}
    return {"verdict": "holds", "note": "The rise remains when its biggest single day (%s) is taken out." % day}

def _pearson(x, y):
    n = len(x); mx, my = sum(x) / n, sum(y) / n
    sxx = sum((a - mx) ** 2 for a in x); syy = sum((b - my) ** 2 for b in y)
    if sxx <= 0 or syy <= 0: return None
    return sum((a - mx) * (b - my) for a, b in zip(x, y)) / math.sqrt(sxx * syy)

def _ranks(x):
    o = sorted(range(len(x)), key=lambda i: x[i]); r = [0.0] * len(x); i = 0
    while i < len(o):
        j = i
        while j + 1 < len(o) and x[o[j + 1]] == x[o[i]]: j += 1
        for k in range(i, j + 1): r[o[k]] = (i + j) / 2
        i = j + 1
    return r

def comovement(S, ids, ctx, bh, days=45):
    """Which flagged GDELT pair series rise and fall on the same days, after removing each day's overall news volume."""
    pool = [i for i, s in S.items() if i.startswith("g:ev:")]
    if len(pool) < 10: return []
    n = len(S[pool[0]]["v"]); tot = [sum((S[i]["v"][j] or 0) for i in pool) or 1 for j in range(n)]
    def resid(i):
        sh = [(S[i]["v"][j] or 0) / tot[j] for j in range(n)][-(days + 1):]
        return _ranks([b - a for a, b in zip(sh, sh[1:])])
    ids = [i for i in ids if i in pool]; R = {i: resid(i) for i in ids}; cand = []
    for x in range(len(ids)):
        for y in range(x + 1, len(ids)):
            r = _pearson(R[ids[x]], R[ids[y]])
            if r is None: continue
            m = len(R[ids[x]]); t = r * math.sqrt((m - 2) / max(1e-9, 1 - r * r))
            cand.append((ids[x], ids[y], r, ctx["t_p2"](t, m - 2)))
    if not cand: return []
    qs = bh([c[3] for c in cand])
    return [{"a": a, "b": b, "r": round(r, 2), "q": round(q, 4)} for (a, b, r, _), q in zip(cand, qs) if q < MAX_Q and r >= .4]

def refine(finds, S, results, rows, kev, ctx, bh, names):
    """Split findings into (kept, set_aside), merge two-way duplicates, attach related findings."""
    kept, aside, by = [], [], {}
    for f in finds:
        p3 = f["id"].split(":", 2)
        if f["dom"] == "rw" and len(p3) == 3 and p3[2].casefold() in JUNK:
            f["pred"] = None; f["check"] = {"verdict": "no subject", "note": "These are claims the source could not assign a %s. They do not belong together, so a rise in them relates to nothing." % p3[1]}; aside.append(f); continue
        ex = examine(f["id"], S[f["id"]], results[f["id"]], rows, ctx)
        if ex:
            f["check"] = ex
            if ex["verdict"] != "holds":
                f["pred"] = None; aside.append(f); continue
        s = S[f["id"]]
        if f["id"].startswith(("g:ev:", "g:tone:")):
            k = (f["id"].rsplit(":", 1)[0], frozenset((s["iso"], s["iso2"])), results[f["id"]].get("dir"))
            if k in by:
                p = by[k]; p.setdefault("merged", []).append({"id": f["id"], "label": f["label"], "text": f["text"]}); continue
            by[k] = f
        kept.append(f)
    for f in kept:
        if f.get("merged"):
            s = S[f["id"]]; what = "Events" if f["id"].startswith("g:ev:") else "Tone"
            f["merged"].insert(0, {"id": f["id"], "label": f["label"], "text": f["text"]})
            f["label"] = "%s between %s and %s" % (what, names.get(s["iso"], s["iso"]), names.get(s["iso2"], s["iso2"]))
    owner = {}
    for f in kept:
        for m in f.get("merged") or [{"id": f["id"]}]: owner[m["id"]] = f
    seen = set()
    for l in sorted(comovement(S, list(owner), ctx, bh), key=lambda l: -l["r"]):
        fa, fb = owner[l["a"]], owner[l["b"]]
        if fa is fb or (id(fa), id(fb)) in seen: continue
        seen.add((id(fa), id(fb))); seen.add((id(fb), id(fa)))
        for me, other in ((fa, fb), (fb, fa)):
            me.setdefault("related", []).append({"id": other["id"], "label": other["label"], "why": "day-to-day changes move together (rank correlation %.2f, q=%.3f)" % (l["r"], l["q"])})
    links, audit = [], []
    def add(*a):
        k, st = affinity_links(*a, bh); links.extend(k); audit.append(st)
    if rows:
        src = "ransomware leak-site claims, %s to %s" % (min(x["d"] for x in rows), max(x["d"] for x in rows))
        add([(x.get("g"), x.get("country"), x["d"]) for x in rows], "group", "country", "targets country", src)
        add([(x.get("g"), x.get("sector"), x["d"]) for x in rows], "group", "sector", "targets sector", src)
        add([(x.get("country"), x.get("sector"), x["d"]) for x in rows], "country", "sector", "claims concentrate in", src)
    if kev:
        add([(x.get("vendorProject"), c, x["dateAdded"]) for x in kev for c in (x.get("cwes") or [])], "vendor", "weakness", "exploited through", "CISA KEV catalog")
        add([(x.get("vendorProject"), "Used by ransomware" if x.get("knownRansomwareCampaignUse") == "Known" else "No known ransomware use", x["dateAdded"]) for x in kev], "vendor", "ransomware use", "flaws are", "CISA KEV catalog")
        links = [l for l in links if l["b"] != "No known ransomware use"]
    for l in links:
        for side in ("a", "b"):
            if l["t" + side] == "country": l[side] = names.get(l[side], l[side])
    return kept, aside, {"links": links, "audit": audit, "rules": "A link is kept only if it has at least %d records on at least %d different days, is at least %sx more common than chance, and survives a one-sided Fisher exact test with false-discovery control (q below %s)." % (MIN_N, MIN_DAYS, MIN_LIFT, MAX_Q)}

def convergence_flags_ok(i, s, r, rows, ctx, cache):
    """A flag may count toward country convergence only if its own jump holds up."""
    if i not in cache:
        ex = examine(i, s, r, rows, ctx); cache[i] = not ex or ex["verdict"] == "holds"
    return cache[i]

def cross_source(S, iso, ctx):
    """When a country is flagged by two sources, test whether the two actually move together."""
    a, b = S.get("rw:country:" + iso), S.get("g:cev:in:" + iso)
    if not a or not b: return "Flagged in both sources for the same country. Not enough daily history to test whether they are connected."
    a0, b0 = dt.date.fromisoformat(a["s"]), dt.date.fromisoformat(b["s"]); lo = max(a0, b0)
    n = min((a0 - lo).days + len(a["v"]), (b0 - lo).days + len(b["v"]))
    if n < 30: return "Flagged in both sources for the same country. Not enough overlapping days to test whether they are connected."
    def d(s, s0):
        v = [x or 0 for x in s["v"]][(lo - s0).days:(lo - s0).days + n]; return _ranks([q - p for p, q in zip(v, v[1:])])
    r = _pearson(d(a, a0), d(b, b0))
    if r is None: return "Flagged in both sources for the same country. No test was possible."
    m = n - 1; p = ctx["t_p2"](r * math.sqrt((m - 2) / max(1e-9, 1 - r * r)), m - 2)
    if p < .05 and r > 0: return "Ransomware claims and news events about this country also move together day to day (rank correlation %.2f, p=%.3f, %d days). That is still not proof one drives the other." % (r, p, n)
    return "Same country only. Over %d days, ransomware claims and news events here show no day-to-day relationship (rank correlation %.2f, p=%.2f), so there is no evidence these are connected." % (n, r, p)

def independent(flags):
    """Count distinct pieces of evidence: both directions of a pair, and a country total plus its own pairs, are one stream."""
    ev = set()
    for f in flags:
        i = f["id"]
        if i.startswith(("g:ev:", "g:tone:")):
            t, p = i.rsplit(":", 1); ev.add((t, frozenset(p.split(">"))))
        elif i.startswith(("g:cev:", "g:ctone:", "g:ccf:")): ev.add((i.split(":")[1], "country-total"))
        else: ev.add(i)
    pair_ev = any(isinstance(e, tuple) and e[0] == "g:ev" for e in ev)
    if pair_ev: ev.discard(("cev", "country-total"))
    return len(ev)
