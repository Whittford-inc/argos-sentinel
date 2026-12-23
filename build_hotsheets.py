#!/usr/bin/env python3
"""Country hot sheets for Argos Sentinel: for each country, what is going on and why it matters, in plain sentences, with the numbers
behind every statement. Written to hotsheets.json and shown by hotsheet.html (linked from the top of the country news dossier).
Built only from data Argos already holds (country risk, conflict events, news, country-pair tone, ransomware claims, outages, trade,
alerts, forecasts). The 'why it matters' lines are rules applied to those numbers, not a person's judgement; each says which number
triggered it. Offline, stdlib only. Run: python3 build_hotsheets.py   (update_all.py runs it after the country news is built)"""
import json, os, datetime as dt, collections
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
NOW = dt.datetime.now(dt.timezone.utc)
def jl(f, d=None):
    try: return json.load(open(f, encoding="utf-8"))
    except Exception: return d
risk = jl("country_risk.json", {}); R = {c["iso"]: c for c in risk.get("countries", [])}
_m = risk.get("model", {}) or {}
SHOW_P7 = int(_m.get("graded") or 0) >= 30 and _m.get("brier") is not None  # hide the 7-day probability until the model has a track record
cn = jl("country_news_full.json", {}); CC = cn.get("cc", {}); catn = {c[0]: c[1] for c in cn.get("cats", [])}
hist = jl("conflicts_history.json", {}); mx = jl("relations_matrix.json", {}); idx = jl("relations_index.json", {})
tf = jl("threat_feeds.json", {}).get("feeds", {}); al = jl("alerts.json", {}).get("alerts", []); tr = jl("trade.json", {}); i3 = jl("iso3.json", {})
pred = jl("predictions.json", {}); hz = jl("hazards.json", {})
name = {k: v["n"] for k, v in idx.items()}
for k, v in CC.items(): name.setdefault(k, v["n"])
for k, v in R.items(): name.setdefault(k, v["name"])
iso_by_name = {v.lower(): k for k, v in name.items()}
back3 = {v: k for k, v in i3.items()}   # ISO3 -> ISO2
# conflict events per country name
ev = collections.defaultdict(list)
if hist.get("r"):
    now = max(r[2] for r in hist["r"])
    for r in hist["r"]:
        cname = hist["c"][r[4]] if r[4] < len(hist["c"]) else ""
        if cname: ev[cname].append(r)
else: now = 0
# pair tone rows per country
pairs = collections.defaultdict(list)
for r in mx.get("rows", []):
    a, b, n, t, g, cp = r[:6]; pt = r[6] if len(r) > 6 else None
    if a == b or n < 50: continue
    pairs[a].append((b, n, t, cp, pt)); pairs[b].append((a, n, t, cp, pt))
rw = tf.get("ransomware", {}); rwitems = rw.get("items", []) if rw.get("ok") else []
ioda = tf.get("ioda", {}); idi = ioda.get("items", []) if ioda.get("ok") else []
def lvl(x, a, b): return "high" if x >= b else "elevated" if x >= a else "low"
sheets = {}
for iso in sorted(name):
    nm = name[iso]; go = []; why = []; src = []; sig = collections.OrderedDict()
    c = R.get(iso)
    if c:
        go.append("Argos risk score %.0f of 100 (cyber %.0f, physical %.0f)%s%s." % (c["total"], c["cyber"], c["physical"], (", %+.1f since yesterday" % c["d_total"]) if c.get("d_total") else "", ("; model chance of a 10-point rise within 7 days: %d%%" % (c.get("p7") or 0)) if SHOW_P7 else ""))
        top = sorted([s for s in c.get("signals", []) if s.get("norm", 0) >= 50], key=lambda s: -s["norm"] * s["weight"])[:3]
        if top: go.append("Strongest signals: " + "; ".join("%s (%s)" % (s["name"], ("%g" % s["count"])) for s in top) + ".")
        src.append("country-risk.html")
        if c["cyber"] >= 40: why.append(("cyber", "Cyber score is %.0f: exposed organisations and suppliers there face above-average attack activity (rule: cyber score 40 or more)." % c["cyber"]))
        if c["physical"] >= 50: why.append(("physical", "Physical score is %.0f: staff, travel and logistics there face disruption risk (rule: physical score 50 or more)." % c["physical"]))
        if SHOW_P7 and (c.get("p7") or 0) >= 30: why.append(("trend", "The model gives a %d%% chance of a sharp rise in the next week, so check this country again before relying on today's picture (rule: 30%% or more)." % c["p7"]))
    E = ev.get(nm, [])
    if E:
        d1 = [r for r in E if r[2] > now - 1440]; d7 = [r for r in E if r[2] > now - 10080]
        pl = collections.Counter(r[5] for r in d1 if r[5]).most_common(3)
        go.append("Conflict reporting: %d events in the last 24 hours and %d in the last 7 days%s." % (len(d1), len(d7), (", mostly around " + ", ".join(p for p, _ in pl)) if pl else ""))
        src.append("conflicts.html")
        if len(d1) >= 10: why.append(("conflict", "%d conflict events in 24 hours means active violence; expect disruption to transport and services, and spill-over effects on neighbours and markets (rule: 10 or more events a day). Event data is auto-classified and unverified." % len(d1)))
    rec = CC.get(iso)
    if rec and rec.get("it"):
        rel = [x for x in rec["it"] if x[5]] or rec["it"]; cats = collections.Counter(x[1] for x in rel)
        go.append("News: %d recent headlines (%s)." % (rec.get("tot", len(rec["it"])), ", ".join("%s %d" % (catn.get(k, k), v) for k, v in cats.most_common(3))))
        sig["headlines"] = [{"d": x[0], "c": catn.get(x[1], x[1]), "t": x[3], "s": x[2], "u": x[4]} for x in rel[:6]]
        src.append("country news")
    bp = {}
    for p in pairs.get(iso, []):
        if p[0] not in bp or p[1] > bp[p[0]][1]: bp[p[0]] = p   # the matrix holds both directions of a pair; keep the larger sample
    P = sorted(bp.values(), key=lambda p: -p[1])[:60]
    if P:
        drops = sorted([p for p in P if p[4] is not None and p[4] - p[2] >= 1.0], key=lambda p: -(p[4] - p[2]))[:2]
        hot = sorted(P, key=lambda p: -p[3])[:2]
        for b, n, t, cp, pt in drops:
            go.append("Relations with %s soured: average event tone %.1f versus %.1f a month earlier (%d events)." % (name.get(b, b), t, pt, n))
            why.append(("relations", "Falling tone with %s can precede sanctions, expulsions or retaliation, which sometimes includes cyber activity (rule: tone fell 1.0 or more)." % name.get(b, b)))
        hh = [(b, n, cp) for b, n, t, cp, pt in hot if cp >= 20]
        if hh: go.append("Highest conflict share in its relations: " + "; ".join("%s (%.0f%% of %d events)" % (name.get(b, b), cp, n) for b, n, cp in hh) + ".")
        src.append("relations.html")
    rv = [x for x in rwitems if (x.get("country") or "").upper() == iso]
    if rv:
        sc = collections.Counter(); gp = collections.Counter()
        for x in rv:
            if x.get("sector"): sc[x["sector"]] += int(x.get("n") or 1)
            if x.get("g"): gp[x["g"]] += int(x.get("n") or 1)
        sc = sc.most_common(2); gp = gp.most_common(2)
        nrv = sum(int(x.get("n") or 1) for x in rv)
        go.append("Ransomware leak-site claims: %d recent victims%s%s (unverified)." % (nrv, (", sectors " + ", ".join(s for s, _ in sc)) if sc else "", (", groups " + ", ".join(g for g, _ in gp)) if gp else ""))
        src.append("ransomware.live")
        if nrv >= 3: why.append(("ransomware", "%d claimed ransomware victims recently: suppliers and partners there may be disrupted or have exposed data (rule: 3 or more)." % nrv))
    ou = [x for x in idi if x.get("t", "").upper().endswith("/" + iso) or x.get("t", "").upper() == iso]
    if ou:
        go.append("Internet outage signal detected in the last 24 hours."); why.append(("infrastructure", "An outage signal can mean an attack, a shutdown or physical damage; connectivity to this country may be unreliable."))
    t3 = next((k for k, v in i3.items() if v == iso), None); tx = (tr.get("x") or {}).get(t3) if t3 else None
    if tx and tx.get("t"):
        tp = tx.get("p", [])[:3]
        go.append("Goods exports $%.0f B (%s); top partners: %s." % (tx["t"], tr.get("y"), ", ".join("%s %.0f%%" % (name.get(i3.get(p), p), 100 * v / tx["t"]) for p, v in tp)))
        if tp and tx["t"] and tp[0][1] / tx["t"] >= 0.25: why.append(("economic", "%.0f%% of exports go to %s, so trouble there or between them hits this economy first (rule: one partner above 25%%)." % (100 * tp[0][1] / tx["t"], name.get(i3.get(tp[0][0]), tp[0][0]))))
    am = [a for a in al if nm in (a.get("countries") or [])]
    if am:
        go.append("Open Argos alerts: " + "; ".join(a["title"] for a in am[:3]) + ".")
        src.append("alerts.html")
    if not go: continue
    if not why: why.append(("baseline", "Nothing here crosses Argos's alert rules at the moment. Treat the numbers above as the baseline for spotting change."))
    sheets[iso] = {"n": nm, "go": go[:8], "why": [{"k": k, "t": t} for k, t in why][:6], "news": sig.get("headlines", []), "score": c["total"] if c else None, "level": lvl(c["total"], 40, 60) if c else None, "sources": sorted(set(src))}
out = {"built": NOW.strftime("%Y-%m-%dT%H:%MZ"), "note": "Generated from Argos data by fixed rules, not written by an analyst. Event and ransomware data are unverified signals. Check the linked pages and sources before acting.", "count": len(sheets), "sheets": sheets}
json.dump(out, open("hotsheets.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("hotsheets:", len(sheets), "countries,", os.path.getsize("hotsheets.json") // 1024, "KB")
