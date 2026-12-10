#!/usr/bin/env python3
"""Argos forecasts: replaces the third-party prediction-market strip with Argos's own, written to predictions.json.
Every forecast is a yes/no question that Argos can settle from its own data, with a stated probability, the basis for it and a
resolution date. Forecasts are issued once (never edited afterwards), settled automatically, and scored with the Brier score
(0 is perfect, 0.25 is a coin flip) so the track record is public and checkable.
Two kinds: "model" (base rates computed from Argos data, refreshed on every run) and "analyst" (judgement adjustments written by
Claude in ANALYST below; they change only when Claude edits this file, which is when the analyst list is re-read).
Settled and open forecasts live in predictions_log.json (kept between hourly runs). Offline, stdlib only.
Run: python3 build_predictions.py   (update_all.py runs it after the feeds)"""
import json, os, math, datetime as dt
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
NOW = dt.datetime.now(dt.timezone.utc); TODAY = NOW.date()
def jl(f, d=None):
    try: return json.load(open(f, encoding="utf-8"))
    except Exception: return d
def iso(t): return t.strftime("%Y-%m-%dT%H:%MZ")
kev = jl("kev.json", {}).get("vulnerabilities", []); hz = jl("hazards.json", {}); mk = jl("markets.json", {}); tf = jl("threat_feeds.json", {}).get("feeds", {})
log = jl("predictions_log.json", {"items": []}); L = log["items"]
def kdates(filt=lambda v: True):
    return [dt.date.fromisoformat(v["dateAdded"]) for v in kev if v.get("dateAdded") and filt(v)]
def window_rate(dates, n, days=7, span=365):
    """Share of rolling `days`-day windows over the last `span` days with at least n additions."""
    start = TODAY - dt.timedelta(days=span); hit = tot = 0
    for i in range(span - days):
        a = start + dt.timedelta(days=i); b = a + dt.timedelta(days=days)
        c = sum(1 for d in dates if a < d <= b); tot += 1; hit += c >= n
    return hit / tot if tot else None
def phi(x): return 0.5 * (1 + math.erf(x / math.sqrt(2)))
# ---- analyst adjustments (Claude, 2026-12-09). p_adj replaces the model value; reason is shown. ----
ANALYST = {
 "kev_msft7": (-0.10, "December Patch Tuesday was Dec 8, so Microsoft additions are less likely in the days right after it than the all-days base rate."),
}
def tpl_list():
    out = []
    d = kdates(); p = window_rate(d, 5)
    if p is not None: out.append(("kev_adds5_7", "CISA adds 5 or more vulnerabilities to KEV in the next 7 days", p, 7, "Share of the last 365 days' rolling 7-day windows with 5+ additions (%d KEV entries on file)." % len(d)))
    m = kdates(lambda v: "microsoft" in v.get("vendorProject", "").lower()); p = window_rate(m, 1)
    if p is not None: out.append(("kev_msft7", "CISA adds a Microsoft vulnerability to KEV in the next 7 days", p, 7, "Share of rolling 7-day windows in the last year with a Microsoft addition."))
    out.append(("quake6_7", "A magnitude 6.0 or larger earthquake occurs somewhere in the next 7 days", 1 - math.exp(-140 * 7 / 365), 7, "Long-run USGS average of about 140 earthquakes of M6+ a year, treated as a Poisson process."))
    out.append(("quake7_7", "A magnitude 7.0 or larger earthquake occurs somewhere in the next 7 days", 1 - math.exp(-15 * 7 / 365), 7, "Long-run USGS average of about 15 earthquakes of M7+ a year, treated as a Poisson process."))
    v = (mk.get("series") or {}).get("VIXCLS")
    if v and v.get("h") and len(v["h"]) > 60:
        h = v["h"][-251:]; r = [math.log(h[i] / h[i - 1]) for i in range(1, len(h)) if h[i] > 0 and h[i - 1] > 0]
        mu = sum(r) / len(r); sd = (sum((x - mu) ** 2 for x in r) / (len(r) - 1)) ** .5; z = (math.log(20) - math.log(v["v"])) / (sd * math.sqrt(5))
        out.append(("vix20_7", "The VIX closes above 20 on the first print on or after 7 days from now", 1 - phi(z), 7, "Random walk in log terms from %.2f (%s) using the last year's daily volatility of %.1f%%, 5 trading days." % (v["v"], v["d"], sd * 100)))
    e = tf.get("edgar")
    if e and e.get("ok"): out.append(("edgar14", "At least one new SEC 8-K Item 1.05 cyber incident filing appears in the next 14 days", 0.9, 14, "Recent filings in the EDGAR feed show a steady flow; settled from the same feed."))
    return out
# ---- issue (once per template per day) ----
have = {x["tpl"] + x["made"][:10] for x in L}
for tid, q, p, days, basis in tpl_list():
    if tid + TODAY.isoformat() in have: continue
    adj = ANALYST.get(tid)
    for meth in ("model",) + (("analyst",) if adj and adj[0] else ()):
        pp = min(0.97, max(0.03, p + (adj[0] if meth == "analyst" else 0)))
        L.append({"id": "%s-%s-%s" % (tid, meth, TODAY.isoformat()), "tpl": tid, "method": meth, "q": q, "p": round(pp, 3), "made": iso(NOW), "resolves": (TODAY + dt.timedelta(days=days)).isoformat(),
                  "basis": basis, "why": adj[1] if meth == "analyst" and adj else "", "status": "open", "seen": False})
        have.add(tid + TODAY.isoformat())
# ---- settle ----
def settle(x):
    made = dt.datetime.strptime(x["made"], "%Y-%m-%dT%H:%MZ").replace(tzinfo=dt.timezone.utc); md = made.date(); rd = dt.date.fromisoformat(x["resolves"]); t = x["tpl"]
    if t.startswith("kev_adds5"): return sum(1 for d in kdates() if md < d <= rd) >= 5 if TODAY >= rd else None
    if t == "kev_msft7": return any(md < d <= rd for d in kdates(lambda v: "microsoft" in v.get("vendorProject", "").lower())) if TODAY >= rd else None
    if t in ("quake6_7", "quake7_7"):
        mag = 6.0 if t == "quake6_7" else 7.0; cut = made.strftime("%Y-%m-%d %H:%M")
        if any(q[2] >= mag and q[4] >= cut for q in hz.get("quakes", [])): x["seen"] = True
        return x["seen"] if NOW.date() >= rd else (True if x["seen"] else None)
    if t == "vix20_7":
        v = (mk.get("series") or {}).get("VIXCLS") or {}
        return (v["v"] > 20) if v.get("d") and v["d"] >= x["resolves"] else ("void" if TODAY > rd + dt.timedelta(days=4) else None)
    if t == "edgar14":
        e = tf.get("edgar") or {}
        if TODAY < rd and not any(i.get("d", "") > md.isoformat() for i in e.get("items", [])): return None
        if not e.get("ok"): return "void" if TODAY >= rd else None
        return any(i.get("d", "") > md.isoformat() for i in e.get("items", []))
    return "void"
for x in L:
    if x["status"] != "open": continue
    try: r = settle(x)
    except Exception: r = None
    if r is None: continue
    if r == "void": x["status"] = "void"
    else: x["status"] = "resolved"; x["outcome"] = int(bool(r)); x["settled"] = iso(NOW)
cut = (TODAY - dt.timedelta(days=400)).isoformat(); log["items"] = L = [x for x in L if x["made"][:10] >= cut]
json.dump(log, open("predictions_log.json", "w", encoding="utf-8"), separators=(",", ":"))
# ---- track record and public file ----
def track(meth):
    r = [x for x in L if x["method"] == meth and x["status"] == "resolved"]
    if not r: return {"n": 0, "brier": None, "hit_rate_at_50": None}
    return {"n": len(r), "brier": round(sum((x["p"] - x["outcome"]) ** 2 for x in r) / len(r), 3), "hit_rate_at_50": round(sum((x["p"] >= .5) == bool(x["outcome"]) for x in r) / len(r), 2)}
crm = jl("country_risk.json", {}); cl = []
for c in sorted(crm.get("countries", []), key=lambda c: -(c.get("p7") or 0))[:3]:
    cl.append({"id": "risk-" + c["iso"], "method": "model", "q": "%s combined risk score rises by 10 or more points within 7 days" % c["name"], "p": round(c["p7"] / 100, 2), "resolves": (TODAY + dt.timedelta(days=7)).isoformat(),
               "basis": "Country-risk logistic model (see country-risk.html); scored there, not here.", "scored_in": "country-risk"})
openx = [x for x in L if x["status"] == "open"]; today_open = [x for x in openx if x["made"][:10] == TODAY.isoformat()] or openx
out = {"built": iso(NOW), "note": "Argos's own forecasts: yes/no questions settled from Argos data. Issued once, never edited, scored by Brier score (0 perfect, 0.25 coin flip). 'model' items are base rates; 'analyst' items are Claude's adjustments with the reason shown.",
       "track": {"model": track("model"), "analyst": track("analyst")}, "open": today_open[:12] + cl, "recently_settled": sorted([x for x in L if x["status"] == "resolved"], key=lambda x: x["settled"], reverse=True)[:12]}
json.dump(out, open("predictions.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("predictions: %d open, %d settled; track %s" % (len(openx), sum(1 for x in L if x["status"] == "resolved"), out["track"]))
