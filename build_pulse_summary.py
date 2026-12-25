#!/usr/bin/env python3
"""Build pulse_summary.json: the one small file the Pulse page loads (target under 300 KB).
Cleans headlines (dedupe, English place names, full titles, real item links, topic slots), merges the counters,
adds as-of times and stale flags, and surfaces cyber data the site already collects (SEC 8-K 1.05, CISA advisories,
new critical CVEs, KEV with EPSS, security news mix, Feodo, EONET, NHC). Also writes pulse_lights.json (city lights only).
Standard library only. Run after the other updaters (update_all.py does)."""
import json, os, re, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
NOW = dt.datetime.now(dt.timezone.utc)
def L(f, d=None):
    try: return json.load(open(P(f), encoding="utf-8"))
    except Exception: return d
def mt(f):
    """When a data file was made: its own time stamp if it has one with a clock time, else the file's date."""
    d = L(f, {})
    for k in ("fetched", "asof", "built", "updated", "at"):
        v = d.get(k) if isinstance(d, dict) else None
        if isinstance(v, str) and len(v) > 10 and pdt(v): return pdt(v)
    try: return dt.datetime.fromtimestamp(os.path.getmtime(P(f)), dt.timezone.utc)
    except OSError: return None
def pdt(s):
    if not s: return None
    s = str(s).strip().replace("Z", "").replace(" ", "T")
    for n in (19, 16, 10):
        try: return dt.datetime.strptime(s[:n], {19: "%Y-%m-%dT%H:%M:%S", 16: "%Y-%m-%dT%H:%M", 10: "%Y-%m-%d"}[n]).replace(tzinfo=dt.timezone.utc)
        except ValueError: pass
    return None
ISO = lambda d: d.strftime("%Y-%m-%dT%H:%MZ") if d else None
# ---------- place names to English ----------
CYR = {"а":"a","б":"b","в":"v","г":"h","ґ":"g","д":"d","е":"e","є":"ie","ж":"zh","з":"z","и":"y","і":"i","ї":"i","й":"i","к":"k","л":"l","м":"m","н":"n","о":"o","п":"p","р":"r","с":"s","т":"t","у":"u","ф":"f","х":"kh","ц":"ts","ч":"ch","ш":"sh","щ":"shch","ь":"","ю":"iu","я":"ia","ы":"y","э":"e","ъ":"","ё":"e"}
KNOWN = {"київ":"Kyiv","одеська область":"Odesa Oblast","одеса":"Odesa","харківська область":"Kharkiv Oblast","харків":"Kharkiv","дніпропетровська область":"Dnipropetrovsk Oblast","дніпро":"Dnipro","запорізька область":"Zaporizhzhia Oblast","запоріжжя":"Zaporizhzhia","херсонська область":"Kherson Oblast","миколаївська область":"Mykolaiv Oblast","сумська область":"Sumy Oblast","чернігівська область":"Chernihiv Oblast","полтавська область":"Poltava Oblast","київська область":"Kyiv Oblast","донецька область":"Donetsk Oblast","луганська область":"Luhansk Oblast","львівська область":"Lviv Oblast","черкаська область":"Cherkasy Oblast","вінницька область":"Vinnytsia Oblast","житомирська область":"Zhytomyr Oblast","кіровоградська область":"Kirovohrad Oblast","белгородская область":"Belgorod Oblast","курская область":"Kursk Oblast","брянская область":"Bryansk Oblast","москва":"Moscow","санкт-петербург":"Saint Petersburg","крым":"Crimea","крим":"Crimea","kievcity":"Kyiv City"}
def translit(w):
    k = w.lower()
    if k in KNOWN: return KNOWN[k]
    o = "".join(CYR.get(ch, ch) for ch in k)
    return o[:1].upper() + o[1:]
def english(t):
    t = re.sub(r"\bKievCity\b", "Kyiv City", t or ""); t = re.sub(r"\bKiev\b", "Kyiv", t)
    if not re.search("[Ѐ-ӿ]", t or ""): return t or ""
    def seg(m):
        s = m.group(0).strip(); k = s.lower()
        if k in KNOWN: return KNOWN[k]
        k2 = re.sub(r"\s+", " ", k)
        parts = k2.split(" ")
        out = []
        for p in parts:
            out.append("Oblast" if p in ("область", "oбласть", "области") else "District" if p in ("район", "района") else "Krai" if p in ("край",) else translit(p))
        if len(out) > 1 and out[-1] in ("Oblast", "District", "Krai"): out = out[:-1][::-1] + [out[-1]] if False else out
        return " ".join(out)
    return re.sub(r"[Ѐ-ӿ][Ѐ-ӿ \-']*[Ѐ-ӿ]|[Ѐ-ӿ]", seg, t)
# ---------- dedupe ----------
def toks(t): return set(w for w in re.findall(r"[a-z0-9]{3,}", t.lower()) if w not in {"the","and","for","with","from","that","this","are","has","new","after","into","over","via"})
def norm(t): return re.sub(r"[^a-z0-9]+", " ", (t or "").lower()).strip()
def dedupe(items, key="t", sim=.72):
    out, seen, tk = [], set(), []
    for it in items:
        n = norm(it[key])
        if not n or n in seen: continue
        cves = set(re.findall(r"cve-\d{4}-\d+", n.replace(" ", "-")))
        s = toks(it[key]); dup = False
        for o, ot in zip(out, tk):
            if cves and cves & o.get("_cves", set()): dup = True; break
            if s and ot and len(s & ot) / max(1, min(len(s), len(ot))) >= sim and len(s & ot) >= 3: dup = True; break
        if dup: continue
        it["_cves"] = cves; seen.add(n); out.append(it); tk.append(s)
    for it in out: it.pop("_cves", None)
    return out
# ---------- load ----------
news = L("news_data.json", {}); rows = news.get("rows", [])
kev = L("kev.json", {}); epss = L("epss_at_add.json", {}); cr = L("country_risk.json", {}); haz = L("hazards.json", {}); al = L("alerts.json", {})
# The security news RSS feed (cyber_rss.json) was retired on 2026-12-25 at the owner's request: no longer fetched, shown or counted here.
tf = L("threat_feeds.json", {}); fs = L("feed_scores.json", {}); rss = {}; st = L("stories.json", {}); sc = L("story_candidates.json", {})
cf = L("conflicts.json", {}); mk = L("markets.json", {}); dl = L("datalab.json", {}); cov = L("coverage.json", {}); sf = L("selftest.json", {}); ex = L("extra_feeds.json", {}); rel = L("relations_matrix.json", {})
feeds = (tf.get("feeds") or {})
dmax = max([r[0] for r in rows if r[0] < "9999"] or [NOW.strftime("%Y-%m-%d")])
d1 = dt.datetime.strptime(dmax, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
d2 = {dmax, (d1 - dt.timedelta(days=1)).strftime("%Y-%m-%d")}
def is_ext(u): return str(u or "").startswith("http")
# ---------- counters (one definition each) ----------
ra = [r for r in rows if r[0] in d2 and r[10] in ("R", "A")]
ra_cur = [r for r in ra if is_ext(r[6]) or r[1] not in ("Conflict",)]
ra_auto = [r for r in ra if r not in ra_cur]
bars = []
for i in range(13, -1, -1):
    dd = (d1 - dt.timedelta(days=i)).strftime("%Y-%m-%d"); bars.append(sum(1 for r in rows if r[0] == dd and r[10] in ("R", "A") and (is_ext(r[6]) or r[1] != "Conflict")))
cut7 = (d1 - dt.timedelta(days=6)).strftime("%Y-%m-%d")
kv = kev.get("vulnerabilities", []); kev7 = sum(1 for v in kv if v.get("dateAdded", "") >= cut7)
hi = sum(1 for a in al.get("alerts", []) if a.get("level") == "high")
ref = pdt(haz.get("asof")) or NOW
quakes = []
for q in haz.get("quakes", []):
    t = pdt(q[4]) 
    if q[2] >= 4.5 and t and -3600 <= (ref - t).total_seconds() < 86400: quakes.append(q[:6])
q5 = sum(1 for q in quakes if q[2] >= 5)
rwf = feeds.get("ransomware", {}).get("items", [])
rw30 = sum(int(x.get("n") or 1) for x in rwf if x.get("k") != "group" and x.get("country")); rwc = len({x.get("country") for x in rwf if x.get("k") != "group" and x.get("country")})
# ransomware surge layer (country, recent count, expected, ratio, top group/sector)
cut7d = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d"); rwl = []
for k, r in (dl.get("res") or {}).items():
    if not k.startswith("rw:country:") or not r.get("rec") or r["rec"] < 3: continue
    iso = k[11:]; gc, sc2 = {}, {}
    for x in rwf:
        if x.get("country") != iso or not x.get("d") or x["d"] < cut7d or not x.get("g"): continue
        n = int(x.get("n") or 1); gc[x["g"]] = gc.get(x["g"], 0) + n
        if x.get("sector"): sc2[x["sector"]] = sc2.get(x["sector"], 0) + n
    top = lambda o: max(o, key=o.get) if o else ""
    rwl.append({"iso": iso, "rec": r["rec"], "exp": r.get("exp"), "ratio": r.get("ratio"), "q": r.get("q") if r.get("q") is not None else 1, "g": top(gc), "s": top(sc2)})
rwl = sorted(rwl, key=lambda x: -x["rec"])[:22]
# ---------- risk (probability hidden until graded) ----------
model = cr.get("model") or {}
graded = int(model.get("graded") or 0); show_p7 = graded >= 30 and model.get("brier") is not None
risk = []
for c in cr.get("countries", []):
    o = {"iso": c["iso"], "name": c["name"], "total": c["total"], "cyber": c.get("cyber"), "physical": c.get("physical"), "d_total": c.get("d_total", 0)}
    if show_p7: o["p7"] = c.get("p7")
    risk.append(o)
# ---------- headlines ----------
def level(r): return r[10]
def cyber_candidates():
    c = []
    for r in rows:
        if r[1] == "Cyber" and r[0] >= (d1 - dt.timedelta(days=3)).strftime("%Y-%m-%d"):
            m = re.search(r"CVE-\d{4}-\d+", r[4]); u = r[6] if is_ext(r[6]) else ("https://nvd.nist.gov/vuln/detail/" + m.group(0) if m else "")
            if u: c.append({"t": r[4], "u": u, "src": "CISA KEV" if (m and not is_ext(r[6])) else re.sub(r"^www\.", "", r[6].split("/")[2]) if is_ext(r[6]) else "Argos", "d": r[0], "c": r[3], "sc": r[9] or 0, "k": "cyber"})
    per = {}
    for it in sorted(rss.get("items", []), key=lambda x: x.get("d", ""), reverse=True):
        if per.get(it["s"], 0) >= 2: continue
        per[it["s"]] = per.get(it["s"], 0) + 1
        hot = bool(re.search(r"zero-day|exploit|ransomware|breach|critical|backdoor|supply chain|CVE-|attack|botnet", it["t"], re.I))
        c.append({"t": it["t"], "u": it["u"], "src": it["s"], "d": it.get("d", "")[:16], "c": "", "sc": 60 if hot else 40, "k": "cyber"})
    return c
def curated(topic, days=14):
    cut = (d1 - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    return [{"t": r[4], "u": r[6], "src": re.sub(r"^www\.", "", r[6].split("/")[2]), "d": r[0], "c": r[3], "sc": r[9] or 0, "k": topic.lower()} for r in rows if r[1] == topic and is_ext(r[6]) and r[0] >= cut]
SLOTS = [("cyber", 3), ("conflict", 2), ("legal", 1)]
pool = {"cyber": cyber_candidates(), "conflict": curated("Conflict"), "legal": curated("Legal", 45)}
for k in pool:
    for it in pool[k]: it["t"] = english(it["t"])
    pool[k].sort(key=lambda x: (x["sc"], x["d"]), reverse=True)
    pool[k] = dedupe(pool[k])
heads, used = [], set()
for k, n in SLOTS:
    for it in pool[k][:n]: heads.append(it); used.add(id(it))
short = sum(n for _, n in SLOTS) - len(heads)
if short > 0:
    rest = sorted([it for k in pool for it in pool[k] if id(it) not in used], key=lambda x: (x["sc"], x["d"]), reverse=True)
    heads += dedupe(rest)[:short]
cards = dedupe(sorted([it for k in pool for it in pool[k]], key=lambda x: (x["sc"], x["d"]), reverse=True))[:24]
# related story per country (best linked item) and focus counts
related = {}
for r in sorted(rows, key=lambda r: -(r[9] or 0)):
    if r[3] and is_ext(r[6]) and r[3] not in related: related[r[3]] = {"t": r[4], "u": r[6]}
ra_by = {}
for r in ra:
    if r[3]: ra_by[r[3]] = ra_by.get(r[3], 0) + 1
# ---------- other panels ----------
newest = sorted(kv, key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")), reverse=True)[:6]
kevp = [{"cve": v["cveID"], "v": v.get("vendorProject", ""), "p": v.get("product", ""), "a": v.get("dateAdded"), "due": v.get("dueDate"), "rw": v.get("knownRansomwareCampaignUse") == "Known", "epss": epss.get(v["cveID"]), "u": "https://nvd.nist.gov/vuln/detail/" + v["cveID"]} for v in newest]
nvd = [x for x in feeds.get("nvd", {}).get("items", []) if x.get("sev") == "CRITICAL"]
nvd = sorted(nvd, key=lambda x: (x.get("d", ""), x.get("score") or 0), reverse=True)[:6]
crit = [{"t": x["t"], "u": x["u"], "d": x.get("d"), "sc": x.get("score"), "x": (x.get("x") or "")[:200]} for x in nvd]
_cs = (((ex.get("feeds") or {}).get("cisa_csaf") or {}).get("data")) or feeds.get("cisa_adv", {}).get("items", [])
cisa = [{"t": x["t"], "u": x["u"], "d": x.get("d"), "k": x.get("k")} for x in sorted(_cs, key=lambda x: x.get("d", ""), reverse=True)[:6]]
edgar = [{"t": x["t"], "u": x["u"], "d": x.get("d", "")} for x in feeds.get("edgar", {}).get("items", [])[:6]]
rssmix = dedupe([{"t": x["t"], "u": x["u"], "src": x["s"], "d": x.get("d", "")[:16]} for x in sorted(rss.get("items", []), key=lambda x: x.get("d", ""), reverse=True)])[:10]
ef = (ex.get("feeds") or {})
extra = {k: {"ok": v.get("ok"), "fetched": v.get("fetched"), "data": v.get("data")} for k, v in ef.items()}
hot = {}
for r in cf.get("r", []):
    try: n = cf["c"][r[4]] 
    except Exception: n = ""
    if n: hot[n] = hot.get(n, 0) + 1
hotspots = sorted(hot.items(), key=lambda x: -x[1])[:6]
stories = [{"t": s["title"], "topic": s.get("topic"), "status": s.get("status"), "sev": s.get("severity"), "id": s.get("id")} for s in (st.get("stories") or [])[:5]]
alerts = [{"t": a.get("title") or a.get("detail", "")[:100], "l": a.get("level"), "id": a.get("id")} for a in (al.get("alerts") or [])[:5]]
dlf = [{"l": f.get("label"), "x": f.get("text", "").split(". ")[0]} for f in [f for f in (dl.get("findings") or []) if f.get("adverse")][:3]]
ms = (mk.get("series") or {}); mkp = []
for key, lab in (("VIXCLS", "VIX"), ("BAMLH0A0HYM2", "High-yield spread"), ("STLFSI4", "Financial stress"), ("DCOILBRENTEU", "Brent oil"), ("DGS10", "10-yr yield"), ("SP500", "S&P 500")):
    q = ms.get(key)
    if q: mkp.append({"l": lab, "v": q.get("v"), "c1": q.get("c1"), "k": q.get("k")})
eyes = [{"name": f["name"], "ok": bool(f.get("ok")), "needs_key": bool(f.get("needs_key")), "grade": f.get("grade"), "score": f.get("score"), "cadence_h": f.get("cadence_h")} for f in (fs.get("feeds") or [])]
# keys: a feed that works only through a local key is marked key-required, never counted as keyless
for e in eyes:
    if "ThreatFox" in e["name"] or "URLhaus" in e["name"] or "MalwareBazaar" in e["name"]: e["key_required"] = True
arcs = []; seen = set()
for r in (rel.get("rows") or []):
    a, b = r[0], r[1]; k = a + b if a < b else b + a
    if r[2] < 400 or k in seen: continue
    seen.add(k); arcs.append([a, b, r[2], r[3]])
host = sorted([x for x in arcs if x[3] <= -2], key=lambda x: x[3] * 0 - (-x[3]) * __import__("math").log(x[2]))[:14]
warm = sorted([x for x in arcs if x[3] >= 1.5], key=lambda x: -x[2])[:5]
arcs = host + warm
# ---------- as-of and stale ----------
def age_h(d): return None if not d else (NOW - d).total_seconds() / 3600
SRC = [  # key, label, as-of, max age in hours
 ("news", "News and alerts", pdt(rss.get("asof")) and None or mt("news_data.json"), 30),
 ("kev", "CISA KEV", pdt(kev.get("dateReleased")), 72),
 ("alerts", "Alerts", pdt(al.get("asof")), 14),
 ("hazards", "Earthquakes", pdt(haz.get("asof")), 6),
 ("feeds", "Threat feeds", pdt(tf.get("fetched")), 6),
 ("extra", "Feodo, EONET, NHC", pdt(ex.get("fetched")), 4),
 ("risk", "Country risk", mt("country_risk.json"), 36),
 ("conflicts", "Conflict alerts", mt("conflicts.json"), 8),
 ("markets", "Markets", mt("markets.json"), 72),
 ("stories", "Threat stories", mt("stories.json"), 72),
 ("datalab", "Data Lab", mt("datalab.json"), 36),
 ("space", "Space weather", pdt((L("spaceweather.json", {}) or {}).get("asof")), 8)]
asof = {}; stale = []
for k, lab, d, mx in SRC:
    h = age_h(d); s = (h is None) or h > mx
    asof[k] = {"label": lab, "t": ISO(d), "stale": bool(s), "max_h": mx}
    if s: stale.append(lab)
for k, f in feeds.items():
    if f.get("ok") is False and not f.get("needs_key"): stale.append("feed: " + f.get("name", k))
for k, v in (rss.get("feeds") or {}).items():
    if not v.get("ok"): stale.append("rss: " + k)
# ---------- lead (three lines, rule-generated) ----------
top = sorted(risk, key=lambda c: -c["total"])[:1]
l1 = ("Highest combined risk: %s, %.0f out of 100%s." % (top[0]["name"], top[0]["total"], (", up %.1f on the day" % top[0]["d_total"]) if top[0]["d_total"] > 0 else "")) if top else "Risk scores are not available."
l2 = "Cyber: %d exploited vulnerabilities added to CISA KEV in 7 days, %d new critical CVEs in the 3-day NVD window, %d SEC 8-K cyber disclosures in the feed." % (kev7, sum(1 for x in feeds.get("nvd", {}).get("items", []) if x.get("sev") == "CRITICAL"), len(feeds.get("edgar", {}).get("items", [])))
sq = sorted(quakes, key=lambda q: -q[2])[:1]
l3 = "Physical: %d curated red or amber conflict and legal items (plus %d automated alerts) in two days%s." % (len(ra_cur), len(ra_auto), ("; strongest quake M%.1f, %s" % (sq[0][2], english(sq[0][3]))) if sq else "")
out = {"built": ISO(NOW), "lead": [l1, l2, l3], "lead_note": "Rule-generated from Argos data, not written by an analyst.",
 "counters": {"ra_curated": len(ra_cur), "ra_auto": len(ra_auto), "hi_alerts": hi, "kev7": kev7, "q5": q5, "rw30": rw30, "rwc": rwc, "bars": bars, "window_days": 2,
  "defs": {"ra": "Red or amber items in the last two days. Curated = linked news, legal and cyber items. Automated = air-raid and drone alerts, counted but not listed.", "kev7": "Added to CISA KEV in the last 7 days.", "q5": "Earthquakes M5 or more in the last 24 hours (USGS).", "rw30": "Leak-site claims in the last 30 days, posted by the criminals and unverified."}},
 "asof": asof, "stale": stale, "headlines": heads, "slots": SLOTS, "cards": cards, "related": related, "ra_by_country": ra_by,
 "risk": risk, "risk_model": {"graded": graded, "brier": model.get("brier"), "show_p7": show_p7, "note": "" if show_p7 else "The 7-day probability is hidden until the model has been graded (%d forecasts graded so far)." % graded},
 "risk_built": cr.get("built"), "haz_asof": haz.get("asof"), "arcs": arcs, "quakes": quakes, "eyes": eyes, "rw": rwl, "kev": kevp, "crit": crit, "cisa": cisa, "edgar": edgar, "rss": rssmix, "extra": extra,
 "stories": stories, "need_story": (sc.get("uncovered") if isinstance(sc, dict) else 0) or 0, "alerts": alerts, "n_alerts": len(al.get("alerts", [])), "hotspots": hotspots, "datalab": dlf, "markets": mkp,
 "status": {"coverage": str(cov.get("badge") or ""), "selftest": (sf.get("summary") or {})}, "data_date": dmax}
json.dump(out, open(P("pulse_summary.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
# city lights only (lat, lon, rounded population) so Pulse does not load the 500 KB cities file
cities = L("cities.json", [])
lights = [[round(c[2], 1), round(c[3], 1), int(round(c[4], -3))] for c in cities if len(c) > 4 and (c[4] or 0) >= 30000]
json.dump(lights, open(P("pulse_lights.json"), "w"), separators=(",", ":"))
print("pulse_summary.json %d bytes, pulse_lights.json %d bytes, %d headlines, stale: %s" % (os.path.getsize(P("pulse_summary.json")), os.path.getsize(P("pulse_lights.json")), len(heads), "; ".join(stale) or "none"))
