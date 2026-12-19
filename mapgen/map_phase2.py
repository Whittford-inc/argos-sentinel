#!/usr/bin/env python3
"""Phase 2 add-ons for the globe Page, called by map_refresh.py before it writes publish/map_data.json:
satellites (SatNOGS DB TLEs + sgp4), MeteoAlarm Europe, country threat scores, escalation model, prediction markets, OONI.
Keyless sources only; every source uses the caller's layer()/cache fallback."""
import json, math, os, re, html, urllib.request, urllib.parse
from collections import defaultdict, Counter
from datetime import datetime, timedelta, timezone

def run(g):
    NOW = g["NOW"]
    layer = g["layer"]; get = g["get"]; add = g["add"]; meta = g["meta"]; et = g["et"]; cpt = g["cpt"]; cname = g["cname"]
    countries_in = g["countries_in"]; B = g["B"]; M = g["M"]; UA = g["UA"]
    EXTRA = {}

    # ================= SATELLITES (SatNOGS DB TLEs, sgp4) =================
    def f_sat():
        from sgp4.api import Satrec, jday
        tle = json.loads(get("https://db.satnogs.org/api/tle/?format=json", timeout=90))
        try: sats = {x["norad_cat_id"]: x for x in json.loads(get("https://db.satnogs.org/api/satellites/?format=json", timeout=90))}
        except Exception: sats = {}
        def sub(sat, t):
            jd, fr = jday(t.year, t.month, t.day, t.hour, t.minute, t.second + t.microsecond / 1e6)
            e, r, v = sat.sgp4(jd, fr)
            if e != 0: return None
            # ECI -> ECEF via GMST
            T = (jd + fr - 2451545.0) / 36525.0
            gmst = (280.46061837 + 360.98564736629 * (jd + fr - 2451545.0) + 0.000387933 * T * T) % 360
            th = math.radians(gmst); x = r[0] * math.cos(th) + r[1] * math.sin(th); y = -r[0] * math.sin(th) + r[1] * math.cos(th); z = r[2]
            lon = math.degrees(math.atan2(y, x)); hyp = math.hypot(x, y); lat = math.degrees(math.atan2(z, hyp))
            alt = math.sqrt(x * x + y * y + z * z) - 6371.0
            return round(lon, 2), round(lat, 2), round(alt)
        GNSS = re.compile(r"\b(NAVSTAR|GPS|GLONASS|GALILEO|BEIDOU|QZS|MICHIBIKI|IRNSS|NVS-)", re.I)
        STA = re.compile(r"^(ISS \(ZARYA\)|ISS \(NAUKA\)|CSS \(TIANHE.*\)|TIANGONG)", re.I)
        MIL = re.compile(r"^(USA \d+|NROL|COSMOS \d+|YAOGAN|OFEK|LACROSSE|ONYX|MENTOR|ORION|TRUMPET|NOSS|INTRUDER|SBIRS|PERSONA|BARS-M|KONDOR|OBZOR)", re.I)
        SL = re.compile(r"^STARLINK", re.I)
        out, seen, sl = [], set(), 0
        for x in tle:
            nid = x.get("norad_cat_id"); nm = x["tle0"][2:].strip()
            if nid in seen: continue
            grp = "gnss" if GNSS.search(nm) else "station" if STA.search(nm) else "mil" if MIL.search(nm) else "starlink" if SL.search(nm) else None
            if not grp: continue
            if grp == "starlink":
                sl += 1
                if sl % 4: continue
            try: sat = Satrec.twoline2rv(x["tle1"], x["tle2"])
            except Exception: continue
            p = sub(sat, NOW)
            if not p or p[2] < 120 or p[2] > 45000: continue
            track = []
            for mnt in range(-45, 46, 9):
                q = sub(sat, NOW + timedelta(minutes=mnt))
                if q: track.append([q[0], q[1]])
            seen.add(nid); m = sats.get(nid, {})
            out.append({"g": grp, "n": nm[:40], "id": nid, "lon": p[0], "lat": p[1], "alt": p[2], "inc": round(math.degrees(sat.inclo), 1),
                        "c": (m.get("countries") or "")[:20], "trk": track})
        if not out: raise RuntimeError("no satellites classified")
        return {"s": out}
    import map_sats, csv as _csv, io as _io
    def f_satcat():
        b = get(map_sats.SATCAT, timeout=120).decode("utf-8", "ignore")
        return {"o": {r["NORAD_CAT_ID"]: r["OWNER"] for r in _csv.DictReader(_io.StringIO(b)) if r.get("OBJECT_TYPE") == "PAY" and not r.get("DECAY_DATE")}}
    def owners():
        sc = g["weekly"]("satcat", f_satcat)
        return {int(k): v for k, v in (sc or {}).get("o", {}).items()}
    sat = layer("satellites", lambda: map_sats.build(get, NOW, owners))
    if sat:
        meta("sat", "Satellites (full active catalog)", "space", sat["fetched"], [["CelesTrak GP data via a no-account cache (ReTLEctor)", "https://celestrak.org/"], ["CelesTrak SATCAT (owner codes)", "https://celestrak.org/satcat/search.php"]], sat["total"])
    EXTRA["sat"] = sat and {k: sat[k] for k in ("cats", "d", "used", "total", "epoch", "el", "eb")}
    EXTRA["satAsof"] = sat and et(datetime.fromisoformat(sat["fetched"]))

    # ================= METEOALARM (Europe) =================
    MA = ["andorra", "austria", "belgium", "bosnia-herzegovina", "bulgaria", "croatia", "cyprus", "czechia", "denmark", "estonia", "finland", "france", "germany", "greece",
          "hungary", "iceland", "ireland", "israel", "italy", "latvia", "lithuania", "luxembourg", "malta", "moldova", "montenegro", "netherlands", "north-macedonia", "norway",
          "poland", "portugal", "romania", "serbia", "slovakia", "slovenia", "spain", "sweden", "switzerland", "united-kingdom", "ukraine"]
    def f_ma():
        res = {}; okc = []
        for c in MA:
            try: s = get(f"https://feeds.meteoalarm.org/feeds/meteoalarm-legacy-atom-{c}", timeout=30).decode("utf-8", "ignore")
            except Exception: continue
            okc.append(c); rows = []
            for e in re.findall(r"<entry>.*?</entry>", s, re.S):
                sev = (re.search(r"<cap:severity>(.*?)</cap:severity>", e) or [None, ""])[1]
                if sev not in ("Severe", "Extreme"): continue
                ev = html.unescape((re.search(r"<cap:event>(.*?)</cap:event>", e) or [None, ""])[1])
                area = html.unescape((re.search(r"<cap:areaDesc>(.*?)</cap:areaDesc>", e) or [None, ""])[1])
                sent = (re.search(r"<cap:sent>(.*?)</cap:sent>", e) or [None, ""])[1][:16]
                link = (re.search(r'<link type="application/cap\+xml" href="(.*?)"', e) or [None, "https://meteoalarm.org/"])[1]
                rows.append([sev, ev, area[:80], sent, html.unescape(link)])
            if rows: res[c] = rows
        if not okc: raise RuntimeError("MeteoAlarm unreachable")
        return {"by": res, "ok": len(okc)}
    ma = layer("meteoalarm", f_ma)
    if ma:
        n = 0
        for c, rows in ma["by"].items():
            nm = c.replace("-", " ").title().replace("Czechia", "Czech Republic").replace("United Kingdom", "United Kingdom")
            cs = countries_in(nm) or countries_in(c)
            if not cs or not cpt(cs[0]): continue
            iso = cs[0]; p = cpt(iso); ex = sum(1 for r in rows if r[0] == "Extreme")
            types = Counter(re.sub(r"^(Severe|Extreme|Moderate|Minor)\s+", "", r[1]) for r in rows)
            add("meteo", p[0], p[1], 3 if ex else 2, f"{cname(iso)}: {len(rows)} severe/extreme weather warnings",
                "MeteoAlarm: " + ", ".join(f"{k} ({v})" for k, v in types.most_common(4)) + (f"; {ex} extreme" if ex else ""), "https://meteoalarm.org/", iso, rows[0][3][:10]); n += 1
        meta("meteo", "MeteoAlarm severe weather warnings (Europe)", "physical", ma["fetched"], [["MeteoAlarm (EUMETNET)", "https://meteoalarm.org/"]], n)

    # ================= OONI censorship anomalies (last 7 days) =================
    def f_ooni():
        u = f"https://api.ooni.io/api/v1/aggregation?since={(NOW - timedelta(days=7)).date()}&until={(NOW + timedelta(days=1)).date()}&axis_x=probe_cc"
        d = json.loads(get(u, timeout=120))["result"]
        agg = defaultdict(lambda: [0, 0])
        for r in d:
            c = r.get("probe_cc") or ""
            if len(c) != 2 or c == "ZZ": continue
            agg[c][0] += r.get("anomaly_count") or 0; agg[c][1] += r.get("measurement_count") or 0
        rows = [[c, a, t, round(100 * a / t, 1)] for c, (a, t) in agg.items() if t >= 300]
        return {"rows": rows}
    oo = layer("ooni", f_ooni)
    EXTRA["ooni_rows"] = (oo or {}).get("rows", [])

    # ================= CIVIL AVIATION (commercial + general aviation snapshot) =================
    import map_flights
    fl = layer("flights", lambda: map_flights.run(NOW, g["C"]))
    if fl:
        try: fl["rt"] = map_flights.enrich_routes(fl["pts"], g["C"])
        except Exception as e: fl["rt"] = {"err": type(e).__name__}
    if fl:
        srcs = [[n, {"adsb.lol": "https://api.adsb.lol/", "adsb.fi": "https://adsb.fi/", "OpenSky": "https://opensky-network.org/"}.get(n, "")] for n in fl["used"]]
        meta("flc", "Commercial flights (public ADS-B)", "civair", fl["fetched"], srcs, fl["n"][0])
        meta("fga", "Civilian / general aviation (public ADS-B)", "civair", fl["fetched"], srcs, fl["n"][1])
        EXTRA["fl"] = {"dens": fl["dens"], "n": fl["n"], "tiles": fl["tiles"], "opensky": fl.get("opensky", ""),
                       "pts": ";".join(",".join(str(v) if v is not None else "" for v in [round(p_[0] * 100), round(p_[1] * 100), p_[2], p_[3].replace(",", " ").replace(";", " "), p_[4], p_[5], p_[6], p_[7], p_[8], *(p_[9:14] if len(p_) >= 14 else ["", "", "", "", ""])]) for p_ in fl["pts"]), "rt": fl.get("rt")}
    # ================= PREDICTION MARKETS (Polymarket public Gamma API) =================
    GEO = re.compile(r"ceasefire|invasion|invade|military action|strike|war\b|regime|nuclear|sanction|blockade|coup|election|president|prime minister|leader|taiwan|iran|russia|ukraine|israel|china|venezuela|north korea|cyber|hack|nato", re.I)
    def f_pm():
        d = json.loads(get("https://gamma-api.polymarket.com/events?closed=false&limit=50&order=volume24hr&ascending=false&tag_slug=geopolitics", timeout=90))
        out = []
        for e in d:
            t = e.get("title", "")
            if not GEO.search(t): continue
            best = None
            for m in e.get("markets", []):
                try:
                    pr = json.loads(m.get("outcomePrices") or "[]"); oc = json.loads(m.get("outcomes") or "[]")
                    if not pr: continue
                    p_ = float(pr[0])
                except Exception: continue
                if m.get("closed"): continue
                lab = m.get("groupItemTitle") or (oc[0] if oc else "Yes")
                if best is None or (0.05 < p_ < 0.95 and not (0.05 < best[1] < 0.95)): best = (lab, p_)
            if best is None: continue
            out.append([t[:120], "https://polymarket.com/event/" + e.get("slug", ""), best[0][:40], round(best[1] * 100), round(float(e.get("volume24hr") or 0))])
        out.sort(key=lambda x: -x[4])
        return {"e": [[a, b, c, dd] for a, b, c, dd, _ in out[:15]]}
    pm = layer("polymarket", f_pm)
    EXTRA["pm"] = (pm or {}).get("e", []); EXTRA["pmAsof"] = pm and et(datetime.fromisoformat(pm["fetched"]))
    return EXTRA

# ================= COUNTRY THREAT SCORES + ESCALATION MODEL =================
SIG = {
 "rw": ("Ransomware claims (30d, unverified)", "cyber", 1.0), "c2": ("Botnet C2 hosting (abuse.ch)", "cyber", 0.6),
 "act": ("Tracked actor attributed origin", "cyber", 0.5), "cnews": ("Named in cyber news (7d)", "cyber", 0.7),
 "outage": ("Internet outages (IODA)", "cyber", 0.6), "netblk": ("NetBlocks disruption reports", "cyber", 0.5), "ooni": ("OONI blocking anomalies", "cyber", 0.5),
 "g_conflict": ("GDELT armed conflict reporting", "physical", 1.0), "g_unrest": ("GDELT protest/unrest reporting", "physical", 0.6),
 "g_terror": ("GDELT terrorism reporting", "physical", 0.8), "adv": ("Travel advisory level", "physical", 1.0),
 "rw_dis": ("ReliefWeb disasters", "physical", 0.5), "rw_ocha": ("UN OCHA updates", "physical", 0.5),
 "haz": ("Natural hazards (USGS, GDACS, EONET, FIRMS, NWS, MeteoAlarm, NHC)", "physical", 0.6)}
HAZ = {"quake", "gdacs", "eonet", "fire", "nws", "meteo", "nhc", "faa", "health"}

def scores(g, EXTRA, PTS, ADV):
    NOW = g["NOW"]; B = g["B"]; M = g["M"]; cname = g["cname"]
    raw = defaultdict(lambda: defaultdict(float))
    for p in PTS:
        iso = p[7]
        if not iso or len(iso) != 2: continue
        k = "haz" if p[0] in HAZ else p[0]
        if k in SIG: raw[iso][k] += p[3]
    for iso, a in ADV.items():
        if a[0] >= 2: raw[iso]["adv"] += (a[0] - 1) * 1.5
    for iso, an, tot, pct in (EXTRA.get("ooni_rows") or []):
        if pct >= 5: raw[iso]["ooni"] += pct / 10.0
    norm = {}
    for k in SIG:
        mx = max([v.get(k, 0) for v in raw.values()] or [0]) or 1
        norm[k] = math.log1p(mx)
    day = NOW.date().isoformat()
    H = f"{M}/history"; os.makedirs(H, exist_ok=True)
    prev = None; days = sorted(f[:-5] for f in os.listdir(H) if f.endswith(".json"))
    pdays = [d for d in days if d < day]
    if pdays: prev = json.load(open(f"{H}/{pdays[-1]}.json")).get("scores", {})
    res = {}
    WC = sum(v[2] for v in SIG.values() if v[1] == "cyber"); WP = sum(v[2] for v in SIG.values() if v[1] == "physical")
    for iso, v in raw.items():
        br = []; c = p = 0
        for k, val in v.items():
            s = 100 * math.log1p(val) / norm[k]
            br.append([k, SIG[k][0], round(val, 1), round(s), SIG[k][2], SIG[k][1]])
            if SIG[k][1] == "cyber": c += s * SIG[k][2]
            else: p += s * SIG[k][2]
        c = round(c / WC, 1); p = round(p / WP, 1); comb = round(0.5 * c + 0.5 * p, 1)
        pv = (prev or {}).get(iso)
        res[iso] = {"n": cname(iso), "c": c, "p": p, "t": comb, "dc": round(c - pv["c"], 1) if pv else None, "dp": round(p - pv["p"], 1) if pv else None,
                    "dt": round(comb - pv["t"], 1) if pv else None, "br": sorted(br, key=lambda x: -x[3] * x[4])}
    # escalation model: transparent logistic on available features
    preds = {}
    for iso, r in res.items():
        advl = ADV.get(iso, [1])[0]
        x = -2.6 + 0.035 * r["t"] + 0.06 * max(0, r["dt"] or 0) + 0.45 * max(0, advl - 2) + 0.25 * (1 if any(b[0] in ("g_conflict", "g_terror") for b in r["br"]) else 0)
        pr = 1 / (1 + math.exp(-x))
        preds[iso] = round(pr * 100)
        r["pred"] = preds[iso]
    snap = {"date": day, "generated": NOW.isoformat(), "scores": {i: {k: r[k] for k in ("c", "p", "t", "pred")} for i, r in res.items()}}
    json.dump(snap, open(f"{H}/{day}.json", "w"), separators=(",", ":"))
    # prediction log + grading
    LP = f"{M}/predictions_log.jsonl"
    logged = set()
    if os.path.exists(LP):
        for l in open(LP):
            try: e = json.loads(l); logged.add((e["date"], e["iso"]))
            except Exception: pass
    with open(LP, "a") as fh:
        for iso, pr in preds.items():
            if (day, iso) not in logged:
                fh.write(json.dumps({"date": day, "iso": iso, "p": pr / 100, "base_t": res[iso]["t"], "resolves": (NOW + timedelta(days=7)).date().isoformat(),
                                     "rule": "combined score rises by >= 10 within 7 days"}) + "\n")
    grades = []
    snaps = {d: json.load(open(f"{H}/{d}.json")).get("scores", {}) for d in sorted(f[:-5] for f in os.listdir(H) if f.endswith(".json"))}
    if os.path.exists(LP):
        for l in open(LP):
            try: e = json.loads(l)
            except Exception: continue
            if e["resolves"] > day: continue
            fut = [snaps[d].get(e["iso"], {}).get("t", 0) for d in snaps if e["date"] < d <= e["resolves"]]
            if not fut: continue
            y = 1 if max(fut) - e["base_t"] >= 10 else 0
            grades.append((e["p"] - y) ** 2)
    hist_days = len(snaps)
    model = {"warm": hist_days < 7, "days": hist_days, "graded": len(grades), "brier": round(sum(grades) / len(grades), 3) if grades else None,
             "prevDay": pdays[-1] if pdays else None,
             "formula": "Logistic model: -2.6 + 0.035 x combined score + 0.06 x positive daily change + 0.45 per advisory level above 2 + 0.25 if GDELT conflict or terror reporting. Output is the 7-day probability that the combined score rises by 10 or more."}
    formula = ("Each signal is normalized to 0-100 against the highest country (log scaled). Cyber score = weighted mean of cyber signals; Physical score = weighted mean of physical signals; "
               "Combined = average of the two. Weights: " + "; ".join(f"{v[0]} {v[2]}" for v in SIG.values()) + ". Delta compares with the previous daily snapshot.")
    return {"byIso": res, "model": model, "formula": formula}
