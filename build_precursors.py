#!/usr/bin/env python3
"""War precursors for the Conflicts page -> precursors.json. Only data the site already collects, each item with tier, date and source:
official (EASA airspace bulletins, State Dept advisories), measured (GPSJam interference), market-implied (Polymarket), modelled (GDELT tone-shift alerts).
Nothing here is a forecast or a confirmed attack plan. Standard library only."""
import json, re, datetime as dt
def jl(p, d):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception: return d
T = dt.date.today(); today = T.isoformat()
B = jl("layers/country_boundaries.json", {"c": {}, "names": {}}); names = B.get("names", {})
def ring_in(r, lo, la):
    s = False; k = len(r) - 1
    for i in range(len(r)):
        a, b = r[i], r[k]
        if (a[1] > la) != (b[1] > la) and lo < (b[0] - a[0]) * (la - a[1]) / (b[1] - a[1]) + a[0]: s = not s
        k = i
    return s
BB = {}
for ic, rs in B.get("c", {}).items():
    xs = [p[0] for r in rs for p in r]; ys = [p[1] for r in rs for p in r]
    BB[ic] = (min(xs), min(ys), max(xs), max(ys))
def pip(lo, la):
    for ic, bb in BB.items():
        if lo < bb[0] or lo > bb[2] or la < bb[1] or la > bb[3]: continue
        if any(ring_in(r, lo, la) for r in B["c"][ic]): return ic
    return ""
AL = {"russian federation": "RU", "iran": "IR", "syria": "SY", "laos": "LA", "dpr": "KP"}
nm2i = {v.lower(): k for k, v in names.items()}
def name_iso(t):
    tl = t.lower()
    for k, v in sorted(AL.items(), key=lambda kv: -len(kv[0])):
        if k in tl: return v
    for n, ic in sorted(nm2i.items(), key=lambda kv: -len(kv[0])):
        if re.search(r"(?<![a-z])" + re.escape(n) + r"(?![a-z])", tl): return ic
    return ""
items = []
# 1. EASA conflict zone bulletins
ef = jl("extra_feeds.json", {}).get("feeds", {}).get("easa_czib", {})
for e in (ef.get("data") or []):
    try: d = dt.date.fromisoformat(e["d"])
    except Exception: continue
    if e.get("st") == "Withdrawn": continue
    if e.get("vu") and e["vu"] < today: continue
    known = e.get("st") == "Active"
    if not known and (T - d).days > 150: continue
    ic = name_iso(e["t"])
    det = ("Active per EASA; revised " + e["d"] + (", valid until " + e["vu"] if e.get("vu") else "") + ". EASA tells EU airlines to avoid or take great care in this airspace.") if known else ("Issued or revised " + e["d"] + ". Status not confirmed: open the bulletin for its validity.")
    items.append({"tier": "official", "kind": "Airspace warning", "iso": ic, "country": names.get(ic, "") or e["t"].replace("Airspace of the ", "").replace("Airspace of ", ""),
      "title": e["t"] + ": EASA conflict zone bulletin", "detail": det, "date": e["d"], "src": "EASA", "url": e["u"], "recent": (T - d).days <= 30})
# 2. GPS interference (GPSJam)
gps = jl("layers/map_gps.json", []); cnt = {}
for r in gps:
    ic = pip(r[0], r[1])
    if ic: cnt.setdefault(ic, []).append(r[3])
gdate = ""
for k, v in jl("layers/layer_definitions.json", {}).items():
    if k == "gps": m = re.search(r"\((\d{4}-\d{2}-\d{2})\)", v.get("label", "")); gdate = m.group(1) if m else ""
for ic, v in sorted(cnt.items(), key=lambda kv: -len(kv[1]))[:8]:
    if len(v) < 5: continue
    items.append({"tier": "measured", "kind": "GPS interference", "iso": ic, "country": names.get(ic, ic), "title": f"{len(v)} map cells with GPS interference over {names.get(ic, ic)}",
      "detail": f"Highest cell: {max(v)}% of aircraft reports affected; typical cell {sorted(v)[len(v)//2]}%. Jamming and spoofing often accompany military activity but also have other causes.",
      "date": gdate, "src": "GPSJam", "url": "https://gpsjam.org/", "n": len(v), "max": max(v)})
# 3. State Dept travel advisories raised or updated recently (level 3-4)
adv = jl("layers/map_adv.json", {})
for ic, v in adv.items():
    try: d = dt.date.fromisoformat(v[1])
    except Exception: continue
    if v[0] >= 3 and (T - d).days <= 21 and re.search(r"armed conflict|war\b|military|missile|attack|hostilit", str(v[2]) + " " + str(v[3]), re.I):
        items.append({"tier": "official", "kind": "Travel advisory", "iso": ic, "country": names.get(ic, ic), "title": v[2], "detail": "Updated " + v[1] + ". " + str(v[3])[:160],
          "date": v[1], "src": "U.S. State Department", "url": v[4], "level": v[0]})
# 4. Tone-shift alerts (modelled from GDELT)
for a in jl("alerts.json", {}).get("alerts", []):
    if a.get("kind") == "pair" and a.get("level") == "high":
        cs = a.get("countries", [])
        items.append({"tier": "modelled", "kind": "Hostile news tone", "iso": name_iso(cs[-1]) if cs else "", "country": ", ".join(cs), "title": a["title"],
          "detail": a.get("detail", "") + " It measures how news reports events, not government intent.", "date": a.get("t", ""), "src": "Argos tone model (GDELT)", "url": ""})
# 5. Prediction markets (market-implied probabilities, not forecasts)
KW = re.compile(r"ceasefire|invade|airspace|military action|blockade|attack|strike|war|control by", re.I)
for r in jl("layers/map_pm.json", []):
    if KW.search(r[0]):
        items.append({"tier": "market", "kind": "Market odds", "iso": name_iso(r[0]), "country": "", "title": r[0] + " " + str(r[2]) + ": " + str(r[3]) + "%",
          "detail": "Traders' implied probability on Polymarket. It reflects bets, not facts, and thin markets move easily.", "date": today, "src": "Polymarket", "url": r[1]})
order = {"official": 0, "measured": 1, "modelled": 2, "market": 3}
items.sort(key=lambda i: (order[i["tier"]], i.get("date") or "", ), reverse=False)
items.sort(key=lambda i: (order[i["tier"]], -(int((i.get("date") or "0000-00-00").replace("-", "")) if (i.get("date") or "")[:1].isdigit() else 0)))
json.dump({"built": dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ"), "items": items, "easa_ok": bool(ef.get("ok")), "easa_present": bool(ef.get("data"))}, open("precursors.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
from collections import Counter
print("precursors.json", dict(Counter(i["tier"] for i in items)))
