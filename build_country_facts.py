#!/usr/bin/env python3
"""Build country_facts.json for the Map's country comparison (Ctrl+click two or more countries).
Part 1 (needs internet): World Bank Open Data API, latest non-empty value per country for economy, people,
reserves, crime and governance (Worldwide Governance Indicators). One request per indicator, well inside fair use.
If the network fails, the previous World Bank block is kept and marked stale; nothing is invented.
Part 2 (offline): per-country lists already on the site: EU Most Wanted (nationality / suspected in),
UN and OFAC sanctioned entities, ransomware victims, actors with a reported origin.
Standard library only."""
import json, os, re, sys, time, datetime, urllib.request, collections
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
try:
    sys.path.insert(0, D); import tls_fix; tls_fix.install()
except Exception: pass
def L(p):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception: return None
IND = [  # code, label, unit, tab
 ("SP.POP.TOTL", "Population", "people", "people"), ("SP.DYN.LE00.IN", "Life expectancy", "years", "people"),
 ("SP.URB.TOTL.IN.ZS", "Urban population", "%", "people"), ("SP.POP.GROW", "Population growth", "% a year", "people"),
 ("IT.NET.USER.ZS", "Internet users", "% of people", "people"), ("SE.ADT.LITR.ZS", "Adult literacy", "%", "people"),
 ("NY.GDP.MKTP.CD", "GDP", "US$", "economic"), ("NY.GDP.PCAP.CD", "GDP per person", "US$", "economic"),
 ("NY.GDP.MKTP.KD.ZG", "GDP growth", "% a year", "economic"), ("FP.CPI.TOTL.ZG", "Inflation", "% a year", "economic"),
 ("SL.UEM.TOTL.ZS", "Unemployment", "% of labour force", "economic"), ("GC.DOD.TOTL.GD.ZS", "Central government debt", "% of GDP", "economic"),
 ("NE.EXP.GNFS.ZS", "Exports", "% of GDP", "economic"), ("BX.KLT.DINV.WD.GD.ZS", "Foreign direct investment, net inflows", "% of GDP", "economic"),
 ("FI.RES.TOTL.CD", "Total reserves (incl. gold)", "US$", "reserves"), ("FI.RES.TOTL.MO", "Reserves cover", "months of imports", "reserves"),
 ("FI.RES.XGLD.CD", "Reserves excl. gold", "US$", "reserves"), ("NY.GDP.TOTL.RT.ZS", "Natural resource rents", "% of GDP", "reserves"),
 ("MS.MIL.XPND.GD.ZS", "Military spending", "% of GDP", "political"), ("MS.MIL.TOTL.P1", "Armed forces personnel", "people", "political"),
 ("VC.IHR.PSRC.P5", "Intentional homicides", "per 100,000 people", "crime"),
]
WGI = [("PV.EST", "Political stability and absence of violence"), ("GE.EST", "Government effectiveness"), ("RL.EST", "Rule of law"),
       ("CC.EST", "Control of corruption"), ("VA.EST", "Voice and accountability"), ("RQ.EST", "Regulatory quality")]
UA = {"User-Agent": "ArgosSentinel/1 (personal, read-only)"}
old = L("country_facts.json") or {}
wb, ok = {}, 0
def get(code, source=None):
    """One World Bank indicator, latest non-empty value per country. The API now refuses per_page above about 500
    (the old per_page=20000 call failed every time), so page through 300 rows at a time, with retries."""
    out, page, pages = {}, 1, 1
    while page <= pages:
        url = "https://api.worldbank.org/v2/country/all/indicator/%s?format=json&per_page=300&page=%d&mrnev=1%s" % (code, page, "&source=%d" % source if source else "")
        for attempt in range(3):
            try:
                j = json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60).read(30_000_000)); break
            except Exception:
                if attempt == 2: raise
                time.sleep(2 + 3 * attempt)
        if not (isinstance(j, list) and len(j) > 1 and j[1]):
            msg = (j[0].get("message") if isinstance(j, list) and j and isinstance(j[0], dict) else None)
            if msg and not out: raise RuntimeError(str(msg)[:120])
            break
        pages = int((j[0] or {}).get("pages") or 1)
        for r in j[1]:
            iso2 = (r.get("country") or {}).get("id") or ""
            if r.get("value") is not None and re.fullmatch(r"[A-Z]{2}", iso2):
                out[iso2] = [round(float(r["value"]), 3), r.get("date")]
        page += 1; time.sleep(.3)
    return out
for code, *_ in IND:
    try: wb[code] = get(code); ok += 1
    except Exception as e: print("  world bank", code, "failed:", str(e)[:80])
    time.sleep(.5)
for code, _ in WGI:
    # The governance indicators were renamed GOV_WGI_* in the World Bank API; keep the short code as the key the Map reads.
    try: wb[code] = get("GOV_WGI_" + code); ok += 1
    except Exception as e: print("  world bank WGI", code, "failed:", str(e)[:80])
    time.sleep(.5)
stale = False
if ok == 0 and old.get("wb"):
    wb = old["wb"]; stale = True
elif old.get("wb"):
    for k, v in old["wb"].items(): wb.setdefault(k, v)
# ---- offline per-country lists
si = (L("search_index.json") or {}).get("rows", [])
wanted, sanc = collections.defaultdict(list), collections.defaultdict(list)
for r in si:
    if r[0] == "Wanted persons (EU Most Wanted)":
        m1 = re.search(r"nationality ([A-Z ,]+)", r[2]); m2 = re.search(r"suspected in ([A-Z ,]+)", r[2])
        crime = r[2].split(" · ")[0][:80]
        for cc in set(re.findall(r"[A-Z]{2}", (m1.group(1) if m1 else "") + " " + (m2.group(1) if m2 else ""))):
            if len(wanted[cc]) < 25: wanted[cc].append([r[1][:60], crime, "nationality" if m1 and cc in m1.group(1) else "suspected in"])
    elif r[0] == "Sanctioned entities (UN and OFAC)":
        parts = r[2].split(" · ")
        for p in parts:
            if re.fullmatch(r"[A-Z]{2}(, [A-Z]{2})*", p.strip()):
                for cc in p.split(", "):
                    if len(sanc[cc]) < 30: sanc[cc].append([r[1][:60], parts[0] + (" · " + parts[1] if len(parts) > 1 else "")])
rw = (((L("threat_feeds.json") or {}).get("feeds") or {}).get("ransomware") or {})
rwc = collections.defaultdict(lambda: {"n": 0, "groups": collections.Counter(), "sectors": collections.Counter()})
for it in rw.get("items", []):
    cc = it.get("country") or ""
    if re.fullmatch(r"[A-Z]{2}", cc):
        X = rwc[cc]; X["n"] += 1; X["groups"][it.get("g", "")] += 1; X["sectors"][it.get("sector", "")] += 1
ao = (L("actor_origin.json") or {}).get("groups", {})
actors = collections.defaultdict(list)
for gid, g in ao.items():
    for cc in set((g.get("cc") or []) + (g.get("sp") or [])):
        actors[cc].append(g.get("n", gid))
pm = [[r[1][:160], r[2][:120], r[3]] for r in si if r[0] == "Prediction markets"]
out = {"pm": pm, "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "wb_stale": stale,
       "ind": [[c, l, u, t] for c, l, u, t in IND], "wgi": WGI, "wb": wb,
       "wanted": wanted, "sanctions": {k: v for k, v in sanc.items()},
       "ransomware": {k: {"n": v["n"], "groups": v["groups"].most_common(6), "sectors": [s for s in v["sectors"].most_common(6) if s[0] and s[0] != "Not Found"]} for k, v in rwc.items()},
       "actors": {k: sorted(v) for k, v in actors.items()}}
json.dump(out, open("country_facts.json", "w", encoding="utf-8"), separators=(",", ":"), ensure_ascii=False)
print("country_facts.json: world bank %d of %d indicators%s, wanted %d countries, sanctions %d, ransomware %d, actors %d" %
      (ok, len(IND) + len(WGI), " (kept previous, stale)" if stale else "", len(wanted), len(sanc), len(rwc), len(actors)))
