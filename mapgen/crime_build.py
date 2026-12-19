#!/usr/bin/env python3
"""Crime and security bundle -> publish/crime.json. Keyless official/open sources only.
FBI Wanted API (public), EU Most Wanted (public pages), OFAC SDN list (Treasury; entities designated FTO/TCO/narcotics) + address file,
Global Organized Crime Index 2025 xlsx (GI-TOC public download), World Bank (UNODC homicide, battle deaths), Wikidata (criminal organizations,
community-maintained, labeled), official RSS (DOJ press releases, Europol, FBI top stories) for group/country headlines.
Interpol Red Notices: public API answers 403 from this host; not ingested. State Dept FTO page 403; OFAC list used instead.
Wanted rules: official lists only; agency-published location verbatim (country/state centroid only); no photos, no DOB, no social lookups."""
import json, os, re, io, csv, sys, time, html, zipfile, urllib.request, urllib.parse
from datetime import datetime, timezone
B = os.path.dirname(os.path.abspath(__file__)); CACHE = f"{B}/map/cache"; os.makedirs(CACHE, exist_ok=True)
UA = "grokbot-threatmap/1.0 (open data research)"
def get(u, timeout=60, hdr=None):
    rq = urllib.request.Request(u, headers={"User-Agent": UA, **(hdr or {})})
    return urllib.request.urlopen(rq, timeout=timeout).read()
def cached(name, fn, fresh_h=0):
    p = f"{CACHE}/crime_{name}.json"
    if fresh_h and os.path.exists(p) and time.time() - os.path.getmtime(p) < fresh_h * 3600: return json.load(open(p)), "cache"
    try:
        v = fn(); json.dump(v, open(p, "w")); return v, "live"
    except Exception as e:
        if os.path.exists(p): print(f"  {name} failed ({type(e).__name__}: {str(e)[:80]}); using cache", flush=True); return json.load(open(p)), "cache"
        print(f"  {name} failed ({type(e).__name__}: {str(e)[:80]}); no cache", flush=True); return None, "none"
REF = json.load(open(f"{B}/map/dossier/countries_ref.json"))
I3 = {c["cca3"]: c["cca2"] for c in REF}
def nrm(s): return re.sub(r"[^A-Z0-9 ]", "", re.sub(r"\(.*?\)", "", s.upper().replace("&", "AND"))).strip()
NM = {}
for c in REF:
    for n in [c["name"]["common"], c["name"]["official"]] + list(c.get("altSpellings") or []):
        NM.setdefault(nrm(n), c["cca2"])
AL = {"BURMA": "MM", "RUSSIA": "RU", "IRAN": "IR", "SYRIA": "SY", "VENEZUELA": "VE", "KOREA NORTH": "KP", "NORTH KOREA": "KP", "KOREA SOUTH": "KR", "SOUTH KOREA": "KR", "KOREA REPUBLIC OF": "KR",
      "CONGO DEMOCRATIC REPUBLIC OF THE": "CD", "DEMOCRATIC REPUBLIC OF CONGO": "CD", "DR CONGO": "CD", "CONGO REPUBLIC OF THE": "CG", "REPUBLIC OF THE CONGO": "CG", "TURKEY": "TR", "TURKIYE": "TR", "CZECH REPUBLIC": "CZ", "CZECHIA": "CZ",
      "VIETNAM": "VN", "LAOS": "LA", "MOLDOVA": "MD", "TAIWAN": "TW", "BOLIVIA": "BO", "TANZANIA": "TZ", "UNITED STATES": "US", "UNITED KINGDOM": "GB", "WEST BANK": "PS", "GAZA STRIP": "PS", "GAZA": "PS", "PALESTINE": "PS", "HONG KONG": "HK",
      "IVORY COAST": "CI", "COTE DIVOIRE": "CI", "MACEDONIA": "MK", "NORTH MACEDONIA": "MK", "CAPE VERDE": "CV", "SWAZILAND": "SZ", "BRUNEI": "BN", "EAST TIMOR": "TL", "SYRIAN ARAB REPUBLIC": "SY", "RUSSIAN FEDERATION": "RU", "KOSOVO": "XK", "UAE": "AE", "CONGO DEM REP": "CD", "CONGO REP": "CG", "CABO VERDE": "CV", "ST KITTS AND NEVIS": "KN", "ST LUCIA": "LC", "ST VINCENT AND THE GRENADINES": "VC", "KOREA DPR": "KP", "KOREA REP": "KR"}
def iso_of(name):
    k = nrm(name or "")
    return AL.get(k) or NM.get(k) or ""
def clean(t, n=240):
    t = re.sub(r"<[^>]+>", " ", html.unescape(t or "")); t = re.sub(r"\s+", " ", t).strip()
    return (t[:n - 1].rstrip() + "…") if len(t) > n else t
out = {"asof": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "src": {}, "status": {}}

# ---------- FBI Wanted ----------
def f_fbi():
    items = []; tot = None
    for pg in range(1, 40):
        d = json.loads(get(f"https://api.fbi.gov/wanted/v1/list?page={pg}", 40)); tot = d.get("total"); its = d.get("items") or []
        if not its: break
        items += its; time.sleep(0.3)
        if len(items) >= (tot or 0): break
    if len(items) < 100: raise RuntimeError("short")
    return items
fbi_raw, st = cached("fbi", f_fbi); out["status"]["fbi"] = st
RANK = {"ten": 0, "terrorist": 1, "fraudster": 3, "kidnapping": 4, "crimes-against-children": 4, "ecap": 4, "default": 5}
RANKL = ["Ten Most Wanted Fugitives", "Most Wanted Terrorists", "Cyber's Most Wanted", "Most Wanted Fraudsters", "Kidnappings / crimes against children", "Wanted (other FBI poster categories)"]
fbi = []
for it in (fbi_raw or []):
    pc = it.get("poster_classification") or ""
    if pc not in RANK or it.get("person_classification") == "Victim" or (it.get("status") or "na") != "na": continue
    subs = it.get("subjects") or []
    rk = RANK[pc]
    if any("Most Wanted Terrorist" in s for s in subs): rk = min(rk, 1)
    if any("Cyber" in s and "Most Wanted" in s for s in subs): rk = min(rk, 2) if rk > 1 else rk
    cs = [I3.get(c) for c in (it.get("possible_countries") or []) if I3.get(c)]
    sts = [s for s in (it.get("possible_states") or []) if s.startswith("US-")]
    txt = clean((it.get("caution") or "") + " " + (it.get("details") or "") + " " + (it.get("remarks") or ""), 4000)
    fbi.append({"id": it["uid"][:10], "n": clean(it.get("title"), 70), "rk": rk, "d": clean(", ".join(subs), 90), "rw": clean(it.get("reward_text") or "", 110), "c": cs, "s": sts, "u": it.get("url") or "",
                "p": (it.get("publication") or "")[:10], "t": clean((it.get("caution") or it.get("details") or it.get("description") or ""), 230), "_txt": txt})
out["rankl"] = RANKL
# ---------- EU Most Wanted ----------
def f_eu():
    h = get("https://eumostwanted.eu/", 40).decode("utf-8", "ignore"); rows = h.split('<div class="views-row">')[1:]
    def fld(r, k):
        m = re.search(r'views-field-%s">.*?<(?:span|div) class="field-content">(.*?)</(?:span|div)></div>' % k, r, re.S); return html.unescape(re.sub("<[^>]+>", "", m.group(1))).strip() if m else ""
    o = []
    for r in rows:
        d = {k: fld(r, k) for k in ["nid", "title", "view-node", "field-enfast-country", "field-country-code", "field-propable-locations", "field-reward", "field-is-dangerous", "field-status", "field-crime", "field-state-of-case"]}
        if d["field-status"] == "Wanted" and d["view-node"]: o.append(d)
    if len(o) < 5: raise RuntimeError("short")
    return o
eu_raw, st = cached("eu", f_eu); out["status"]["eu"] = st
eu = []
for d in (eu_raw or []):
    locs = [x.strip() for x in d["field-propable-locations"].split(",") if x.strip()]
    eu.append({"id": d["nid"], "n": clean(d["title"], 60), "by": d["field-country-code"], "l": [iso_of(x) or x for x in locs], "cr": clean(d["field-crime"], 140), "sc": clean(d["field-state-of-case"], 50), "dg": 1 if d["field-is-dangerous"] == "1" else 0, "rw": 1 if d["field-reward"] == "1" else 0, "u": "https://eumostwanted.eu" + d["view-node"]})
# ---------- OFAC groups ----------
PRG = {"FTO": "Foreign Terrorist Organization", "TCO": "Transnational Criminal Organization", "ILLICIT-DRUGS-EO14059": "Narcotics trafficking (EO 14059)", "SDNTK": "Narcotics trafficking (Kingpin Act)", "SDGT": "Specially Designated Global Terrorist"}
CO = re.compile(r"\b(CO\.?|LTD\.?|L\.?L\.?C\.?|S\.?A\.?|INC\.?|CORP\.?|COMPANY|TRADING|EXCHANGE|BANK|S\.?R\.?L\.?|GMBH|LIMITED|FZE|FZC|FZCO|S\.?A\.?S\.?|S\.?A\.? DE C\.?V\.?|PLC|LLP|AG|N\.?V\.?|B\.?V\.?|SERVICES|SHIPPING|CONSTRUCTION|GROUP OF COMPANIES|ENTERPRISES|INDUSTRIES|INVESTMENTS?|HOLDINGS?|RESTAURANT|HOTEL|PHARMA\w*|CHEMICAL\w*|IMPORT\w*|EXPORT\w*|LOGISTICS|S\.?C\.?|LTDA\.?|E\.?I\.?R\.?L\.?|S\.?L\.?|SHOP|CENTER|CENTRE|ESTACION|INVERSIONES|TRADERS|JEWELRY|FUNDACION|ASOCIACION|MINIMERCADO|REPUESTOS|COMERCIALIZADORA|EMPRESA|HACIENDA|ESTANCIA|COCINA|TRANSPORTE|AGROPECUARIA|HOSTELERIA|BINGO|PARK|TV)\b")
def ptitle(n):
    if not n.isupper(): return n
    t = re.sub(r"'S\b", "'s", n.title())
    for a, b in (("Ms-13", "MS-13"), ("Irgc", "IRGC"), ("Isis", "ISIS"), ("Ttp", "TTP"), ("Ira", "IRA"), ("Ndrangheta", "Ndrangheta"), ("Pkk", "PKK"), ("Tco", "TCO"), ("Qa'Ida", "Qa'ida"), ("Al-Shari'A", "Al-Shari'a")): t = t.replace(a, b)
    return t
GRPW = re.compile(r"(ORGANI[ZS]ATION|CARTEL|CLAN\b|FAMILY|\bGANG\b|MAFIA|CAMORRA|YAKUZA|-KAI\b|-GUMI\b|COMMAND|FORCES|ARMY|MS-13|NDRANGHETA|TRIAD|BROTHERHOOD|SYNDICATE|COMANDO|FAMILIA|NUEVA GENERACION|TREN DE ARAGUA|NORESTE|\bLOS [A-Z]+\b|CAPITAL\b|FRONT\b|PARTY\b|MOVEMENT\b)")
CO2 = re.compile(r"BUILDERS|DEVELOPERS|TEXTILES|FUND\b|PROPERTIES|SOCIEDAD|SPOLKA|SDN\.? BHD|BHD\b|K\.K\.?|COMMUNITY|GAMING|PLAZA|FINCA|RANCHO|TRANSPORTES|MEDIA|\bSPC\b|S\. DE R|S\.P\.R|SOFTWARE|DE C\.V|CAPITAL VARIABLE")
def f_ofac():
    sdn = get("https://www.treasury.gov/ofac/downloads/sdn.csv", 120).decode("latin-1"); add = get("https://www.treasury.gov/ofac/downloads/add.csv", 120).decode("latin-1")
    ctry = {}
    for r in csv.reader(io.StringIO(add)):
        if len(r) >= 5 and r[4].strip() not in ("", "-0-"): ctry.setdefault(r[0], []).append(r[4].strip())
    g = []
    for r in csv.reader(io.StringIO(sdn)):
        if len(r) < 12 or r[2].strip() not in ("-0-", ""): continue
        progs = re.findall(r"[A-Z0-9][A-Z0-9\-\.]*", r[3]); wanted = [p for p in progs if p in PRG]
        if not any(p in ("FTO", "TCO", "ILLICIT-DRUGS-EO14059", "SDNTK") for p in progs): continue
        name = r[1].strip().strip('"')
        if "FTO" not in progs and (CO.search(name.upper()) or CO2.search(name.upper()) or not ("TCO" in progs or GRPW.search(name.upper()))): continue
        aka = re.findall(r"a\.k\.a\. '([^']{3,60})'", r[11]); 
        g.append({"id": r[0], "n": ptitle(name), "p": wanted, "k": aka[:6], "c": sorted({iso_of(x) for x in ctry.get(r[0], []) if iso_of(x)})[:3]})
    if len(g) < 50: raise RuntimeError("short")
    return g
grp, st = cached("ofac", f_ofac); out["status"]["ofac"] = st; grp = grp or []
# ---------- official headline feeds ----------
def parse_feed(b, src, n=60):
    t = b.decode("utf-8", "ignore"); o = []
    for m in re.finditer(r"<(item|entry)\b.*?</\1>", t, re.S):
        s = m.group(0); ti = re.search(r"<title[^>]*>(.*?)</title>", s, re.S); li = re.search(r"<link[^>]*href=\"([^\"]+)\"", s) or re.search(r"<link[^>]*>(.*?)</link>", s, re.S)
        da = re.search(r"<(?:pubDate|published|updated|dc:date)[^>]*>(.*?)</", s, re.S)
        ds = re.search(r"<(?:description|summary|content)[^>]*>(.*?)</(?:description|summary|content)>", s, re.S)
        if ti and li: o.append([clean(re.sub(r"<!\[CDATA\[|\]\]>", "", ti.group(1)), 160), html.unescape(li.group(1)).strip(), clean(da.group(1) if da else "", 40), src, clean(re.sub(r"<!\[CDATA\[|\]\]>", "", ds.group(1)) if ds else "", 400)])
    return o[:n]
def f_news():
    o = []
    for u, s in (("https://www.justice.gov/news/rss?type=press_release&m=1", "US Justice Department"), ("https://www.europol.europa.eu/rss.xml", "Europol"), ("https://www.fbi.gov/feeds/fbi-top-stories/rss.xml", "FBI")):
        try: o += parse_feed(get(u, 40), s)
        except Exception as e: print("  feed fail", s, type(e).__name__, flush=True)
    if not o: raise RuntimeError("no feeds")
    return o
news_raw, st = cached("news", f_news); out["status"]["news"] = st; news_raw = news_raw or []
# group matching (official text only)
def gkeys(g): return [x for x in [g["n"]] + g["k"] if len(x) >= 5 and not re.fullmatch(r"[\W\d]+", x)]
def gre(g):
    ks = gkeys(g)
    return re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(k) for k in ks) + r")(?![A-Za-z0-9])", re.I) if ks else None
GR = [gre(g) for g in grp]
def snippet(txt, m): a = max(0, m.start() - 70); b = min(len(txt), m.end() + 70); return ("…" if a else "") + txt[a:b].strip() + ("…" if b < len(txt) else "")
for f in fbi:
    f["g"] = []
    for i, rg in enumerate(GR):
        if rg:
            m = rg.search(f["_txt"])
            if m: f["g"].append([i, snippet(f["_txt"], m)])
    f["g"] = f["g"][:3]; del f["_txt"]
cn = [(c["cca2"], c["name"]["common"]) for c in REF if len(c["name"]["common"]) >= 4]
news = []
for ti, li, da, src, ds in news_raw:
    txt = ti + ". " + ds; gi = []
    for i, rg in enumerate(GR):
        if rg and rg.search(txt): gi.append(i)
    ci = [c for c, n in cn if re.search(r"(?<![A-Za-z])" + re.escape(n) + r"(?![A-Za-z])", txt)]
    if gi or ci: news.append([ti, li, da[:16], src, ci[:4], gi[:4]])
# ---------- OC Index ----------
def f_oc():
    import openpyxl
    b = get("https://ocindex.net/assets/downloads/global_oc_index.xlsx", 90)
    ws = openpyxl.load_workbook(io.BytesIO(b), read_only=True, data_only=True)["2025_dataset"]
    rows = list(ws.iter_rows(values_only=True)); hd = rows[0]; o = {}; miss = []
    for r in rows[1:]:
        if not r[2]: continue
        iso = iso_of(str(r[2]))
        if not iso: miss.append(r[2]); continue
        o[iso] = [round(float(v), 2) if isinstance(v, (int, float)) else None for v in r[3:]]
    return {"h": [str(x) for x in hd[3:]], "d": o, "miss": miss}
oc, st = cached("oc", f_oc, 160); out["status"]["oc"] = st
if oc and oc["miss"]: print("  OC Index unmatched:", oc["miss"], flush=True)
# ---------- World Bank ----------
def f_wb():
    res = {}
    for ind, key in (("VC.IHR.PSRC.P5", "homi"), ("VC.BTL.DETH", "batt")):
        d = json.loads(get(f"https://api.worldbank.org/v2/country/all/indicator/{ind}?format=json&per_page=30000&mrv=30", 90))
        rows = d[1]; by = {}
        for r in rows:
            iso = I3.get(r.get("countryiso3code"))
            if iso and r.get("value") is not None: by.setdefault(iso, {})[int(r["date"])] = r["value"]
        res[key] = {}
        for iso, yv in by.items():
            y0, y1 = min(yv), max(yv); res[key][iso] = [y0, [None if y not in yv else (round(yv[y], 2) if key == "homi" else round(yv[y])) for y in range(y0, y1 + 1)]]
    return res
wb, st = cached("wb", f_wb, 160); out["status"]["wb"] = st
# ---------- Wikidata criminal orgs ----------
WDQ = """SELECT ?item ?itemLabel ?itemDescription ?clLabel ?iso ?dis WHERE {
 VALUES ?cl { wd:Q1788992 wd:Q1260006 wd:Q275186 wd:Q4335775 wd:Q11090465 }
 ?item wdt:P31 ?cl . OPTIONAL { ?item wdt:P576 ?dis }
 OPTIONAL { ?item wdt:P17 ?c . ?c wdt:P297 ?iso . }
 SERVICE wikibase:label { bd:serviceParam wikibase:language "en". } } LIMIT 4000"""
def f_wd():
    for _try in range(3):
        try: d = json.loads(get("https://query.wikidata.org/sparql?format=json&query=" + urllib.parse.quote(WDQ), 100, {"Accept": "application/sparql-results+json"}))["results"]["bindings"]; break
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 503) and _try < 2: time.sleep(70); continue
            raise
    it = {}
    for b in d:
        q = b["item"]["value"].rsplit("/", 1)[1]; nm = b["itemLabel"]["value"]
        if re.fullmatch(r"Q\d+", nm) or "dis" in b or "iso" not in b: continue
        e = it.setdefault(q, {"q": q, "n": nm, "d": clean(b.get("itemDescription", {}).get("value", ""), 90), "k": b["clLabel"]["value"], "c": []})
        iso = b["iso"]["value"]
        if iso not in e["c"]: e["c"].append(iso)
    if len(it) < 50: raise RuntimeError("short")
    return list(it.values())
wd, st = cached("wd", f_wd, 160); out["status"]["wd"] = st
out.update({"fbi": sorted(fbi, key=lambda f: (f["rk"], f["n"])), "eu": sorted(eu, key=lambda e: (-e["dg"], e["n"])), "grp": grp, "news": news, "oc": oc and {"h": oc["h"], "d": oc["d"]}, "wb": wb, "wd": wd or []})
out["src"] = {"fbi": ["FBI Wanted (api.fbi.gov)", "https://www.fbi.gov/wanted"], "eu": ["EU Most Wanted (Europol / ENFAST)", "https://eumostwanted.eu/"], "ofac": ["US Treasury OFAC Specially Designated Nationals list", "https://sanctionssearch.ofac.treas.gov/"],
              "oc": ["Global Organized Crime Index 2025 (GI-TOC)", "https://ocindex.net/"], "wb": ["World Bank (UNODC homicide rate, battle-related deaths)", "https://data.worldbank.org/indicator/VC.IHR.PSRC.P5"],
              "wd": ["Wikidata (community-maintained)", "https://www.wikidata.org/"], "news": ["US Justice Department, Europol and FBI newsroom feeds", "https://www.justice.gov/news"], "un": ["UN Security Council Consolidated List", "https://main.un.org/securitycouncil/en/content/un-sc-consolidated-list"], "ip": ["INTERPOL Red Notices", "https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices"]}
out["st"] = {"US-AL": [32.8, -86.8], "US-AK": [64.0, -152.0], "US-AZ": [34.2, -111.7], "US-AR": [34.9, -92.4], "US-CA": [37.2, -119.5], "US-CO": [39.0, -105.5], "US-CT": [41.6, -72.7], "US-DE": [39.0, -75.5], "US-DC": [38.9, -77.0], "US-FL": [28.6, -82.4], "US-GA": [32.7, -83.4],
             "US-HI": [20.8, -156.3], "US-ID": [44.4, -114.6], "US-IL": [40.0, -89.2], "US-IN": [39.9, -86.3], "US-IA": [42.1, -93.5], "US-KS": [38.5, -98.4], "US-KY": [37.5, -85.3], "US-LA": [31.1, -92.0], "US-ME": [45.4, -69.2], "US-MD": [39.0, -76.8], "US-MA": [42.3, -71.8],
             "US-MI": [44.3, -85.4], "US-MN": [46.3, -94.3], "US-MS": [32.7, -89.7], "US-MO": [38.4, -92.5], "US-MT": [47.0, -109.6], "US-NE": [41.5, -99.8], "US-NV": [39.3, -116.6], "US-NH": [43.7, -71.6], "US-NJ": [40.1, -74.7], "US-NM": [34.4, -106.1], "US-NY": [42.9, -75.5],
             "US-NC": [35.6, -79.4], "US-ND": [47.5, -100.5], "US-OH": [40.3, -82.8], "US-OK": [35.6, -97.5], "US-OR": [43.9, -120.6], "US-PA": [40.9, -77.8], "US-RI": [41.7, -71.5], "US-SC": [33.9, -80.9], "US-SD": [44.4, -100.2], "US-TN": [35.9, -86.4], "US-TX": [31.5, -99.3],
             "US-UT": [39.3, -111.7], "US-VT": [44.1, -72.7], "US-VA": [37.5, -78.8], "US-WA": [47.4, -120.5], "US-WV": [38.6, -80.6], "US-WI": [44.6, -89.9], "US-WY": [43.0, -107.5], "US-PR": [18.2, -66.5], "US-GU": [13.4, 144.8]}
try:
    import sanc_build
    out["sx"] = sanc_build.build(out, iso_of, ptitle); out["status"].update({"sanc_" + k: v for k, v in out["sx"]["status"].items()})
except Exception as e:
    print("  sanctions build failed:", type(e).__name__, str(e)[:120], flush=True)
json.dump(out, open(f"{B}/publish/crime.json", "w"), ensure_ascii=False, separators=(",", ":"))
print("crime.json", os.path.getsize(f"{B}/publish/crime.json"), "bytes; fbi", len(fbi), "eu", len(eu), "groups", len(grp), "news", len(news), "wd", len(out["wd"]), "oc", len((oc or {}).get("d", {})), "status", out["status"], flush=True)
