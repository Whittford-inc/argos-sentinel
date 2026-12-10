#!/usr/bin/env python3
"""Build search_index.json: one flat, searchable index of Argos data that the Data Lab finders do not read directly
(satellites, country and city news, map layers, infrastructure, conflict events, advisories, datasets...).
Standard library only. Reads local JSON files, writes search_index.json. Row = [kind, title, text, url, date]."""
import json, os, sys, datetime, collections, re
HERE = os.path.dirname(os.path.abspath(__file__))
def L(*p):
    f = os.path.join(HERE, *p)
    try:
        with open(f, encoding="utf-8") as h: return json.load(h)
    except Exception as e:
        print("  skip", "/".join(p), "-", e); return None
rows = []; counts = collections.Counter()
def add(kind, title, text="", url="", date=""):
    title = re.sub(r"\s+", " ", str(title or "")).strip()
    if not title: return
    rows.append([kind, title[:220], re.sub(r"\s+", " ", str(text or "")).strip()[:400], str(url or "")[:300], str(date or "")[:10]]); counts[kind] += 1

OWN = {"US":"United States","PRC":"China","UK":"United Kingdom","CIS":"Russia and former Soviet states","JPN":"Japan","TBD":"unassigned","IT":"Italy","IND":"India","SKOR":"South Korea","GER":"Germany","FR":"France","ESA":"European Space Agency","SPN":"Spain","CA":"Canada","TURK":"Turkey","SES":"SES (Luxembourg)","ITSO":"Intelsat","O3B":"O3b (SES)","AUS":"Australia","ARGN":"Argentina","ROC":"Taiwan","FIN":"Finland","EUTE":"Eutelsat","GLOB":"Globalstar","GREC":"Greece","UAE":"United Arab Emirates","NOR":"Norway","ISRA":"Israel","POL":"Poland","SAUD":"Saudi Arabia","BRAZ":"Brazil","IM":"Inmarsat","ORB":"Orbcomm","SING":"Singapore","POR":"Portugal","LUXE":"Luxembourg","IRAN":"Iran","EGYP":"Egypt","BEL":"Belgium","NETH":"Netherlands","AB":"Arab Satellite Org.","INDO":"Indonesia","EUME":"EUMETSAT","SWTZ":"Switzerland","MALA":"Malaysia","PAKI":"Pakistan","RWA":"Rwanda","THAI":"Thailand","KAZ":"Kazakhstan","AC":"Asia Satellite","BUL":"Bulgaria","ALG":"Algeria","DEN":"Denmark","ABS":"ABS (Bermuda)","MEX":"Mexico","ISS":"ISS partners","VTNM":"Vietnam","AZER":"Azerbaijan","BELA":"Belarus","MA":"Morocco","NATO":"NATO"}

# satellites (the map's satellite layer: CelesTrak elements)
s = L("layers", "map_sat.json")
if s:
    cats = {c[0]: c[1] for c in s.get("cats", [])}
    asof = ""
    for ck, blob in s.get("d", {}).items():
        for it in blob.split(";"):
            p = it.split("|")
            if len(p) < 2: continue
            own = p[2] if len(p) > 2 else ""
            nm = p[1] or (("Starlink satellite, name not stored (catalogue code %s)" if ck == "mega" else "Unnamed satellite (catalogue code %s)") % p[0])
            add("Satellites", nm, "%s · %s%s" % (cats.get(ck, ck).replace("Starlink / mega-constellations", "Mega-constellations"), OWN.get(own, own) or "owner unknown", " (" + own + ")" if own and own in OWN else ""), "globe.html", asof)

# country news (full dossier file)
d = L("country_news_full.json")
if d:
    cats = {c[0]: c[1] for c in d.get("cats", [])}
    for iso, v in d.get("cc", {}).items():
        for it in v.get("it", []):
            if len(it) < 5: continue
            u = it[4]; u = u if u.startswith("http") else "https://" + u
            add("Country news", it[3], "%s · %s · %s" % (v.get("n", iso), cats.get(it[1], it[1]), it[2]), u, it[0])
# city news
d = L("city_news.json")
if d:
    for iso, lst in d.get("c", {}).items():
        for c in lst:
            if c[5] or c[4] or (c[3] or 0) >= 500000:
                add("Cities", c[0], "%s · population %s%s%s" % (iso, "{:,}".format(c[3] or 0), " · capital" if c[4] else "", " · %d news items" % c[5] if c[5] else ""), "news.html", "")
# world news, astro news
for w in L("world_news.json") or []:
    add("World news", w.get("h"), "%s · %s · %s" % (w.get("c", ""), w.get("j", ""), w.get("s", "")), w.get("u", ""), w.get("d", ""))
d = L("astro_news.json")
for i in (d or {}).get("items", []): add("Space and astronomy news", i.get("t"), i.get("s", ""), i.get("u", ""), i.get("d", ""))
# regional places (states/provinces/counties) and local headlines
import glob as _g
_ap = L("admin_places.json")
for _c, _st in ((_ap or {}).get("countries") or {}).items():
    for _k, _p in _st.items():
        add("Local places", _p["name"] + " (" + _c + ")", "state or province, " + str(len(_p.get("admin2", []))) + " counties or districts", "regional.html#q=" + _p["name"].replace(" ", "%20"), "")
for _f in _g.glob("regional_news/*.json"):
    _d = L(_f)
    for _k, _p in ((_d or {}).get("places") or {}).items():
        for _i in _p.get("items", [])[:60]:
            add("Local news", _i.get("tr") or _i.get("t"), _p["name"] + " · " + (_i.get("s") or "") + (" · " + _i["t"] if _i.get("tr") else ""), _i.get("u", ""), _i.get("d", ""))
# arXiv cs.CR research papers
d = L("arxiv_cs_cr.json")
for q in (d or {}).get("papers", []):
    add("Research papers (arXiv cs.CR)", q.get("t"), "%s · %s · %s" % (", ".join(q.get("a", [])[:4]), " ".join(q.get("c", [])), q.get("s", "")), q.get("id", ""), q.get("d", ""))
# extra feeds
d = L("extra_feeds.json")
for k, lab in (("eonet", "Natural events (NASA EONET)"), ("cisa_csaf", "ICS vendor advisories (CSAF)"), ("easa_czib", "Airspace conflict bulletins (EASA)"), ("nhc", "Hurricane Center")):
    for i in ((d or {}).get("feeds", {}).get(k, {}) or {}).get("data", []) or []:
        if isinstance(i, dict): add(lab, i.get("t") or i.get("n"), " · ".join(str(i.get(x)) for x in ("k", "issued", "vu") if i.get(x)), i.get("u", ""), i.get("d", ""))
# indicator feed samples
d = L("intel_feeds.json")
for k, f in ((d or {}).get("feeds", {}) or {}).items():
    for i in (f.get("items") or [])[:400]:
        add("Indicators (open feeds)", i.get("value"), "%s · %s %s" % (f.get("name", k), i.get("type", ""), i.get("family", "")), "feeds.html", (i.get("first_seen") or "")[:10])
# hazards
d = L("hazards.json")
for q in (d or {}).get("quakes", []):
    add("Earthquakes (USGS)", "M%s %s" % (q[2], q[3]), "depth/time " + str(q[4]), q[5], str(q[4])[:10])
# conflicts: aggregate by place, type, country
d = L("conflicts.json")
if d:
    agg = collections.Counter()
    for r in d.get("r", []):
        try: agg[(r[5], d["t"][r[3]], d["c"][r[4]])] += 1
        except Exception: pass
    for (pl, ty, co), n in agg.items():
        add("Conflict events", "%s: %s" % (pl, ty), "%s · %d event%s in the conflicts map" % (co or "country unknown", n, "" if n == 1 else "s"), "conflicts.html", "")
# cameras: aggregate by city and state
d = L("cams.json")
if d:
    agg = collections.Counter()
    for r in d.get("r", []):
        try: agg[(d["c"][r[4]], d["st"][r[5]], d["t"][r[2]] if r[2] < len(d["t"]) else "")] += 1
        except Exception: pass
    cc = collections.Counter()
    for (city, st, ty), n in agg.items(): cc[(city, st)] += n
    stc = collections.Counter()
    for (city, st), n in cc.items():
        stc[st] += n
        if n >= 8: add("Surveillance cameras", "%s, %s: %d cameras" % (city, st, n), "Surveillance camera catalogue (community)", "traffic-cams.html", d.get("asof", ""))
    for st, n in stc.items(): add("Surveillance cameras", "%s state total: %d cameras" % (st, n), "Surveillance camera catalogue (community)", "traffic-cams.html", d.get("asof", ""))
# map layers
d = L("layers", "map_pts.json")
for p in d or []:
    add("Map points (C2, outages, hazards)", p[4], "%s · %s" % (p[0], p[5]), p[6], "")
d = L("layers", "map_adv.json")
for iso, a in (d or {}).items(): add("Travel advisories", a[2], a[3], a[4], a[1])
d = L("layers", "map_nuke.json")
for n in d or []: add("Nuclear power plants", n[2], "%s · %s · %s" % (n[3], n[4], n[5]), "globe.html", "")
d = L("infra_layers.json")
if d:
    lab = {k: v.get("label") for k, v in d.get("layers", {}).items()}
    for p in d.get("pts", []): add("Infrastructure", p[4], "%s · %s · %s" % (lab.get(p[0], p[0]), p[7], p[5]), p[6], "")
d = L("bases.json")
for b in d or []: add("Military bases", b[1], b[0], "globe.html", "")
# ATT&CK techniques
d = L("attack_techniques.json")
for n, t in (d or {}).items(): add("MITRE ATT&CK techniques", "%s · %s" % (t, n), "ATT&CK technique", "https://attack.mitre.org/techniques/%s/" % t.replace(".", "/"), "")
# source and dataset catalogs
d = L("sources_catalog.json")
for s_ in (d or {}).get("sources", []): add("Data sources", s_.get("name"), "%s · %s · %s" % (s_.get("group", ""), s_.get("what", ""), s_.get("use", "")), s_.get("url", ""), "")
d = L("datasets.json")
for s_ in (d or {}).get("datasets", []): add("Datasets", s_.get("name"), "%s · %s" % (s_.get("group", ""), s_.get("use", "")), s_.get("page", ""), (s_.get("fetched") or "")[:10])
d = L("wire_log.json")
for k, i in ((d or {}).get("items", {}) or {}).items(): add("Wire log", i.get("h"), "%s · %s" % (i.get("c", ""), i.get("s", "")), i.get("u", ""), i.get("d", ""))
d = L("relations_data.json")
for k, p in ((d or {}).get("pairs", {}) or {}).items(): add("Country relationships", "%s and %s" % (p.get("a"), p.get("b")), "Tension series tracked on the relations page", "relations.html", (p.get("asof") or "")[:10])
d = L("spaceweather.json")
for k, v in ((d or {}).get("scales", {}) or {}).items(): add("Space weather", "NOAA %s scale %s" % ({"R": "radio blackout", "S": "solar radiation", "G": "geomagnetic storm"}.get(k, k), v.get("scale")), v.get("text", ""), (d or {}).get("src", ""), (d or {}).get("asof", "")[:10])

# ---- every map layer and its underlying data ----
d = L("layers", "layer_definitions.json")
for k, v in (d or {}).items():
    add("Map layers (filters)", v.get("label"), "Map filter · %s · source: %s · as of %s · %s items" % (v.get("kind", ""), "; ".join(x[0] for x in v.get("src", [])), v.get("asof", ""), v.get("n", "")), "globe.html", "")
d = L("layers", "map_fl.json")
if d:
    apn = d.get("apn", {})
    for rec in str(d.get("pts", "")).split(";"):
        f = rec.split(",")
        if len(f) < 10: continue
        call, typ, cc, air, o, de = f[3], f[4], f[8], f[9], f[10] if len(f) > 10 else "", f[11] if len(f) > 11 else ""
        if not (call or typ): continue
        route = (" · %s (%s) to %s (%s)" % (apn.get(o, o), o, apn.get(de, de), de)) if o and de else ""
        add("Flights (public ADS-B)", "%s %s" % (call or "no callsign", typ or ""), "%s · registered %s%s" % (air or "airline not listed", cc, route), "globe.html", "")
d = L("layers", "map_air.json")
for a in d or []: add("Military aircraft (ADS-B)", "%s %s" % (a[3], a[4]), "altitude %s ft · heading %s" % (a[5], a[6]), "globe.html", "")
d = L("layers", "map_tcam.json")
for c in d or []:
    for nm in c[4] if len(c) > 4 else []: add("Traffic cameras (DOT)", nm[0], nm[2], nm[1], "")
d = L("layers", "map_macro.json")
for r in (d or {}).get("cb", []): add("Central bank releases", r[0], "%s · %s · %s" % (r[2], r[4], r[3]), r[1], "")
for r in (d or {}).get("mkt", []): add("Market headlines", r[0], " · ".join(str(x) for x in r[2:] if x), r[1], "")
d = L("layers", "map_news.json")
for r in d or []: add("CNBC headlines", r[0], r[2], r[1], "")
d = L("layers", "map_pm.json")
for r in d or []: add("Prediction markets", r[0], "Leading outcome: %s (%s%%)" % (r[2], r[3]), r[1], "")
d = L("layers", "weather_cyclones_precip.json")
for t in (d or {}).get("tc", []): add("Tropical cyclones", t.get("n"), "%s · wind %s kt · movement %s · %s" % (t.get("ag"), t.get("w"), t.get("mv"), t.get("t")), t.get("u", ""), str(t.get("t", ""))[:10])
d = L("layers", "country_security_lists.json")
if d:
    lab = d.get("sx", {}).get("labels", {})
    for w in d.get("fbi", []): add("Wanted persons (FBI)", w.get("n"), "%s · %s · %s" % (w.get("d", ""), w.get("rw", ""), (w.get("t") or "")[:160]), w.get("u", ""), w.get("p", ""))
    for w in d.get("eu", []): add("Wanted persons (EU Most Wanted)", w.get("n"), "%s · nationality %s · suspected in %s" % (w.get("cr", ""), w.get("by", ""), ", ".join(w.get("l", []))), w.get("u", ""), "")
    for g in d.get("grp", []): add("Designated groups (OFAC)", g.get("n"), "Designations: " + ", ".join(lab.get(x, x) for x in g.get("p", [])), "https://sanctionssearch.ofac.treas.gov/", "")
    for g in d.get("wd", []): add("Criminal and militant groups (Wikidata)", g.get("n"), "%s · %s · %s" % (g.get("d", ""), g.get("k", ""), ", ".join(g.get("c", []))), "https://www.wikidata.org/wiki/" + g.get("q", ""), "")
    for n in d.get("news", []): add("Justice and law-enforcement news", n[0], "%s · %s" % (n[3], n[2]), n[1], "")
    for e in d.get("sx", {}).get("e", []):
        add("Sanctioned entities (UN and OFAC)", e.get("n"), "%s list · %s · %s%s%s" % (e.get("s", ""), e.get("r", ""), ", ".join(e.get("c", [])), " · aliases: " + "; ".join(e.get("a", [])[:4]) if e.get("a") else "", " · ref " + e.get("ref", "") if e.get("ref") else ""), "https://sanctionssearch.ofac.treas.gov/" if e.get("s") != "UN" else "https://main.un.org/securitycouncil/en/content/un-sc-consolidated-list", e.get("d", ""))
d = L("layers", "country_reference.json")
for iso, c in ((d or {}).get("c", {}) or {}).items():
    ov = c.get("ov", {}) or {}; pol = c.get("pol", {}) or {}
    add("Country reference", ov.get("name") or iso, "%s · capital %s · %s · languages %s · currency %s · head of state %s · head of government %s · %s" % (iso, ov.get("capital", ""), ov.get("region", ""), ", ".join(ov.get("langs", [])), ", ".join(ov.get("cur", [])), ", ".join(pol.get("hos", [])), ", ".join(pol.get("hog", [])), ", ".join(x[1] for x in ov.get("nb", []))), "country-risk.html", "")
    for m in c.get("min", []) or []:
        add("Country minerals (USGS)", "%s, %s: %s" % (ov.get("name") or iso, m[0], m[2]), "%s %s (%s)" % (m[1], m[3], m[4]), "https://www.usgs.gov/centers/national-minerals-information-center", "")

STATIC = {"Satellites", "Cities", "Infrastructure", "Nuclear power plants", "Military bases", "MITRE ATT&CK techniques", "Data sources", "Datasets", "Surveillance cameras", "Travel advisories", "Map layers (filters)", "Country reference", "Country minerals (USGS)", "Criminal and militant groups (Wikidata)"}
def write(name, sel):
    part = [r for r in rows if sel(r[0])]
    f = os.path.join(HERE, name)
    try:
        old = json.load(open(f, encoding="utf-8")).get("rows")
    except Exception:
        old = None
    if old == part:
        print("  %s unchanged (%d rows), not rewritten" % (name, len(part))); return
    out = {"built": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ"), "n": len(part), "kinds": dict(collections.Counter(r[0] for r in part)), "rows": part}
    with open(f, "w", encoding="utf-8") as h: json.dump(out, h, ensure_ascii=False, separators=(",", ":"))
    print("  %s: %d rows, %.1f MB" % (name, len(part), os.path.getsize(f) / 1e6))
write("search_index.json", lambda k: k not in STATIC)
write("search_static.json", lambda k: k in STATIC)
for k, v in counts.most_common(): print("  %-38s %d" % (k, v))
