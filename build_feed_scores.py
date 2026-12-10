#!/usr/bin/env python3
"""Feed register and scorecard for Argos Sentinel.
Formalises every data feed: owner, terms, expected cadence, the collection requirement(s) it answers and a statement of how,
then scores it. Freshness and health are MEASURED from the data files and the last run; authority, uniqueness, actionability
and licence clarity are analyst ratings (1-5) recorded here so they can be challenged. Writes feed_scores.json and feeds.html.
Score (0-100) = 25% authority + 20% freshness + 20% health + 15% actionability + 10% uniqueness + 10% licence clarity.
Grades: A 80+, B 65+, C 50+, D 35+, F below.  Offline.  Run: python3 build_feed_scores.py   (update_all.py runs it)"""
import json, os, html, datetime, time
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
NOW = datetime.datetime.now(datetime.timezone.utc); YEAR = NOW.year
e = html.escape
def jl(f, d=None):
    try: return json.load(open(f, encoding="utf-8"))
    except Exception: return d
def parse(s):
    import re
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d))?", str(s or ""))
    if not m: return None
    y, mo, d, h, mi = m.groups()
    try: return datetime.datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), tzinfo=datetime.timezone.utc)
    except Exception: return None
def mt(f): return datetime.datetime.fromtimestamp(os.path.getmtime(f), datetime.timezone.utc) if os.path.exists(f) else None

# ---- collection requirements: what Argos is meant to answer ----
CR = [
 ("CR1", "Exploited vulnerabilities", "Which software flaws are being exploited now, and which are likely to be next?"),
 ("CR2", "Malicious infrastructure", "Which IPs, networks, domains and certificates are attacking or hosting malware?"),
 ("CR3", "Phishing and fraud", "Which sites and lures are targeting people and organisations now?"),
 ("CR4", "Conflict and political tension", "Where is violence or hostility rising between or inside countries?"),
 ("CR5", "Natural hazards", "Which earthquakes, storms and disasters could disrupt people or operations?"),
 ("CR6", "Economic and market stress", "Are markets, rates, trade or credit showing stress?"),
 ("CR7", "Critical infrastructure and movement", "What is happening to energy, shipping, flights and roads?"),
 ("CR8", "Adversary behaviour", "How do attackers operate, so detection and defence can be mapped to it?"),
 ("CR9", "Detection baselines and training data", "What does normal and malicious traffic, logs and behaviour look like?"),
 ("CR10", "Legal and regulatory change", "Which new rules, enforcement actions and disclosures affect us?"),
 ("CR11", "Open-source news and narrative", "What is being reported now, and where?"),
 ("CR12", "Victims and sector exposure", "Which organisations and sectors are being hit by ransomware and breaches?"),
]
# ---- register: id, name, url, kind, owner, terms, cadence_h, CRs, statement, ratings(auth,uniq,act,lic), probe ----
F = []
def add(i, name, url, kind, owner, terms, cad, crs, stmt, a, u, x, l, probe, note=""):
    F.append(dict(id=i, name=name, url=url, kind=kind, owner=owner, terms=terms, cadence_h=cad, cr=crs, statement=stmt,
                  auth=a, uniq=u, act=x, lic=l, probe=probe, note=note))
I = lambda k: {"t": "intel", "k": k}
add("kev", "CISA Known Exploited Vulnerabilities + FIRST EPSS", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Live feed", "CISA / FIRST", "US government, public domain", 24, ["CR1"],
    "KEV states which CVEs are confirmed exploited in the wild; EPSS adds the probability that others will be. Together they rank what to patch first.", 5, 4, 5, 5, {"t": "date", "f": "kev.json", "p": "dateReleased"}, "step:kev")
add("attack", "MITRE ATT&CK enterprise techniques", "https://attack.mitre.org/", "Live feed", "MITRE", "Apache-2.0 (ATT&CK terms of use)", 720, ["CR8"],
    "Gives the technique vocabulary used to tag stories and indicators, so adversary behaviour can be compared across incidents.", 5, 5, 3, 4, {"t": "mtime", "f": "attack_techniques.json"}, "step:attack")
add("feodo", "Feodo Tracker (abuse.ch)", "https://feodotracker.abuse.ch/", "Live feed", "abuse.ch", "CC0", 24, ["CR2"],
    "Lists botnet command-and-control servers (Dridex, Emotet family), the highest-confidence blocklist of its kind. Small and precise.", 5, 4, 5, 5, I("feodo"))
add("sslbl", "SSL Blacklist (abuse.ch)", "https://sslbl.abuse.ch/", "Live feed", "abuse.ch", "CC0", 24, ["CR2"],
    "Lists certificate and JA3 fingerprints tied to malware C2, so encrypted traffic can be matched without decrypting it.", 5, 5, 4, 5, I("sslbl"))
add("ipsum", "IPsum", "https://github.com/stamparm/ipsum", "Live feed", "stamparm (community)", "Unlicense", 24, ["CR2"],
    "Aggregates dozens of blocklists and scores each IP by how many list it; high scores are the best-corroborated bad addresses.", 3, 3, 4, 4, I("ipsum"))
add("openphish", "OpenPhish community feed", "https://openphish.com/", "Live feed", "OpenPhish", "Free community feed, terms apply", 24, ["CR3"],
    "Lists live phishing URLs verified by the publisher, which shows which brands and lures are active this hour.", 4, 3, 4, 3, I("openphish"))
add("spamhaus_drop", "Spamhaus DROP", "https://www.spamhaus.org/drop/", "Live feed", "Spamhaus", "Free for non-commercial use", 24, ["CR2"],
    "Lists whole netblocks hijacked or run by criminal operators; blocking them is low risk because the list is conservative.", 5, 4, 5, 3, I("spamhaus_drop"))
add("dshield", "DShield top attacking networks", "https://isc.sans.edu/", "Live feed", "SANS Internet Storm Center", "CC BY-NC-SA 3.0", 24, ["CR2"],
    "Ranks the /24 networks generating the most attacks seen by volunteer sensors, with country, showing where scanning comes from.", 5, 4, 3, 3, I("dshield"))
add("et_comp", "Emerging Threats compromised IPs", "https://rules.emergingthreats.net/", "Live feed", "Proofpoint ET", "Free, terms apply", 24, ["CR2"],
    "Lists hosts seen compromised and attacking; adds an independent vote to the other IP lists.", 4, 2, 4, 3, I("et_comp"))
add("cins", "CINS Army list", "https://cinsscore.com/", "Live feed", "Sentinel IPS / CINS", "Free, terms apply", 24, ["CR2"],
    "Lists IPs that attacked CINS sensors; broad and noisy, best used as corroboration rather than on its own.", 3, 2, 3, 3, I("cins"))
add("blocklistde", "blocklist.de attackers", "https://www.blocklist.de/", "Live feed", "blocklist.de", "Free, terms apply", 24, ["CR2"],
    "Lists IPs reported for SSH, mail and web attacks by volunteers; shows brute-force and scanner volume.", 3, 2, 3, 3, I("blocklistde"))
add("greensnow", "GreenSnow blocklist", "https://greensnow.co/", "Live feed", "GreenSnow", "Free, terms apply", 24, ["CR2"],
    "Lists attacker IPs from its own sensors; another independent voice for corroboration.", 3, 2, 3, 3, I("greensnow"))
add("tor_exit", "Tor bulk exit nodes", "https://check.torproject.org/torbulkexitlist", "Live feed", "The Tor Project", "Public", 24, ["CR2"],
    "Lists Tor exit relays, so anonymised traffic can be flagged for review; it is context, not proof of malice.", 5, 4, 3, 5, I("tor_exit"))
add("phishdb", "Phishing.Database active domains", "https://github.com/mitchellkrogza/Phishing.Database", "Live feed", "Mitchell Krog (community)", "MIT", 24, ["CR3"],
    "A very large, frequently updated list of active phishing domains; gives breadth where OpenPhish gives verified depth.", 3, 3, 3, 5, I("phishdb"))
add("conflicts", "War-Tracker conflict alerts (free tier)", "https://war-tracker.com/", "Live feed", "War-Tracker", "Free tier; alerts auto-classified and unverified", 24, ["CR4"],
    "Provides current conflict events by country for the map and alerts. Unverified, so it signals where to look rather than what is true.", 2, 3, 3, 2, {"t": "mtime", "f": "conflicts.json"}, "step:conflicts")
add("gdelt", "GDELT daily events (all country pairs)", "https://www.gdeltproject.org/", "Live feed", "GDELT Project", "Open, attribution requested", 24, ["CR4", "CR11"],
    "Computes tone, event counts and conflict share between every pair of countries, which shows tension rising before headlines do.", 4, 5, 3, 4, {"t": "mtime", "f": "relations_matrix.json"}, "step:events")
add("hazards", "USGS earthquakes and GDACS disasters", "https://earthquake.usgs.gov/", "Live feed", "USGS / UN-EC GDACS", "Public domain / free", 6, ["CR5"],
    "Lists magnitude 4.5+ earthquakes and graded disaster events, giving physical-hazard context for operations in an area.", 5, 5, 4, 5, {"t": "mtime", "f": "hazards.json"}, "step:hazards")
add("markets", "FRED markets (volatility, credit, rates, FX, commodities)", "https://fred.stlouisfed.org/", "Live feed", "St. Louis Fed", "Public CSV, source terms apply per series", 24, ["CR6"],
    "Shows volatility, credit spreads and the yield curve; sharp moves flag financial stress that can follow or precede cyber and geopolitical events.", 5, 4, 3, 4, {"t": "mtime", "f": "markets.json"}, "step:markets")
add("symbols", "Exchange listing files (NSE, ASX, MOEX, SSE and others)", "https://www.asx.com.au/", "Live feed", "Exchanges", "Public listings, terms vary", 168, ["CR6"],
    "Supplies the symbol lists behind the stock search so any listed company can be looked up.", 4, 3, 2, 3, {"t": "mtime", "f": "symbols.json"}, "step:markets")
add("trade", "World Bank WITS goods exports (2022)", "https://wits.worldbank.org/", "Dataset", "World Bank", "CC BY 4.0", None, ["CR6"],
    "Annual exports and top partners per country, used for the trade-partner lines; shows dependency, not current events.", 5, 4, 2, 5, {"t": "static", "yr": 2022}, "annual data")
add("flights", "OpenSky Network flight states", "https://opensky-network.org/", "Live feed", "OpenSky Network", "Free for research and non-commercial use", 1, ["CR7"],
    "Shows aircraft positions for the aviation layer, useful for spotting closed airspace or unusual movement.", 4, 4, 3, 3, {"t": "mtime", "f": "flights_hist"}, "step:flights")
add("infra", "Infrastructure layers (Open Waters AIS, power plants, Open Infrastructure Map, shipping)", "https://openwaters.io/", "Dataset", "Open Waters, WRI, OIM and others", "Open data, per-source terms", 720, ["CR7"],
    "Maps power plants, grid, ports, shipping and ALPR deployments so incidents can be placed against the infrastructure near them.", 4, 4, 3, 4, {"t": "mtime", "f": "infra_layers.json"}, "")
add("cams", "LiveTrafficCam US traffic cameras", "https://livetrafficcam.com/", "Live feed", "LiveTrafficCam", "Public API, polite use", 720, ["CR7"],
    "Lists public traffic cameras for the optional road layer.", 3, 3, 2, 3, {"t": "mtime", "f": "cams.json"}, "optional step")
add("wire", "News wire log (NVD links and RSS)", "https://nvd.nist.gov/", "Live feed", "NIST NVD and publishers", "Public / per publisher", 1, ["CR1", "CR11"],
    "Keeps an hourly log of new items so the Rewind view can show what changed and when.", 4, 3, 3, 3, {"t": "date", "f": "wire_log.json", "p": "updated"}, "step:wire")
add("world_news", "Curated world and tech news", "", "Curated", "Researched by a person or AI, each item cites its source", "Per cited source", 24, ["CR11", "CR4"],
    "Gives interpreted, sourced summaries of the day's events; slower than feeds but verified against the linked source.", 3, 4, 3, 3, {"t": "latest", "f": "world_news.json", "p": "d"})
add("stories", "Threat stories", "", "Curated", "Researched write-ups with numbered sources", "Per cited source", 168, ["CR1", "CR2", "CR8"],
    "Joins vulnerabilities, actors and indicators into narratives with ATT&CK tags, answering why an item matters.", 3, 4, 4, 3, {"t": "date", "f": "stories.json", "p": "updated"})
add("legal", "Legal and regulatory items", "", "Curated", "Summaries of SEC, NYDFS, DOJ, FINRA and law-firm notes", "Per cited source", 336, ["CR10"],
    "Tracks rule changes, enforcement and disclosure obligations that bear on a regulated financial institution.", 3, 4, 4, 3, {"t": "latest", "f": "legal_items.json", "p": "d"})
T = lambda k: {"t": "threat", "k": k}
add("edgar", "SEC EDGAR 8-K Item 1.05 cyber incident disclosures", "https://www.sec.gov/edgar/search/", "Live feed", "US SEC", "US government, public", 24, ["CR10", "CR12"],
    "Lists public companies' own filings of material cybersecurity incidents, the most authoritative source on who was hit and when they said so.", 5, 5, 4, 5, T("edgar"))
add("fedreg", "Federal Register: cybersecurity documents", "https://www.federalregister.gov/", "Live feed", "US Office of the Federal Register", "US government, public", 24, ["CR10"],
    "Lists new rules, notices and proposals mentioning cybersecurity, so regulatory change is seen when it is published.", 5, 4, 3, 5, T("fedreg"))
add("ransomware", "ransomware.live recent victims", "https://www.ransomware.live/", "Live feed", "ransomware.live", "Free; terms apply", 24, ["CR12", "CR2"],
    "Records victims named on ransomware leak sites with group, country and sector. Claims are unverified, but the trend by sector and group is useful.", 3, 5, 4, 3, T("ransomware"))
add("nvd", "NVD newly published CVEs", "https://nvd.nist.gov/", "Live feed", "NIST", "US government, public", 24, ["CR1"],
    "Lists every newly published vulnerability with severity, so risk is visible before anything is exploited.", 5, 3, 4, 5, T("nvd"))
add("ghsa", "GitHub reviewed security advisories", "https://github.com/advisories", "Live feed", "GitHub", "CC BY 4.0", 24, ["CR1"],
    "Covers open-source package vulnerabilities that NVD can be slow to describe.", 4, 4, 3, 5, T("ghsa"))
add("cisa_adv", "CISA cybersecurity and ICS advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories", "Live feed", "CISA", "US government, public", 24, ["CR1", "CR7"],
    "Publishes advisories on active threats, including industrial control systems, with mitigations.", 5, 4, 4, 5, T("cisa_adv"))
add("ioda", "IODA internet outage signals", "https://ioda.inetintel.cc.gatech.edu/", "Live feed", "Georgia Tech IODA", "Research, open", 6, ["CR7", "CR4"],
    "Detects country-level internet outages, which can indicate attack, shutdown or physical damage.", 4, 5, 3, 4, T("ioda"))
add("nws", "NOAA/NWS severe and extreme alerts", "https://www.weather.gov/alerts", "Live feed", "US National Weather Service", "US government, public", 6, ["CR5"],
    "Gives official severe weather warnings for US operations and sites.", 5, 4, 4, 5, T("nws"))
add("swpc", "NOAA space weather scales and alerts", "https://www.swpc.noaa.gov/", "Live feed", "NOAA SWPC", "US government, public", 6, ["CR5", "CR7"],
    "Reports geomagnetic, radiation and radio-blackout storms that can disrupt power grids, GPS and radio.", 5, 5, 2, 5, T("swpc"))
add("internetdb", "Shodan InternetDB context for corroborated IPs", "https://internetdb.shodan.io/", "Live feed", "Shodan", "Free, non-commercial", 24, ["CR2"],
    "Adds open ports, tags and known vulnerabilities for the most corroborated bad IPs, showing what they are running.", 3, 4, 3, 3, T("internetdb"))
add("threatfox", "abuse.ch ThreatFox", "https://threatfox.abuse.ch/", "Live feed", "abuse.ch", "CC0; free Auth-Key required", 24, ["CR2"],
    "Shares fresh indicators (IPs, domains, URLs, hashes) tied to named malware families.", 5, 4, 5, 5, T("threatfox"), "needs a free abuse.ch Auth-Key")
add("urlhaus", "abuse.ch URLhaus", "https://urlhaus.abuse.ch/", "Live feed", "abuse.ch", "CC0; free Auth-Key required", 24, ["CR2", "CR3"],
    "Lists URLs distributing malware, with status and tags.", 5, 4, 5, 5, T("urlhaus"), "needs a free abuse.ch Auth-Key")
add("bazaar", "abuse.ch MalwareBazaar (hashes only)", "https://bazaar.abuse.ch/", "Live feed", "abuse.ch", "CC0; free Auth-Key required", 24, ["CR2", "CR8"],
    "Lists recent malware sample hashes with family signatures; Argos stores hashes, never samples.", 5, 4, 3, 5, T("bazaar"), "needs a free abuse.ch Auth-Key")
# datasets (from update_datasets.py): id, name, owner, terms, CRs, statement, auth, uniq, act, lic, data year (None = maintained live), cadence
DS = [
 ("fwaf-bad", "Fwaf bad web queries", "Fwaf project (GitHub)", "No licence file; aggregate use", ["CR9"], "Labelled malicious HTTP queries (SQL injection, XSS, traversal) for testing web-attack detection.", 2, 3, 3, 1, 2017),
 ("fwaf-good", "Fwaf benign web queries", "Fwaf project (GitHub)", "No licence file; aggregate use", ["CR9"], "A 1.3 million-query benign baseline for measuring false positives in web-attack rules.", 2, 3, 3, 1, 2017),
 ("payloads-tree", "foospidy payloads (file listing)", "foospidy (GitHub)", "GPL-3.0", ["CR9", "CR8"], "Shows which attack classes have public payload lists, to check detection coverage.", 3, 3, 2, 4, 2020),
 ("malapi-labels", "Malware API-call family labels", "ocatak (GitHub)", "MIT", ["CR9", "CR8"], "Family labels for 7,107 malware behaviour samples (Trojan, Backdoor, Worm and others) for classifier training.", 3, 3, 3, 4, 2019),
 ("malapi-seq", "Malware API-call sequences", "ocatak (GitHub)", "MIT", ["CR9", "CR8"], "The behavioural sequences themselves (2.2 GB uncompressed), stored but not unpacked.", 3, 3, 2, 4, 2019),
 ("kippo", "Kippo SSH honeypot logs", "Jonathan Phillips (GitHub)", "No licence file; counts only", ["CR9", "CR2"], "Shows what SSH honeypots record: attacker sources and commands. Small and old.", 2, 2, 2, 1, 2015),
 ("opendns-top", "OpenDNS top domains", "OpenDNS (GitHub)", "Public list", ["CR9"], "A popular-domain baseline so well-known sites are not flagged as suspicious.", 3, 2, 3, 3, 2018),
 ("majestic", "Majestic Million", "Majestic", "CC BY 3.0", ["CR9", "CR3"], "A million-domain popularity ranking; very low rank plus lookalike text is a phishing signal.", 4, 3, 3, 5, None),
 ("stopforumspam", "StopForumSpam listed IPs (30 days)", "StopForumSpam", "Free, non-commercial", ["CR2"], "Reported abusive source addresses over 30 days; another corroborating IP list.", 3, 3, 3, 3, None),
 ("uci-phishing", "UCI phishing websites", "UCI Machine Learning Repository", "CC BY 4.0", ["CR3", "CR9"], "Labelled phishing and legitimate site features (30 attributes) for training or testing a phishing classifier.", 4, 3, 3, 5, 2015),
 ("kdd99", "KDD Cup 1999 (10 percent)", "UCI KDD archive", "Free for research", ["CR9"], "The classic labelled intrusion mix; useful for teaching, but simulated and obsolete.", 3, 2, 1, 4, 1999),
 ("flaws-cloudtrail", "flaws.cloud CloudTrail logs", "Summit Route", "Public dataset", ["CR9", "CR2"], "1.9 million real AWS API events including scanners and attackers; a baseline for cloud log detection.", 4, 4, 4, 3, 2020),
 ("shadowbrokers-pcap", "ShadowBrokers EternalBlue captures", "University of Arizona (DIBBS)", "Research set", ["CR9", "CR8"], "SMB exploit traffic profile for detecting EternalBlue-class attacks.", 3, 4, 3, 3, 2017),
]
for (i, name, own, terms, crs, stmt, a, u, x, l, yr) in DS:
    add("ds-" + i, name, "", "Dataset", own, terms, None if yr else 24, crs, stmt, a, u, x, l, {"t": "dataset", "k": i, "yr": yr})

# ---- measurement ----
intel = jl("intel_feeds.json", {}).get("feeds", {}); dsj = {d["id"]: d for d in jl("datasets.json", {"datasets": []})["datasets"]}
steps = jl("coverage_run.json", {}).get("steps", {}); thr = jl("threat_feeds.json", {}).get("feeds", {})
def age_h(t): return None if not t else max(0, (NOW - t).total_seconds() / 3600)
def measure(f):
    p = f["probe"]; t = p["t"]; ok = None; at = None; vol = None; why = ""
    if t == "intel":
        x = intel.get(p["k"]); 
        if not x: return None, False, None, "not in intel_feeds.json"
        ok = bool(x.get("ok")); at = parse(x.get("fetched")); vol = x.get("count"); why = "" if ok else "last fetch failed" + ("; earlier copy shown" if x.get("stale_copy") else "")
    elif t == "threat":
        x = thr.get(p["k"])
        if not x: return None, False, None, "not run yet"
        ok = bool(x.get("ok")); at = parse(x.get("fetched")); vol = x.get("count"); why = "" if ok else ("needs a free key" if x.get("needs_key") else "last fetch failed" + ("; earlier copy shown" if x.get("stale_copy") else ""))
    elif t == "dataset":
        x = dsj.get(p["k"]); 
        if not x: return None, False, None, "not run"
        ok = x.get("status") == "ingested"; at = parse(x.get("fetched")) if x.get("fetched") else None
        s = x.get("stats") or {}; vol = next((s[k] for k in ("lines", "rows", "connections", "domains", "addresses", "events", "packets", "files") if isinstance(s.get(k), int)), None)
        why = "" if ok else (x.get("why") or x.get("status") or "")[:90]
    elif t == "mtime":
        pth = p["f"]; 
        if os.path.isdir(pth):
            fs = [os.path.join(pth, n) for n in os.listdir(pth)]; at = max((datetime.datetime.fromtimestamp(os.path.getmtime(q), datetime.timezone.utc) for q in fs), default=None)
        else: at = mt(pth)
        ok = at is not None
    elif t == "date":
        j = jl(p["f"], {}); at = parse(j.get(p["p"])) if isinstance(j, dict) else None; ok = at is not None
        if isinstance(j, dict) and isinstance(j.get("items"), list): vol = len(j["items"])
        elif isinstance(j, dict) and isinstance(j.get("stories"), list): vol = len(j["stories"])
        elif isinstance(j, dict): vol = j.get("count")
    elif t == "latest":
        j = jl(p["f"], []); ds = [parse(x.get(p["p"])) for x in j if isinstance(x, dict)]; ds = [d for d in ds if d]; at = max(ds) if ds else None; ok = at is not None; vol = len(j)
    elif t == "static": ok = True
    sid = (f.get("note") or "").split("step:")[1].split()[0] if "step:" in (f.get("note") or "") else None
    if sid and sid in steps:
        if steps[sid].get("status") == "failed": ok = False; why = "last run failed"
    return at, bool(ok), vol, why
def fresh(f, at):
    p = f["probe"]
    if p["t"] in ("static", "dataset") and p.get("yr") is not None:
        a = YEAR - p["yr"]; return (100 if a <= 1 else 70 if a <= 3 else 40 if a <= 8 else 15), "data year %s (%s years old)" % (p["yr"], a)
    if at is None: return 20, "no timestamp"
    h = age_h(at); c = f["cadence_h"] or 24; r = h / c
    s = 100 if r <= 1.5 else 80 if r <= 2.5 else 55 if r <= 5 else 30 if r <= 12 else 10
    return s, ("%.0f h old, expected every %s h" % (h, c)) if h < 96 else ("%.0f days old, expected every %s h" % (h / 24, c))
grade = lambda s: "A" if s >= 80 else "B" if s >= 65 else "C" if s >= 50 else "D" if s >= 35 else "F"
for f in F:
    at, ok, vol, why = measure(f); fs, fnote = fresh(f, at)
    hs = 100 if ok else 0
    r = lambda v: (v - 1) * 25 + 20 if False else v * 20
    sc = .25 * r(f["auth"]) + .20 * fs + .20 * hs + .15 * r(f["act"]) + .10 * r(f["uniq"]) + .10 * r(f["lic"])
    f["needs_key"] = bool(f["probe"]["t"] == "threat" and (thr.get(f["probe"]["k"]) or {}).get("needs_key"))
    f.update(measured_at=at.strftime("%Y-%m-%d %H:%MZ") if at else None, ok=ok, volume=vol, fresh=fs, fresh_note=fnote, health=hs, health_note=why or ("ok" if ok else "failed"),
             score=round(sc), grade=grade(sc))
# requirement coverage
cov = []
for cid, title, q in CR:
    fl = sorted([f for f in F if cid in f["cr"] and f["ok"] and not f["needs_key"]], key=lambda f: -f["score"]); allf = [f for f in F if cid in f["cr"]]
    live = [f for f in fl if f["kind"] != "Dataset" or cid == "CR9"]
    best = fl[0]["score"] if fl else 0
    st = "Covered" if len(fl) >= 2 and best >= 65 else "Thin" if fl and best >= 50 else "Gap"
    cov.append(dict(id=cid, title=title, question=q, feeds=len(allf), working=len(fl), best=best, status=st, ids=[f["id"] for f in allf]))
# history: one snapshot per day, trend = change versus the oldest snapshot within 7 days
import os as _os
try: H = json.load(open("feed_scores_history.json", encoding="utf-8"))
except Exception: H = {}
_day = NOW.strftime("%Y-%m-%d"); _cut = (NOW - datetime.timedelta(days=7)).strftime("%Y-%m-%d")
for f in F:
    h = H.setdefault(f["id"], {}); h[_day] = f["score"]
    for k in [k for k in h if k < (NOW - datetime.timedelta(days=60)).strftime("%Y-%m-%d")]: del h[k]
    old = [k for k in sorted(h) if _cut <= k < _day]
    f["trend"] = (f["score"] - h[old[0]]) if old else None
json.dump(H, open("feed_scores_history.json", "w", encoding="utf-8"), separators=(",", ":"))
out = dict(built=NOW.strftime("%Y-%m-%dT%H:%MZ"), method="25% authority + 20% freshness + 20% health + 15% actionability + 10% uniqueness + 10% licence clarity (ratings 1-5 scaled to 20-100)",
           requirements=cov, feeds=F, not_collected=sum(1 for d in dsj.values() if d["status"] == "link only"))
json.dump(out, open("feed_scores.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))

# ---- page ----
import re as _re
try: HDR = _re.search(r"<header>.*?</header>", open("about.html", encoding="utf-8").read(), _re.S).group(0)
except Exception: HDR = "<header></header>"

col = {"A": "#1a7f37", "B": "#4c9a2a", "C": "#b7791f", "D": "#c2570c", "F": "#c62828"}
def stars(n): return "●" * n + "○" * (5 - n)
rows = ""
for f in sorted(F, key=lambda f: -f["score"]):
    rows += ('<tr data-cr="%s" data-k="%s"><td><b>%s</b><div class="fsx-s">%s · %s</div></td><td class="fsx-g" style="color:%s">%s<small>%d%s</small></td><td>%s</td>'
             '<td title="auth %d, uniq %d, act %d, lic %d">%s</td><td>%s</td><td>%s</td></tr>') % (
        " ".join(f["cr"]), e(f["kind"]), (('<a href="%s" rel="noopener">%s</a>' % (e(f["url"]), e(f["name"]))) if f["url"] else e(f["name"])), e(f["kind"]), e(f["owner"]), col[f["grade"]], f["grade"], f["score"], ("" if f.get("trend") in (None, 0) else (" ▲%d" % f["trend"] if f["trend"] > 0 else " ▼%d" % -f["trend"])),
        e(", ".join(f["cr"])), f["auth"], f["uniq"], f["act"], f["lic"], '<span class="fsx-d">%s</span> authority<br><span class="fsx-d">%s</span> actionable' % (stars(f["auth"]), stars(f["act"])),
        '%s<div class="fsx-s">%s</div>' % (e(f["fresh_note"]), ("measured " + e(f["measured_at"])) if f["measured_at"] else ""),
        '<span style="color:%s">%s</span><div class="fsx-s">%s%s</div>' % ("#1a7f37" if f["ok"] else "#c62828", "working" if f["ok"] else "not working", e(f["health_note"]) if not f["ok"] else (("{:,} items".format(f["volume"]) if isinstance(f["volume"], int) else "")), ""))
    rows = rows.replace("</tr>", "</tr>", 1)
stmt = "".join('<div class="fsx-card" data-cr="%s"><div class="fsx-h"><b>%s</b><span class="fsx-g" style="color:%s">%s %d</span></div><div class="fsx-s">Answers %s</div><p>%s</p><div class="fsx-s">Terms: %s · expected refresh: %s</div></div>' % (
    " ".join(f["cr"]), e(f["name"]), col[f["grade"]], f["grade"], f["score"], e(", ".join(f["cr"])), e(f["statement"]), e(f["terms"]), ("every %s h" % f["cadence_h"]) if f["cadence_h"] else "static") for f in sorted(F, key=lambda f: (f["cr"][0], -f["score"])))
cvr = "".join('<tr><td><b>%s</b></td><td>%s<div class="fsx-s">%s</div></td><td>%d of %d working</td><td>%s</td><td><span class="fsx-tag" style="background:%s">%s</span></td></tr>' % (
    c["id"], e(c["title"]), e(c["question"]), c["working"], c["feeds"], c["best"] or "-", {"Covered": "#1a7f37", "Thin": "#b7791f", "Gap": "#c62828"}[c["status"]], c["status"]) for c in cov)
G = [f for f in F if not f["needs_key"]]; n = len(G); okn = sum(1 for f in G if f["ok"]); avg = round(sum(f["score"] for f in G) / n); nk = len(F) - n
page = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Argos Sentinel · Feed scorecard</title><meta name="claude:search" content="Register of every data feed with owner, terms, score and the collection requirement it answers."><meta name="color-scheme" content="light dark"><link rel="stylesheet" href="apple.css"><style>
.fsx-wrap{max-width:1100px;margin:0 auto;padding:84px 16px 16px}.fsx-s{font-size:12.5px;opacity:.7;margin:2px 0}.fsx-sec{font:700 22px var(--font);letter-spacing:-.02em;margin:30px 0 8px}
.fsx-tiles{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0}.fsx-tiles div{flex:1;min-width:140px;background:var(--card,#fff);border-radius:14px;padding:12px 14px}.fsx-tiles b{display:block;font-size:26px}
table.fsx{width:100%%;border-collapse:collapse;font-size:14px;background:var(--card,#fff);border-radius:14px;overflow:hidden}table.fsx th{text-align:left;font-size:12px;padding:8px 10px;opacity:.7}table.fsx td{padding:9px 10px;border-top:1px solid rgba(120,120,128,.18);vertical-align:top}
.fsx-g{font:700 22px var(--font);white-space:nowrap}.fsx-g small{font-size:12px;opacity:.7;margin-left:4px}.fsx-d{letter-spacing:1px;font-size:11px}
.fsx-tag{color:#fff;font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px}.fsx-card{background:var(--card,#fff);border-radius:14px;padding:12px 16px;margin:0 0 10px}.fsx-card p{margin:6px 0}.fsx-h{display:flex;justify-content:space-between;gap:8px}
.fsx-f{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.fsx-f button{font:inherit;border:0;border-radius:99px;padding:6px 14px;background:rgba(120,120,128,.16);cursor:pointer}.fsx-f button[aria-pressed=true]{background:#0A84FF;color:#fff}
@media(max-width:760px){table.fsx th:nth-child(4),table.fsx td:nth-child(4){display:none}}
</style></head><body>%(hdr)s<main class="fsx-wrap"><h1>Feed scorecard</h1>
<p class="fsx-s">Every feed Argos uses, who publishes it, its terms, how well it is working and which collection requirement it answers. Built %(built)s.</p>
<div class="fsx-tiles"><div><b>%(n)d</b>feeds registered</div><div><b>%(okn)d</b>working now</div><div><b>%(avg)d</b>average score</div><div><b>%(ncol)d</b>datasets listed but not collected</div></div>
<h2 class="fsx-sec">Collection requirements</h2><p class="fsx-s">A requirement is Covered with two or more working feeds and a best score of 65 or more, Thin with one working feed or a best score under 65, and a Gap with none.</p>
<table class="fsx"><tr><th>ID</th><th>Requirement</th><th>Feeds</th><th>Best score</th><th>Status</th></tr>%(cvr)s</table>
<h2 class="fsx-sec">Scorecard</h2><div class="fsx-f" id="fsx-f" role="group" aria-label="Filter by requirement"></div>
<table class="fsx" id="fsx-t"><tr><th>Feed</th><th>Score</th><th>Answers</th><th>Ratings</th><th>Freshness</th><th>Status</th></tr>%(rows)s</table>
<h2 class="fsx-sec">How each feed answers a requirement</h2><div id="fsx-c">%(stmt)s</div>
<h2 class="fsx-sec">Method</h2><p>%(method)s. Freshness and status are measured from the data and the last run. Authority, uniqueness, actionability and licence clarity are analyst ratings from 1 to 5 recorded in <code>build_feed_scores.py</code>, so they can be challenged and changed. Old datasets are scored down for age; they are baselines, not current threats. A score says how far to trust a feed, not whether any single indicator in it is true.</p></main>
<script>(function(){var b=document.getElementById("fsx-f"),cur="";var ids=%(crj)s;function go(k){cur=k;[].forEach.call(b.children,function(x){x.setAttribute("aria-pressed",x.dataset.k===k)});[].forEach.call(document.querySelectorAll("#fsx-t tr[data-cr],#fsx-c .fsx-card"),function(r){r.style.display=(!k||(" "+r.dataset.cr+" ").indexOf(" "+k+" ")>-1)?"":"none"})}
[["","All"]].concat(ids).forEach(function(x){var e=document.createElement("button");e.dataset.k=x[0];e.textContent=x[0]?x[0]+" "+x[1]:x[1];e.setAttribute("aria-pressed",!x[0]);e.onclick=function(){go(x[0])};b.appendChild(e)})})();</script></body></html>""" % dict(
    built=out["built"], n=n, okn=okn, avg=avg, ncol=out["not_collected"], cvr=cvr, rows=rows, stmt=stmt, method=e(out["method"]), crj=json.dumps([[c[0], c[1]] for c in CR]), hdr=HDR)
open("feeds.html", "w", encoding="utf-8").write(page)
print("feeds.html: %d feeds, %d working, avg %d; requirements: %s" % (n, okn, avg, ", ".join("%s %s" % (c["id"], c["status"]) for c in cov)))
