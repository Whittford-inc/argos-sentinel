#!/usr/bin/env python3
"""Converging signals and intelligence gaps. Standard library only. Writes convergence.json.

  python3 build_convergence.py            build from the repo's own data files
  python3 build_convergence.py --dry-run  build and print a summary, write nothing
  python3 build_convergence.py --asof 2026-12-16

A signal is a LEAD FOR REVIEW, NOT A VERDICT. Four kinds (docs/CONVERGENCE.md has the method, weights and limits):
  actor_cve   an actor and a CISA KEV vulnerability named together in recent reporting
  choke       a technique, tool or CVE shared by several recently reported actors, weighted by rarity
  cluster     ransomware claims, advisories and reported actors on the same country or sector in a short window
  geo         conflict, sanctions or trade items for a country that also has recently reported actors based in or sponsored by it
Every signal carries evidence (URL, date, kind). The build fails if one has none. A signal with one source is labelled
single source. Nothing here is attribution: a name and a CVE in the same article is a co-mention, not proof.
"""
import json, math, os, re, sys, datetime, collections
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, H)
try:
    from argos_entities import pub
except Exception:  # never let the helper stop the build
    def pub(u):
        m = re.match(r"https?://(?:www\.)?([^/]+)", u or "")
        return m.group(1).lower() if m else ""

CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
RW_URL = "https://www.ransomware.live/"
LABEL = "A lead for review, not a verdict."
# Names that are also ordinary words or too short to match safely in free text
NAME_STOP = {"silence", "inception", "strider", "equation", "dust storm", "outlaw", "carbon", "windshift", "scarlet", "moonlight"}
# Publishers whose reports count as primary (government or the vendor that owns the product or telemetry)
PRIMARY = ("cisa.gov", "fbi.gov", "ic3.gov", "justice.gov", "treasury.gov", "ncsc.gov.uk", "cyber.gov.au", "cert.europa.eu",
           "ssi.gouv.fr", "bsi.bund.de", "cyber.gc.ca", "nsa.gov", "state.gov", "microsoft.com", "cloud.google.com", "mandiant.com",
           "cisco.com", "talosintelligence.com", "paloaltonetworks.com", "crowdstrike.com", "welivesecurity.com", "sentinelone.com",
           "fortinet.com", "ivanti.com", "msrc.microsoft.com", "unit42.paloaltonetworks.com", "checkpoint.com", "trendmicro.com",
           "eset.com", "trellix.com")
# Names that are ordinary words: match only when followed by a word that makes it a group name ("Play ransomware", "Cobalt Group")
AMBIG = {"play": r"\s+(?:ransomware|group|gang)", "cobalt": r"\s+(?:group|gang)"}
# Government bodies that appear in actor lists as sponsors or in attributions: mentions are usually defenders, so they are not matched
DEFENDER = re.compile(r"directorate|signals|agency|ministry|command|bureau|\bnsa\b|\bcia\b", re.I)
SECTOR_KW = {
    "Healthcare": r"hospital|healthcare|health system|medical|clinic|pharma",
    "Financial Services": r"\bbank|financial|fintech|payment|insurance|credit union",
    "Manufacturing": r"manufactur|factory|industrial|automotive",
    "Education": r"universit|school district|college|education",
    "Government & Defense": r"government|ministry|municipal|city of|county|defen[cs]e|military|public sector",
    "Transportation": r"airline|airport|shipping|logistics|port authority|railway|transport",
    "Retail & E-Commerce": r"retail|e-commerce|ecommerce|supermarket",
    "Agriculture and Food Production": r"\bfood\b|agricultur",
    "Energy": r"\benergy\b|utility|utilities|power grid|oil and gas|pipeline",
}
SECTOR_SKIP = {"Not Found", "Other", "", "Technology", "Professional Services"}  # too broad to say anything

def dparse(s):
    try: return datetime.date.fromisoformat(str(s)[:10])
    except Exception: return None

def idf(n_total, df):
    """Rarity weight: ln(N/df). A technique every group uses gets ~0, a rare one gets a lot."""
    return math.log(n_total / df) if df and n_total and df <= n_total else 0.0

def is_primary(url):
    d = pub(url)
    return any(d == p or d.endswith("." + p) for p in PRIMARY)

def ev(url, title, date, kind, src=""):
    return {"u": url, "t": (title or "")[:200], "d": str(date or "")[:10], "k": kind, "p": src or pub(url)}

# ---------- inputs ----------
def jl(name, default=None):
    try:
        with open(os.path.join(H, name), encoding="utf-8") as f: return json.load(f)
    except Exception: return default

def load_inputs():
    return {k: jl(f, d) for k, f, d in [
        ("links", "actor_links.json", {}), ("origin", "actor_origin.json", {}), ("kev", "kev.json", {}),
        ("vuln", "vulnrichment.json", {}), ("wn", "world_news.json", []), ("rss", "cyber_rss.json", {}),
        ("stories", "stories.json", {}), ("legal", "legal_items.json", []), ("feeds", "threat_feeds.json", {}),
        ("research", "actor_research.json", {})]}

def items_from(inp):
    """One flat list of dated, linked items. Text is only used for matching, never copied into output."""
    out = []
    for x in inp.get("wn") or []:
        if x.get("u") and x.get("d"):
            out.append({"d": x["d"][:10], "u": x["u"], "h": x.get("h", ""), "x": (x.get("h", "") + " " + x.get("s", "")), "iso": x.get("iso", ""), "c": x.get("c", ""), "kind": "news item"})
    for x in (inp.get("rss") or {}).get("items", []):
        if x.get("u") and x.get("d"):
            out.append({"d": x["d"][:10], "u": x["u"], "h": x.get("t", ""), "x": x.get("t", ""), "iso": "", "c": "Cyber", "kind": "security press headline"})
    for x in inp.get("legal") or []:
        if x.get("u") and x.get("d"):
            out.append({"d": x["d"][:10], "u": x["u"], "h": x.get("h", ""), "x": x.get("h", "") + " " + x.get("s", ""), "iso": x.get("iso", ""), "c": "Legal", "kind": "legal item"})
    for s in (inp.get("stories") or {}).get("stories", []):
        srcs = [z.get("url") for z in s.get("sources", []) if str(z.get("url", "")).startswith("http")]
        if not srcs: continue
        txt = s.get("title", "") + " " + " ".join(s.get("takeaways", []))
        out.append({"d": str(s.get("updated") or s.get("started"))[:10], "u": srcs[0], "h": s.get("title", ""), "x": txt, "iso": "", "c": "Story", "kind": "Argos threat story (first cited source)"})
    return out

def research_items(inp, acts, today):
    """Hand-read reports (actor_research.json) as items. The actor and the CVEs are stated per entry by whoever read the page, so nothing
    is matched on text: a CVE counts only if the entry lists it under "cves". Same validation as the Actors page rows."""
    from build_actor_reporting import validate_research
    rows, _ = validate_research(inp.get("research") or {}, acts, today)
    return [{"d": r["d"], "u": r["u"], "h": r["t"], "x": "", "iso": "", "c": "Research", "kind": "report read for this actor" + (" (%s)" % r["cn"] if r.get("cn") else ""),
             "aids": [aid], "cves": r.get("cv", [])} for aid, rs in rows.items() for r in rs]

def actor_table(inp):
    """ATT&CK groups plus the 'other' MISP actors, with names matched whole-word and case-sensitive. An alias that points to
    two actors is dropped: matching it would invent a link."""
    groups = (inp.get("links") or {}).get("groups", [])
    org = (inp.get("origin") or {}).get("groups", {})
    acts = []
    for g in groups:
        o = org.get(g["id"], {})
        acts.append({"id": g["id"], "n": g["n"], "names": [g["n"]] + list(g.get("a", [])), "t": set(g.get("t", [])), "s": set(g.get("s", [])),
                     "cc": set(o.get("cc", [])), "sp": set(o.get("sp", [])), "u": g.get("u", ""), "att": True})
    for i, g in enumerate((inp.get("origin") or {}).get("other", [])):
        acts.append({"id": "O%d" % i, "n": g["n"].strip(), "names": [g["n"].strip()] + [a.strip() for a in g.get("a", [])], "t": set(), "s": set(),
                     "cc": set(g.get("cc", [])), "sp": set(g.get("sp", [])), "u": "", "att": False})
    count = collections.Counter(nm for a in acts for nm in set(a["names"]))
    for a in acts:
        ok = [nm for nm in dict.fromkeys(a["names"]) if len(nm) >= 4 and nm.lower() not in NAME_STOP and count[nm] == 1]
        ok = [nm for nm in ok if not DEFENDER.search(nm)]
        pats = [re.escape(n) + AMBIG.get(n.lower(), "") for n in sorted(ok, key=len, reverse=True)]
        a["rx"] = re.compile(r"(?<![\w-])(?:" + "|".join(pats) + r")(?![\w-])") if ok else None
    return acts

def mentions(items, acts):
    """actor id -> list of item indexes; item index -> set of actor ids"""
    by_a = collections.defaultdict(list); by_i = collections.defaultdict(set)
    for i, it in enumerate(items):
        if it.get("aids"):  # stated by the reader, not matched
            for aid in it["aids"]: by_a[aid].append(i); by_i[i].add(aid)
            continue
        for a in acts:
            if a["rx"] and a["rx"].search(it["x"]):
                by_a[a["id"]].append(i); by_i[i].add(a["id"])
    return by_a, by_i

# ---------- scoring ----------
def score_actor_cve(kev_listed, active, publishers, last_age, kev_age, n_actors_in_cve, roundup_only):
    b = []
    b.append(("KEV listing", 30 if kev_listed else 0, "CVE is in CISA's Known Exploited Vulnerabilities catalogue"))
    b.append(("Active exploitation rating", 10 if active else 0, "CISA Vulnrichment rates exploitation as active"))
    b.append(("Independent publishers", {0: 0, 1: 10, 2: 20}.get(publishers, 30), "%d publisher(s) report both together" % publishers))
    b.append(("Recency", 15 if last_age <= 14 else 8 if last_age <= 45 else 3, "latest report %d days ago" % last_age))
    b.append(("Recent KEV addition", 10 if kev_age is not None and kev_age <= 30 else 0, "added to KEV within 30 days"))
    sub = sum(v for _, v, _ in b)
    pen = 0
    if n_actors_in_cve > 4:  # hub CVE: named with many actors, so the pairing says little
        pen = -round(sub * 0.5); b.append(("Hub down-weight", pen, "this CVE is named with %d different actors; the pairing is weak" % n_actors_in_cve))
    elif roundup_only:
        pen = -round(sub * 0.25); b.append(("Roundup down-weight", pen, "only seen in articles that list several actors"))
    return max(0, min(100, sub + pen)), b

def score_choke(n_active, df, n_total):
    w = idf(n_total, df)
    sc = round(100 * (1 - math.exp(-n_active * w / 12)))  # rises with both and never flattens at 100, however many actors have reporting
    return sc, [("Active actors", n_active, "recently reported actors that use it"), ("Rarity weight", round(w, 2), "ln(%d groups / %d using it); common techniques score low" % (n_total, df)), ("Score", sc, "100 x (1 - e^(-actors x rarity / 12))")]

# ---------- build ----------
def build(inp, today):
    t0 = today
    acts = actor_table(inp); N = sum(1 for a in acts if a["att"])
    items = items_from(inp) + research_items(inp, acts, today)
    kev = {v["cveID"].upper(): v for v in (inp.get("kev") or {}).get("vulnerabilities", [])}
    vul = (inp.get("vuln") or {}).get("cves", {})
    by_a, by_i = mentions(items, acts)
    age = lambda d: (t0 - dparse(d)).days if dparse(d) else 9999
    recent = lambda idx, days: [i for i in idx if age(items[i]["d"]) <= days]
    A = {a["id"]: a for a in acts}
    sigs = []

    # 1. actor + exploited flaw
    pair = collections.defaultdict(list)  # (actor, cve) -> item idx
    cve_actors = collections.defaultdict(set)
    for i, it in enumerate(items):
        stated = "cves" in it
        if age(it["d"]) > (365 if stated else 90) or i not in by_i: continue
        for c in ({m.upper() for m in it["cves"]} if stated else {m.upper() for m in CVE_RX.findall(it["x"])}):
            if c in kev:
                for aid in by_i[i]:
                    pair[(aid, c)].append(i); cve_actors[c].add(aid)
    for (aid, c), idx in pair.items():
        k = kev[c]; pubs = {pub(items[i]["u"]) for i in idx}
        last = min(age(items[i]["d"]) for i in idx)
        roundup = all(len(by_i[i]) >= 3 for i in idx)
        sc, bd = score_actor_cve(True, (vul.get(c) or {}).get("exploitation") == "active", len(pubs), last, age(k.get("dateAdded", "")) if k.get("dateAdded") else None, len(cve_actors[c]), roundup)
        e = [ev(items[i]["u"], items[i]["h"], items[i]["d"], items[i]["kind"]) for i in sorted(set(idx), key=lambda i: items[i]["d"], reverse=True)[:6]]
        e.append(ev(KEV_URL, "%s: %s %s" % (c, k.get("vendorProject", ""), k.get("product", "")), k.get("dateAdded", ""), "CISA KEV record"))
        a = A[aid]; dates = [items[i]["d"] for i in idx]
        st = [i for i in idx if "cves" in items[i]]
        end = ("In %d of them, read for this site, the publisher says this actor used the flaw. That is an attribution, not proof." % len({items[i]["u"] for i in st})) if st else "This is a co-mention, not attribution."
        sigs.append({"id": "ac:%s:%s" % (aid, c), "type": "actor_cve", "title": "%s named with %s" % (a["n"], c), "subject": {"actor": a["n"], "cve": c},
                     "score": sc, "breakdown": [{"k": k_, "v": v, "why": w} for k_, v, w in bd], "evidence": e, "first": min(dates), "last": max(dates),
                     "sources": len(pubs) + 1, "basis": "documented" if any(is_primary(items[i]["u"]) for i in idx) else "inferred",
                     "why": "%s and %s (%s %s, in CISA KEV since %s) appear together in %d item(s) from %d publisher(s). %s" % (a["n"], c, k.get("vendorProject", ""), k.get("product", ""), k.get("dateAdded", "?"), len(set(idx)), len(pubs), end),
                     "country": sorted(a["cc"] | a["sp"]), "sector": []})

    # 2. choke points (ATT&CK groups only: technique and tool lists exist only for them)
    active = {a["id"] for a in acts if a["att"] and recent(by_a.get(a["id"], []), 90)}
    df_t = collections.Counter(t for a in acts if a["att"] for t in a["t"]); df_s = collections.Counter(s for a in acts if a["att"] for s in a["s"])
    techname = (inp.get("links") or {}).get("tech", {})
    def last_item(aid): return max(recent(by_a[aid], 90), key=lambda i: items[i]["d"])
    for kind, df, getter in (("technique", df_t, lambda a: a["t"]), ("tool", df_s, lambda a: a["s"])):
        for key, d in df.items():
            users = [aid for aid in active if key in getter(A[aid])]
            w = idf(N, d)
            if len(users) < 3 or w < 1.2: continue  # needs 3+ active actors and use by under ~30% of groups
            sc, bd = score_choke(len(users), d, N)
            e = [ev(items[last_item(u)]["u"], items[last_item(u)]["h"], items[last_item(u)]["d"], "recent report naming " + A[u]["n"]) for u in sorted(users)[:8]]
            e.append(ev("https://attack.mitre.org/techniques/%s/" % key.replace(".", "/") if kind == "technique" else A[users[0]]["u"], ("%s %s, ATT&CK mapping" % (key, techname.get(key, ""))).strip() if kind == "technique" else "%s: ATT&CK software entry, listed for %s" % (key, A[users[0]]["n"]), (inp.get("links") or {}).get("asof", ""), "ATT&CK record"))
            dates = [items[last_item(u)]["d"] for u in users]
            nm = ("%s %s" % (key, techname.get(key, ""))).strip() if kind == "technique" else key
            sigs.append({"id": "ck:%s:%s" % (kind, key), "type": "choke", "title": "Choke point: %s" % nm, "subject": {kind: key, "actors": [A[u]["n"] for u in sorted(users)]},
                         "score": sc, "breakdown": [{"k": k_, "v": v, "why": w_} for k_, v, w_ in bd], "evidence": e, "first": min(dates), "last": max(dates),
                         "sources": len({x["p"] for x in e}), "basis": "inferred",
                         "why": "%d recently reported actors (%s) use %s, which only %d of %d tracked groups use. Defending it covers several active actors. Whether each actor still uses it today is not shown." % (len(users), ", ".join(A[u]["n"] for u in sorted(users)[:5]), nm, d, N),
                         "country": sorted({c for u in users for c in A[u]["cc"]}), "sector": []})
    for c, aids in cve_actors.items():  # CVE choke points
        if len(aids) < 3: continue
        idx = sorted({i for (a_, c_), v in pair.items() if c_ == c for i in v})
        if len(idx) < 2: continue  # one roundup article is not a choke point
        k = kev[c]; sc = min(100, 12 * len(aids) + 10 * min(3, len({pub(items[i]["u"]) for i in idx})))
        e = [ev(items[i]["u"], items[i]["h"], items[i]["d"], items[i]["kind"]) for i in idx[:8]] + [ev(KEV_URL, c, k.get("dateAdded", ""), "CISA KEV record")]
        sigs.append({"id": "ck:cve:" + c, "type": "choke", "title": "Choke point: %s" % c, "subject": {"cve": c, "actors": sorted(A[a]["n"] for a in aids)}, "score": sc,
                     "breakdown": [{"k": "Actors co-mentioned", "v": 12 * len(aids), "why": "%d actors" % len(aids)}, {"k": "Publishers", "v": 10 * min(3, len({pub(items[i]["u"]) for i in idx})), "why": "independent publishers"}],
                     "evidence": e, "first": min(items[i]["d"] for i in idx), "last": max(items[i]["d"] for i in idx), "sources": len({x["p"] for x in e}), "basis": "inferred",
                     "why": "%d actors are named alongside %s in separate items. If they really share it, patching it removes a way in for all of them. Co-mention is not proof they use it." % (len(aids), c), "country": [], "sector": []})

    # 3. country and sector clusters
    feed = ((inp.get("feeds") or {}).get("feeds") or {}).get("ransomware") or {}
    rw = [r for r in feed.get("items", []) if dparse(r.get("d"))]
    rwf = feed.get("fetched", "")[:10]
    def rw_win(days, key, val):
        rows = [r for r in rw if age(r["d"]) <= days and r.get(key) == val]
        return sum(int(r.get("n") or 1) for r in rows), len({r.get("g") for r in rows}), rows
    cyber_items = [i for i, it in enumerate(items) if it["c"] in ("Cyber", "Story") and age(it["d"]) <= 14]
    for iso in sorted({r.get("country") for r in rw if r.get("country")}):
        claims, groups, rows = rw_win(14, "country", iso)
        if claims < 5: continue
        news = [i for i in cyber_items if items[i]["iso"] == iso]
        acs = [a for a in acts if iso in a["cc"] and recent(by_a.get(a["id"], []), 30)]
        prior = sum(int(r.get("n") or 1) for r in rw if 7 < age(r["d"]) <= 14 and r.get("country") == iso)
        now7 = sum(int(r.get("n") or 1) for r in rw if age(r["d"]) <= 7 and r.get("country") == iso)
        parts = [("Ransomware claims (14d)", min(35, round(7 * math.log(1 + claims))), "%d claims by %d groups, unverified claims from an aggregator" % (claims, groups)),
                 ("Ransomware groups", min(10, 2 * groups), "%d distinct groups" % groups),
                 ("Cyber reports for the country", min(25, 5 * len(news)), "%d items in 14 days" % len(news)),
                 ("Reported actors based there", min(20, 5 * len(acs)), "%d actors with recent reporting (reported origin, not proof)" % len(acs)),
                 ("Surge", 10 if now7 >= 10 and now7 >= 1.5 * prior else 0, "last 7 days %d claims vs %d the 7 days before" % (now7, prior))]
        kinds = (claims > 0) + (len(news) > 0) + (len(acs) > 0)
        if kinds < 2: continue  # a cluster needs at least two kinds of signal
        e = [ev(RW_URL, "ransomware.live recent victims, %s, %d claims in 14 days" % (iso, claims), rwf, "aggregator claims (unverified)", "ransomware.live")]
        e += [ev(items[i]["u"], items[i]["h"], items[i]["d"], items[i]["kind"]) for i in sorted(news, key=lambda i: items[i]["d"], reverse=True)[:5]]
        e += [ev(items[last_item(a["id"])]["u"], items[last_item(a["id"])]["h"], items[last_item(a["id"])]["d"], "recent report naming " + a["n"]) for a in acs[:4]]
        dates = [r["d"] for r in rows] + [items[i]["d"] for i in news]
        sc = min(100, sum(v for _, v, _ in parts))
        sigs.append({"id": "cl:country:" + iso, "type": "cluster", "title": "Country cluster: %s" % iso, "subject": {"country": iso}, "score": sc,
                     "breakdown": [{"k": k_, "v": v, "why": w} for k_, v, w in parts], "evidence": e, "first": min(dates), "last": max(dates),
                     "sources": len({x["p"] for x in e}), "basis": "inferred",
                     "why": "%d ransomware claims, %d cyber reports and %d recently reported actors point at %s within two weeks.%s" % (claims, len(news), len(acs), iso, " The US always has the most claims, so compare the surge line, not the size." if iso == "US" else ""),
                     "country": [iso], "sector": []})
    for sec in sorted({r.get("sector") or "" for r in rw} - SECTOR_SKIP):
        claims, groups, rows = rw_win(14, "sector", sec)
        rxs = SECTOR_KW.get(sec)
        if claims < 5 or not rxs: continue
        rx = re.compile(rxs, re.I)
        news = [i for i in cyber_items if items[i]["c"] == "Cyber" and rx.search(items[i]["x"])]
        if not news: continue
        parts = [("Ransomware claims (14d)", min(40, round(8 * math.log(1 + claims))), "%d claims by %d groups, unverified" % (claims, groups)),
                 ("Ransomware groups", min(10, 2 * groups), "%d distinct groups" % groups),
                 ("Cyber reports mentioning the sector", min(30, 6 * len(news)), "%d items in 14 days (keyword match, may include false hits)" % len(news))]
        e = [ev(RW_URL, "ransomware.live recent victims, sector %s, %d claims in 14 days" % (sec, claims), rwf, "aggregator claims (unverified)", "ransomware.live")]
        e += [ev(items[i]["u"], items[i]["h"], items[i]["d"], items[i]["kind"]) for i in sorted(news, key=lambda i: items[i]["d"], reverse=True)[:6]]
        dates = [r["d"] for r in rows] + [items[i]["d"] for i in news]
        sigs.append({"id": "cl:sector:" + sec, "type": "cluster", "title": "Sector cluster: %s" % sec, "subject": {"sector": sec}, "score": min(100, sum(v for _, v, _ in parts)),
                     "breakdown": [{"k": k_, "v": v, "why": w} for k_, v, w in parts], "evidence": e, "first": min(dates), "last": max(dates), "sources": len({x["p"] for x in e}), "basis": "inferred",
                     "why": "%d ransomware claims against %s and %d cyber reports that mention the sector fall in the same two weeks. No actor-by-sector data exists in this repo, so no actor is linked." % (claims, sec, len(news)),
                     "country": [], "sector": [sec]})

    # 4. geopolitics + cyber
    geo_rx = re.compile(r"sanction|embargo|export control|tariff|ceasefire|invasion|missile|airstrike|military", re.I)
    geo = collections.defaultdict(list)
    for i, it in enumerate(items):
        if it["iso"] and age(it["d"]) <= 60 and (it["c"] in ("Geopolitics", "Conflict", "Trade") or (it["c"] == "Legal" and geo_rx.search(it["x"]))):
            geo[it["iso"]].append(i)
    for iso, gi in sorted(geo.items()):
        acs = [a for a in acts if (iso in a["cc"] or iso in a["sp"]) and recent(by_a.get(a["id"], []), 90)]
        if not acs: continue
        cats = {items[i]["c"] for i in gi}
        newest = min(age(items[last_item(a["id"])]["d"]) for a in acs)
        parts = [("Geopolitical items (60d)", min(30, 6 * len(gi)), "%d conflict, sanctions or trade items" % len(gi)),
                 ("Kinds of item", min(20, 10 * len(cats)), ", ".join(sorted(cats))),
                 ("Reported actors based or sponsored there", min(30, 10 * len(acs)), "%d actors with reporting in 90 days" % len(acs)),
                 ("Actor recency", 10 if newest <= 14 else 0, "latest actor report %d days ago" % newest)]
        e = [ev(items[i]["u"], items[i]["h"], items[i]["d"], items[i]["kind"]) for i in sorted(gi, key=lambda i: items[i]["d"], reverse=True)[:5]]
        e += [ev(items[last_item(a["id"])]["u"], items[last_item(a["id"])]["h"], items[last_item(a["id"])]["d"], "recent report naming " + a["n"]) for a in acs[:5]]
        e.append(ev("https://github.com/MISP/misp-galaxy", "Reported origin and sponsor: MISP galaxy threat-actor clusters (CC0)", (inp.get("origin") or {}).get("asof", ""), "origin data, reported not proof", "misp-galaxy"))
        dates = [items[i]["d"] for i in gi]
        sigs.append({"id": "geo:" + iso, "type": "geo", "title": "Geopolitics and cyber: %s" % iso, "subject": {"country": iso, "actors": [a["n"] for a in acs]}, "score": min(100, sum(v for _, v, _ in parts)),
                     "breakdown": [{"k": k_, "v": v, "why": w} for k_, v, w in parts], "evidence": e, "first": min(dates), "last": max(dates), "sources": len({x["p"] for x in e}), "basis": "inferred",
                     "why": "%s has %d recent conflict, sanctions or trade item(s), and %d actor(s) reported as based in or sponsored by it were in the news. Origin and sponsorship are reported by public sources, not proof." % (iso, len(gi), len(acs)),
                     "country": [iso], "sector": []})

    for s in sigs:
        s["single_source"] = s["sources"] <= 1
        if s["type"] == "actor_cve":  # the KEV record confirms the flaw, not the actor, so it does not count here
            s["single_source"] = len({e["p"] for e in s["evidence"] if e["u"] != KEV_URL}) <= 1
        s["inferred"] = s["basis"] == "inferred"
        s["label"] = LABEL
    sigs.sort(key=lambda s: (-s["score"], s["id"]))
    return {"signals": sigs, "gaps": gaps(inp, acts, items, by_a, kev, age, t0, N), "_stats": {"actors": len(acts), "attack_groups": N, "items": len(items)}}

def gaps(inp, acts, items, by_a, kev, age, t0, N):
    g = {}
    rep = {a["id"] for a in acts if any(age(items[i]["d"]) <= 365 for i in by_a.get(a["id"], []))}
    att = [a for a in acts if a["att"]]
    span = (min(it["d"] for it in items), max(it["d"] for it in items)) if items else ("", "")
    g["no_reporting"] = {"what": "ATT&CK groups with no linked reporting in the news and story data held here (items run %s to %s, so this is a floor on coverage, not on the real world)" % span,
                         "fill": "Search each actor name and top aliases in vendor, CERT and government reports and add sourced items to world_news.json (Work Stream A).",
                         "n": sum(1 for a in att if a["id"] not in rep), "of": len(att), "items": sorted(a["n"] for a in att if a["id"] not in rep)}
    g["techniques_no_sources"] = {"what": "Groups with ATT&CK techniques but no linked reporting item", "fill": "Same as above; the technique list comes from ATT&CK, the reporting does not exist yet.",
                                  "n": sum(1 for a in att if a["t"] and a["id"] not in rep), "of": len(att), "items": []}
    nocc = [a for a in att if not a["cc"]]
    g["no_country"] = {"what": "ATT&CK groups with no reported country", "fill": "A sourced attribution from a government or vendor report; origin_data refresh via build_actor_origin.py does not guess.",
                       "n": len(nocc), "of": len(att), "items": sorted(a["n"] for a in nocc)}
    feed = ((inp.get("feeds") or {}).get("feeds") or {}).get("ransomware") or {}
    cc_have = {c for a in acts for c in a["cc"]}
    rwc = collections.Counter()
    for r in feed.get("items", []):
        if r.get("country") and age(r.get("d")) <= 30: rwc[r["country"]] += int(r.get("n") or 1)
    miss = [(c, n) for c, n in rwc.most_common() if c not in cc_have and n >= 5]
    g["countries_no_actor"] = {"what": "Countries with ransomware claims in 30 days but no tracked actor reported as based there (victim countries are expected to differ from actor countries; this is a coverage note, not a finding)",
                               "fill": "Nothing to fill unless an actor is reported there; shown so empty areas are visible.", "n": len(miss), "of": len(rwc), "items": ["%s (%d claims)" % x for x in miss]}
    g["sectors_no_actor"] = {"what": "Sectors: this repo holds no actor-by-sector data at all, so no sector can be linked to an actor", "fill": "Sourced victimology per actor (vendor reports name sectors).", "n": None, "of": None, "items": []}
    stories_txt = " ".join(s.get("title", "") + " " + " ".join(z.get("id", "") for z in s.get("frameworks", [])) for s in (inp.get("stories") or {}).get("stories", []))
    cites = [c for c, k in kev.items() if age(k.get("dateAdded", "")) <= 30]
    blob = " ".join(it["x"] for it in items).upper()
    nocv = [c for c in cites if c not in blob]
    g["cves_no_advisory"] = {"what": "KEV entries added in the last 30 days that no item here mentions (the only link is the KEV record itself)", "fill": "A vendor advisory or CERT note for each CVE.",
                             "n": len(nocv), "of": len(cites), "items": nocv[:60]}
    used = collections.Counter(t for a in att for t in a["t"])
    nodet = [t for t, _ in used.most_common() if t not in stories_txt]
    g["techniques_no_detection"] = {"what": "ATT&CK techniques used by tracked groups that no threat story maps (stories carry the detection and framework mappings); a floor, not a claim that no detection exists anywhere",
                                    "fill": "Detection links per technique (Sigma/vendor rules by URL; do not copy rule text).", "n": len(nodet), "of": len(used), "items": nodet[:40]}
    fr = []
    chk = [("World news", max([x.get("d", "") for x in inp.get("wn") or []] or [""]), 1), ("CISA KEV", str((inp.get("kev") or {}).get("dateReleased", ""))[:10], 3),
           ("Ransomware aggregator", str(feed.get("fetched", ""))[:10], 3), ("Security press headlines", str((inp.get("rss") or {}).get("asof", ""))[:10], 3),
           ("Legal items", max([x.get("d", "") for x in inp.get("legal") or []] or [""]), 14), ("Threat stories", str((inp.get("stories") or {}).get("updated", ""))[:10], 7),
           ("Actor origin", str((inp.get("origin") or {}).get("asof", ""))[:10], 30)]
    for n, d, lim in chk:
        a = age(d) if dparse(d) else None
        if a is None or a > lim: fr.append("%s: %s (limit %d days)" % (n, "no date" if a is None else "%d days old" % a, lim))
    g["stale_sources"] = {"what": "Sources older than their freshness window", "fill": "Run python3 update_all.py; AI-type datasets need prompts/run-in-claude.md.", "n": len(fr), "of": len(chk), "items": fr}
    for v in g.values():
        if v["n"] == 0: v["note"] = "none found"
    return g

def freshness(inp, t0):
    def a(d):
        x = dparse(d); return (t0 - x).days if x else None
    return {"world_news": a(max([x.get("d", "") for x in inp.get("wn") or []] or [""])), "kev": a(str((inp.get("kev") or {}).get("dateReleased", ""))[:10]),
            "ransomware": a(str(((inp.get("feeds") or {}).get("feeds") or {}).get("ransomware", {}).get("fetched", ""))[:10]), "security_press": a(str((inp.get("rss") or {}).get("asof", ""))[:10]),
            "actor_origin": a(str((inp.get("origin") or {}).get("asof", ""))[:10])}

def check(res):
    bad = [s["id"] for s in res["signals"] if not s["evidence"] or any(not e.get("u", "").startswith("http") for e in s["evidence"])]
    if bad: raise SystemExit("FAIL: signals without a source link: %s" % bad[:10])

def main():
    args = sys.argv[1:]
    today = datetime.date.today()
    if "--asof" in args: today = datetime.date.fromisoformat(args[args.index("--asof") + 1])
    inp = load_inputs()
    if not inp["links"] or not inp["wn"]: print("inputs missing; nothing built"); return 0
    res = build(inp, today); check(res)
    out = {"built": today.isoformat(), "label": LABEL, "method": "docs/CONVERGENCE.md", "freshness_days": freshness(inp, today), "stats": res["_stats"],
           "types": {t: sum(1 for s in res["signals"] if s["type"] == t) for t in ("actor_cve", "choke", "cluster", "geo")}, "signals": res["signals"], "gaps": res["gaps"]}
    cnt = collections.Counter(s["type"] for s in out["signals"]); print("signals:", dict(cnt), "single source:", sum(s["single_source"] for s in out["signals"]))
    print("gaps:", {k: v["n"] for k, v in out["gaps"].items()})
    if "--dry-run" in args: return 0
    tmp = os.path.join(H, "convergence.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f: json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, os.path.join(H, "convergence.json")); print("wrote convergence.json (%d KB)" % (os.path.getsize(os.path.join(H, "convergence.json")) // 1024))
    return 0

if __name__ == "__main__":
    sys.exit(main())
