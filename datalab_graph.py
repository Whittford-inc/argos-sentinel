#!/usr/bin/env python3
"""Argos relationship graph (standard library only). Run by build_datalab.py, or on its own.

  1. Registry   every CVE, vendor, weakness, group, country, sector, story and news item gets one permanent ID (entities.json).
  2. Confidence exact IDs and structured fields link automatically; a name in free text links only with supporting
                context; doubtful matches wait in a review queue and the owner's answers are kept (link_decisions.json).
  3. Paths      the graph is written to datalab_graph.json; the page walks it up to 3 hops.
  4. Time       group links carry first seen, last seen and weekly counts; links that just appeared are listed.
  5. Scorecard  links are re-tested against the 30 days after they were made (link_scorecard.json), and a link type
                that keeps failing gets a stricter threshold.
No link is ever created by a language model.
"""
import json, os, re, hashlib, datetime as dt, collections as C
import datalab_links as LK
H = os.path.dirname(os.path.abspath(__file__)); P = lambda *f: os.path.join(H, *f)
def load(f, d=None):
    try: return json.load(open(P(f), encoding="utf-8"))
    except FileNotFoundError: return d
def save(f, o):
    t = P(f + ".tmp")
    with open(t, "w", encoding="utf-8") as fh: json.dump(o, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(t, P(f))
def key(s): return LK._key(s)
def day(s): return dt.date.fromisoformat(s[:10])
def bh(ps):
    idx = sorted(range(len(ps)), key=lambda i: ps[i]); m = len(ps); q = [1.0] * m; prev = 1.0
    for rank in range(m, 0, -1):
        i = idx[rank - 1]; prev = min(prev, ps[i] * m / rank); q[i] = prev
    return q

CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RANSOM = re.compile(r"\b(ransomware|extortion|leak site|data leak|cybercrime|cyberattack|cyber attack|hackers?|gang|breach(ed)?|stolen data)\b", re.I)
SECURITY = re.compile(r"\b(vulnerabilit\w+|exploit\w*|flaw|zero-day|patch\w*|CVE|breach\w*|hack\w*|malware|ransomware|cyber\w*|advisory|compromis\w+)\b", re.I)
# names that are also everyday words or other companies: never linked on the name alone
AMBIG = set("storm falcon chaos helix inception barracuda emperador play beast everest genesis cloak pear payload aurora eclipse redact termite morpheus panzer osiris shiba azur vortex syntax spirals deadlock destello kairos insomnia nitrogen sarcoma anubis interlock blackout redwire puppeteer wallstreet apple oracle progress atlassian meta google linux samba sap zoom sudo arm git next palo array code grand".split())
WINDOW = 30          # days a link is given to prove itself
NEW_DAYS = 21        # "new" = first record inside this many days
TYPES = {"targets country": ("group", "country"), "targets sector": ("group", "sector"), "claims concentrate in": ("country", "sector"), "exploited through": ("vendor", "weakness")}

def records(rel, rows, kev):
    if rel == "targets country": r = [(x.get("g"), x.get("country"), x["d"]) for x in rows]
    elif rel == "targets sector": r = [(x.get("g"), x.get("sector"), x["d"]) for x in rows]
    elif rel == "claims concentrate in": r = [(x.get("country"), x.get("sector"), x["d"]) for x in rows]
    else: r = [(x.get("vendorProject"), c, x["dateAdded"]) for x in kev for c in (x.get("cwes") or [])]
    return [(a, b, d) for a, b, d in r if str(a or "").casefold() not in LK.JUNK and str(b or "").casefold() not in LK.JUNK]

def outcome(a, b, after):
    """Did a and b keep occurring together more than chance in the later records? None = too little activity to judge."""
    N = len(after); A = sum(1 for x in after if x[0] == a); B = sum(1 for x in after if x[1] == b)
    if A < 5 or not N: return None
    n = sum(1 for x in after if x[0] == a and x[1] == b)
    return n >= 2 and n * N > A * max(B, 1)

def backtest(rel, recs, cutoff, end):
    before = [x for x in recs if day(x[2]) <= cutoff]; after = [x for x in recs if cutoff < day(x[2]) <= end]
    kept, _ = LK.affinity_links(before, *TYPES[rel], rel, "", bh)
    res = [outcome(l["a"], l["b"], after) for l in kept]
    kp = {(l["a"], l["b"]) for l in kept}
    ctl = [outcome(a, b, after) for a, b in {(x[0], x[1]) for x in before} - kp]
    f = lambda v: {"tested": len([x for x in v if x is not None]), "held": sum(1 for x in v if x)}
    return {"links": f(res), "rejected_pairs": f(ctl), "from": cutoff.isoformat(), "to": end.isoformat()}

def scorecard(rows, kev):
    log = load("link_scorecard.json", {"items": {}}); items = log["items"]; out = {}
    for rel in TYPES:
        recs = records(rel, rows, kev)
        if not recs: continue
        end = max(day(x[2]) for x in recs)
        span = 365 if rel == "exploited through" else WINDOW
        bt = backtest(rel, recs, end - dt.timedelta(days=span), end)
        for k, it in items.items():          # settle live predictions whose window has closed
            if it["rel"] == rel and it.get("held") is None and not it.get("closed") and end >= day(it["made"]) + dt.timedelta(days=span):
                stop = day(it["made"]) + dt.timedelta(days=span)
                if min(day(x[2]) for x in recs) > day(it["made"]): it["closed"] = "records no longer available"; continue
                o = outcome(it["a"], it["b"], [x for x in recs if day(it["made"]) < day(x[2]) <= stop])
                if o is None: it["closed"] = "too little activity to judge"
                else: it["held"] = o
        live = [it["held"] for it in items.values() if it["rel"] == rel and it.get("held") is not None]
        n = bt["links"]["tested"] + len(live); h = bt["links"]["held"] + sum(live)
        rate = h / n if n else None
        # Laplace-smoothed, and only acts once there is enough evidence
        max_q = 0.01 if n >= 20 and (h + 1) / (n + 2) < 0.5 else LK.MAX_Q
        out[rel] = {"backtest": bt, "live": {"tested": len(live), "held": sum(live), "waiting": 0}, "days": span, "rate": round(rate, 2) if rate is not None else None, "max_q": max_q}
        kept, _ = LK.affinity_links(recs, *TYPES[rel], rel, "", bh)
        for l in kept:
            if l["q"] > max_q: continue
            k = "|".join((rel, l["a"], l["b"]))
            open_ = [x for x in items.values() if x["rel"] == rel and x["a"] == l["a"] and x["b"] == l["b"] and x.get("held") is None and not x.get("closed")]
            if not open_ and k + "|" + end.isoformat() not in items: items[k + "|" + end.isoformat()] = {"rel": rel, "a": l["a"], "b": l["b"], "made": end.isoformat(), "held": None}
        out[rel]["live"]["waiting"] = sum(1 for it in items.values() if it["rel"] == rel and it.get("held") is None and not it.get("closed"))
    if len(items) > 8000: log["items"] = dict(list(items.items())[-8000:])
    return out, log

def timeline(rows, names):
    """Weekly history for group links, plus what just started."""
    out, new = {}, []
    if not rows: return out, new
    lo, hi = min(day(x["d"]) for x in rows), max(day(x["d"]) for x in rows)
    weeks = (hi - lo).days // 7 + 1; cut = hi - dt.timedelta(days=NEW_DAYS)
    gdays = C.defaultdict(list)
    for x in rows:
        if x.get("g"): gdays[x["g"]].append(day(x["d"]))
    for rel, f in (("targets country", "country"), ("targets sector", "sector")):
        pair = C.defaultdict(list)
        for x in rows:
            if x.get("g") and str(x.get(f) or "").casefold() not in LK.JUNK: pair[(x["g"], x[f])].append(day(x["d"]))
        for (g, b), ds in pair.items():
            if len(ds) < LK.MIN_N or len(set(ds)) < 2: continue
            w = [0] * weeks
            for d in ds: w[(d - lo).days // 7] += 1
            bn = names.get(b, b) if f == "country" else b
            t = {"first": min(ds).isoformat(), "last": max(ds).isoformat(), "weekly": w, "n": len(ds), "days": len(set(ds))}
            out["|".join((rel, g, bn))] = t
            prior = sum(1 for d in gdays[g] if d <= cut)
            if min(ds) > cut and (cut - lo).days >= 28:
                kind = "established group, new %s" % f if prior >= 10 else "new group" if prior == 0 else None
                if kind: new.append(dict(t, group=g, to=bn, what=f, kind=kind, prior=prior))
    new.sort(key=lambda x: (x["kind"] == "new group", -x["n"]))
    return out, new

class Graph:
    def __init__(self):
        self.reg = load("entities.json", {}) or {}; self.nodes = {}; self.edges = {}
        self.today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    def node(self, typ, name, ident=None, url=None, date=None):
        i = "%s:%s" % (typ, ident if ident is not None else key(name))
        if typ not in ("story", "news"):
            e = self.reg.setdefault(i, {"name": name, "aliases": [], "first_seen": self.today})
            if name != e["name"] and name not in e["aliases"]: e["aliases"].append(name)
            name = e["name"]
        n = self.nodes.setdefault(i, {"t": typ, "n": name})
        if url and str(url).startswith(("https://", "http://")): n["u"] = url
        if date: n["d"] = date
        return i
    def edge(self, a, b, rel, conf, why):
        k = (a, b, rel)
        if k not in self.edges or self.edges[k]["c"] < conf: self.edges[k] = {"a": a, "b": b, "r": rel, "c": conf, "w": why}

def name_patterns(names):
    out = []
    for nme in names:
        if len(nme) >= 4 and re.search(r"[A-Za-z]", nme) and nme.casefold() not in LK.JUNK:
            out.append((nme, re.compile(r"(?<![\w-])" + re.escape(nme) + r"(?![\w-])", re.I)))
    return out

def match_name(typ, nme, m, text, cve_vendors):
    """Return (confidence, reason), 'review', or None."""
    proper = m.group(0)[:1].isupper() or m.group(0)[:1].isdigit()
    weak = key(nme) in AMBIG or len(key(nme)) < 6
    if typ == "vendor":
        if key(nme) in cve_vendors: return 0.95, "names %s, and cites a CVE that CISA lists under that vendor" % nme
        if not proper or not SECURITY.search(text): return None
        return "review" if weak else (0.75, "names %s in a security context" % nme)
    ctx = RANSOM.search(text)
    if not ctx or (weak and not proper): return None
    if weak or not re.search(r"ransomware|extortion|leak site", text, re.I): return "review"
    return 0.8, "names the group %s alongside ransomware or extortion wording" % nme

def build(rows, kev, names):
    g = Graph(); dec = load("link_decisions.json", {}) or {}; queue = []
    kv = {v["cveID"].upper(): v for v in kev}
    vendors = sorted({v.get("vendorProject") for v in kev if v.get("vendorProject")})
    groups = sorted({x.get("g") for x in rows if x.get("g")})
    vp, gp = name_patterns(vendors), name_patterns(groups)
    iso_of = {key(v): k for k, v in names.items()}
    iso_of.update({"unitedstates": "US", "usa": "US", "uk": "GB", "southkorea": "KR", "russia": "RU"})
    def doc(node, title, text, url, cves):
        cv = {c.upper() for c in cves}
        for c in cv:
            ci = g.node("cve", c, c); g.edge(node, ci, "mentions", 1.0, "the text cites %s" % c)
            v = kv.get(c)
            if v:
                if v.get("vendorProject"): g.edge(ci, g.node("vendor", v["vendorProject"]), "affects", 1.0, "CISA KEV lists %s under %s" % (c, v["vendorProject"]))
                for w in v.get("cwes") or []:
                    if w.casefold() not in LK.JUNK: g.edge(ci, g.node("weakness", w), "is a case of", 1.0, "CISA KEV classes %s as %s" % (c, w))
        cvv = {key(kv[c].get("vendorProject")) for c in cv if c in kv}
        for typ, pats in (("vendor", vp), ("group", gp)):
            for nme, rx in pats:
                m = rx.search(title) or (rx.search(text) if typ == "group" else None)
                if not m: continue
                res = match_name(typ, nme, m, text, cvv)
                if res is None: continue
                qid = hashlib.sha1(("%s|%s|%s" % (node, typ, key(nme))).encode()).hexdigest()[:16]
                said = (dec.get(qid) or {}).get("answer")
                if said == "no": continue
                ent = "%s:%s" % (typ, key(nme))
                if said == "yes": g.edge(node, g.node(typ, nme), "mentions", 0.97, "you confirmed this match")
                elif res == "review": queue.append({"id": qid, "doc": node, "title": title[:200], "url": url if str(url).startswith(("https://", "http://")) else "", "entity": ent, "name": nme, "type": typ, "snippet": text[max(0, m.start() - 120):m.end() + 160] if text.find(m.group(0)) >= 0 else text[:260]})
                else: g.edge(node, g.node(typ, nme), "mentions", res[0], res[1])
    news = load("news_data.json", {}) or {}
    pending = []
    for r in news.get("rows", []):
        text = "%s. %s" % (r[4], r[5]); cves = CVE.findall(text + " " + str(r[6]))
        before = (len(g.edges), len(queue)); nid = "news:" + str(r[7])
        doc(nid, r[4], text, r[6], cves)
        if (len(g.edges), len(queue)) != before:
            g.node("news", r[4], str(r[7]), r[6], r[0])
            iso = iso_of.get(key(r[3]))
            if iso: g.edge(nid, g.node("country", names.get(iso, r[3]), iso), "is about", 1.0, "Argos filed this item under %s" % r[3])
    for s in (load("stories.json", {}) or {}).get("stories", []):
        text = json.dumps(s, ensure_ascii=False)
        body = s.get("title", "") + ". " + " ".join(s.get("takeaways") or [])
        sid = g.node("story", s.get("title", s["id"]), s["id"], None, s.get("updated"))
        doc(sid, s.get("title", ""), body, "", CVE.findall(text))
    return g, queue, iso_of

def main():
    priv = load("threat_private.json")
    rows = LK.resolve_rows([r for r in (list(priv["rw"].values()) if priv and isinstance(priv.get("rw"), dict) else (priv or {}).get("rw", [])) if r.get("d")])
    kev = (load("kev.json", {}) or {}).get("vulnerabilities", [])
    names = (load("layers/country_boundaries.json", {}) or {}).get("names", {})
    old = load("datalab_graph.json", {}) or {}
    g, queue, _ = build(rows, kev, names)
    score, log = scorecard(rows, kev)
    times, new = timeline(rows, names)
    def cid(n):
        for iso, v in names.items():
            if v == n: return g.node("country", n, iso)
        return g.node("country", n, n)
    mk = {"group": lambda x: g.node("group", x), "sector": lambda x: g.node("sector", x), "vendor": lambda x: g.node("vendor", x), "weakness": lambda x: g.node("weakness", x), "country": lambda x: cid(names.get(x, x))}
    for rel, (ta, tb) in TYPES.items():
        recs = records(rel, rows, kev)
        if not recs: continue
        kept, _ = LK.affinity_links(recs, ta, tb, rel, "", bh)
        for l in kept:
            if l["q"] > score.get(rel, {}).get("max_q", LK.MAX_Q): continue
            rate = score.get(rel, {}).get("rate"); conf = round(min(0.9, 0.55 + 0.35 * (rate if rate is not None else 0.5)), 2)
            a, b = mk[ta](l["a"]), mk[tb](l["b"])
            g.edge(a, b, rel, conf, "%d records on %d different days, %sx what chance would give" % (l["n"], l["days"], l["lift"]))
            t = times.get("|".join((rel, l["a"], g.nodes[b]["n"] if tb == "country" else l["b"])))
            if t: g.edges[(a, b, rel)].update(first=t["first"], last=t["last"], weekly=t["weekly"])
    carried = False
    if not rows and old.get("edges"):   # ransomware rows are private and may be absent on this machine: keep the last built links
        carried = True
        for e in old["edges"]:
            if e["r"] in ("targets country", "targets sector", "claims concentrate in"):
                for s_ in (e["a"], e["b"]): g.nodes.setdefault(s_, old["nodes"].get(s_, {"t": s_.split(":")[0], "n": s_}))
                g.edges[(e["a"], e["b"], e["r"])] = e
        new = old.get("new", [])
        for k_, v_ in (old.get("scorecard") or {}).items(): score.setdefault(k_, v_)
    used = {x for e in g.edges.values() for x in (e["a"], e["b"])}
    out = {"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "nodes": {k: v for k, v in g.nodes.items() if k in used},
           "edges": sorted(g.edges.values(), key=lambda e: (e["a"], e["b"], e["r"])), "new": new[:40], "new_days": NEW_DAYS,
           "data_to": max((x["d"] for x in rows), default=None) or old.get("data_to"), "review": queue[:200], "scorecard": score, "carried": carried}
    save("entities.json", g.reg); save("link_scorecard.json", log); save("datalab_graph.json", out)
    print("graph: %d entities, %d links, %d awaiting review, %d new relationships, %.0f KB" % (len(out["nodes"]), len(out["edges"]), len(queue), len(new), os.path.getsize(P("datalab_graph.json")) / 1024))
if __name__ == "__main__": main()
