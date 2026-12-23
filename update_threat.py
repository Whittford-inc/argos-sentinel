#!/usr/bin/env python3
"""More open threat, hazard, outage and disclosure feeds for Argos Sentinel (free, no account unless stated). Writes threat_feeds.json.
Feeds: SEC EDGAR 8-K Item 1.05 cyber disclosures, Federal Register cyber rules, ransomware.live victims, NVD new CVEs, GitHub
security advisories, CISA advisories (incl. ICS), IODA internet outages, NOAA/NWS severe alerts, NOAA space weather, Shodan InternetDB
context for the most-corroborated bad IPs, and abuse.ch ThreatFox / URLhaus / MalwareBazaar (need a free abuse.ch Auth-Key in
secrets.local.json {"abusech":"..."} or env ARGOS_ABUSECH_KEY; without it they are recorded as 'needs key', not invented).
Everything fetched is untrusted: control characters stripped, lengths capped, XML with DTDs refused, nothing executed.
A feed that fails keeps its previous copy and is marked ok:false. Run: python3 update_threat.py [--only id,id]   (stdlib only)"""
import json, os, re, ssl, subprocess, sys, time, datetime, urllib.request, urllib.error, urllib.parse, xml.etree.ElementTree as ET
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
NOW = datetime.datetime.now(datetime.timezone.utc); NOWS = NOW.strftime("%Y-%m-%dT%H:%MZ")
UA = "ArgosSentinel/1 (personal, read-only; argos-sentinel@users.noreply.github.com)"
CLEAN = re.compile(r"[\x00-\x1f\x7f]")
def c(x, n=300): return CLEAN.sub(" ", str(x if x is not None else "")).strip()[:n]
def day(n=0): return (NOW - datetime.timedelta(days=n)).strftime("%Y-%m-%d")
# These hosts fail Python's certificate check on Windows ("unable to get local issuer certificate"): Python does not fetch a
# missing intermediate certificate. Windows' own curl.exe (Schannel) does, and still verifies the chain and host name.
# Used only for these hosts, only for GET, only after a verification failure. Headers go over stdin so a key never appears in argv.
CURL_FALLBACK = {"api.ioda.inetintel.cc.gatech.edu", "urlhaus-api.abuse.ch"}
def schannel_get(url, h, cap, timeout):
    exe = os.path.join(os.environ.get("SystemRoot", "C:/Windows"), "System32", "curl.exe")
    cfg = ""
    for k, v in h.items():
        line = "%s: %s" % (k, v)
        if CLEAN.search(line): raise ValueError("control character in header")
        cfg += 'header = "%s"\n' % line.replace("\\", "\\\\").replace('"', '\\"')
    p = subprocess.run([exe, "-q", "--fail", "--silent", "--show-error", "--proto", "=https", "--max-time", str(timeout), "--max-filesize", str(cap), "-K", "-", "--", url], input=cfg.encode(), capture_output=True, timeout=timeout + 10)
    if p.returncode: raise ValueError("certificate check failed in Python, and curl.exe failed too (%d): %s" % (p.returncode, c(p.stderr.decode("utf-8", "replace"), 90)))
    return p.stdout
def req(url, data=None, headers=None, cap=15_000_000, method=None, timeout=45):
    h = {"User-Agent": UA, "Accept": "application/json, text/xml, */*"}; h.update(headers or {})
    try:
        b = urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method=method), timeout=timeout).read(cap + 1)
    except urllib.error.URLError as ex:
        if not (os.name == "nt" and data is None and method is None and isinstance(ex.reason, ssl.SSLCertVerificationError) and urllib.parse.urlsplit(url).hostname in CURL_FALLBACK): raise
        b = schannel_get(url, h, cap, timeout)
    if len(b) > cap: raise ValueError("response too large")
    return b
def jget(url, **kw): return json.loads(req(url, **kw).decode("utf-8", "replace"))
def tally(items, key, n=12):
    t = {}
    for x in items:
        v = c(x.get(key), 60)
        if v: t[v] = t.get(v, 0) + 1
    return dict(sorted(t.items(), key=lambda a: -a[1])[:n])
SECRETS = {}
try: SECRETS = json.load(open("secrets.local.json", encoding="utf-8"))
except Exception: pass
ABKEY = os.environ.get("ARGOS_ABUSECH_KEY") or SECRETS.get("abusech")
RWKEY = os.environ.get("ARGOS_RWLIVE_KEY") or SECRETS.get("ransomware_live")
PRO = "https://api-pro.ransomware.live"
def pro(path): return jget(PRO + path, headers={"X-Api-Key": RWKEY})  # their fair-use policy: cached 30 min, so call at most hourly; never publish their raw rows
class NeedKey(Exception): pass

def f_edgar():
    if RWKEY:
        try:
            j = pro("/8k"); out = []
            def _lst(x, d=0):
                if isinstance(x, list) and x and isinstance(x[0], dict): return x
                if isinstance(x, dict) and d < 2:
                    for v in x.values():
                        r = _lst(v, d + 1)
                        if r: return r
                return []
            L = _lst(j)
            g = lambda r, *k: next((r.get(x) for x in k if r.get(x)), "")
            for r in L[:150]:
                if not isinstance(r, dict): continue
                it = str(g(r, "item", "items", "form_item"))
                out.append({"t": c(g(r, "company", "company_name", "name", "entity"), 100), "d": c(str(g(r, "filed", "filed_at", "filing_date", "date"))[:10], 10), "u": c(g(r, "url", "link", "edgar_url", "source"), 200), "k": "8-K Item " + c(it, 8), "tk": c(g(r, "ticker"), 10)})
            if out: return out
            raise ValueError("8k: no usable rows; " + ("row keys: " + ",".join(sorted(L[0].keys()))[:110] if L and isinstance(L[0], dict) else "top-level keys: " + (",".join(list(j.keys()))[:110] if isinstance(j, dict) else str(type(j)))))
        except Exception as ex: raise ValueError("ransomware.live 8k: " + str(ex)[:140])
    q = urllib.parse.urlencode({"q": '"Item 1.05"', "forms": "8-K", "dateRange": "custom", "startdt": day(45), "enddt": day(0)})
    j = jget("https://efts.sec.gov/LATEST/search-index?" + q); out = []
    for h in j.get("hits", {}).get("hits", []):
        s = h.get("_source", {}); items = s.get("items") or []
        if not any("1.05" in str(i) for i in items): continue
        adsh, _, fn = str(h.get("_id", "")).partition(":"); cik = (s.get("ciks") or [""])[0]
        u = "https://www.sec.gov/Archives/edgar/data/%d/%s/%s" % (int(cik), adsh.replace("-", ""), fn) if cik and adsh and fn else ""
        out.append({"t": c((s.get("display_names") or ["?"])[0], 120), "d": c(s.get("file_date"), 10), "u": u, "x": "8-K Item 1.05 (material cybersecurity incident)"})
    if not out: raise ValueError("no Item 1.05 filings parsed (the search may have changed)")
    out.sort(key=lambda x: x["d"], reverse=True); return out
def f_fedreg():
    q = urllib.parse.urlencode([("per_page", 40), ("order", "newest"), ("conditions[term]", "cybersecurity"), ("conditions[publication_date][gte]", day(45))])
    j = jget("https://www.federalregister.gov/api/v1/documents.json?" + q)
    return [{"t": c(r.get("title"), 160), "d": c(r.get("publication_date"), 10), "u": c(r.get("html_url"), 200), "x": c(", ".join(a.get("name", "") for a in r.get("agencies", [])[:2]), 100), "k": c(r.get("type"), 20)} for r in j.get("results", [])]
def f_ransom():
    if not RWKEY: raise NeedKey("needs the ransomware.live PRO key (secrets.local.json {\"ransomware_live\": \"...\"})")
    j = pro("/victims/recent"); L = j if isinstance(j, list) else (j.get("victims") or j.get("data") or [])
    if not L: raise ValueError("no victims returned")
    g = lambda r, *k: next((r.get(x) for x in k if r.get(x)), "")
    # raw victim rows stay in a local, gitignored store; only counts by country, group and sector are published
    try: P = json.load(open("threat_private.json", encoding="utf-8"))
    except Exception: P = {}
    st = P.setdefault("rw", {})
    if len(st) < 400:  # one-time backfill of the last three months so 30 and 90 day counts are real from day one
        for k in range(3):
            d0 = NOW.replace(day=1) - datetime.timedelta(days=30 * k)
            try:
                B = pro("/victims/?year=%d&month=%d" % (d0.year, d0.month)); B = B if isinstance(B, list) else (B.get("victims") or B.get("data") or [])
                L = list(L) + [x for x in B if isinstance(x, dict)]
            except Exception: pass
            time.sleep(2)
    for r in L:
        if not isinstance(r, dict): continue
        rid = str(g(r, "id", "victim_id", "permalink", "post_url") or (str(g(r, "victim", "post_title")) + str(g(r, "discovered", "published"))))
        st[rid] = {"d": c(str(g(r, "discovered", "published", "attackdate"))[:10], 10), "g": c(g(r, "group", "group_name"), 40), "country": c(g(r, "country"), 4).upper(), "sector": c(g(r, "activity", "sector"), 40)}
    cut = day(95)
    for k in [k for k, v in st.items() if v["d"] and v["d"] < cut]: del st[k]
    json.dump(P, open("threat_private.json", "w", encoding="utf-8"), separators=(",", ":"))
    agg = {}
    for v in st.values():
        if v["d"] and v["d"] < day(30): continue
        a = agg.setdefault((v["country"], v["g"], v["sector"]), {"n": 0, "d": ""}); a["n"] += 1; a["d"] = max(a["d"], v["d"])
    out = [{"t": "%d claims" % a["n"], "n": a["n"], "d": a["d"], "g": k[1], "country": k[0], "sector": k[2]} for k, a in sorted(agg.items(), key=lambda kv: -kv[1]["n"])[:400]]
    gw = {}
    for v in st.values():
        if not v["g"] or not v["d"]: continue
        e = gw.setdefault(v["g"], {"n7": 0, "n30": 0, "n90": 0, "last": ""})
        for w, dd in (("n7", 7), ("n30", 30), ("n90", 90)):
            if v["d"] >= day(dd): e[w] += 1
        e["last"] = max(e["last"], v["d"])
    out += [{"t": "group " + k, "k": "group", "g": k, "n7": e["n7"], "n30": e["n30"], "n90": e["n90"], "d": e["last"], "country": ""} for k, e in sorted(gw.items(), key=lambda kv: -kv[1]["n30"])[:60]]
    if not out: raise ValueError("no usable rows; fields seen: " + ",".join(sorted(L[0].keys()))[:150])
    return out
def f_nvd():
    st = (NOW - datetime.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.000"); en = NOW.strftime("%Y-%m-%dT%H:%M:%S.000")
    j = jget("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"pubStartDate": st, "pubEndDate": en, "resultsPerPage": 200})); out = []
    for v in j.get("vulnerabilities", []):
        cv = v.get("cve", {}); m = cv.get("metrics", {}); sc = None; sev = ""
        for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            if m.get(k): d = m[k][0].get("cvssData", {}); sc = d.get("baseScore"); sev = d.get("baseSeverity") or m[k][0].get("baseSeverity", ""); break
        ds = next((x.get("value") for x in cv.get("descriptions", []) if x.get("lang") == "en"), "")
        out.append({"t": c(cv.get("id"), 20), "d": c(cv.get("published"), 10), "u": "https://nvd.nist.gov/vuln/detail/" + c(cv.get("id"), 20), "x": c(ds, 220), "score": sc, "sev": c(sev, 10)})
    out.sort(key=lambda x: -(x["score"] or 0)); return out[:150]
def f_ghsa():
    j = jget("https://api.github.com/advisories?per_page=80&type=reviewed&sort=published&direction=desc")
    return [{"t": c(a.get("summary"), 160), "d": c(a.get("published_at"), 10), "u": c(a.get("html_url"), 200), "x": c(a.get("cve_id") or a.get("ghsa_id"), 30), "sev": c(a.get("severity"), 10)} for a in j]
def xml_items(url, n=60):
    b = req(url, cap=4_000_000)
    if b"<!DOCTYPE" in b[:2000].upper() or b"<!ENTITY" in b.upper(): raise ValueError("XML with DTD refused")
    root = ET.fromstring(b); out = []
    for it in root.iter("item"):
        g = lambda t: (it.findtext(t) or "")
        out.append({"t": c(g("title"), 160), "d": c(g("pubDate"), 31), "u": c(g("link"), 200)})
        if len(out) >= n: break
    return out
def f_cisa():
    try: out = xml_items("https://www.cisa.gov/cybersecurity-advisories/all.xml")
    except Exception:
        # cisa.gov refuses scripted clients; the same ICS advisories are published as CSAF JSON on GitHub
        t = req("https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv").decode("utf-8", "replace"); out = []
        for ln in t.splitlines()[:60]:
            p = [x.strip('"') for x in ln.split('","')]
            if len(p) < 2: continue
            out.append({"t": c("CISA ICS advisory " + p[0].split("/")[-1].replace(".json", "").upper(), 120), "u": "https://www.cisa.gov/news-events/ics-advisories/" + p[0].split("/")[-1].replace(".json", "").lower(), "d": c(p[1][:10], 10), "k": "ICS"})
        if not out: raise ValueError("no items")
        return out
    for x in out: x["k"] = "ICS" if re.search(r"(?i)\bICS\b|industrial control", x["t"]) else "advisory"
    if not out: raise ValueError("no items")
    return out
def f_ioda():
    t1 = int(NOW.timestamp()); t0 = t1 - 86400; last = None
    for u in ("https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?entityType=country&from=%d&until=%d&limit=100" % (t0, t1),
              "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/summary?entityType=country&from=%d&until=%d" % (t0, t1)):
        try:
            j = jget(u); L = j.get("data") if isinstance(j, dict) else j
            if isinstance(L, dict): L = [dict(v, location=k) if isinstance(v, dict) else {"location": k, "score": v} for k, v in L.items()]
            if L:
                out = []
                for r in L[:150]:
                    loc = r.get("location") or (r.get("entity") or {}).get("code") or (r.get("entity") or {}).get("name") or ""
                    sc = r.get("score") if r.get("score") is not None else (r.get("overall_score") if r.get("overall_score") is not None else r.get("ts_score"))
                    st = r.get("start") or r.get("from")
                    d = datetime.datetime.fromtimestamp(st, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M") if isinstance(st, (int, float)) else c(st, 16)
                    out.append({"t": c(loc, 40), "d": d, "x": "internet outage signal", "score": sc})
                out.sort(key=lambda x: -(x["score"] or 0)); return out
        except Exception as ex: last = ex
    raise last or ValueError("no outage data")
def f_nws():
    j = jget("https://api.weather.gov/alerts/active?status=actual&message_type=alert&severity=Extreme,Severe", headers={"Accept": "application/geo+json"}); out = []
    for f in j.get("features", []):
        p = f.get("properties", {}); out.append({"t": c(p.get("event"), 60), "d": c(p.get("sent"), 16), "x": c(p.get("areaDesc"), 100), "sev": c(p.get("severity"), 10), "u": c(p.get("@id") or f.get("id"), 200)})
    out.sort(key=lambda x: (x["sev"] != "Extreme", x["d"]), reverse=False); return out[:200]
def f_swpc():
    j = jget("https://services.swpc.noaa.gov/products/noaa-scales.json"); cur = j.get("0", {}); out = []
    for k, nm in (("R", "Radio blackout"), ("S", "Solar radiation storm"), ("G", "Geomagnetic storm")):
        sc = (cur.get(k) or {}).get("Scale"); out.append({"t": "%s scale %s: %s" % (nm, k, c(sc, 3)), "d": c((cur.get("DateStamp") or "") + " " + (cur.get("TimeStamp") or ""), 20), "score": int(sc) if str(sc).isdigit() else None, "x": c((cur.get(k) or {}).get("Text"), 40)})
    try:
        for a in jget("https://services.swpc.noaa.gov/products/alerts.json")[:12]:
            out.append({"t": c(str(a.get("message", "")).replace("\r", "").split("\n")[0:3], 140), "d": c(a.get("issue_datetime"), 20), "x": "alert"})
    except Exception: pass
    return out
def f_internetdb():
    idx = json.load(open("ioc_index.json", encoding="utf-8")); out = []
    for ip, feeds, sc in idx.get("corroborated", [])[:25]:
        try:
            j = jget("https://internetdb.shodan.io/" + ip, timeout=15)
            out.append({"t": ip, "x": "lists: " + ", ".join(feeds[:6]), "ports": (j.get("ports") or [])[:12], "tags": (j.get("tags") or [])[:6], "vulns": len(j.get("vulns") or []), "hostnames": [c(h, 60) for h in (j.get("hostnames") or [])[:3]]})
        except Exception as ex: out.append({"t": ip, "x": "lookup failed: " + c(ex, 60)})
        time.sleep(0.3)
    if not out: raise ValueError("ioc_index.json has no corroborated IPs yet; run update_intel.py first")
    return out
def abuse(url, body=None, form=None):
    if not ABKEY: raise NeedKey("needs a free abuse.ch Auth-Key (secrets.local.json {\"abusech\": \"...\"})")
    h = {"Auth-Key": ABKEY}; data = None
    if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if form is not None: data = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
    return jget(url, data=data, headers=h)
def f_threatfox():
    j = abuse("https://threatfox-api.abuse.ch/api/v1/", body={"query": "get_iocs", "days": 1})
    if j.get("query_status") != "ok": raise ValueError("ThreatFox: " + c(j.get("query_status") or j.get("data"), 80))
    return [{"t": c(r.get("ioc"), 120), "d": c(r.get("first_seen"), 19), "g": c(r.get("malware_printable"), 40), "k": c(r.get("threat_type"), 30), "score": r.get("confidence_level")} for r in j.get("data", [])[:500]]
def f_urlhaus():
    j = abuse("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/")
    if j.get("query_status") != "ok": raise ValueError("URLhaus: " + c(j.get("query_status"), 80))
    return [{"t": c(r.get("url"), 160), "d": c(r.get("date_added"), 19), "g": c(",".join(r.get("tags") or []), 60), "k": c(r.get("threat"), 30), "x": c(r.get("url_status"), 12)} for r in j.get("urls", [])[:500]]
def f_bazaar():
    j = abuse("https://mb-api.abuse.ch/api/v1/", form={"query": "get_recent", "selector": "time"})
    if j.get("query_status") != "ok": raise ValueError("MalwareBazaar: " + c(j.get("query_status"), 80))
    return [{"t": c(r.get("sha256_hash"), 64), "d": c(r.get("first_seen"), 19), "g": c(r.get("signature"), 40), "k": c(r.get("file_type"), 12), "x": c(",".join(r.get("tags") or []), 60)} for r in j.get("data", [])[:300]]

# Fair-use guard: poll AT the stated limit, never faster, even on manual reruns.
# ransomware.live: no more often than every 30 min. abuse.ch dumps refresh every 5 min.
MINGAP = {"ransomware": 30, "edgar": 30, "threatfox": 5, "urlhaus": 5, "bazaar": 5}
def too_soon(fid, p):
    gap = MINGAP.get(fid)
    if not gap or not p.get("ok") or not p.get("fetched"): return False
    try:
        t = datetime.datetime.strptime(p["fetched"], "%Y-%m-%dT%H:%MZ").replace(tzinfo=datetime.timezone.utc)
        return (NOW - t).total_seconds() < gap * 60
    except Exception: return False

FEEDS = [
 ("edgar", "SEC EDGAR 8-K Item 1.05 cyber incident disclosures", "https://www.sec.gov/edgar/search/", f_edgar, "d"),
 ("fedreg", "Federal Register: cybersecurity documents", "https://www.federalregister.gov/", f_fedreg, "d"),
 ("ransomware", "ransomware.live recent victims", "https://www.ransomware.live/", f_ransom, "d"),
 ("nvd", "NVD newly published CVEs (3 days)", "https://nvd.nist.gov/", f_nvd, "d"),
 ("ghsa", "GitHub reviewed security advisories", "https://github.com/advisories", f_ghsa, "d"),
 ("cisa_adv", "CISA cybersecurity and ICS advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories", f_cisa, "d"),
 ("ioda", "IODA internet outage signals (24 h)", "https://ioda.inetintel.cc.gatech.edu/", f_ioda, "d"),
 ("nws", "NOAA/NWS severe and extreme alerts", "https://www.weather.gov/alerts", f_nws, "d"),
 ("swpc", "NOAA space weather scales and alerts", "https://www.swpc.noaa.gov/", f_swpc, "d"),
 ("internetdb", "Shodan InternetDB context for top corroborated IPs", "https://internetdb.shodan.io/", f_internetdb, None),
 ("threatfox", "abuse.ch ThreatFox (24 h)", "https://threatfox.abuse.ch/", f_threatfox, "d"),
 ("urlhaus", "abuse.ch URLhaus recent URLs", "https://urlhaus.abuse.ch/", f_urlhaus, "d"),
 ("bazaar", "abuse.ch MalwareBazaar recent samples (hashes only)", "https://bazaar.abuse.ch/", f_bazaar, "d"),
]
if __name__ == "__main__":
    only = set((sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else "").split(",")) - {""}
    try: old = json.load(open("threat_feeds.json", encoding="utf-8")).get("feeds", {})
    except Exception: old = {}
    res = dict(old); ok = 0
    for fid, name, url, fn, _ in FEEDS:
        if only and fid not in only: continue
        if too_soon(fid, old.get(fid, {})):
            print("skip", fid, "(fetched recently; fair-use gap)"); continue
        try:
            it = fn()
            res[fid] = {"name": name, "url": url, "ok": True, "fetched": NOWS, "count": len(it), "tags": tally(it, "g"), "sectors": tally(it, "sector"), "countries": tally(it, "country"), "severities": tally(it, "sev"), "items": it[:(900 if fid == "ransomware" else 150)]}
            ok += 1; print("ok  ", fid, len(it))
        except Exception as ex:
            p = old.get(fid, {}); nk = isinstance(ex, NeedKey)
            res[fid] = {"name": name, "url": url, "ok": False, "needs_key": nk, "error": c(ex, 140), "fetched": p.get("fetched"), "count": p.get("count"), "items": p.get("items", []), "stale_copy": bool(p.get("items"))}
            print("KEY " if nk else "FAIL", fid, c(ex, 140))
    json.dump({"fetched": NOWS, "note": "Open feeds, untrusted data. A failed feed keeps its previous copy and is marked ok:false; feeds that need a free key are marked needs_key.", "feeds": res}, open("threat_feeds.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    print("%d feeds ok of %d" % (ok, len(FEEDS) if not only else len(only)))
