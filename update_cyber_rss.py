#!/usr/bin/env python3
"""Security news and advisory headlines -> cyber_rss.json (headline, link, source, date only; full articles stay on the publishers' sites).
Keyless public RSS/Atom feeds from the 2026-12-09 source list (docs/data_sources_all_time_2026-12-09.csv). Standard library only.
Fetches at most once every 55 minutes; a failing feed is skipped, its health is recorded, and the last good items are kept."""
import json, os, time, re, urllib.request, datetime as dt
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("cyber_rss.json")
# CISA RSS (advisories, news) removed: cisa.gov returns HTTP 403 to scripted clients. CISA advisories now come from cisagov/CSAF on GitHub (update_extra_feeds.py).
FEEDS = [
 ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"), ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
 ("SecurityWeek", "https://feeds.feedburner.com/securityweek"), ("The Record", "https://therecord.media/feed"),
 ("Dark Reading", "https://www.darkreading.com/rss.xml"), ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
 ("Cisco Talos", "https://blog.talosintelligence.com/rss/"), ("Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
 ("Microsoft Security blog", "https://www.microsoft.com/en-us/security/blog/feed/"), ("Google Threat Intelligence", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"),
 ("Securelist", "https://securelist.com/feed/"), ("ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/"),
 ("Check Point Research", "https://research.checkpoint.com/feed/"), ("Recorded Future", "https://www.recordedfuture.com/feed"),
 ("FBI IC3 PSAs", "https://www.ic3.gov/PSA/RSS"), ("FS-ISAC newsroom", "https://www.fsisac.com/newsroom/rss.xml"),
 # Vendor and researcher security blogs added 2026-12-10 (public RSS/Atom, headline + link only). A feed that fails is skipped and shown as not ok on the feeds page.
 ("CrowdStrike blog", "https://www.crowdstrike.com/en-us/blog/feed"), ("SentinelOne Labs", "https://www.sentinelone.com/labs/feed/"),
 ("watchTowr Labs", "https://labs.watchtowr.com/rss/"), ("Huntress blog", "https://www.huntress.com/blog/rss.xml"),
 ("Sophos News", "https://news.sophos.com/en-us/feed/"), ("Malwarebytes Labs", "https://www.malwarebytes.com/blog/feed/index.xml"),
 ("Trend Micro Research", "https://feeds.trendmicro.com/TrendMicroResearch"), ("Rapid7 blog", "https://www.rapid7.com/blog/rss/"),
 ("SANS Internet Storm Center", "https://isc.sans.edu/rssfeed.xml"), ("Google Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/default"),
 ("Schneier on Security", "https://www.schneier.com/feed/atom/"), ("Help Net Security", "https://www.helpnetsecurity.com/feed/"),
 # National CERT and agency advisories, vendor PSIRTs and vulnerability sources added 2026-12-10 (public, keyless). Unverified addresses fail soft.
 ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"), ("CCCS Canada alerts", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"),
 ("CERT-EU advisories", "https://cert.europa.eu/publications/security-advisories-rss"), ("CERT-FR alerts", "https://www.cert.ssi.gouv.fr/alerte/feed/"),
 ("CERT-FR advisories", "https://www.cert.ssi.gouv.fr/avis/feed/"), ("JPCERT/CC", "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf"),
 ("Zero Day Initiative advisories", "https://www.zerodayinitiative.com/rss/published/"), ("Fortinet PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml"),
 ("Cisco security advisories", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"), ("Palo Alto Networks advisories", "https://security.paloaltonetworks.com/rss.xml"),
 ("GitHub security advisories", "https://github.com/advisories.atom"),
 ("ACSC advisories (Australia)", "https://www.cyber.gov.au/rss/advisories"), ("ACSC alerts (Australia)", "https://www.cyber.gov.au/rss/alerts"),
 ("ACSC news (Australia)", "https://www.cyber.gov.au/acsc/view-all-content/news/rss"),
 ("BSI press and news (Germany)", "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_Presse_Veranstaltungen.xml?nn=910128"),
 ("CERT-Bund vulnerability notices (BSI)", "https://wid.cert-bund.de/content/public/securityAdvisory/rss"), ("CERT-Bund citizen notices (BSI)", "https://wid.cert-bund.de/content/public/buergercert/rss"),
 ("CERT.at warnings (Austria)", "https://cert.at/cert-at.de.warnings.rss_2.0.xml")]
# Added 2026-12-11 from the owner's source list. VERIFIED_NEW: feed addresses read from the publishers' own pages. CANDIDATES: conventional feed paths that
# were NOT verified from here (no network in the build sandbox); each is tried on every run and shown as not ok on the Feeds page if it fails.
# Every feed in these two lists is checked against the host's robots.txt before it is fetched; a disallow skips it.
VERIFIED_NEW = [("Vectra AI blog", "https://www.vectra.ai/blog/rss.xml"), ("Zscaler ThreatLabz", "https://www.zscaler.com/blogs/feeds/security-research"), ("Banken.nl", "https://www.banken.nl/rss/banken_rssfeed.xml")]
CANDIDATES = [("Cybernews", "https://cybernews.com/feed/"), ("Forkast", "https://forkast.news/feed/"), ("Web Hosting Today", "https://webhosting.today/feed/"), ("T-Minus 365", "https://tminus365.com/feed/"),
 ("secnews.gr", "https://www.secnews.gr/en/feed/"), ("CSO Online", "https://www.csoonline.com/feed/"), ("MS-ISAC advisories", "https://www.cisecurity.org/feed/advisories"),
 ("MSRC update guide", "https://api.msrc.microsoft.com/update-guide/rss"), ("Intel 471 blog", "https://www.intel471.com/blog/rss.xml")]
FEEDS += VERIFIED_NEW + CANDIDATES
ROBOTS_CHECKED = {n for n, _ in VERIFIED_NEW + CANDIDATES}; CAND = {n for n, _ in CANDIDATES}
import urllib.robotparser, urllib.parse
_rb = {}
def robots_ok(u):
    p = urllib.parse.urlparse(u); k = p.scheme + "://" + p.netloc
    if k not in _rb:
        rp = urllib.robotparser.RobotFileParser()
        try:
            with urllib.request.urlopen(urllib.request.Request(k + "/robots.txt", headers={"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"}), timeout=15) as r: rp.parse(r.read().decode("utf-8", "replace").splitlines())
            _rb[k] = rp
        except Exception: _rb[k] = None   # robots.txt unreachable or absent: treated as no restrictions, as the standard says for a missing file
    return True if _rb[k] is None else _rb[k].can_fetch("ArgosSentinel", u)
try:
    if time.time() - os.path.getmtime(OUT) < 55 * 60:
        print("cyber rss: fresh (< 55 min old), skipped"); raise SystemExit(0)
except OSError:
    pass
UA = {"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)", "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"}
ln = lambda e: e.tag.split("}")[-1]
def txt(e, n):
    for c in e:
        if ln(c) == n: return (c.text or "").strip()
    return ""
def link(e):
    for c in e:
        if ln(c) == "link":
            if c.text and c.text.strip().startswith("http"): return c.text.strip()
            if c.get("href", "").startswith("http") and c.get("rel", "alternate") == "alternate": return c.get("href")
    return ""
def when(e):
    for n in ("pubDate", "published", "updated", "date"):
        v = txt(e, n)
        if not v: continue
        try: return parsedate_to_datetime(v).astimezone(dt.timezone.utc)
        except Exception: pass
        try: return dt.datetime.fromisoformat(v.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
        except Exception: pass
    return None
old = {}
try: old = json.load(open(OUT, encoding="utf-8"))
except Exception: pass
items, health = [], {}
for name, u in FEEDS:
    if name in ROBOTS_CHECKED and not robots_ok(u):
        health[name] = {"ok": False, "n": 0, "err": "robots.txt disallows"}; continue
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=25) as r:
            root = ET.fromstring(r.read())
        n = 0
        for e in root.iter():
            if ln(e) not in ("item", "entry"): continue
            t = re.sub(r"\s+", " ", txt(e, "title")); l = link(e); d = when(e)
            if not t or not l or not d: continue
            items.append({"t": t[:180], "u": l, "s": name, "d": d.strftime("%Y-%m-%dT%H:%MZ")}); n += 1
        health[name] = {"ok": n > 0, "n": n}
        if name in CAND: health[name]["candidate"] = True
    except Exception as ex:
        health[name] = {"ok": False, "n": 0, "err": str(ex)[:60]}
now = dt.datetime.now(dt.timezone.utc); stamp = now.strftime("%Y-%m-%dT%H:%MZ")
for name, hh in health.items():
    hh["last_ok"] = stamp if hh["ok"] else ((old.get("feeds") or {}).get(name) or {}).get("last_ok", "")
items += [x for x in (old.get("items") or []) if x.get("s") in {n for n, _ in FEEDS}]   # keep the last good copy of every feed
cut = (now - dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%MZ")
seen, out = set(), []
for x in sorted(items, key=lambda x: x["d"], reverse=True):
    k = x["u"].split("?")[0].rstrip("/")
    if k in seen or x["d"] < cut or x["d"] > stamp: continue
    seen.add(k); out.append(x)
if not out: raise SystemExit("cyber rss: nothing fetched, kept the last copy")
data = {"asof": stamp, "feeds": health, "items": out[:400]}
tmp = OUT + ".tmp"; json.dump(data, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, OUT)
print("cyber rss: %d items from %d/%d feeds" % (len(data["items"]), sum(1 for h in health.values() if h["ok"]), len(FEEDS)))
