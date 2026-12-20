#!/usr/bin/env python3
"""Build site_search.json: the catalog behind the search box in the site header.
Covers threat stories, story candidates, blog posts, every indicator named in a story, threat actors,
malware families, exploited CVEs, ransomware groups, countries and the smaller reference sets from
search_index.json (feed indicators, sanctioned and wanted entries, advisories, papers, conflict events).
Exact IOC lookups (IP, domain, hash) are not stored here: the header searches the sharded ARGOS-Data
indicator files live. Standard library only. Row = [kind, title, detail, url, extra search words]."""
import urllib.parse, json, os, re, glob, collections, datetime
D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
def L(p):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception as e: print("  skip", p, "-", e); return None
rows, seen, n = [], set(), collections.Counter()
def clean(s, k=200): return re.sub(r"\s+", " ", str(s or "")).strip()[:k]
def add(kind, title, detail="", url="", extra=""):
    title = clean(title, 180)
    if not title: return
    key = (kind, title.lower())
    if key in seen: return
    seen.add(key); rows.append([kind, title, clean(detail, 140), url, clean(extra, 160)]); n[kind] += 1

st = L("stories.json") or {}
for s in st.get("stories", []):
    sid = s.get("id", ""); t = s.get("title", "")
    add("Threat story", t, " · ".join(x for x in (s.get("severity", ""), s.get("topic", ""), (s.get("updated") or "")[:10]) if x),
        "stories.html#" + sid, " ".join(s.get("families") or []))
    for i in s.get("iocs") or []:
        v = i.get("value")
        if v: add("Indicator in a story", v, (i.get("type") or "") + " · " + clean(t, 90), "stories.html#" + sid)
c = L("story_candidates.json") or {}
for x in c.get("candidates", []):
    add("Story candidate", x.get("title"), " · ".join(y for y in (x.get("kind", ""), x.get("severity", "")) if y), "stories.html#av=1")
for f in sorted(glob.glob("blog-*.html")):
    m = re.search(r"<h1[^>]*>(.*?)</h1>", open(f, encoding="utf-8").read(), re.S)
    if m: add("Blog post", re.sub(r"<[^>]+>", "", m.group(1)), "Blog", f)
al = L("actor_links.json") or {}
for g in al.get("groups", []):
    add("Threat actor", g.get("n"), g.get("id", "") + ((" · " + ", ".join((g.get("a") or [])[:4])) if g.get("a") else ""),
        "actors.html?q=" + g.get("n", ""), " ".join((g.get("a") or []) + (g.get("s") or [])[:12]))
ix = L("data/ioc_tag_index.json") or {}
for fam in (ix.get("families") or {}):
    add("Malware family", fam, "Tagged indicators in ARGOS-Data", "investigate.html?q=" + fam)
for a in (ix.get("actors") or {}):
    add("Threat actor", a, "Tagged indicators in ARGOS-Data", "investigate.html?q=" + a)
kv = L("kev.json") or {}
for v in kv.get("vulnerabilities", []):
    add("Exploited CVE", v.get("cveID"), clean(v.get("vulnerabilityName"), 120), "vulns.html?q=" + v.get("cveID", ""),
        (v.get("vendorProject") or "") + " " + (v.get("product") or ""))
tf = ((L("threat_feeds.json") or {}).get("feeds") or {}).get("ransomware") or {}
for g in (tf.get("tags") or {}):
    add("Ransomware group", g, "Recent leak-site claims", "ransomware.html?g=" + urllib.parse.quote(g))
cr = L("country_risk.json") or {}
for x in cr.get("countries", []):
    add("Country", x.get("name"), "Hot sheet and risk score", "hotsheet.html?c=" + (x.get("iso") or ""), x.get("iso", ""))
KEEP = {"Indicators (open feeds)", "Sanctioned entities (UN and OFAC)", "Designated groups (OFAC)", "Wanted persons (FBI)",
        "Wanted persons (EU Most Wanted)", "ICS vendor advisories (CSAF)", "Research papers (arXiv cs.CR)", "Conflict events",
        "Map points (C2, outages, hazards)", "Central bank releases", "Justice and law-enforcement news"}
si = L("search_index.json") or {}
for r in si.get("rows", []):
    if r[0] not in KEEP: continue
    url = r[3]
    if r[0] == "Indicators (open feeds)" and r[1]: url = "investigate.html?q=" + urllib.parse.quote(str(r[1]))   # straight to the lookup, not the feed list
    add(r[0], r[1], r[2], url)
out = {"built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "n": len(rows), "kinds": dict(n), "rows": rows}
json.dump(out, open("site_search.json", "w", encoding="utf-8"), separators=(",", ":"), ensure_ascii=False)
print("site_search.json: %d rows, %.0f KB" % (len(rows), os.path.getsize("site_search.json") / 1024), dict(n))
