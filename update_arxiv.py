#!/usr/bin/env python3
"""arXiv cs.CR (Cryptography and Security) papers -> arxiv_cs_cr.json. Free, keyless arXiv API (https://info.arxiv.org/help/api/).
Stores title, authors, date, category tags, link and the first 600 characters of the abstract; the full paper stays on arxiv.org.
Polite: one request every 4 s, at most 6 requests, once every 6 hours. Keeps the newest 1500 papers. Standard library only."""
import json, os, re, time, urllib.request, datetime as dt
import xml.etree.ElementTree as ET
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
OUT = P("arxiv_cs_cr.json"); KEEP = 1500; PAGE = 200
try:
    if time.time() - os.path.getmtime(OUT) < 6 * 3600: print("arxiv: fresh, skipped"); raise SystemExit(0)
except OSError: pass
old = {}
try: old = {p["id"]: p for p in json.load(open(OUT, encoding="utf-8")).get("papers", [])}
except Exception: pass
UA = {"User-Agent": "ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"}
NS = {"a": "http://www.w3.org/2005/Atom", "x": "http://arxiv.org/schemas/atom"}
new, pages = {}, (1 if old else 5)
for i in range(pages):
    u = "https://export.arxiv.org/api/query?search_query=cat:cs.CR&sortBy=submittedDate&sortOrder=descending&start=%d&max_results=%d" % (i * PAGE, PAGE)
    try:
        root = ET.fromstring(urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40).read())
    except Exception as e:
        print("arxiv: fetch failed:", e); break
    got = 0
    for e in root.findall("a:entry", NS):
        aid = (e.findtext("a:id", "", NS) or "").strip(); t = re.sub(r"\s+", " ", e.findtext("a:title", "", NS) or "").strip()
        if not aid or not t: continue
        ab = re.sub(r"\s+", " ", e.findtext("a:summary", "", NS) or "").strip()
        new[aid] = {"id": aid, "t": t[:260], "a": [re.sub(r"\s+", " ", (x.findtext("a:name", "", NS) or "")).strip() for x in e.findall("a:author", NS)][:8],
                    "d": (e.findtext("a:published", "", NS) or "")[:10], "c": [c.get("term") for c in e.findall("a:category", NS)][:5], "s": ab[:600]}
        got += 1
    if got < PAGE: break
    time.sleep(4)
if not new: print("arxiv: nothing new, keeping old file"); raise SystemExit(0)
old.update(new)
papers = sorted(old.values(), key=lambda p: p["d"], reverse=True)[:KEEP]
json.dump({"fetched": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "source": "arXiv.org cs.CR (https://arxiv.org/list/cs.CR/recent)", "n": len(papers), "papers": papers}, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("arxiv: %d papers (%d fetched this run)" % (len(papers), len(new)))
