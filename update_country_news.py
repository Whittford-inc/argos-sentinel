#!/usr/bin/env python3
"""Fresh news per country with exact times, from the free GDELT DOC 2.0 API (no key). Writes country_news/<ISO>.json.
GDELT returns at most 250 articles per request and asks for about one request every 5 seconds, so the run is slow and resumable:
the least recently updated countries go first and the run stops at its time budget. English-language articles that name the country, its people or leaders.
Usage: python update_country_news.py [--budget SECONDS] [--only ISO,ISO]"""
import json, os, re, sys, time, urllib.request, urllib.parse
from datetime import datetime, timezone, timedelta
from country_aliases import AL, NOISE, is_noise
HERE = os.path.dirname(os.path.abspath(__file__)); D = os.path.join(HERE, "country_news"); os.makedirs(D, exist_ok=True)
budget = 1500; only = None
if "--budget" in sys.argv: budget = int(sys.argv[sys.argv.index("--budget") + 1])
if "--only" in sys.argv: only = sys.argv[sys.argv.index("--only") + 1].split(",")
lock = os.path.join(D, ".lock")
if os.path.exists(lock) and time.time() - os.path.getmtime(lock) < 3 * 3600 and "--force" not in sys.argv:
    print("country news: another run is in progress"); sys.exit(0)
open(lock, "w").write(str(os.getpid()))
names = {k: v["n"] for k, v in json.load(open(os.path.join(HERE, "country_news_full.json"), encoding="utf-8"))["cc"].items()}
CAT = [("cyb", r"cyber|hack|ransomware|malware|data breach|phishing"), ("sec", r"war|attack|strike|military|missile|drone|troops|killed|bomb|shooting|terror|army|navy|sanction|ceasefire"),
       ("crm", r"police|arrest|court|trial|murder|fraud|smuggl|traffick|prison|jail|charged"), ("dis", r"earthquake|flood|storm|wildfire|hurricane|cyclone|famine|disaster|outbreak|epidemic"),
       ("eco", r"econom|inflation|trade|tariff|bank|market|stocks|gdp|oil|price|budget|currency"), ("pol", r"election|president|minister|parliament|government|vote|senate|party|summit|treaty|law")]
def cat(t):
    for c, rx in CAT:
        if re.search(rx, t, re.I): return c
    return "oth"
def query(iso, n):
    terms = ['"%s"' % n] + [('"%s"' % a if " " in a else a) for a in AL.get(iso, "").replace("white house", "white_house").split() if a not in ("us", "uk")][:4]
    terms = [t.replace("white_house", "white house") for t in terms]
    return "(" + " OR ".join(terms) + ") sourcelang:english"
def terms_rx(iso, n):
    ts = [n] + [a for a in AL.get(iso, "").replace("white house", "white_house").split() if a not in ("us", "uk")][:4]
    return re.compile(r"(?<![a-z])(" + "|".join(re.escape(t.replace("white_house", "white house")) for t in ts) + r")(?![a-z])", re.I)
def get(url):
    for i in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Argos Sentinel personal dashboard)"}), timeout=60) as r: b = r.read().decode("utf-8", "ignore")
            if b.strip().startswith("{"): return json.loads(b)
            time.sleep(12)          # rate-limit text instead of JSON
        except Exception as e:
            time.sleep(60 if "429" in str(e) else 6)
    return None
def parse(sd):
    return datetime.strptime(sd, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
def age(iso):
    p = os.path.join(D, iso + ".json")
    return json.load(open(p))["asof"] if os.path.exists(p) else "0"
order = sorted(only or names, key=age); t0 = time.time(); done = 0; calls = 0; fails = 0
for iso in order:
    if time.time() - t0 > budget: break
    n = names.get(iso)
    if not n: continue
    p = os.path.join(D, iso + ".json"); old = json.load(open(p)) if os.path.exists(p) else {"items": []}
    seen = {x[2] for x in old["items"]}; new = []; end = None; ok = True; rx = terms_rx(iso, n)
    for page in range(3):
        u = "https://api.gdeltproject.org/api/v2/doc/doc?" + urllib.parse.urlencode({"query": query(iso, n), "mode": "ArtList", "maxrecords": 250, "format": "json", "sort": "DateDesc", "timespan": "7d"} | ({"enddatetime": end} if end else {}))
        j = get(u); calls += 1; time.sleep(6)
        if j is None: fails += 1; ok = False; break
        fails = 0; ok = True
        arts = j.get("articles") or []
        for a in arts:
            try:
                ts = parse(a["seendate"]).isoformat(timespec="minutes").replace("+00:00", "Z")
            except Exception: continue
            url = a.get("url") or ""
            if url in seen or not url.startswith("http"): continue
            seen.add(url); t = (a.get("title") or "").strip()[:200]
            if not t or is_noise(t): continue
            new.append([ts, t, url, a.get("domain") or "", cat(t), 1 if (rx.search(t) and not NOISE.search(t)) else 0])
        if len(arts) < 250: break
        last = min(parse(a["seendate"]) for a in arts if a.get("seendate"))
        end = (last - timedelta(seconds=1)).strftime("%Y%m%d%H%M%S")
    if not ok:
        if fails >= 3: print("country news: GDELT keeps refusing (rate limit); stopping, will resume next run"); break
        continue
    cut = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat(timespec="minutes").replace("+00:00", "Z")
    items = sorted([x for x in old["items"] + new if x[0] >= cut], key=lambda x: x[0], reverse=True)[:400]
    json.dump({"iso": iso, "n": n, "asof": datetime.now(timezone.utc).isoformat(timespec="minutes").replace("+00:00", "Z"), "items": items}, open(p, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    done += 1; print("%s %s: +%d (now %d)" % (iso, n, len(new), len(items)), flush=True)
try: os.remove(lock)
except Exception: pass
json.dump(sorted(f[:-5] for f in os.listdir(D) if re.match(r"^[A-Z]{2}\.json$", f)), open(os.path.join(D, "index.json"), "w"))
print("country news: %d countries updated, %d requests, %.0f s" % (done, calls, time.time() - t0))
