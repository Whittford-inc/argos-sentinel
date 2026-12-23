#!/usr/bin/env python3
"""Argos Sentinel: local news by state/province, with counties/districts matched locally, for the approved top-35 countries.
Source: GDELT DOC 2.0 (free, keyless), headline + link + source + date only. Needs admin_places.json (build_admin_places.py).
One request per place, >=6 s apart, a fixed budget per run (round-robin, least-recently-fetched first), 30-day retention.
Writes regional_news/<ISO2>.json and regional_state.json. Items keep the original headline ("t") and language ("l");
translation is a separate Llama step (queued: items with "l" not English have no "tr" yet). Standard library only."""
import json, os, time, urllib.request, urllib.parse, datetime as dt
P = lambda n: os.path.join(os.path.dirname(os.path.abspath(__file__)), n)
BUDGET = int(os.environ.get("ARGOS_REGIONAL_BUDGET", "40"))   # requests per run
GAP = 6.0
KEEP_DAYS = 30
if not os.path.exists(P("admin_places.json")): print("regional: admin_places.json missing, run build_admin_places.py first"); raise SystemExit(0)
AP = json.load(open(P("admin_places.json"), encoding="utf-8"))["countries"]
CN = {"CN":"China","US":"United States","IN":"India","RU":"Russia","JP":"Japan","DE":"Germany","BR":"Brazil","GB":"United Kingdom","ID":"Indonesia","FR":"France","TR":"Turkey","IT":"Italy","MX":"Mexico","KR":"South Korea","ES":"Spain","PK":"Pakistan","SA":"Saudi Arabia","CA":"Canada","VN":"Vietnam","PL":"Poland","IR":"Iran","NG":"Nigeria","PH":"Philippines","BD":"Bangladesh","TH":"Thailand","CO":"Colombia","UA":"Ukraine","DZ":"Algeria","AU":"Australia","EG":"Egypt","NL":"Netherlands","ZA":"South Africa","AR":"Argentina","SG":"Singapore","IQ":"Iraq"}
ST = json.load(open(P("regional_state.json"))) if os.path.exists(P("regional_state.json")) else {}
os.makedirs(P("regional_news"), exist_ok=True)
tasks = [(c, a1) for c in AP for a1 in AP[c]]
tasks.sort(key=lambda t: ST.get(t[0] + "." + t[1], 0))
def fetch(q):
    u = "https://api.gdeltproject.org/api/v2/doc/doc?" + urllib.parse.urlencode({"query": q, "mode": "ArtList", "format": "json", "maxrecords": int(os.environ.get("ARGOS_REGIONAL_MAX", "75")), "timespan": os.environ.get("ARGOS_REGIONAL_SPAN", "3d"), "sort": "DateDesc"})
    req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 (Argos Sentinel personal dashboard)"})
    b = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")
    if not b.lstrip().startswith("{"): raise ValueError("rate-limit or non-JSON reply: " + b[:80].replace("\n", " "))
    return json.loads(b).get("articles", [])
cut = (dt.datetime.utcnow() - dt.timedelta(days=KEEP_DAYS)).strftime("%Y%m%d")
files, done = {}, 0
for c, a1 in tasks[:BUDGET]:
    pl = AP[c][a1]; name = pl["name"]
    f = files.get(c) or (json.load(open(P("regional_news/%s.json" % c), encoding="utf-8")) if os.path.exists(P("regional_news/%s.json" % c)) else {"country": CN.get(c, c), "places": {}})
    files[c] = f
    try: arts = fetch('"%s" "%s"' % (name, CN.get(c, c)))
    except Exception as e: print("regional: %s.%s failed: %s" % (c, a1, e), flush=True); ST[c + "." + a1] = time.time() - 3000; time.sleep(60 if "429" in str(e) else 12); continue
    place = f["places"].setdefault(a1, {"name": name, "items": []})
    have = {i["u"] for i in place["items"]}
    low = [(n, n.lower()) for n in pl.get("admin2", [])]
    for a in arts:
        u, t = a.get("url", ""), (a.get("title") or "").strip()
        if not u.startswith("http") or not t or u in have: continue
        tl = t.lower()
        place["items"].append({"t": t[:240], "u": u, "s": a.get("domain", ""), "d": (a.get("seendate") or "")[:8], "l": a.get("language", ""), "c": [n for n, l in low if l in tl][:3], "may_be_other_place": True})
        have.add(u)
    place["items"] = [i for i in place["items"] if i["d"] >= cut][:400]
    ST[c + "." + a1] = time.time(); done += 1
    print("regional: ok %s.%s %d items" % (c, a1, len(place["items"])), flush=True)
    if done % 25 == 0:
        for c2, f2 in files.items(): json.dump(f2, open(P("regional_news/%s.json" % c2), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
        json.dump(ST, open(P("regional_state.json"), "w"))
    time.sleep(GAP)
for c, f in files.items():
    f["asof"] = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ"); f["source"] = "GDELT DOC 2.0 (headline matches on place name; counties matched by name in the headline only)"
    json.dump(f, open(P("regional_news/%s.json" % c), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
json.dump(ST, open(P("regional_state.json"), "w"))
print("regional: %d places fetched of %d, budget %d" % (done, len(tasks), BUDGET))
