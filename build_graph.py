#!/usr/bin/env python3
"""Builds the entity link graph from the machine-labelled articles. Standard library only; streams, so it fits in a few GB.
Reads  ARGOS-Data/labels/progress/*.csv.gz (entities, topic, tone, url, title) and labels_urls*.csv.gz (date, country).
Writes graph/entities.json   = [[name, articles, firstDate, lastDate, topCountries, topTopics], ...] (most mentioned first)
       graph/nb/<key>.json   = {"name", "n", "months": {YYYY-MM: n}, "countries": {...}, "topics": {...}, "links": [[name, together, [[date,title,url],...]], ...]}
       graph/index.json      = summary and build time.
An edge means two entities were named in the same article. Entity names come from a machine labeler (about 77% topic accuracy), so every edge keeps its source articles.
Not published unless the owner decides to."""
import os, csv, gzip, glob, json, hashlib, re, time, heapq, math, collections as C
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(H, "graph")
csv.field_size_limit(10**7)
ALIAS = {"un": "United Nations", "u.n.": "United Nations", "eu": "European Union", "america": "United States", "us": "United States", "u.s.": "United States", "usa": "United States",
         "uk": "United Kingdom", "u.k.": "United Kingdom", "britain": "United Kingdom", "nato": "NATO", "fbi": "FBI", "cia": "CIA", "who": "World Health Organization",
         "fed": "Federal Reserve", "the fed": "Federal Reserve", "white house": "White House", "kremlin": "Kremlin", "pentagon": "Pentagon", "idf": "Israel Defense Forces",
         "prc": "China", "russian federation": "Russia", "uae": "United Arab Emirates", "drc": "Democratic Republic of the Congo"}
STOP = set(["politico","cnn","reuters","bbc","guardian","euronews","arab news","winnipeg free press","observador","polskie radio","radio romania international","kuruc.info","jutarnji list","ap","associated press","new york times","washington post","bloomberg","al jazeera","sputnik","tass","rt","fox news","nbc","abc","cbs","npr","dw","afp","xinhua","chiefs","ovo","next","inter","milan","cooper","jets","explosive","arsenal","intel","video","live","update","breaking"]) | set("""national house action united general new first last state states city council government ministry minister president police court news report group team league cup
 big people world national day week year home office city north south east west central union party media agency bank company market sunday monday tuesday wednesday thursday friday saturday
 january february march april may june july august september october november december the a an of""".split())
def canon(e):
    e = re.sub(r"\s+", " ", e.strip().strip("\"'()[]")); k = e.lower()
    if k.startswith("the "): k = k[4:]; e = e[4:]
    if k in ALIAS: return ALIAS[k]
    if len(k) < 3 or k in STOP or k.isdigit() or not re.search(r"[A-Za-z\u00c0-\u024f\u0400-\u04ff\u0600-\u06ff\u4e00-\u9fff]", k): return None
    return e
def split(s):
    out = []; seen = set()
    for p in re.split(r"[;|]", s):
        c = canon(p)
        if c and c.lower() not in seen: seen.add(c.lower()); out.append(c)
    return out[:8]
t0 = time.time(); art = {}
for p in sorted(glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if not r.get("entities"): continue
            es = split(r["entities"])
            if es: art[r["id"]] = (es, r["topic"], r.get("url", ""), (r.get("title") or "")[:160])
pre = C.Counter(e for v in art.values() for e in v[0]); KEEP0 = {e for e, c in pre.items() if c >= 3}
art = {k: ([e for e in v[0] if e in KEEP0][:6],) + v[1:] for k, v in art.items()}; art = {k: v for k, v in art.items() if v[0]}
print("articles with usable entities:", len(art), "entities kept:", len(KEEP0), flush=True)
cnt = C.Counter(); first = {}; last = {}; ctry = {}; tops = {}; months = {}; pair = C.Counter(); ex = {}; ptop = {}; pcc = {}; n = 0
for p in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            a = art.get(hashlib.md5(r["url"].encode("utf-8")).hexdigest()[:16])
            if not a: continue
            es, topic, url, title = a; d = (r.get("published_utc") or "")[:10]; cc = r.get("country_code") or "XX"; n += 1
            url = re.sub(r"^https?://", "", url or r["url"]); title = title or (r.get("title") or "")[:160]
            for e in es:
                cnt[e] += 1
                if d and (e not in first or d < first[e]): first[e] = d
                if d and (e not in last or d > last[e]): last[e] = d
                ctry.setdefault(e, C.Counter())[cc] += 1; tops.setdefault(e, C.Counter())[topic] += 1; months.setdefault(e, C.Counter())[d[:7]] += 1
            for i in range(len(es)):
                for j in range(i + 1, len(es)):
                    k = (es[i], es[j]) if es[i] < es[j] else (es[j], es[i]); pair[k] += 1
                    ptop.setdefault(k, C.Counter())[topic] += 1; pcc.setdefault(k, C.Counter())[cc] += 1
                    L = ex.setdefault(k, [])
                    if len(L) < 6: L.append([d, title, url])
print("joined articles:", n, "entities:", len(cnt), "pairs:", len(pair), "in %.0fs" % (time.time() - t0), flush=True)
keep = {e for e, c in cnt.items() if c >= 3}
os.makedirs(os.path.join(OUT, "nb"), exist_ok=True)
nbr = {}; NT = max(n, 1)
def stats(c, na, nb):
    d = NT - na - nb + c; o = [c, na - c, nb - c, d]
    if min(o) < 0: return 0.0, 0.0
    e = [na * nb / NT, na * (NT - nb) / NT, (NT - na) * nb / NT, (NT - na) * (NT - nb) / NT]
    g2 = 2 * sum(x * math.log(x / y) for x, y in zip(o, e) if x > 0 and y > 0)
    return (c * NT) / (na * nb), g2 if c * NT >= na * nb else -g2
for (a, b), c in pair.items():
    if c < 2 or a not in keep or b not in keep: continue
    lift, g2 = stats(c, cnt[a], cnt[b])
    nbr.setdefault(a, []).append((g2, b, (a, b), c, lift)); nbr.setdefault(b, []).append((g2, a, (a, b), c, lift))
def key(e): return hashlib.md5(e.encode("utf-8")).hexdigest()[:10]
top = [e for e, _ in cnt.most_common(30000) if e in keep]
for e in top:
    links = [[o, c, ex[k], round(l, 1), round(g), [t for t, _ in ptop[k].most_common(3)], [x for x, _ in pcc[k].most_common(3)]] for g, o, k, c, l in heapq.nlargest(60, nbr.get(e, []))]
    json.dump({"name": e, "n": cnt[e], "months": dict(sorted(months[e].items())), "countries": dict(ctry[e].most_common(8)), "topics": dict(tops[e].most_common(5)), "links": links},
              open(os.path.join(OUT, "nb", key(e) + ".json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
json.dump([[e, cnt[e], first.get(e, ""), last.get(e, ""), [c for c, _ in ctry[e].most_common(3)], [t for t, _ in tops[e].most_common(2)], key(e)] for e in top],
          open(os.path.join(OUT, "entities.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
ix = {e: i for i, e in enumerate(top)}; PJ = []
for (a, b), c in pair.items():
    if c >= 2 and a in ix and b in ix:
        l, g = stats(c, cnt[a], cnt[b]); PJ.append([ix[a], ix[b], c, round(l, 1), round(g)])
json.dump({"N": NT, "pairs": PJ}, open(os.path.join(OUT, "pairs.json"), "w"), separators=(",", ":"))
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "articles": n, "entities": len(top), "note": "co-mentions in the same article; machine-labelled, unverified"}, open(os.path.join(OUT, "index.json"), "w"), separators=(",", ":"))
print("graph: %d entities written" % len(top))
