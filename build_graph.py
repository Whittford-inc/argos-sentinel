#!/usr/bin/env python3
"""Builds the entity link graph from the machine-labelled articles. Standard library only; streams, so it fits in a few GB.
Reads  ARGOS-Data/labels/progress/*.csv.gz (entities, topic, tone, url, title) and labels_urls*.csv.gz (date, country).
Writes graph/entities.json   = [[name, articles, firstDate, lastDate, topCountries, topTopics], ...] (most mentioned first)
       graph/nb/<key>.json   = {"name", "n", "months": {YYYY-MM: n}, "countries": {...}, "topics": {...}, "links": [[name, together, [[date,title,url],...]], ...]}
       graph/index.json      = summary and build time.
An edge means two entities were named in the same article. Entity names come from a machine labeler (about 77% topic accuracy), so every edge keeps its source articles.
Not published unless the owner decides to.

Fidelity rules (shared with the Data Lab through argos_entities.py):
  * One name per thing: spellings that differ only by case or punctuation are merged ("al-Qaeda", "Al-Qaeda") and shown under the commonest spelling.
  * A news outlet named in its own article is not an entity (the labeler often tags the publisher).
  * Copies of one article count once: syndicated stories with the same headline are de-duplicated before anything is counted.
  * Every pair is scored against all articles (lift and signed G-squared). Pairs that appear together less often than chance are dropped.
    Pairs seen in at least MINC articles are tested together, and "q" is the Benjamini-Hochberg false-discovery value for that family.
  * Each kept pair carries its article count per week, so a page can show a link growing or fading.
New fields are appended, so older pages keep working: links rows gain [.., q, {week: n}], pairs rows gain [.., q], nb files gain "aka".
ARGOS_GRAPH_OUT overrides the output folder (used by tests/test_build_graph.py)."""
import os, csv, gzip, glob, json, hashlib, re, time, heapq, math, collections as C
import argos_entities as AE
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__)); OUT = os.environ.get("ARGOS_GRAPH_OUT") or os.path.join(H, "graph")
MINC = 5          # a pair needs this many separate articles before it is tested
FDR = 0.05        # false-discovery rate held across the tested pairs
WEEKS = 26        # weekly counts kept per pair (newest weeks)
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
FORMS = {}        # fold key -> Counter of spellings seen
def outlet(fk, url):
    """True when the entity is the publisher of this article ("Reuters" in a reuters.com story)."""
    d = AE.pub(url)
    if not d: return False
    lab = re.sub(r"[\W_]+", "", d.split(".")[0]); sq = fk.replace(" ", "")
    return bool(lab) and (sq == lab or "the" + sq == lab or sq == "the" + lab)
def split(s, url=""):
    out = []; seen = set()
    for p in re.split(r"[;|]", s):
        c = canon(p)
        if not c: continue
        fk = AE.fold(c)
        if not fk or fk in seen or fk in STOP or outlet(fk, url): continue
        seen.add(fk); out.append(fk); FORMS.setdefault(fk, C.Counter())[c] += 1
    return out[:8]
t0 = time.time(); art = {}
for p in sorted(glob.glob(os.path.join(B, "ARGOS-Data", "labels", "progress", "labels_progress_*_part*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if not r.get("entities"): continue
            es = split(r["entities"], r.get("url", ""))
            if es: art[r["id"]] = (es, r["topic"], r.get("url", ""), (r.get("title") or "")[:160])
pre = C.Counter(e for v in art.values() for e in v[0]); KEEP0 = {e for e, c in pre.items() if c >= 3}
art = {k: ([e for e in v[0] if e in KEEP0][:6],) + v[1:] for k, v in art.items()}; art = {k: v for k, v in art.items() if v[0]}
print("articles with usable entities:", len(art), "entities kept:", len(KEEP0), flush=True)
NAME = {fk: f.most_common(1)[0][0] for fk, f in FORMS.items()}      # the commonest spelling is the display name
cnt = C.Counter(); first = {}; last = {}; ctry = {}; tops = {}; months = {}; pair = C.Counter(); ex = {}; ptop = {}; pcc = {}; n = 0; seen_dk = set(); dups = 0; done = {}
for p in sorted(glob.glob(os.path.join(B, "labels_urls*.csv.gz"))):
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            aid = hashlib.md5(r["url"].encode("utf-8")).hexdigest()[:16]; a = art.get(aid)
            if not a or aid in done: continue
            es, topic, url, title = a; d = (r.get("published_utc") or "")[:10]; cc = r.get("country_code") or "XX"
            url = re.sub(r"^https?://", "", url or r["url"]); title = title or (r.get("title") or "")[:160]
            dk = hash(AE.dup_key(title, url))                      # a syndicated copy of a story already counted is skipped
            if dk in seen_dk: dups += 1; done[aid] = None; continue
            seen_dk.add(dk); n += 1; done[aid] = (es, AE.week_of(d))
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
print("joined articles:", n, "syndicated copies skipped:", dups, "entities:", len(cnt), "pairs:", len(pair), "in %.0fs" % (time.time() - t0), flush=True)
del art, seen_dk
keep = {e for e, c in cnt.items() if c >= 3}
os.makedirs(os.path.join(OUT, "nb"), exist_ok=True)
nbr = {}; NT = max(n, 1)
def stats(c, na, nb):
    g2, lift, p = AE.g2(c, na, nb, NT)
    return lift, g2, p
# Score every repeat pair once. Pairs that appear together less often than chance are dropped. Pairs with at least MINC articles form
# the tested family; q is the Benjamini-Hochberg value across that family (None for a pair with too few articles to test).
SC = {}; below = 0
for (a, b), c in pair.items():
    if c < 2 or a not in keep or b not in keep: continue
    lift, g2, p = stats(c, cnt[a], cnt[b])
    if lift < 1: below += 1; continue
    SC[(a, b)] = [c, lift, g2, p, None]
fam = [k for k, v in SC.items() if v[0] >= MINC]
for k, q in zip(fam, AE.bh([SC[k][3] for k in fam])): SC[k][4] = q
npass = sum(1 for k in fam if SC[k][4] < FDR)
print("pairs kept:", len(SC), "dropped as below chance:", below, "tested (>= %d articles):" % MINC, len(fam), "pass at FDR %.2f:" % FDR, npass, flush=True)
WK = {k: C.Counter() for k in SC}                                  # articles per week for each kept pair, from the per-article record kept above
for v in done.values():
    if not v or not v[1]: continue
    es, wk = v
    for i in range(len(es)):
        for j in range(i + 1, len(es)):
            k = (es[i], es[j]) if es[i] < es[j] else (es[j], es[i])
            if k in WK: WK[k][wk] += 1
del done
def wk_of(k): return dict(sorted(WK[k].items())[-WEEKS:])
def rq(q): return None if q is None else float("%.3g" % q)
for (a, b), (c, lift, g2, p, q) in SC.items():
    nbr.setdefault(a, []).append((g2, b, (a, b), c, lift)); nbr.setdefault(b, []).append((g2, a, (a, b), c, lift))
def key(e): return hashlib.md5(NAME.get(e, e).encode("utf-8")).hexdigest()[:10]
top = [e for e, _ in cnt.most_common(30000) if e in keep]
for e in top:
    links = [[NAME.get(o, o), c, ex[k], round(l, 1), round(g), [t for t, _ in ptop[k].most_common(3)], [x for x, _ in pcc[k].most_common(3)], rq(SC[k][4]), wk_of(k)] for g, o, k, c, l in heapq.nlargest(60, nbr.get(e, []))]
    aka = [f for f, _ in FORMS[e].most_common(6) if f != NAME[e]]
    json.dump({"name": NAME[e], "n": cnt[e], "months": dict(sorted(months[e].items())), "countries": dict(ctry[e].most_common(8)), "topics": dict(tops[e].most_common(5)), "links": links, "aka": aka},
              open(os.path.join(OUT, "nb", key(e) + ".json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
json.dump([[NAME[e], cnt[e], first.get(e, ""), last.get(e, ""), [c for c, _ in ctry[e].most_common(3)], [t for t, _ in tops[e].most_common(2)], key(e)] for e in top],
          open(os.path.join(OUT, "entities.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
ix = {e: i for i, e in enumerate(top)}; PJ = []
for (a, b), (c, l, g, p, q) in SC.items():
    if a in ix and b in ix: PJ.append([ix[a], ix[b], c, round(l, 1), round(g), rq(q)])
json.dump({"N": NT, "pairs": PJ, "minc": MINC, "fdr": FDR}, open(os.path.join(OUT, "pairs.json"), "w"), separators=(",", ":"))
json.dump({"asof": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "articles": n, "entities": len(top), "note": "co-mentions in the same article; machine-labelled, unverified",
           "copies_skipped": dups, "pairs": len(SC), "pairs_below_chance_dropped": below, "pairs_tested": len(fam), "pairs_pass": npass, "min_articles_to_test": MINC, "fdr": FDR,
           "method": "Names merged by case and punctuation; an outlet named in its own article is skipped; copies of one headline count once; each pair is scored against all articles (lift, signed G-squared); q is the Benjamini-Hochberg false-discovery value across pairs with at least %d articles." % MINC},
          open(os.path.join(OUT, "index.json"), "w"), separators=(",", ":"))
print("graph: %d entities written" % len(top))
