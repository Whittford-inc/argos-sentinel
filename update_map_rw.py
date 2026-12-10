#!/usr/bin/env python3
"""Refreshes the map's 'Ransomware claims by country' layer inside globe.html from threat_feeds.json (ransomware.live aggregates).
Keeps each country's marker position from the existing layer. Idempotent. Run after update_threat.py, before export_layers.py."""
import re, base64, zlib, json, os, collections, datetime
H = os.path.dirname(os.path.abspath(__file__)); GP = os.path.join(H, "globe.html")
s = open(GP, encoding="utf-8").read()
try: F = json.load(open(os.path.join(H, "threat_feeds.json"), encoding="utf-8")); F = F.get("feeds", F)["ransomware"]
except Exception as e: print("map rw: no feed (%s)" % e); raise SystemExit(0)
if not F.get("ok") or not F.get("items"): print("map rw: feed not ok, layer left as is"); raise SystemExit(0)
for m in re.finditer(r'(\w+)=(?:JSON\.parse\()?se\("([A-Za-z0-9+/=]+)",(\d+)\)\)?', s):
    raw = zlib.decompress(base64.b64decode(m.group(2) + "=="), -15)
    if len(raw) != int(m.group(3)): continue
    try: T = json.loads(raw)
    except ValueError: continue
    if isinstance(T, dict) and "layers" in T and "pts" in T: break
else: raise SystemExit("map rw: layer blob not found")
old = {p[7]: p for p in T["pts"] if p[0] == "rw"}
cnt = collections.Counter(); grp = collections.defaultdict(collections.Counter)
for x in F["items"]:
    if x.get("k") == "group" or not x.get("country"): continue
    n = int(x.get("n") or 1); cnt[x["country"]] += n; grp[x["country"]][x.get("g") or "?"] += n
names = {p[7]: p[4].split(":")[0] for p in old.values()}
new = []
for iso, n in cnt.most_common():
    if iso not in old: continue
    p = list(old[iso]); top = ", ".join(g for g, _ in grp[iso].most_common(3))
    p[3] = 3 if n >= 20 else 2 if n >= 5 else 1
    p[4] = "%s: %d ransomware claims (30d, unverified)" % (names.get(iso, iso), n)
    p[5] = "Leak-site claims, unverified. Most active groups: %s." % top
    new.append(p)
if len(new) < 0.6 * len(old): print("map rw: only %d of %d countries have data yet (backfill pending); layer left as is" % (len(new), len(old))); raise SystemExit(0)
T["pts"] = [p for p in T["pts"] if p[0] != "rw"] + new
now = datetime.datetime.now(datetime.timezone.utc); _l = now - datetime.timedelta(hours=5); asof = "%s %d, %d:%s %s ET" % (_l.strftime("%b"), _l.day, (_l.hour % 12) or 12, _l.strftime("%M"), "AM" if _l.hour < 12 else "PM")
T["layers"]["rw"]["n"] = len(new); T["layers"]["rw"]["asof"] = asof
raw = json.dumps(T, ensure_ascii=True, separators=(",", ":")).encode()
co = zlib.compressobj(9, zlib.DEFLATED, -15); b = base64.b64encode(co.compress(raw) + co.flush()).decode()
rep = m.group(0)[:m.group(0).index('se("')] + 'se("%s",%d)' % (b, len(raw)) + (")" if m.group(0).endswith("))") else "")
s = s[:m.start()] + rep + s[m.end():]
open(GP, "w", encoding="utf-8").write(s)
print("map rw: %d countries, %d claims (30d)" % (len(new), sum(cnt[p[7]] for p in new)))
