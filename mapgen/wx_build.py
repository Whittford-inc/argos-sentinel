#!/usr/bin/env python3
"""Weather data for the globe (increment E). build(get) -> dict, used by map_refresh.layer("wx", ...) and cached there.
 - Tropical cyclone tracks: NHC (CurrentStorms.json + per-storm forecast track and cone KMZ from nhc.noaa.gov/storm_graphics/api, robots allow all)
   and JTWC (official public RSS feed jtwc.rss + the warning text files it links; robots.txt on www.metoc.navy.mil answers 403, which RFC 9309 treats
   as unavailable; one request per refresh for the feed plus one per active warning).
 - Precipitation snapshot: NASA GIBS WMS layer IMERG_Precipitation_Rate_30min (global, near real time, keyless, no robots.txt), 360x180 classes.
No IOCs, no personal data. Storm names are official agency names."""
import json, re, io, zipfile, math
from datetime import datetime, timezone, timedelta
def _rdp(pts, eps):
    if len(pts) < 3: return pts
    (x1, y1), (x2, y2) = pts[0], pts[-1]; dx, dy = x2 - x1, y2 - y1; dm = math.hypot(dx, dy) or 1e-9
    best, bi = -1, 0
    for i in range(1, len(pts) - 1):
        d = abs(dy * pts[i][0] - dx * pts[i][1] + x2 * y1 - y2 * x1) / dm
        if d > best: best, bi = d, i
    if best <= eps: return [pts[0], pts[-1]]
    return _rdp(pts[:bi + 1], eps)[:-1] + _rdp(pts[bi:], eps)
def _kml(b):
    z = zipfile.ZipFile(io.BytesIO(b)); k = [n for n in z.namelist() if n.endswith(".kml")][0]; return z.read(k).decode("utf-8", "replace")
def _coords(s): return [[float(a) for a in c.split(",")[:2]] for c in s.split()]
def nhc(get, NOW):
    out = []
    d = json.loads(get("https://www.nhc.noaa.gov/CurrentStorms.json"))
    for x in d.get("activeStorms", []):
        try:
            sid = (x.get("id") or "").upper(); lon = float(x["longitudeNumeric"]); lat = float(x["latitudeNumeric"])
            s = {"ag": "NHC", "id": sid, "n": f"{x.get('classification','')} {x.get('name','')}".strip(), "w": int(float(x.get("intensity") or 0)), "p": [round(lon, 2), round(lat, 2)],
                 "t": (x.get("lastUpdate") or "")[:16], "mv": f"{x.get('movementDir','')} deg at {x.get('movementSpeed','')} mph", "u": (x.get("publicAdvisory") or {}).get("url") or "https://www.nhc.noaa.gov/", "fc": [], "cone": []}
            try:
                t = _kml(get(f"https://www.nhc.noaa.gov/storm_graphics/api/{sid}_TRACK_latest.kmz"))
                for pm in re.findall(r"<Placemark>.*?</Placemark>", t, re.S):
                    if "<Point>" not in pm: continue
                    h = re.search(r"(\d+)\s*hr Forecast", pm); w = re.search(r"Maximum Wind:\s*(\d+)\s*knots", pm); c = re.search(r"<coordinates>\s*([^<]+?)\s*</coordinates>", pm)
                    if h and c:
                        ll = _coords(c.group(1))[0]; s["fc"].append([round(ll[0], 2), round(ll[1], 2), int(h.group(1)), int(w.group(1)) if w else 0])
            except Exception: pass
            try:
                t = _kml(get(f"https://www.nhc.noaa.gov/storm_graphics/api/{sid}_CONE_latest.kmz"))
                m = re.search(r"<Polygon>.*?<coordinates>\s*([^<]+?)\s*</coordinates>", t, re.S)
                if m:
                    ring = _coords(m.group(1))
                    if len(ring) > 3 and ring[0] == ring[-1]: ring = ring[:-1]
                    mid = len(ring) // 2; ring = _rdp(ring[:mid + 1], 0.25)[:-1] + _rdp(ring[mid:] + [ring[0]], 0.25)[:-1]
                    s["cone"] = [[round(a, 1), round(b, 1)] for a, b in ring][:70]
            except Exception: pass
            out.append(s)
        except Exception: continue
    return out
def _dm(ddhhmm, NOW):
    dd, hh, mm = int(ddhhmm[:2]), int(ddhhmm[2:4]), int(ddhhmm[4:6])
    best = None
    for off in (-1, 0, 1):
        y, m = NOW.year, NOW.month + off
        if m < 1: y, m = y - 1, 12
        if m > 12: y, m = y + 1, 1
        try: t = datetime(y, m, dd, hh, mm, tzinfo=timezone.utc)
        except ValueError: continue
        if best is None or abs((t - NOW).total_seconds()) < abs((best - NOW).total_seconds()): best = t
    return best or NOW
def jtwc(get, NOW):
    out = []
    rss = get("https://www.metoc.navy.mil/jtwc/rss/jtwc.rss").decode("utf-8", "replace")
    urls = []
    for u in re.findall(r"href='(https://www\.metoc\.navy\.mil/jtwc/products/[a-z0-9]+web\.txt)'", rss):
        if u not in urls: urls.append(u)
    for u in urls[:8]:
        try:
            t = get(u).decode("utf-8", "replace")
            h = re.search(r"SUBJ/([A-Z ]+?)\s+(\d\d[A-Z])\s+\(([^)]+)\)\s+WARNING NR\s+(\d+)", t)
            pos = re.search(r"WARNING POSITION:\s*(\d{6})Z --- NEAR ([\d.]+)([NS]) ([\d.]+)([EW])", t)
            if not (h and pos): continue
            la = float(pos.group(2)) * (1 if pos.group(3) == "N" else -1); lo = float(pos.group(4)) * (1 if pos.group(5) == "E" else -1)
            w0 = re.search(r"MAX SUSTAINED WINDS - (\d+) KT", t); mv = re.search(r"MOVEMENT PAST SIX HOURS - (\d+) DEGREES AT (\d+) KTS", t)
            kind = h.group(1).strip().title(); nm = h.group(3).strip().title()
            fc = []
            for m in re.finditer(r"(\d+) HRS, VALID AT:\s*(\d{6})Z --- ([\d.]+)([NS]) ([\d.]+)([EW])\s*MAX SUSTAINED WINDS - (\d+) KT", t):
                fc.append([round(float(m.group(5)) * (1 if m.group(6) == "E" else -1), 2), round(float(m.group(3)) * (1 if m.group(4) == "N" else -1), 2), int(m.group(1)), int(m.group(7))])
            iss = _dm(pos.group(1), NOW)
            out.append({"ag": "JTWC", "id": h.group(2), "n": f"{kind} {h.group(2)} ({nm})", "w": int(w0.group(1)) if w0 else 0, "p": [round(lo, 2), round(la, 2)], "t": iss.strftime("%Y-%m-%dT%H:%MZ"),
                        "mv": (f"{mv.group(1)} deg at {mv.group(2)} kt" if mv else ""), "u": u, "fc": fc, "cone": [], "wn": int(h.group(4))})
        except Exception: continue
    return out
def _png_rgba(b):
    """Minimal PNG reader (standard library): 8-bit greyscale, RGB, RGBA or palette, non-interlaced. Returns (W, H, rows of RGBA tuples)."""
    import struct, zlib
    if b[:8] != b"\x89PNG\r\n\x1a\n": raise ValueError("not a PNG")
    p, idat, pal, trns = 8, b"", None, None
    while p < len(b):
        ln, = struct.unpack(">I", b[p:p + 4]); tp = b[p + 4:p + 8]; d = b[p + 8:p + 8 + ln]; p += 12 + ln
        if tp == b"IHDR": W, H, bd, ct, _, _, il = struct.unpack(">IIBBBBB", d)
        elif tp == b"PLTE": pal = [tuple(d[i:i + 3]) for i in range(0, len(d), 3)]
        elif tp == b"tRNS": trns = d
        elif tp == b"IDAT": idat += d
        elif tp == b"IEND": break
    if il or (bd != 8 and not (ct in (0, 3) and bd in (1, 2, 4))): raise ValueError("unsupported PNG (bit depth %d, interlace %d)" % (bd, il))
    ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[ct]; raw = zlib.decompress(idat); st = (W * ch * bd + 7) // 8; out = []; prev = bytearray(st); i = 0
    bpp = max(1, ch * bd // 8)
    for y in range(H):
        f = raw[i]; line = bytearray(raw[i + 1:i + 1 + st]); i += 1 + st
        for x in range(st):
            a = line[x - bpp] if x >= bpp else 0; up = prev[x]; c = prev[x - bpp] if x >= bpp else 0
            if f == 1: line[x] = (line[x] + a) & 255
            elif f == 2: line[x] = (line[x] + up) & 255
            elif f == 3: line[x] = (line[x] + ((a + up) >> 1)) & 255
            elif f == 4:
                pa, pb, pc = abs(up - c), abs(a - c), abs(a + up - 2 * c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else up if pb <= pc else c)) & 255
        prev = line; row = []
        if bd < 8:
            per = 8 // bd; mask = (1 << bd) - 1
            line = bytearray(((line[x // per] >> ((per - 1 - x % per) * bd)) & mask) for x in range(W))
            if ct == 0: line = bytearray(v * 255 // mask for v in line)
        for x in range(W):
            if ct == 3:
                k = line[x]; r, g, bb = pal[k] if pal and k < len(pal) else (0, 0, 0); al = trns[k] if trns and k < len(trns) else 255
            elif ct == 6: r, g, bb, al = line[4 * x:4 * x + 4]
            elif ct == 2: r, g, bb = line[3 * x:3 * x + 3]; al = 255
            elif ct == 4: r = g = bb = line[2 * x]; al = line[2 * x + 1]
            else: r = g = bb = line[x]; al = 255
            row.append((r, g, bb, al))
        out.append(row)
    return W, H, out
def precip(get):
    import colorsys
    b = get("https://gibs.earthdata.nasa.gov/wms/epsg4326/best/wms.cgi?SERVICE=WMS&VERSION=1.1.1&REQUEST=GetMap&LAYERS=IMERG_Precipitation_Rate_30min&SRS=EPSG:4326&BBOX=-180,-90,180,90&WIDTH=360&HEIGHT=180&FORMAT=image/png&TRANSPARENT=TRUE", timeout=60)
    W, H, PX = _png_rgba(b); rows = []; n = 0
    for y in range(H):
        r = []
        for x in range(W):
            R, G, Bc, A = PX[y][x]
            if A < 128: r.append("0"); continue
            h, s, v = colorsys.rgb_to_hsv(R / 255, G / 255, Bc / 255); hd = h * 360
            if Bc > R + 30 and Bc >= G - 10 and hd > 170: c = "4"          # blue ramp = frozen
            elif hd >= 85: c = "1"                                          # green: light
            elif hd >= 40: c = "2"                                          # yellow to orange: moderate
            else: c = "3"                                                   # red to magenta: heavy
            r.append(c); n += 1
        rows.append("".join(r))
    return "".join(rows), n
def build(get, NOW=None):
    NOW = NOW or datetime.now(timezone.utc); st = {}; s = []
    for nm, fn in (("nhc", lambda: nhc(get, NOW)), ("jtwc", lambda: jtwc(get, NOW))):
        try: v = fn(); s += v; st[nm] = f"ok {len(v)}"
        except Exception as e: st[nm] = f"failed: {type(e).__name__} {str(e)[:80]}"
    pr, n, pt = "", 0, ""
    try: pr, n = precip(get); pt = NOW.strftime("%Y-%m-%dT%H:%MZ"); st["precip"] = f"ok {n} wet cells"
    except Exception as e: st["precip"] = f"failed: {type(e).__name__} {str(e)[:80]}"
    return {"s": s, "pr": pr, "prn": n, "prt": pt, "status": st}
if __name__ == "__main__":
    import urllib.request
    UA = {"User-Agent": "Mozilla/5.0 (threat-intel-osint-map; daily refresh)"}
    g = lambda u, timeout=60: urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=timeout).read()
    d = build(g); print(d["status"]); print(json.dumps(d["s"], indent=0)[:1800]); print(len(d["pr"]), d["prn"])
