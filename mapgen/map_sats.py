#!/usr/bin/env python3
"""Full active-satellite catalog, keyless. Orbital elements (OMM JSON) come from a no-account cache of CelesTrak's active-satellite GP
group (ReTLEctor), with fallbacks (Orbicentral no-registration API, a static CelesTrak mirror). CelesTrak itself is unreachable from this
box (TLS reset). Positions are recomputed on every run with SGP4. No sampling or thinning. Owner state codes come from CelesTrak SATCAT
(weekly). Space-Track is not used (needs an account)."""
import json, math, re
from datetime import timedelta, timezone

SRC = [("ReTLEctor (CelesTrak GP cache)", "https://retlector.eu/active/json"), ("Orbicentral", "https://www.orbicentral.net/gp.php?GROUP=active&FORMAT=json"),
       ("CelesTrak GP mirror", "https://raw.githubusercontent.com/satvisorcom/satvisor-data/master/celestrak/json/active.json")]
SATCAT = "https://raw.githubusercontent.com/caelo-works/tle-mirror/main/tle/satcat.csv"
CATS = [("mil", "Military / recon", "#ff9f6b"), ("nav", "Navigation (GNSS)", "#7ee0ff"), ("wx", "Weather / Earth observation", "#7fd35b"), ("com", "Communications", "#c6a2ff"),
        ("mega", "Starlink / mega-constellations", "#b8c4d6"), ("sta", "Space stations", "#ffffff"), ("oth", "Other", "#e8d28a")]
R = lambda p: re.compile(p, re.I)
MIL = R(r"^(USA[ -]\d|NROL|COSMOS|YAOGAN|OFEK|OFEQ|LACROSSE|ONYX|TRUMPET|MENTOR|ORION|SBIRS|DSP[ -]|WGS[ -]|MUOS|AEHF|MILSTAR|SKYNET|SYRACUSE|SICRAL|HELIOS|CSO[ -]|SARAH|SAR-LUPE|TECSAR|GSSAP|ANGELS|X-37|TJS|SHIJIAN|SHIYAN|TIANHUI|KONDOR|PERSONA|BARS-M|LOTOS|PION|TOPAZ|PRAETORIAN|TRANCHE|WIDEBAND|NEMESIS|STSS|SDA |T1TL|T0TL|DMSP|SAPPHIRE|ZUMA|SPAINSAT|SATCOMBW|XTAR|COSMO-SKYMED|PLEIADES NEO|HERA|KOMPSAT-[67]|GOKTURK|RISAT|EROS|OFEK|SAR-)")
NAV = R(r"^(NAVSTAR|GPS |GLONASS|GALILEO|GSAT0|BEIDOU|COMPASS|QZS|MICHIBIKI|IRNSS|NVS-|NAVIC)")
WX = R(r"^(NOAA|GOES|METOP|FENGYUN|FY-|METEOSAT|HIMAWARI|GAOFEN|JILIN|WORLDVIEW|ICEYE|CAPELLA|SAOCOM|RADARSAT|TERRASAR|TANDEM|ALOS|SKYSAT|PLEIADES|SENTINEL|LANDSAT|TERRA$|AQUA$|SUOMI|JPSS|NOAA|ELEKTRO|METEOR-M|ARKTIKA|INSAT|KALPANA|RESOURCESAT|CARTOSAT|OCEANSAT|EOS|SMAP|ICESAT|CRYOSAT|SWOT|GRACE|JASON|COPERNICUS|CBERS|KOMPSAT|ZIYUAN|HAIYANG|YUNHAI|FLOCK|LEMUR|BLACKSKY|UMBRA|SPIRE|PLANET|HAWK|SITRO|IRIDE|GEESAT|CHANG|GCOM|GOSAT|HYSPIRI|PACE|OCO-|AEOLUS|EARTHCARE|SMOS|MTG|FORMOSAT|PRISMA|ENMAP|SUPERVIEW|TIANHUI|DAQI|FY|NIMBUS|AURA|CALIPSO|CLOUDSAT|TIROS|MSG-|HJ-|PAZ|DEIMOS|SPOT|THEOS|KAZEOSAT|VNREDSAT|AZERSKY|NIGERIASAT|GEO-KOMPSAT|COMS|ELECTRO)")
COM = R(r"^(IRIDIUM|GLOBALSTAR|ORBCOMM|INTELSAT|SES-|EUTELSAT|ASTRA|TELESAT|ANIK|VIASAT|INMARSAT|THURAYA|ARABSAT|NILESAT|YAHSAT|AMOS|HISPASAT|TURKSAT|ECHOSTAR|DIRECTV|SIRIUS|XM-|TDRS|ASIASAT|APSTAR|CHINASAT|ZHONGXING|SPACEWAY|JCSAT|SUPERBIRD|OPTUS|NBN|TELSTAR|GALAXY|AMC-|HOT BIRD|EXPRESS|ECHO|LUCH|GORIZONT|YAMAL|BADR|AL YAH|MEASAT|THAICOM|PALAPA|TELKOM|BRISAT|KOREASAT|ST-|GSAT-|INSAT-4|EUTELSAT|KA-SAT|ASTRANIS|O3B|MPOWER|CONNECT|APSTAR|SKYNET|TIANLIAN|TIANTONG|SHENTONG|TELECOM|ARSAT|STAR ONE|AMAZONAS|SGDC|STARONE|HELLAS|SES|NSS|INTELSAT|GSAT|HYLAS|EUTELSAT|ECOSTAR|DISH|SXM|FLEETSAT|MUOS|VINASAT|LAOSAT|ABS-|NUSANTARA|SATRIA|MEASAT|BANGABANDHU|KAZSAT|AZERSPACE|AFRICASAT|RASCOM|NIGCOMSAT|ASTRO|AST |LYNK|SWARM|KEPLER|HIBER|FOSSA|ASTROCAST|SATELLOGIC|NORSAT|GHGSAT|CONNECTA|TRANSPORTER|ELSA|INTELLIAN)")
MEGA = R(r"^(STARLINK|ONEWEB|KUIPER|QIANFAN|HULIANWANG|GUOWANG|SL-|G60|GW-|SPACEMOBILE|BLUEBIRD|BLUEWALKER|LIGHTSPEED|TELESAT LIGHTSPEED|CENTISPACE|YINHE|GALAXYSPACE|GEELY|GEESAT|XINGWANG|TIANQI|HONGYAN|HONGHU|JILIN-1 KUANFU)")
STA = R(r"^(ISS \(|ISS$|CSS \(|TIANHE|WENTIAN|MENGTIAN|TIANGONG|ZARYA|ZVEZDA|NAUKA|POISK|PRICHAL|SHENZHOU|SOYUZ|PROGRESS|DRAGON|CREW|CYGNUS|HTV|TIANZHOU|DREAM CHASER|STARLINER)")
PRE = {"mega": r"^STARLINK-?"}
def cat_of(name, alt, inc, ecc):
    n = name.strip()
    if STA.search(n): return "sta"
    if MEGA.search(n): return "mega"
    if MIL.search(n): return "mil"
    if NAV.search(n): return "nav"
    if WX.search(n): return "wx"
    if COM.search(n): return "com"
    if 34000 < alt < 37500 and abs(inc) < 25 and ecc < 0.05: return "com"
    return "oth"

def b36(n, w):
    n = max(0, int(n)); d = "0123456789abcdefghijklmnopqrstuvwxyz"; o = ""
    while n: o = d[n % 36] + o; n //= 36
    return o.rjust(w, "0")[-w:]

# ---- compact orbital elements for in-browser SGP4 (animated satellites) ----
# Planar byte layout, categories concatenated in CATS order, same row order as "d". Field widths (bytes):
EL_FIELDS = (("ep", 4), ("inc", 2), ("ecc", 2), ("raan", 2), ("argp", 2), ("m", 2), ("n", 3), ("bs", 2))
def _jd(epoch):
    from datetime import datetime
    dt = datetime.fromisoformat(epoch.rstrip("Z")).replace(tzinfo=timezone.utc)
    return 2451545.0 + (dt - datetime(2000, 1, 1, 12, tzinfo=timezone.utc)).total_seconds() / 86400.0
def q_bstar(b):
    if b == 0: return 0
    q = int(round((math.log10(abs(b)) + 12.0) / 13.0 * 32766)) + 1
    return (0x8000 if b < 0 else 0) | max(1, min(32767, q))
def pack_elements(items):
    import base64
    jds = [_jd(e[0]) for e in items]; eb = round(min(jds), 6)
    cols = {k: [] for k, _ in EL_FIELDS}
    for e, jd in zip(items, jds):
        cols["ep"].append(int(round((jd - eb) * 1e6)))
        cols["inc"].append(min(65535, int(round(e[1] * 65535 / 180.0))))
        cols["ecc"].append(min((1 << 16) - 1, int(round(e[2] * (1 << 16)))))
        cols["raan"].append(int(round((e[3] % 360.0) / 360.0 * 65536)) % 65536)
        cols["argp"].append(int(round((e[4] % 360.0) / 360.0 * 65536)) % 65536)
        cols["m"].append(int(round((e[5] % 360.0) / 360.0 * 65536)) % 65536)
        cols["n"].append(min((1 << 24) - 1, int(round(e[6] * 1e6))))
        cols["bs"].append(q_bstar(e[7]))
    out = bytearray()
    for k, w in EL_FIELDS:
        assert max(cols[k]) < (1 << (8 * w)), k
        for bi in range(w - 1, -1, -1):
            out += bytes((v >> (8 * bi)) & 255 for v in cols[k])
    return base64.b64encode(bytes(out)).decode(), eb

def build(get, NOW, weekly_owner=None):
    data, used = None, None
    for nm, u in SRC:
        try:
            d = json.loads(get(u, timeout=120))
            if isinstance(d, list) and len(d) > 3000: data, used = d, nm; break
        except Exception: continue
    if not data: raise RuntimeError("no full-catalog source reachable")
    owner = weekly_owner() if weekly_owner else {}
    rows = {c[0]: [] for c in CATS}; els = {c[0]: [] for c in CATS}; ep_ages = []
    MU = 398600.4418
    for x in data:
        # standard library only: mean altitude from the mean motion (the browser propagates positions with SGP4)
        try:
            n_rad = float(x["MEAN_MOTION"]) * 2 * math.pi / 86400.0; a_km = (MU / (n_rad * n_rad)) ** (1 / 3)
            ecc = float(x["ECCENTRICITY"]); alt = a_km * (1 - ecc) - 6371.0
            if float(x.get("MEAN_MOTION") or 0) <= 0: continue
        except Exception: continue
        if alt < 120 or alt > 400000: continue
        class _S: pass
        s = _S(); s.inclo = math.radians(float(x["INCLINATION"])); s.ecco = ecc
        inc = math.degrees(s.inclo); nm = x["OBJECT_NAME"].strip(); cid = int(x["NORAD_CAT_ID"])
        c = cat_of(nm, alt, inc, s.ecco)
        if c == "mega" and re.match(PRE["mega"], nm, flags=re.I): nm = ""
        oc = owner.get(cid, "")
        nm2 = "" if (c == "mega" and nm == "" and oc == "US") else nm[:30].replace(";", " ").replace(",", " ").replace("|", " ")
        rows[c].append(b36(cid, 4) + (("|" + nm2 + "|" + oc) if (nm2 or oc) else ""))
        els[c].append((x["EPOCH"], float(x["INCLINATION"]), float(x["ECCENTRICITY"]), float(x["RA_OF_ASC_NODE"]), float(x["ARG_OF_PERICENTER"]), float(x["MEAN_ANOMALY"]), float(x["MEAN_MOTION"]), float(x["BSTAR"])))
    n = {c: len(v) for c, v in rows.items()}
    if sum(n.values()) < 3000: raise RuntimeError("too few satellites propagated")
    el, eb = pack_elements([e for c in CATS for e in els[c[0]]])
    return {"cats": [[c[0], c[1], c[2], n[c[0]]] for c in CATS], "d": {k: ";".join(v) for k, v in rows.items()}, "used": used, "total": sum(n.values()),
            "epoch": max((x.get("EPOCH") or "") for x in data)[:16], "el": el, "eb": eb}
