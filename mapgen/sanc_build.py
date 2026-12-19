"""Sanctions expansion: UN Security Council Consolidated List (XML, keyless) + widened OFAC SDN (cyber programs added).
Merged into publish/crime.json under "sx". Individuals are kept at country level only (nationality / address country);
no dates of birth, passport, ID or document numbers are stored. Digital-currency addresses (IOCs) are never stored."""
import csv, io, json, os, re, unicodedata, urllib.request
import xml.etree.ElementTree as ET

B = os.path.dirname(os.path.abspath(__file__)); CACHE = f"{B}/map/cache"
UA = "grokbot-threatmap/1.0 (open data research)"
UN_URL = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
CYBER = {"CYBER2", "CYBER3", "CYBER4"}
LABEL = {"CYBER2": "Cyber-related (EO 13694 / 13757)", "CYBER3": "Cyber-related (EO 13694, amended)", "CYBER4": "Cyber-related (malicious cyber actors)",
         "FTO": "Foreign Terrorist Organization", "TCO": "Transnational Criminal Organization", "SDGT": "Specially Designated Global Terrorist",
         "ILLICIT-DRUGS-EO14059": "Narcotics trafficking (EO 14059)", "SDNTK": "Narcotics trafficking (Kingpin Act)", "ELECTION-EO13848": "Foreign election interference",
         "DPRK": "North Korea", "DPRK2": "North Korea", "DPRK3": "North Korea", "DPRK4": "North Korea", "RUSSIA-EO14024": "Russia-related (EO 14024)", "IRGC": "Iran Revolutionary Guard Corps"}
REGIME = {"Al-Qaida": "Al-Qaida / ISIL", "DPRK": "North Korea", "Taliban": "Taliban", "Iran": "Iran", "Iraq": "Iraq", "DRC": "DR Congo", "Libya": "Libya", "Somalia": "Somalia", "CAR": "Central African Republic",
          "Sudan": "Sudan", "Haiti": "Haiti", "Yemen": "Yemen", "GB": "ISIL / Al-Qaida", "SouthSudan": "South Sudan"}

def _get(u, t=120):
    return urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": UA}), timeout=t).read()

def _cached(name, fn):
    p = f"{CACHE}/sanc_{name}"
    try:
        b = fn(); open(p, "wb").write(b); return b, "live"
    except Exception as e:
        if os.path.exists(p): print(f"  sanctions {name} failed ({type(e).__name__}); using cache", flush=True); return open(p, "rb").read(), "cache"
        print(f"  sanctions {name} failed ({type(e).__name__}); no cache", flush=True); return None, "none"

def _fold(s):
    s = unicodedata.normalize("NFKD", s or ""); return "".join(ch for ch in s if not unicodedata.combining(ch))

def name_key(s):
    s = _fold(s).upper()
    s = re.sub(r"\(.*?\)", " ", s)
    s = re.sub(r"[^A-Z0-9 ]", " ", s.replace("-", " "))
    toks = [t for t in s.split() if t not in ("DR", "MR", "MRS", "MS", "HAJJ", "HAJI", "SHEIKH", "SHAYKH", "THE")]
    return " ".join(sorted(toks))

def build(crime, iso_of, ptitle):
    st = {}
    unb, st["un"] = _cached("un.xml", lambda: _get(UN_URL))
    sdn, st["sdn"] = _cached("sdn.csv", lambda: _get("https://www.treasury.gov/ofac/downloads/sdn.csv"))
    add, st["add"] = _cached("add.csv", lambda: _get("https://www.treasury.gov/ofac/downloads/add.csv"))
    ents = []   # unified list
    # ---- UN
    un_gen = ""
    if unb:
        root = ET.fromstring(unb); un_gen = (root.get("dateGenerated") or "")[:10]
        for kind, tag, atag in (("p", "INDIVIDUAL", "INDIVIDUAL"), ("o", "ENTITY", "ENTITY")):
            box = root.find({"INDIVIDUAL": "INDIVIDUALS", "ENTITY": "ENTITIES"}[tag])
            if box is None: continue
            for x in box.findall(tag):
                nm = " ".join((x.findtext(t) or "").strip() for t in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")).strip()
                if not nm: continue
                aka = [((a.findtext("ALIAS_NAME") or "").strip().strip('"')) for a in x.findall(atag + "_ALIAS")]
                aka = [a for a in aka if a and len(a) < 80][:6]
                nat = [iso_of((n.findtext("VALUE") or "").strip()) for n in x.findall("NATIONALITY") if (n.findtext("VALUE") or "").strip()] if kind == "p" else []
                adr = [iso_of((n.findtext("COUNTRY") or "").strip()) for n in x.findall(atag + "_ADDRESS") if (n.findtext("COUNTRY") or "").strip()]
                cs = []
                for c in nat + adr:
                    if c and c not in cs: cs.append(c)
                reg = (x.findtext("UN_LIST_TYPE") or "").strip()
                ents.append({"s": "UN", "k": kind, "id": (x.findtext("DATAID") or "").strip(), "n": nm if kind == "p" else ptitle(nm), "r": REGIME.get(reg, reg), "d": (x.findtext("LISTED_ON") or "")[:10],
                             "c": cs[:4], "a": aka, "ref": (x.findtext("REFERENCE_NUMBER") or "").strip()})
    # ---- OFAC
    grp_ids = {g["id"] for g in crime.get("grp", [])}
    if sdn:
        ctry = {}
        if add:
            for r in csv.reader(io.StringIO(add.decode("latin-1"))):
                if len(r) >= 5 and r[4].strip() not in ("", "-0-"): ctry.setdefault(r[0], []).append(r[4].strip())
        for r in csv.reader(io.StringIO(sdn.decode("latin-1"))):
            if len(r) < 12: continue
            t = r[2].strip()
            kind = {"individual": "p", "-0-": "o", "": "o", "vessel": "v", "aircraft": "a"}.get(t, "o")
            if kind in ("v", "a"): continue
            progs = []
            for p in re.findall(r"[A-Z0-9][A-Z0-9\-\.]*", r[3]):
                if p not in progs: progs.append(p)
            rem = r[11] or ""
            cyb = any(p in CYBER for p in progs) or bool(re.search(r"cyber", rem, re.I))
            base = r[0] in grp_ids
            if not (cyb or base): continue
            name = r[1].strip().strip('"')
            if kind == "p" and "," in name:
                a_, b_ = name.split(",", 1); name = (b_.strip() + " " + a_.strip()).strip()
            aka = re.findall(r"a\.k\.a\. '([^']{3,80})'", rem)
            cs = []
            for c in ctry.get(r[0], []):
                i = iso_of(c)
                if i and i not in cs: cs.append(i)
            ents.append({"s": "OFAC", "k": kind, "id": r[0], "n": name if kind == "p" else ptitle(name), "p": progs, "cy": 1 if cyb else 0, "g": 1 if base else 0,
                         "c": cs[:3], "a": [ptitle(a) for a in aka[:6]]})
    # group index for the existing clickable group profiles
    gidx = {g["id"]: i for i, g in enumerate(crime.get("grp", []))}
    for e in ents:
        if e["s"] == "OFAC" and e["id"] in gidx: e["gi"] = gidx[e["id"]]
    # ---- cross-links by exact name (word order and accents ignored), including aliases
    GENERIC = {"DEFENDER", "THE BASE", "BASE", "ORGANIZATION", "GROUP", "MOVEMENT", "FOUNDATION", "FRONT", "ARMY", "PARTY"}
    def keys(e, alias=True):
        ks = {name_key(e["n"])}
        if alias:
            for a in e.get("a", []):
                k = name_key(a)
                if len(k.split()) >= 2: ks.add(k)
        return {k for k in ks if len(k) >= 7 and k not in GENERIC}
    idx = {}; idxp = {}
    for i, e in enumerate(ents):
        for k in keys(e): idx.setdefault(k, set()).add(i)
        for k in keys(e, alias=False): idxp.setdefault(k, set()).add(i)
    fbi = crime.get("fbi", [])
    fidx = {}
    for j, f in enumerate(fbi):
        k = name_key(f["n"])
        if len(k) >= 6: fidx.setdefault(k, []).append(j)
    links = 0
    for i, e in enumerate(ents):
        xl = []; fl = []
        ka = keys(e); kb = keys(e, alias=False)
        for k in ka:
            for j in idxp.get(k, ()):
                if j != i and ents[j]["s"] != e["s"] and j not in xl: xl.append(j)
        for k in kb:
            for j in idx.get(k, ()):
                if j != i and ents[j]["s"] != e["s"] and j not in xl: xl.append(j)
            for j in fidx.get(k, ()):
                if j not in fl: fl.append(j)
        for k in ka - kb:
            for j in fidx.get(k, ()):
                if j not in fl and len(k.split()) >= 3: fl.append(j)
        if xl: e["x"] = sorted(xl)[:6]
        if fl: e["f"] = fl[:6]
        if xl or fl: links += 1
    fbi_l = {}
    for i, e in enumerate(ents):
        for j in e.get("f", []): fbi_l.setdefault(j, []).append(i)
    for j, lst in fbi_l.items(): fbi[j]["sx"] = lst[:4]
    # ---- per-country counts (country of nationality / address as published by the listing body)
    cc = {}
    for e in ents:
        for c in e["c"]:
            z = cc.setdefault(c, {"un_p": 0, "un_o": 0, "of_p": 0, "of_o": 0, "cy": 0})
            z[("un_" if e["s"] == "UN" else "of_") + e["k"]] += 1
            if e.get("cy"): z["cy"] += 1
    tot = {"un_p": sum(1 for e in ents if e["s"] == "UN" and e["k"] == "p"), "un_o": sum(1 for e in ents if e["s"] == "UN" and e["k"] == "o"),
           "of_p": sum(1 for e in ents if e["s"] == "OFAC" and e["k"] == "p"), "of_o": sum(1 for e in ents if e["s"] == "OFAC" and e["k"] == "o"),
           "cy": sum(1 for e in ents if e.get("cy")), "links": links, "located": sum(1 for e in ents if e["c"])}
    return {"e": ents, "cc": cc, "tot": tot, "labels": LABEL, "un_gen": un_gen, "status": st}
