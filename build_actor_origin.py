#!/usr/bin/env python3
"""Argos Sentinel: reported country of origin for threat actors -> actor_origin.json.

Sources (both free to reuse under Apache-2.0):
  1. MISP galaxy threat-actor cluster, 'country' field (CC0 1.0). Read from misp_cache/threat-actor.json, the same cache
     build_misp_aliases.py uses.
  2. ThreatActor.info (github.com/WellKnitTech/ThreatActor.info, Unlicense), actor records in _data/actors/*.yml, but ONLY
     records whose own 'source_license' is not marked NC-SA. Records marked CC BY-NC-SA are skipped, never copied.
     Give the folder with --ta DIR; without it the last run's ThreatActor.info entries are kept.

Rules:
  * A country is a REPORTED ORIGIN: what public sources attribute. It is not proof and is shown as 'reported'.
  * A MISP cluster is matched to an ATT&CK group by name or alias. A cluster that matches two groups is ignored.
  * ThreatActor.info records are matched to ATT&CK groups by MITRE group id (exact).
  * If the sources give different countries for one group the group gets no country and is listed under 'conflicts'.
  * 'Unknown' and names that cannot be mapped to an ISO 3166 code are skipped and counted.
Stdlib only. Does not change actor_links.json or any other file. Usage: python3 build_actor_origin.py [--ta DIR]"""
import json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "actor_origin.json")
LINKS = os.path.join(HERE, "actor_links.json")
MISP = os.path.join(HERE, "misp_cache", "threat-actor.json")
MAXALIAS = 8
STOP = {"apt", "group", "team", "unknown", "actor", "threat", "malware", "tool", "rat", "loader", "backdoor", "bot",
        "botnet", "trojan", "stealer", "ransomware"}

# country names as written by ThreatActor.info -> ISO 3166-1 alpha-2
NAMES = {
 "afghanistan": "AF", "iran (islamic republic of)": "IR", "korea (democratic people's republic of)": "KP", "korea (republic of)": "KR", "bahamas": "BS", "barbados": "BB", "jamaica": "JM", "guyana": "GY", "trinidad and tobago": "TT", "albania": "AL", "algeria": "DZ", "argentina": "AR", "armenia": "AM", "australia": "AU",
 "austria": "AT", "azerbaijan": "AZ", "bahrain": "BH", "bangladesh": "BD", "belarus": "BY", "belgium": "BE",
 "bolivia": "BO", "bosnia and herzegovina": "BA", "brazil": "BR", "bulgaria": "BG", "cambodia": "KH", "canada": "CA",
 "chile": "CL", "china": "CN", "colombia": "CO", "costa rica": "CR", "croatia": "HR", "cuba": "CU", "cyprus": "CY",
 "czech republic": "CZ", "czechia": "CZ", "denmark": "DK", "ecuador": "EC", "egypt": "EG", "estonia": "EE",
 "ethiopia": "ET", "finland": "FI", "france": "FR", "georgia": "GE", "germany": "DE", "ghana": "GH", "greece": "GR",
 "hong kong": "HK", "hungary": "HU", "india": "IN", "indonesia": "ID", "iran": "IR", "iraq": "IQ", "ireland": "IE",
 "israel": "IL", "italy": "IT", "japan": "JP", "jordan": "JO", "kazakhstan": "KZ", "kenya": "KE", "kuwait": "KW",
 "latvia": "LV", "lebanon": "LB", "libya": "LY", "lithuania": "LT", "luxembourg": "LU", "malaysia": "MY", "malta": "MT",
 "mexico": "MX", "moldova": "MD", "morocco": "MA", "myanmar": "MM", "nepal": "NP", "netherlands": "NL",
 "new zealand": "NZ", "nigeria": "NG", "north korea": "KP", "norway": "NO", "oman": "OM", "pakistan": "PK",
 "palestine": "PS", "panama": "PA", "peru": "PE", "philippines": "PH", "poland": "PL", "portugal": "PT", "qatar": "QA",
 "romania": "RO", "russia": "RU", "russian federation": "RU", "saudi arabia": "SA", "serbia": "RS", "singapore": "SG",
 "slovakia": "SK", "slovenia": "SI", "somalia": "SO", "south africa": "ZA", "south korea": "KR", "korea": "KR",
 "spain": "ES", "sri lanka": "LK", "sudan": "SD", "sweden": "SE", "switzerland": "CH", "syria": "SY", "taiwan": "TW",
 "thailand": "TH", "tunisia": "TN", "turkey": "TR", "turkiye": "TR", "uganda": "UG", "ukraine": "UA",
 "united arab emirates": "AE", "uae": "AE", "united kingdom": "GB", "uk": "GB", "united states": "US", "usa": "US",
 "us": "US", "united states of america": "US", "uruguay": "UY", "uzbekistan": "UZ", "venezuela": "VE", "vietnam": "VN",
 "viet nam": "VN", "yemen": "YE", "zimbabwe": "ZW",
}
UNKNOWN = {"", "unknown", "[unknown]", "n/a", "none", "multiple", "various", "[various]", "global", "international"}


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())


def iso_from_name(v):
    """One country name -> ISO code, or None."""
    k = re.sub(r"\s+", " ", str(v).strip().strip("\"'").lower())
    if k in UNKNOWN:
        return None
    return NAMES.get(k)


def parse_country(raw):
    """'China', '["China"]', '[\\"USA\\", \\"Israel\\"]' -> (list of ISO codes, list of unmapped names, unknown flag)."""
    raw = (raw or "").strip()
    if len(raw) > 1 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1]
    raw = raw.replace('\\"', '"')
    parts = re.findall(r'[A-Za-z][A-Za-z .\'-]*', raw) if raw.startswith("[") else [raw.strip("\"'")]
    codes, bad, unk = [], [], False
    for p in parts:
        p = p.strip()
        if p.lower() in UNKNOWN:
            unk = True
            continue
        c = iso_from_name(p)
        if c:
            if c not in codes:
                codes.append(c)
        else:
            bad.append(p)
    return codes, bad, unk


def names_of(rec_names):
    return {norm(x) for x in rec_names if norm(x) and norm(x) not in STOP and len(norm(x)) >= 3}


def load_misp():
    if not os.path.exists(MISP):
        print("misp_cache/threat-actor.json missing: run build_misp_aliases.py first", file=sys.stderr)
        return []
    out = []
    for v in json.load(open(MISP, encoding="utf-8")).get("values", []):
        cc = (v.get("meta") or {}).get("country")
        if cc and re.fullmatch(r"[A-Z]{2}", cc):
            sp = iso_from_name((v.get("meta") or {}).get("cfr-suspected-state-sponsor") or "")
            out.append({"n": v.get("value", ""), "names": [v.get("value", "")] + list((v.get("meta") or {}).get("synonyms") or []), "cc": cc, "sp": sp})
    return out


def field(text, key):
    m = re.search(r"^" + key + r":[ \t]*(.*)$", text, re.M)
    return m.group(1).strip() if m else None


def load_ta(folder):
    """ThreatActor.info records that are safe to use. Returns (records, skipped_nc_sa, unmapped, unknown_count)."""
    recs, nc, unm, unk = [], 0, {}, 0
    for f in sorted(os.listdir(folder)):
        if not f.endswith(".yml"):
            continue
        t = open(os.path.join(folder, f), encoding="utf-8", errors="replace").read()
        c = field(t, "country")
        if not c:
            continue
        if "NC-SA" in (field(t, "source_license") or "").upper().replace("\"", ""):
            nc += 1
            continue
        codes, bad, u = parse_country(c)
        for b in bad:
            unm[b] = unm.get(b, 0) + 1
        if not codes:
            unk += 1 if u else 0
            continue
        name = (field(t, "name") or "").strip("\"")
        al = re.findall(r'"([^"]+)"', field(t, "aliases") or "")
        mid = re.match(r'"?(G\d{4})', field(t, "mitre_id") or "")
        recs.append({"n": name, "names": [name] + al, "cc": codes, "id": mid.group(1) if mid else None})
    return recs, nc, unm, unk


def main(argv):
    ta_dir = argv[argv.index("--ta") + 1] if "--ta" in argv else None
    links = json.load(open(LINKS, encoding="utf-8"))
    groups = links["groups"]
    gname = {g["id"]: names_of([g["n"]] + g.get("a", []) + list(g.get("o") or [])) for g in groups}
    byname = {}
    for gid, ns in gname.items():
        for n in ns:
            byname.setdefault(n, set()).add(gid)

    got = {g["id"]: {} for g in groups}          # group id -> {source: set(cc)}
    spon = {g["id"]: set() for g in groups}      # group id -> states named as sponsor (MISP / CFR)
    cand = {g["id"]: [] for g in groups}         # group id -> [(shared names, country, sponsor)] from MISP clusters
    other = []                                    # actors that are not ATT&CK groups
    prev = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {}
    stats = {"misp_with_country": 0, "misp_matched": 0, "misp_ambiguous": 0}

    for m in load_misp():
        stats["misp_with_country"] += 1
        ids = set()
        for n in names_of(m["names"][:1]):          # the cluster's own name wins first
            ids |= byname.get(n, set())
        if len(ids) != 1:                            # else any synonym, but only if it points at exactly one group
            ids = set()
            for n in names_of(m["names"]):
                ids |= byname.get(n, set())
        if len(ids) == 1:
            gid = next(iter(ids))
            score = len(names_of(m["names"]) & gname[gid])      # how many names the cluster shares with the group
            cand[gid].append((score, m["cc"], m.get("sp")))
            stats["misp_matched"] += 1
        elif len(ids) > 1:
            stats["misp_ambiguous"] += 1
        else:
            o = {"n": m["n"], "a": [x for x in m["names"][1:] if x][:MAXALIAS], "cc": [m["cc"]], "s": ["misp"]}
            if m.get("sp"):
                o["sp"] = [m["sp"]]
            other.append(o)

    # only the best-matching cluster(s) speak for a group: a cluster that merely shares one alias (a name clash such as
    # Microsoft's IRIDIUM, which is Sandworm, versus MISP's separate Iranian IRIDIUM cluster) is ignored
    for gid, lst in cand.items():
        if lst:
            top = max(x[0] for x in lst)
            for sc, cc, sp in lst:
                if sc == top:
                    got[gid].setdefault("misp", set()).add(cc)
                    if sp:
                        spon[gid].add(sp)

    ta_note = None
    skipped = {"nc_sa": None, "unknown": None, "unmapped": {}}
    if ta_dir:
        recs, nc, unm, unk = load_ta(ta_dir)
        skipped = {"nc_sa": nc, "unknown": unk, "unmapped": dict(sorted(unm.items(), key=lambda kv: -kv[1])[:20])}
        for r in recs:
            if r["id"] in got:
                got[r["id"]].setdefault("ta", set()).update(r["cc"])
            else:
                other.append({"n": r["n"], "a": [x for x in r["names"][1:] if x and x != r["n"]][:MAXALIAS], "cc": r["cc"], "s": ["ta"]})
    else:
        # keep what the last run learned from ThreatActor.info
        ta_note = "ThreatActor.info folder not given: kept the previous run's entries"
        for gid, v in (prev.get("groups") or {}).items():
            if "ta" in (v.get("s") or []) and gid in got:
                got[gid].setdefault("ta", set()).update(v.get("ta_cc") or [])
        other.extend(o for o in (prev.get("other") or []) if o.get("s") == ["ta"])
        skipped = prev.get("skipped", skipped)

    # merge, one entry per group; sources that disagree leave the group without a country
    out_groups, conflicts = {}, []
    for g in groups:
        src = got[g["id"]]
        if not src:
            continue
        allc = set().union(*src.values())
        entry = {"n": g["n"], "s": sorted(src)}
        if spon[g["id"]]:
            entry["sp"] = sorted(spon[g["id"]])
        if "ta" in src:
            entry["ta_cc"] = sorted(src["ta"])
        agree = all(v == next(iter(src.values())) for v in src.values()) and len(allc) >= 1
        if len(src.get("misp", ())) > 1:          # the best MISP clusters disagree
            conflicts.append({"id": g["id"], "n": g["n"], **{k: sorted(v) for k, v in src.items()}})
            entry["cc"] = []
            entry.pop("sp", None)
        elif agree or len(src) == 1:
            entry["cc"] = sorted(allc)
            if len(allc) > 1 and len(src) > 1:
                pass
        else:
            conflicts.append({"id": g["id"], "n": g["n"], **{k: sorted(v) for k, v in src.items()}})
            entry["cc"] = []
        out_groups[g["id"]] = entry

    seen, dedup = set(), []
    for o in other:
        k = (norm(o["n"]), tuple(o["cc"]))
        if k in seen or not norm(o["n"]):
            continue
        seen.add(k)
        dedup.append(o)
    dedup.sort(key=lambda o: o["n"].lower())

    n_cc = sum(1 for v in out_groups.values() if v["cc"])
    n_sp = sum(1 for v in out_groups.values() if v.get("sp"))
    result = {
        "asof": time.strftime("%Y-%m-%d"),
        "src": "Reported country of origin. MISP galaxy threat-actor cluster (CC0 1.0); ThreatActor.info records not marked NC-SA (Unlicense). MITRE ATT&CK group ids (c) The MITRE Corporation, reproduced with permission.",
        "note": "cc = reported country of origin (where the actor is said to operate from). sp = state said to sponsor it (MISP, from CFR data), present only when a source names one: a missing sp means not listed, not 'not state-run'. Both are reports, not proof.",
        "groups": out_groups,
        "other": dedup,
        "conflicts": conflicts,
        "skipped": skipped,
        "counts": {"attck_groups": len(groups), "groups_with_country": n_cc, "groups_with_sponsor": n_sp,
                   "other_with_sponsor": sum(1 for o in dedup if o.get("sp")), "groups_in_conflict": len(conflicts),
                   "other_actors": len(dedup), **stats},
    }
    if ta_note:
        result["counts"]["note"] = ta_note
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")
    print(json.dumps(result["counts"]))
    if conflicts:
        print("conflicts:", ", ".join(c["n"] for c in conflicts[:12]))
    if skipped.get("unmapped"):
        print("unmapped country names (skipped):", skipped["unmapped"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
