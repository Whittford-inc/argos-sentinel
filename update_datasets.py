#!/usr/bin/env python3
"""Open cybersecurity datasets for Argos Sentinel (from shramos/Awesome-Cybersecurity-Datasets and gfek/Real-CyberSecurity-Datasets).

Downloads open, directly downloadable sets into datasets_data/ (gitignored) and boils each down to a compact summary
(row counts, label mixes, top values, packet/event tallies) in datasets.json, which IS committed. Everything not downloaded is
listed with the reason (agreement/login, multi-GB, retired, or malware samples: Argos never stores malware).
Downloads are untrusted: never executed, size capped, parsed in memory; failures recorded honestly. Resumable.

Run: python3 update_datasets.py [--only id,id] [--refresh] [--cap-mb N]   (stdlib only)"""
import argparse, collections, csv, datetime, gzip, hashlib, io, json, os, re, struct, tarfile, urllib.request, zipfile

D = os.path.dirname(os.path.abspath(__file__)); os.chdir(D)
DATA = "datasets_data"; os.makedirs(DATA, exist_ok=True)
try:
    import tls_fix; tls_fix.install()      # extra public roots, verification stays ON
except Exception: pass
UA = {"User-Agent": "ArgosSentinel/1 (personal research, read-only)"}
NOW = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
CLEAN = re.compile(r"[\x00-\x1f\x7f]")
def clean(x, n=200): return CLEAN.sub(" ", str(x)).strip()[:n]
def top(c, n=12): return [[clean(k, 80), v] for k, v in c.most_common(n)]

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def fetch(url, name, cap_mb, refresh=False):
    path = os.path.join(DATA, name)
    parts = sorted(p for p in os.listdir(DATA) if p.startswith(name + ".part-"))
    if parts and not os.path.exists(path) and not refresh:      # file was committed to git in <100 MB pieces
        with open(path, "wb") as out:
            for p in parts:
                with open(os.path.join(DATA, p), "rb") as f: out.write(f.read())
    if os.path.exists(path) and not refresh:
        return path, os.path.getsize(path), sha(path)
    last = None
    for u in [x.strip() for x in url.split(" | ")]:
        try:
            return _download(u, path, name, cap_mb)
        except Exception as e:
            last = e
    raise last

def _download(url, path, name, cap_mb):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        n = r.headers.get("Content-Length")
        if n and int(n) > cap_mb * 1e6: raise ValueError("too large: %.0f MB (cap %d MB)" % (int(n) / 1e6, cap_mb))
        tmp = path + ".part"; got = 0
        with open(tmp, "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b: break
                got += len(b)
                if got > cap_mb * 1e6: raise ValueError("exceeded cap of %d MB while downloading" % cap_mb)
                f.write(b)
    os.replace(tmp, path)
    return path, got, sha(path)

def opener(path):
    if path.endswith(".gz"): return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace", newline="")

def p_lines(path):
    n = ln = 0
    with opener(path) as f:
        for line in f: n += 1; ln += len(line)
    return {"lines": n, "avg_line_chars": round(ln / max(n, 1), 1)}

def p_webattacks(path):
    sig = {"sql injection": re.compile(r"(?i)union\s+select|select\s.+from|or\s+1=1|sleep\(|benchmark\(|'\s*or\s"),
           "cross-site scripting": re.compile(r"(?i)<script|onerror=|onload=|javascript:|alert\("),
           "path traversal": re.compile(r"\.\./|%2e%2e|/etc/passwd|boot\.ini"),
           "command injection": re.compile(r"(?i);\s*(cat|ls|id|wget|curl)\b|\|\s*(cat|ls|id)\b|/bin/(sh|bash)")}
    c = collections.Counter(); n = 0
    with opener(path) as f:
        for line in f:
            n += 1
            hit = [k for k, r in sig.items() if r.search(line)]
            c[hit[0] if hit else "other / unclassified"] += 1
    return {"lines": n, "by_signature": top(c, 6)}

def p_csv(path, label_cols=("label", "class", "family", "attack_cat", "Label", "Class", "result")):
    with opener(path) as f:
        rd = csv.reader(f); head = next(rd, [])
        if len(head) == 1 and head[0].strip() and " " not in head[0].strip() and head[0].strip().isalpha():
            f.seek(0); rd = csv.reader(f); head = ["label"]   # headerless single-column label file
        li = next((i for i, h in enumerate(head) if h.strip() in label_cols), None)
        n = 0; lab = collections.Counter()
        for row in rd:
            n += 1
            if li is not None and li < len(row): lab[row[li].strip()] += 1
    out = {"rows": n, "columns": len(head), "column_names": [clean(h, 40) for h in head[:30]]}
    if lab: out["label_column"] = clean(head[li], 40); out["labels"] = top(lab, 12)
    return out

def p_kdd(path):
    lab = collections.Counter(); proto = collections.Counter(); n = 0
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            nm = next((x for x in z.namelist() if "10_percent" in x and "corrected" not in x), None)
            if not nm: raise ValueError("10 percent file not found in zip")
            raw = z.read(nm)
        txt = (gzip.decompress(raw) if nm.endswith(".gz") else raw).decode("utf-8", "replace")
        f = io.StringIO(txt)
    else: f = opener(path)
    with f:
        for row in csv.reader(f):
            if len(row) < 42: continue
            n += 1; lab[row[-1].rstrip(".")] += 1; proto[row[1]] += 1
    normal = lab.get("normal", 0)
    return {"connections": n, "normal": normal, "attack_share_pct": round(100 * (n - normal) / max(n, 1), 1),
            "labels": top(lab, 25), "protocols": top(proto, 5)}

def p_arff(path):
    data = None
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for nm in z.namelist():
                if nm.lower().endswith(".arff"): data = z.read(nm).decode("utf-8", "replace"); break
    else: data = open(path, encoding="utf-8", errors="replace").read()
    if not data: raise ValueError("no .arff found in archive")
    attrs = [l.split()[1] for l in data.splitlines() if l.lower().startswith("@attribute")]
    rows = [l for l in data.split("@data", 1)[1].splitlines() if l.strip() and not l.startswith("%")]
    lab = collections.Counter(r.rsplit(",", 1)[-1].strip() for r in rows)
    return {"rows": len(rows), "features": len(attrs) - 1, "feature_names": [clean(a, 30) for a in attrs[:31]],
            "labels(-1=phishing,1=legitimate)": top(lab, 4)}

def p_domains(path):
    tld = collections.Counter(); n = 0
    with opener(path) as f:
        first = f.readline()
        if first.lower().startswith("globalrank"):
            di = first.strip().split(",").index("Domain")
            for row in csv.reader(f):
                if len(row) > di: n += 1; tld[row[di].rsplit(".", 1)[-1]] += 1
        else:
            for line in [first] + list(f):
                d = line.strip().lower()
                if d and not d.startswith("#"): n += 1; tld[d.rsplit(".", 1)[-1]] += 1
    return {"domains": n, "top_tlds": top(tld, 12)}

def p_iplist(path):
    n = v6 = 0
    def count(fobj):
        nonlocal n, v6
        for line in fobj:
            s = line.decode("utf-8", "replace").strip() if isinstance(line, bytes) else line.strip()
            if s and not s.startswith("#"):
                n += 1
                if ":" in s: v6 += 1
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for nm in z.namelist():
                with z.open(nm) as f: count(f)
    else:
        with opener(path) as f: count(f)
    return {"addresses": n, "ipv6": v6}

def p_kippo(path):
    ips = set(); n = 0; cmds = collections.Counter()
    ip = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    with opener(path) as f:
        for line in f:
            n += 1
            ips.update(ip.findall(line))
            m = re.search(r"CMD: (\S+)", line)
            if m: cmds[m.group(1)] += 1
    out = {"lines": n, "unique_ipv4": len(ips)}
    if cmds: out["top_commands"] = top(cmds, 10)
    return out

def pcap_stats(fobj, limit=2_000_000):
    hdr = fobj.read(24)
    if len(hdr) < 24: raise ValueError("short pcap")
    magic = struct.unpack("<I", hdr[:4])[0]
    if magic in (0xa1b2c3d4, 0xa1b23c4d): e = "<"
    elif magic in (0xd4c3b2a1, 0x4d3cb2a1): e = ">"
    else: raise ValueError("not a classic pcap (pcapng?)")
    link = struct.unpack(e + "I", hdr[20:24])[0]
    n = nb = 0; t0 = t1 = None; ports = collections.Counter(); proto = collections.Counter()
    while n < limit:
        ph = fobj.read(16)
        if len(ph) < 16: break
        ts, tu, cl, ol = struct.unpack(e + "IIII", ph)
        pk = fobj.read(cl); n += 1; nb += ol
        if t0 is None: t0 = ts
        t1 = ts
        off = 14 if link == 1 else 0
        if link == 1 and len(pk) > 14 and pk[12:14] != b"\x08\x00": proto["non-IPv4"] += 1; continue
        if len(pk) < off + 20: continue
        ihl = (pk[off] & 15) * 4; pr = pk[off + 9]
        if pr in (6, 17) and len(pk) >= off + ihl + 4:
            dp = struct.unpack(">H", pk[off + ihl + 2: off + ihl + 4])[0]
            ports[("tcp/" if pr == 6 else "udp/") + str(dp)] += 1; proto["tcp" if pr == 6 else "udp"] += 1
        else: proto["other"] += 1
    return {"packets": n, "bytes": nb, "first_ts": t0, "last_ts": t1, "protocols": top(proto, 5), "top_dst_ports": top(ports, 10)}

def p_zip_pcaps(path):
    out = {"files": []}
    with zipfile.ZipFile(path) as z:
        for nm in z.namelist():
            if nm.lower().endswith((".pcap", ".cap")):
                with z.open(nm) as f:
                    try: s = pcap_stats(f)
                    except Exception as e: s = {"error": clean(e, 80)}
                out["files"].append({"name": clean(nm, 80), **s})
            elif nm.lower().endswith(".pcapng"):
                out["files"].append({"name": clean(nm, 80), "note": "pcapng not parsed"})
    out["pcap_files"] = len(out["files"]); out["packets"] = sum(x.get("packets", 0) for x in out["files"])
    return out

def p_cloudtrail_tar(path):
    ev = collections.Counter(); err = collections.Counter(); src = collections.Counter(); ids = collections.Counter(); n = files = 0
    with tarfile.open(path) as t:
        for m in t:
            if not m.isfile() or not m.name.endswith((".json", ".json.gz")): continue
            raw = t.extractfile(m).read()
            if m.name.endswith(".gz"): raw = gzip.decompress(raw)
            files += 1
            try: recs = json.loads(raw).get("Records", [])
            except Exception: continue
            for r in recs:
                n += 1; ev[r.get("eventName", "?")] += 1; src[r.get("eventSource", "?")] += 1
                if r.get("errorCode"): err[r["errorCode"]] += 1
                ids[(r.get("userIdentity") or {}).get("type", "?")] += 1
    return {"log_files": files, "events": n, "top_event_names": top(ev, 12), "top_error_codes": top(err, 8),
            "top_services": top(src, 8), "identity_types": top(ids, 6)}

def p_zip_csvs(path):
    out = {"files": []}
    with zipfile.ZipFile(path) as z:
        for nm in z.namelist():
            if nm.lower().endswith((".csv", ".txt")) and z.getinfo(nm).file_size >= 400e6:
                with z.open(nm) as f:
                    first = f.readline(4000).decode("utf-8", "replace")
                out["files"].append({"name": clean(nm, 80), "uncompressed_bytes": z.getinfo(nm).file_size, "rows": None,
                                     "note": "too large to unpack here; first line has %d comma fields" % (first.count(",") + 1)})
            elif nm.lower().endswith((".csv", ".txt")):
                with z.open(nm) as f:
                    txt = io.TextIOWrapper(f, encoding="utf-8", errors="replace")
                    head = txt.readline().strip().split(","); rows = sum(1 for _ in txt)
                out["files"].append({"name": clean(nm, 80), "rows": rows, "columns": len(head), "column_names": [clean(h, 30) for h in head[:12]]})
    out["total_rows"] = sum(x["rows"] or 0 for x in out["files"])
    return out

def p_githubtree(path):
    t = json.load(open(path, encoding="utf-8")); by = collections.Counter(); sz = collections.Counter()
    for x in t.get("tree", []):
        if x["type"] == "blob":
            k = x["path"].split("/")[0] if "/" in x["path"] else "(root)"
            by[k] += 1; sz[k] += x.get("size", 0)
    return {"files": sum(by.values()), "by_folder": [[k, v, sz[k]] for k, v in by.most_common(15)]}

PARSERS = {"lines": p_lines, "webattacks": p_webattacks, "csv": p_csv, "kdd": p_kdd, "arff": p_arff, "domains": p_domains,
           "iplist": p_iplist, "kippo": p_kippo, "zip_pcaps": p_zip_pcaps, "cloudtrail_tar": p_cloudtrail_tar,
           "zip_csvs": p_zip_csvs, "githubtree": p_githubtree}

GH = "https://raw.githubusercontent.com/"
FW = "https://github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall"
INGEST = [
 ("fwaf-bad", "Web attack queries (Fwaf, bad)", "Web applications", FW, GH + "faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/badqueries.txt", "fwaf_bad.txt", "webattacks", 50, "Public GitHub repo; aggregate counts only", "Mix of attack families in HTTP query strings"),
 ("fwaf-good", "Benign web queries (Fwaf, good)", "Web applications", FW, GH + "faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/goodqueries.txt", "fwaf_good.txt", "lines", 60, "Public GitHub repo; aggregate counts only", "Baseline for false-positive checks"),
 ("payloads-tree", "Web attack payload collection (foospidy/payloads)", "Web applications", "https://github.com/foospidy/payloads", "https://api.github.com/repos/foospidy/payloads/git/trees/master?recursive=1", "payloads_tree.json", "githubtree", 5, "GPL-3.0 repo; only the file listing is read", "Which attack classes have public payload lists"),
 ("malapi-labels", "Windows malware API-call labels (ocatak/malware_api_class)", "Malware", "https://github.com/ocatak/malware_api_class", GH + "ocatak/malware_api_class/master/labels.csv", "malapi_labels.csv", "csv", 5, "MIT repo; names and labels only, no executables", "Malware family balance in a public behavioural set"),
 ("malapi-seq", "Windows malware API-call sequences (mal-api-2019)", "Malware", "https://github.com/ocatak/malware_api_class", GH + "ocatak/malware_api_class/master/mal-api-2019.zip", "mal-api-2019.zip", "zip_csvs", 60, "MIT repo; text sequences of API names, not malware", "Size and shape of the behaviour corpus"),
 ("kippo", "Kippo SSH honeypot logs (Threat_Research)", "Honeypots", "https://github.com/JonathanPhillips/Threat_Research", GH + "JonathanPhillips/Threat_Research/master/kippo_gza_past30days_3-23-15.txt", "kippo_gza.txt", "kippo", 10, "Public GitHub repo; counts only, addresses not stored", "What SSH honeypots record"),
 ("opendns-top", "OpenDNS top domains", "URLs and domains", "https://github.com/opendns/public-domain-lists", GH + "opendns/public-domain-lists/master/opendns-top-domains.txt", "opendns_top.txt", "domains", 5, "Public domain list", "Popular-domain baseline"),
 ("majestic", "Majestic Million", "URLs and domains", "https://majestic.com/reports/majestic-million", "https://downloads.majestic.com/majestic_million.csv", "majestic_million.csv", "domains", 250, "CC BY 3.0 (Majestic)", "Million-domain popularity baseline"),
 ("stopforumspam", "StopForumSpam listed IPs (30 days)", "IP reputation", "https://www.stopforumspam.com/downloads", "https://www.stopforumspam.com/downloads/listed_ip_30.zip", "sfs_listed_ip_30.zip", "iplist", 60, "Free for non-commercial use", "Volume of abusive sources reported recently"),
 ("uci-phishing", "Phishing websites data set (UCI)", "Phishing", "https://archive.ics.uci.edu/dataset/327/phishing+websites", "https://archive.ics.uci.edu/static/public/327/phishing+websites.zip", "uci_phishing.zip", "arff", 20, "CC BY 4.0 (UCI)", "Labelled phishing versus legitimate site features"),
 ("kdd99", "KDD Cup 1999 (10 percent)", "Network traffic", "http://kdd.ics.uci.edu/databases/kddcup99/kddcup99.html", "https://kdd.ics.uci.edu/databases/kddcup99/kddcup.data_10_percent.gz | https://ndownloader.figshare.com/files/5976042", "kddcup_10pct.gz", "kdd", 40, "UCI repository, free for research", "Classic labelled intrusion mix (old and simulated: teaching, not current threats)"),
 ("flaws-cloudtrail", "flaws.cloud CloudTrail logs", "Cloud logs", "https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/", "http://summitroute.com/downloads/flaws_cloudtrail_logs.tar", "flaws_cloudtrail_logs.tar", "cloudtrail_tar", 600, "Public dataset by Summit Route", "Real scanner and attacker activity against a public AWS account"),
]
LINKS = [
 ("lanl-unified", "LANL Unified Host and Network Dataset", "Network traffic", "https://csr.lanl.gov/data/2017.html", "Hundreds of GB; research use only"),
 ("lanl-cyber1", "LANL Multi-Source Cyber-Security Events", "Network traffic", "https://csr.lanl.gov/data/cyber1/", "Tens of GB; research use only"),
 ("lanl-auth", "LANL User-Computer Authentication", "Host", "https://csr.lanl.gov/data/auth/", "708 million events, multi-GB"),
 ("cic", "Canadian Institute for Cybersecurity datasets", "Network traffic", "https://www.unb.ca/cic/datasets/index.html", "Many multi-GB sets; each needs a request form"),
 ("ctu13", "CTU-13 botnet captures", "Network traffic", "https://www.stratosphereips.org/datasets-ctu13/", "Multi-GB packet captures"),
 ("stratosphere", "Stratosphere IPS datasets (IoT-23)", "Network traffic", "https://www.stratosphereips.org/datasets-overview/", "Multi-GB captures; some contain live malware traffic"),
 ("netresec-pcaps", "Public PCAP repositories (Netresec)", "Network traffic", "https://www.netresec.com/index.ashx?page=PcapFiles", "An index of separate downloads"),
 ("sonar", "Rapid7 Project Sonar", "Internet scans", "https://github.com/rapid7/sonar/wiki/UDP", "Account required; terabytes"),
 ("censys", "Internet-Wide Scan Data Repository", "Internet scans", "https://scans.io/", "Account required; very large"),
 ("iot-aalto", "IoT devices captures (Aalto)", "Network traffic", "https://research.aalto.fi/en/datasets/iot-devices-captures(285a9b06-de31-4d8b-88e9-5bdba46cc161).html", "Multi-GB captures"),
 ("hikari", "HIKARI-2021 encrypted traffic", "Network traffic", "https://zenodo.org/record/5199540", "Multi-GB; download on demand"),
 ("unsw-nb15", "UNSW-NB15", "Network traffic", "https://research.unsw.edu.au/projects/unsw-nb15-dataset", "Multi-GB behind a download form"),
 ("malware-training", "Malware Training Sets (APT1, Crypto, Locker, Zeus)", "Malware", "https://marcoramilli.blogspot.com/2016/12/malware-training-sets-machine-learning.html", "Live malware samples: Argos does not store malware"),
 ("drebin", "Drebin (Android malware)", "Malware", "https://www.sec.cs.tu-bs.de/~danarp/drebin/", "Malware samples behind a request form"),
 ("ms-malware", "Microsoft Malware Classification Challenge (BIG 2015)", "Malware", "https://www.kaggle.com/c/malware-classification/data", "Malware binaries, hundreds of GB, Kaggle login"),
 ("ember", "EMBER (PE file features)", "Binaries", "https://github.com/elastic/ember", "Multi-GB feature files"),
 ("csic2010", "HTTP DATASET CSIC 2010", "Web applications", "http://web.archive.org/web/20130924222653/http://iec.csic.es/dataset", "Only an archived copy remains"),
 ("isot", "ISOT datasets and ISOT Botnet and Ransomware", "Web applications", "https://www.uvic.ca/engineering/ece/isot/datasets/index.php", "Usage agreement required"),
 ("isot-cid", "ISOT Cloud IDS", "Cloud logs", "https://www.uvic.ca/engineering/ece/isot/datasets/cloud-security/index.php", "Over 8 TB; signed usage agreement"),
 ("secrepo", "SecRepo web logs and samples", "Web applications", "http://www.secrepo.com/", "Index of separate samples"),
 ("commoncrawl", "Common Crawl", "Web applications", "http://commoncrawl.org/the-data/get-started/", "Petabytes"),
 ("azsecure", "AZSecure data", "Web applications", "https://www.azsecure-data.org/", "Registration, non-commercial only; dark-web forum content"),
 ("ucsd-urls", "Malicious URLs Dataset (UCSD)", "URLs and domains", "http://www.sysnet.ucsd.edu/projects/url/", "2.4 million URLs in a multi-GB format"),
 ("mdl", "Malware Domain List", "URLs and domains", "http://www.malwaredomainlist.com/", "Retired"),
 ("zeustracker", "ZeuS Tracker", "URLs and domains", "https://zeustracker.abuse.ch/", "Retired by abuse.ch in 2019"),
 ("ransomwaretracker", "Ransomware Tracker", "URLs and domains", "https://ransomwaretracker.abuse.ch/", "Retired by abuse.ch in 2019"),
 ("urlhaus", "URLhaus", "URLs and domains", "https://urlhaus.abuse.ch/", "Public CSV retired; needs an abuse.ch key"),
 ("feodo", "Feodo Tracker", "URLs and domains", "https://feodotracker.abuse.ch/", "Already read by update_intel.py"),
 ("alexa", "Alexa Top 1 Million", "URLs and domains", "http://s3.amazonaws.com/alexa-static/top-1m.csv.zip", "Discontinued; Majestic Million is used instead"),
 ("adfa", "ADFA intrusion detection datasets", "Host", "https://www.unsw.adfa.edu.au/unsw-canberra-cyber/cybersecurity/ADFA-IDS-Datasets/", "Licence agreement required"),
 ("log-sharing", "Public Security Log Sharing Site", "Host", "http://log-sharing.dreamhosters.com/", "Unsanitised logs from real compromises; not mirrored"),
 ("trec07", "2007 TREC Public Spam Corpus", "Email", "https://plg.uwaterloo.ca/~gvcormac/treccorpus07/about.html", "Raw email, signed form"),
 ("ccfraud", "Credit Card Fraud (Kaggle)", "Fraud", "https://www.kaggle.com/mlg-ulb/creditcardfraud", "Kaggle login; financial transaction records"),
 ("dds", "DDS dataset collection", "Honeypots", "http://datadrivensecurity.info/blog/pages/dds-dataset-collection.html", "Old hosting; check availability"),
 ("yahoo-pw", "Yahoo Password Frequency Corpus", "Passwords", "https://figshare.com/articles/Yahoo_Password_Frequency_Corpus/2057937", "Credential data: Argos does not store it"),
 ("mawilab", "MAWILab anomaly labels", "Network traffic", "http://www.fukuda-lab.org/mawilab/index.html", "Daily multi-GB archive"),
 ("ics-uah", "ICS cyber attack datasets (UAH)", "Industrial control", "https://sites.google.com/a/uah.edu/tommy-morris-uah/ics-data-sets", "No stable direct download"),
 ("dyn-malware-calls", "Dynamic malware analysis calls (Zenodo)", "Malware", "https://zenodo.org/record/1203289", "Traces of live malware; link only"),
 ("suee", "2017-SUEE web server logs", "Network traffic", "https://github.com/vs-uulm/2017-SUEE-data-set", "Repo holds only the anonymiser; data on request"),
]

def run(only, refresh, cap_override):
    prev = {}
    try: prev = {d["id"]: d for d in json.load(open("datasets.json", encoding="utf-8")).get("datasets", [])}
    except Exception: pass
    out = []
    for (i, name, group, page, url, fn, parser, cap, terms, why) in INGEST:
        if only and i not in only:
            out.append(prev.get(i) or {"id": i, "name": name, "group": group, "page": page, "status": "not run"}); continue
        e = {"id": i, "name": name, "group": group, "page": page, "url": url, "terms": terms, "use": why, "fetched": NOW}
        try:
            path, n, h = fetch(url, fn, cap_override or cap, refresh)
            e.update(status="ingested", bytes=n, sha256=h, stats=PARSERS[parser](path)); print("OK   %-20s %10d bytes" % (i, n))
        except Exception as ex:
            msg = clean(ex, 160); print("FAIL %-20s %s" % (i, msg))
            if prev.get(i, {}).get("status") == "ingested": e = dict(prev[i]); e["note"] = "refresh failed, earlier copy kept: " + msg
            else: e.update(status="failed", why=msg)
        out.append(e)
    for (i, name, group, page, why) in LINKS:
        out.append({"id": i, "name": name, "group": group, "page": page, "status": "link only", "why": why})
    doc = {"built": NOW, "source_lists": ["https://github.com/shramos/Awesome-Cybersecurity-Datasets", "https://github.com/gfek/Real-CyberSecurity-Datasets"],
           "note": "Summaries only. Raw files live in datasets_data/ (not committed). Argos does not store malware, credentials or sets that need a signed agreement.",
           "counts": {k: sum(1 for d in out if d["status"] == k) for k in ("ingested", "failed", "link only", "not run")}, "datasets": out}
    json.dump(doc, open("datasets.json.tmp", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace("datasets.json.tmp", "datasets.json")
    print("datasets.json:", doc["counts"])

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--only", default=""); ap.add_argument("--refresh", action="store_true"); ap.add_argument("--cap-mb", type=int, default=0)
    a = ap.parse_args(); run({x for x in a.only.split(",") if x}, a.refresh, a.cap_mb)
