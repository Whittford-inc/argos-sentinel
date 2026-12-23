"""AlienVault OTX aggregate stats for Argos Sentinel. Stdlib only.
OTX terms: free for non-commercial use; do not republish indicator lists. This script writes AGGREGATES ONLY
(counts per day, tag, country, industry, adversary, CVE) to otx_stats.json. Raw pulses stay in ARGOS_BULK\\otx_cache.json (not in the repo).
Key: env OTX_API_KEY or file otx.key in ARGOS_BULK. The key is never printed or written to output. Runs at most once per 20 hours."""
import json, os, time, urllib.request, urllib.error, collections, datetime
BULK = os.environ.get("ARGOS_BULK", r"C:\Argos\bulk")
def rd(n):
    try: return open(os.path.join(BULK, n), encoding="utf-8").read().strip()
    except OSError: return ""
KEY = os.environ.get("OTX_API_KEY") or rd("otx.key")
OUT = "otx_stats.json"
def get(url):
    rq = urllib.request.Request(url, headers={"X-OTX-API-KEY": KEY, "User-Agent": "ArgosSentinel/1.0 (open-source, non-commercial)"})
    try:
        with urllib.request.urlopen(rq, timeout=60) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception as e:
        return 0, {"err": type(e).__name__}
def main():
    if not KEY: print("no key"); return
    try:
        if time.time() - os.path.getmtime(OUT) < 20 * 3600 and "--force" not in os.sys.argv:
            print("fresh, skipping"); return
    except OSError: pass
    since = (datetime.datetime.utcnow() - datetime.timedelta(days=30)).strftime("%Y-%m-%dT00:00:00")
    st, me = get("https://otx.alienvault.com/api/v1/user/me")
    print("key check http", st)
    if st != 200: json.dump({"built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "error": "key check http %s" % st}, open(OUT, "w")); return
    pulses, src = [], None
    for path in ("subscribed", "activity"):
        pulses = []
        for page in range(1, 21):
            st, b = get("https://otx.alienvault.com/api/v1/pulses/%s?limit=50&page=%d&modified_since=%s" % (path, page, since))
            if st != 200: break
            res = b.get("results") or []
            pulses += res
            if not b.get("next") or not res: break
            time.sleep(0.4)
        if pulses: src = path; break
    try: json.dump(pulses, open(os.path.join(BULK, "otx_cache.json"), "w"))
    except OSError: pass
    day, tag, ctry, ind, adv, cve, fam = [collections.Counter() for _ in range(7)]
    for p in pulses:
        day[str(p.get("created", ""))[:10]] += 1
        for k, c in (("tags", tag), ("targeted_countries", ctry), ("industries", ind), ("malware_families", fam)):
            for v in set(p.get(k) or []):
                c[v if isinstance(v, str) else str(v.get("display_name", v.get("id", "")) if isinstance(v, dict) else v)] += 1
        a = p.get("adversary")
        if a: adv[a] += 1
        for i in p.get("indicators") or []:
            if i.get("type") == "CVE": cve[i.get("indicator")] += 1
    top = lambda c, n=40: [[k, v] for k, v in c.most_common(n) if k]
    out = {"built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source": "AlienVault OTX (aggregate counts only)", "feed": src, "pulses": len(pulses), "since": since,
           "per_day": sorted(day.items()), "tags": top(tag), "countries": top(ctry), "industries": top(ind), "adversaries": top(adv), "families": top(fam), "cves": top(cve, 80)}
    json.dump(out, open(OUT, "w"), indent=1)
    print("pulses", len(pulses), "feed", src)
if __name__ == "__main__": main()
