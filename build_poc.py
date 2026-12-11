"""PoC-in-GitHub timing for Argos Sentinel. Stdlib only (uses the git command line).
Source: github.com/nomi-sec/PoC-in-GitHub (CC0-1.0). It indexes public GitHub repos tagged as CVE proofs of concept.
SAFETY: the repo links to code that can be malware. This script only reads JSON metadata. It never downloads, runs or links any PoC code.
Writes poc_timing.json: per KEV CVE, the earliest non-fork PoC repo creation date, repo count and the gap to the KEV listing date, plus summary stats.
Clone lives in ARGOS_BULK\\PoC-in-GitHub (shallow, not in the repo). Updates at most every 6 hours; use --force to override."""
import json, os, subprocess, sys, time, statistics, datetime
BULK = os.environ.get("ARGOS_BULK", r"C:\Argos\bulk")
DIR = os.path.join(BULK, "PoC-in-GitHub")
URL = "https://github.com/nomi-sec/PoC-in-GitHub.git"
MARK = os.path.join(BULK, "poc_last_pull.txt")
OUT = "poc_timing.json"
def git(*a, cwd=None, t=1800):
    return subprocess.run(["git"] + list(a), cwd=cwd, capture_output=True, text=True, timeout=t)
def refresh():
    try:
        if time.time() - os.path.getmtime(MARK) < 6 * 3600 and "--force" not in sys.argv: return True
    except OSError: pass
    try:
        if not os.path.isdir(os.path.join(DIR, ".git")):
            print("first run: shallow clone (one-time download)")
            r = git("clone", "--depth", "1", "--quiet", URL, DIR)
        else:
            r = git("fetch", "--depth", "1", "--quiet", "origin", cwd=DIR)
            if r.returncode == 0: r = git("reset", "--hard", "--quiet", "FETCH_HEAD", cwd=DIR)
        if r.returncode != 0:
            print("git failed:", r.stderr[:200]); return os.path.isdir(DIR)
        open(MARK, "w").write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())); return True
    except Exception as e:
        print("git error", type(e).__name__); return os.path.isdir(DIR)
def d(s):
    try: return datetime.date.fromisoformat(str(s)[:10])
    except Exception: return None
def scan(root, kev_ids):
    first = {}
    for y in sorted(os.listdir(root)):
        yd = os.path.join(root, y)
        if not (y.isdigit() and os.path.isdir(yd)): continue
        for fn in os.listdir(yd):
            if not fn.endswith(".json"): continue
            cve = fn[:-5].upper()
            if cve not in kev_ids: continue
            try: arr = json.load(open(os.path.join(yd, fn), encoding="utf-8"))
            except Exception: continue
            ds = [d(x.get("created_at")) for x in arr if isinstance(x, dict) and not x.get("fork")]
            ds = [x for x in ds if x]
            if ds: first[cve] = (min(ds), len(ds), sum(int(x.get("stargazers_count") or 0) for x in arr if isinstance(x, dict) and not x.get("fork")))
    return first
def main():
    ok = refresh()
    if not (ok and os.path.isdir(DIR)): print("no clone available"); return
    kev = json.load(open("kev.json", encoding="utf-8"))["vulnerabilities"]
    ids = {v["cveID"].upper(): v for v in kev}
    first = scan(DIR, set(ids))
    rows, gaps = [], []
    for c, (fd, n, st) in sorted(first.items()):
        add = d(ids[c]["dateAdded"]); gap = (add - fd).days if add else None
        rows.append({"cve": c, "vendor": ids[c].get("vendorProject"), "product": ids[c].get("product"), "kev_added": str(add), "first_poc": str(fd), "gap_days": gap, "poc_repos": n, "stars": st})
        if gap is not None: gaps.append(gap)
    s = {}
    if gaps:
        s = {"kev_total": len(ids), "with_public_poc_repo": len(rows), "poc_before_kev": sum(g > 0 for g in gaps), "same_day": sum(g == 0 for g in gaps), "poc_after_kev": sum(g < 0 for g in gaps),
             "median_gap_days": statistics.median(gaps), "within_2d_before": sum(0 <= g <= 2 for g in gaps)}
    json.dump({"built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source": "nomi-sec/PoC-in-GitHub (CC0-1.0), metadata only",
               "caveat": "Repo creation date is not the date a working exploit existed. Repos can be scanners, fakes or malware, forks are excluded, and many exploited CVEs never get a public PoC repo.",
               "summary": s, "rows": rows}, open(OUT, "w"), indent=1)
    print("summary", s)
if __name__ == "__main__": main()
