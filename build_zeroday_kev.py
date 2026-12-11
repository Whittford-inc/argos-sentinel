"""Join Google Project Zero's "0day In the Wild" sheet to CISA KEV on CVE ID. Stdlib only.
Input: ARGOS_BULK\\p0_itw.csv (export of the Project Zero Google Sheet, all tabs; kept on this PC only, the page states no reuse license)
       kev.json (CISA KEV, public domain).
Output: zeroday_kev.json with aggregate statistics and the small table of recent cases (CVE, vendor, product, dates: facts, not sheet text).
Re-run after updating p0_itw.csv; hourly.bat skips quietly when the CSV is missing."""
import csv, io, json, os, statistics, sys, time, collections, datetime as dt
from math import comb
BULK = os.environ.get("ARGOS_BULK", r"C:\Argos\bulk")
def D(s):
    s = (s or "").strip()[:10]
    try: return dt.date.fromisoformat(s)
    except ValueError: return None
def fisher(a, b, c, d):
    n = a + b + c + d; r1 = a + b; c1 = a + c
    p = lambda x: comb(r1, x) * comb(n - r1, c1 - x) / comb(n, c1)
    p0 = p(a)
    return sum(p(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if p(x) <= p0 + 1e-12)
def main():
    path = os.path.join(BULK, "p0_itw.csv")
    if not os.path.exists(path): print("no p0_itw.csv, skipping"); return
    t = open(path, encoding="utf-8").read()
    allsheet = t.split("## Sheet name: All\n")[1].split("\n## Sheet name:")[0]
    Z = {}
    for r in csv.DictReader(io.StringIO(allsheet)):
        c = (r.get("CVE") or "").strip().upper()
        if c.startswith("CVE-"): Z[c] = {"patched": D(r.get("Date Patched")), "vendor": r.get("Vendor"), "product": r.get("Product")}
    kev = json.load(open("kev.json", encoding="utf-8"))["vulnerabilities"]
    K = {v["cveID"].upper(): v for v in kev}
    def due(v):
        a, b = D(v.get("dateAdded")), D(v.get("dueDate"))
        return (b - a).days if a and b else None
    by = collections.defaultdict(list)
    for c, z in Z.items():
        if c in K and z["patched"] and z["patched"] >= dt.date(2021, 11, 3):
            by[z["patched"].year].append((D(K[c]["dateAdded"]) - z["patched"]).days)
    years = []
    for y in sorted(by):
        g = by[y]
        years.append({"year": y, "n": len(g), "median_gap_days": statistics.median(g), "listed_on_or_before_patch": sum(x <= 0 for x in g),
                      "within_3_days": sum(x <= 3 for x in g), "over_30_days": sum(x > 30 for x in g), "max_gap_days": max(g)})
    lo = dt.date(2026, 6, 10)
    S = [v for v in kev if D(v["dateAdded"]) and D(v["dateAdded"]) >= lo]
    zz = [v for v in S if v["cveID"].upper() in Z]; nz = [v for v in S if v["cveID"].upper() not in Z]
    z3 = sum(due(v) == 3 for v in zz); n3 = sum(due(v) == 3 for v in nz)
    p = fisher(z3, len(zz) - z3, n3, len(nz) - n3) if zz and nz else None
    y26 = [due(v) for v in kev if D(v["dateAdded"]) and D(v["dateAdded"]).year == 2026 and v["cveID"].upper() in Z]
    cases = [{"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"], "patched": str(Z[v["cveID"].upper()]["patched"]), "kev_added": v["dateAdded"], "due_days": due(v)} for v in zz]
    out = {"built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "sources": "Google Project Zero 0day In the Wild (tracking spreadsheet, no reuse license stated; only derived counts and dates here); CISA KEV",
           "zero_days_on_sheet": len(Z), "of_which_in_kev": sum(c in K for c in Z), "kev_total": len(K),
           "gap_by_patch_year": years,
           "due_window_since_2026_06_10": {"zero_day_n": len(zz), "zero_day_3day": z3, "other_n": len(nz), "other_3day": n3, "fisher_p": p,
                                           "zero_day_due_days": dict(collections.Counter(due(v) for v in zz)), "other_due_days": dict(collections.Counter(due(v) for v in nz).most_common(4))},
           "due_days_all_2026_zero_days": dict(collections.Counter(y26)),
           "cases_since_2026_06_10": cases,
           "caveats": ["The sheet covers products Project Zero tracks (mostly Microsoft, Google, Apple), not edge devices.",
                       "Newest sheet patch date is 2026-11-09, so recent zero-days may be missing and would then sit in the 'other' group.",
                       "KEV started 2021-11-03, so gaps for earlier patches are not measured here."]}
    json.dump(out, open("zeroday_kev.json", "w"), indent=1)
    print("zero-days on sheet", len(Z), "in KEV", out["of_which_in_kev"], "| since Jun 10 zero-day 3-day", z3, "/", len(zz), "other", n3, "/", len(nz), "p", p)
if __name__ == "__main__": main()
