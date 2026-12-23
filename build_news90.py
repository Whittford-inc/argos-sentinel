#!/usr/bin/env python3
"""Build news90.json: a compact aggregate index of the ARGOS-Data 90-day geotagged news snapshot (standard library only).
Usage: python3 build_news90.py [path to ARGOS-Data/claude_pack]
Aggregates only (counts by day, category, country, region, domain). No article URLs, titles or text are copied.
Source: GDELT 2.0 (GKG and Events) plus public RSS feeds, as processed in Whittford-inc/ARGOS-Data."""
import csv, json, os, sys, statistics, datetime as dt
H = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(H, "..", "..", "..", "bulk", "ARGOS-Data", "claude_pack")
def rows(f): return list(csv.DictReader(open(os.path.join(SRC, f), encoding="utf-8")))
daily = {}
for r in rows("counts_by_category_by_day.csv"): daily.setdefault(r["category"], {})[r["date"]] = int(r["articles"])
tot = {}
for c in daily.values():
    for d, n in c.items(): tot[d] = tot.get(d, 0) + n
med = statistics.median(tot.values())
days = sorted(d for d in tot if tot[d] >= 0.8 * med)  # drop partial first/last days
d0, d1 = dt.date.fromisoformat(days[0]), dt.date.fromisoformat(days[-1])
span = [(d0 + dt.timedelta(i)).isoformat() for i in range((d1 - d0).days + 1)]
out = {"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "start": span[0], "end": span[-1],
 "source": "GDELT 2.0 and public RSS, processed in Whittford-inc/ARGOS-Data (release v2026.12.10)",
 "note": "Aggregate counts of geotagged news articles. Categories are automatic and noisy; location is where GDELT found places in the text. Snapshot, not live.",
 "daily": {c: [daily[c].get(d, 0) for d in span] for c in sorted(daily)}, "total": sum(sum(v.values()) for v in daily.values()),
 "country_category": {}, "region_week": {}, "domains": []}
for r in rows("counts_by_country_by_category.csv"):
    out["country_category"].setdefault(r["iso_code"], {"name": r["country"], "region": r["region"], "c": {}})["c"][r["category"]] = int(r["articles"])
for r in rows("counts_by_region_by_week.csv"): out["region_week"].setdefault(r["region"], {})[r["week_start_monday"]] = int(r["articles"])
for r in rows("top_domains.csv"): out["domains"].append([r["source_domain"], int(r["articles"]), r["main_language"], r["main_country"]])
json.dump(out, open(os.path.join(H, "news90.json"), "w", encoding="utf-8", newline="\n"), ensure_ascii=False, separators=(",", ":"))
print("days", span[0], span[-1], len(span), "categories", len(daily), "countries", len(out["country_category"]))
