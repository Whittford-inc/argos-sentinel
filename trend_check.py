import json, statistics as st, collections as C
from datetime import date

load = lambda f: json.load(open(f, encoding="utf-8-sig"))

# KEV: monthly volume and remediation window
months = C.defaultdict(list)
for v in load("kev.json")["vulnerabilities"]:
    gap = (date.fromisoformat(v["dueDate"]) - date.fromisoformat(v["dateAdded"])).days
    months[v["dateAdded"][:7]].append(gap)
print("month    adds  median_days  share<=3d")
for m in sorted(months)[-13:]:
    g = months[m]
    print(f"{m}  {len(g):4}  {st.median(g):11}  {sum(x <= 3 for x in g)/len(g):.0%}")

# Ransomware: latest 7 days against the prior 28, with raw counts
print("\nseries  last7  expected")
for key, s in load("datalab.json")["series"].items():
    if key.startswith("rw:") and key != "rw:active":
        v = s["v"]
        last, base = sum(v[-7:]), sum(v[-35:-7]) / 4
        if last >= 15 and last >= 2 * base:
            print(key, last, round(base, 1))

# Concentration: top group per country over the 30-day totals.
by = C.defaultdict(C.Counter)
for r in load("threat_feeds.json")["feeds"]["ransomware"]["items"]:
    if r.get("k") != "group" and r.get("country"):
        by[r["country"]][r["g"]] += r.get("n", 1)
print("\ncountry  claims_30d  top_group  share")
for cc, c in sorted(by.items(), key=lambda x: -sum(x[1].values()))[:8]:
    g, n = c.most_common(1)[0]
    print(cc, sum(c.values()), g, f"{n/sum(c.values()):.0%}")
