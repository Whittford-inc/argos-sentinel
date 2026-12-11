#!/usr/bin/env python3
"""Folds the local Llama tags (C:\\Argos\\bulk\\tags\\*.jsonl, written by llm_retag.py) into a small site file llm_news_tags.json.
Counts by label, day, country and domain; newest tagged headlines per label. Standard library only. Headlines and links only."""
import os, json, collections as C, time
B = os.environ.get("ARGOS_BULK") or r"C:\Argos\bulk"; H = os.path.dirname(os.path.abspath(__file__))
rows = []
td = os.path.join(B, "tags")
if os.path.isdir(td):
    for f in sorted(os.listdir(td)):
        if f.endswith(".jsonl"):
            for line in open(os.path.join(td, f), encoding="utf-8"):
                try: r = json.loads(line); r["cat"] = f[:-6]; rows.append(r)
                except Exception: pass
if not rows: raise SystemExit("llm tags: nothing tagged yet")
w = lambda r: r.get("n", 1)
by = C.Counter(); day = C.defaultdict(C.Counter); cc = C.defaultdict(C.Counter); dom = C.Counter(); lang = C.Counter()
for r in rows:
    by[r["l"]] += w(r); day[r["p"][:10]][r["l"]] += w(r); cc[r["c"]][r["l"]] += w(r)
    if r["l"] != "not_cyber": dom[r["d"]] += w(r)
rows.sort(key=lambda r: r["p"], reverse=True)
latest = {l: [{"t": r["t"], "u": r["u"], "p": r["p"], "c": r["c"], "d": r["d"], "n": w(r)} for r in rows if r["l"] == l][:60] for l in ("incident", "vuln", "actor", "policy", "industry")}
conf = [(c, sum(v.values()), v["not_cyber"]) for c, v in cc.items() if sum(v.values()) >= 30]
out = {"built": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "model": "local Llama via Ollama (llama3.1:8b)",
       "note": "Machine labels from the headline only (incident, vuln, actor, policy, industry, not_cyber). Drafted by a small local model, so expect mistakes; open the source before relying on any item. Articles come from the 90-day geotagged news dataset (GDELT metadata).",
       "tagged_titles": len(rows), "tagged_articles": sum(w(r) for r in rows), "labels": dict(by),
       "newest_tagged": rows[0]["p"], "oldest_tagged": rows[-1]["p"],
       "by_day": {d: dict(v) for d, v in sorted(day.items())},
       "countries": sorted(({"c": c, "n": sum(v.values()), "cyber": sum(v.values()) - v["not_cyber"], "incident": v["incident"]} for c, v in cc.items() if sum(v.values()) >= 10), key=lambda x: -x["cyber"])[:40],
       "domains": dom.most_common(25), "latest": latest}
tmp = os.path.join(H, "llm_news_tags.json.tmp"); json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":")); os.replace(tmp, os.path.join(H, "llm_news_tags.json"))
print("llm tags: %d titles (%d articles) -> llm_news_tags.json" % (len(rows), out["tagged_articles"]))
