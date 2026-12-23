"""Keeps the Hunt page's story list in step with stories.json.

Hunt (hunt.html) shows Coldtrail, kept in vendor/coldtrail. It needs only each story's id, title, date and
ATT&CK techniques, so this writes that small list. Its rules and indicators are refreshed from the
Coldtrail project, not here: see docs/HUNT.md. Stdlib only."""
import json, os, re
B = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(B, "vendor", "coldtrail", "data", "stories.json")

def main():
    with open(os.path.join(B, "stories.json"), encoding="utf-8") as f: stories = json.load(f)["stories"]
    with open(OUT, encoding="utf-8") as f: old = json.load(f)
    packed = {s["id"]: s.get("n", 0) for s in old["stories"]}  # indicators already in the packed list
    new = []
    for s in stories:
        ids = sorted({m for x in s.get("frameworks") or [] for m in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(x.get("id", "")))})
        if ids: new.append({"id": s["id"], "title": s["title"], "date": str(s.get("updated", ""))[:10], "t": ids, "n": packed.get(s["id"], 0)})
    new.sort(key=lambda s: s["date"], reverse=True)
    if new == old["stories"]: print(f"hunt stories: {len(new)}, no change"); return
    old["stories"] = new; tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(old, f, separators=(",", ":"), ensure_ascii=False); f.write("\n")
    os.replace(tmp, OUT); print(f"hunt stories: {len(new)} written")

if __name__ == "__main__": main()
