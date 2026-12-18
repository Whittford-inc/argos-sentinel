#!/usr/bin/env python3
"""Builds analyze_fixtures/ctx_<category>.txt: every rule's example placed among ordinary, harmless filler lines, so the rules are
also tested inside realistic surrounding text (not only on their own one-line example). Writes analyze_fixtures/ctx_expected.json.
Run from the site folder:  python tests/make_ctx_fixtures.py        (standard library only; deterministic output)"""
import json, os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
cfg = json.load(open(os.path.join(ROOT, "analyze_rules.json"), encoding="utf-8"))
FILL = [
    "# housekeeping notes for the nightly job",
    "echo \"starting report\"",
    "Write-Host 'collecting file names'",
    "print('reading the config file')",
    "// end of the helper section",
    "REM this section only prints a message",
    "$total = 0",
    "for i in 1 2 3; do echo $i; done",
    "x = [1, 2, 3]",
    "' sample comment line",
]
groups = {}
for r in cfg["rules"]:
    groups.setdefault(r["cat"], []).append(r)
exp = {}
d = os.path.join(ROOT, "analyze_fixtures")
os.makedirs(d, exist_ok=True)
for cat in sorted(groups):
    lines = ["# Argos analyzer context fixture for category: " + cat + ". Harmless text only; nothing here is a working sample."]
    for i, r in enumerate(groups[cat]):
        lines.append(FILL[(i * 3) % len(FILL)])
        lines.append(FILL[(i * 3 + 1) % len(FILL)])
        lines.extend(r["ex"].split("\n"))
        lines.append(FILL[(i * 3 + 2) % len(FILL)])
    name = "ctx_%s.txt" % cat.replace(" ", "_")
    with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    exp[name] = [r["id"] for r in groups[cat]]
with open(os.path.join(d, "ctx_expected.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(exp, f, indent=1)
print("%d context fixtures for %d rules" % (len(exp), len(cfg["rules"])))
