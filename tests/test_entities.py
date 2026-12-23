#!/usr/bin/env python3
"""Checks that argos_entities.py (the builders) gives every name the same key as datalab_fidelity.js (the page).
Run from the repo root:  python3 tests/test_entities.py     Standard library only. Exits 1 on any mismatch."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, ROOT)
import argos_entities as E
T = json.load(open(os.path.join(HERE, "entity_canon_tests.json"), encoding="utf-8")); R = E.Registry.load(ROOT); bad = []
for n, want in T["canon"]:
    got = E.canon(n)
    if got != want: bad.append(("canon", n, got, want))
for t, n, want in T["keys"]:
    got = R.key(t, n)
    if got != want: bad.append(("key", t + ":" + n, got, want))
for title, url, want in T["dup"]:
    got = E.dup_key(title, url)
    if got != want: bad.append(("dup", title, got, want))
for u, want in T["pub"]:
    if want is None: continue
    got = E.pub(u)
    if got != want: bad.append(("pub", u, got, want))
for a, g, lift, p in T["stats"]:
    G, L, P = E.g2(*a)
    if abs(G - g) > 1e-4 or abs(L - lift) > 1e-4 or abs(P - p) > max(1e-9, abs(p) * 2e-3): bad.append(("g2", a, (G, L, P), (g, lift, p)))   # p: erfc here, a 1e-7 approximation on the page
ps, qs = T["bh"]; got = E.bh(ps)
if any(abs(x - y) > 1e-7 for x, y in zip(got, qs)): bad.append(("bh", ps, got, qs))
for d, want in T["weeks"]:
    if E.week_of(d) != want: bad.append(("week", d, E.week_of(d), want))
n = len(T["canon"]) + len(T["keys"]) + len(T["dup"]) + len([1 for u, w in T["pub"] if w is not None]) + len(T["stats"]) + 1 + len(T["weeks"])
print("%d checks, %d mismatches" % (n, len(bad)))
for b in bad[:40]: print("  MISMATCH", b)
sys.exit(1 if bad else 0)
