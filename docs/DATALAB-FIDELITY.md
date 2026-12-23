# Data Lab: how links are made, and what changed

This covers the fidelity work on the Data Lab, the link graph and the two builders that feed them. It is separate from the visual redesign in `REDESIGN.md`.

## What was wrong

| Area | Problem found | Effect |
|---|---|---|
| Search | Substring matching ("uk" inside "ukraine", "ice" inside "police") | Counts inflated 2x to 38x for short terms |
| Names | One entity kept under many spellings (LockBit 2.0, 3.0, LockBit5) | Links split, counts understated |
| Pairs | Co-mention counted without a chance check | Common names looked linked to everything |
| Copies | One headline syndicated to 20 sites counted 20 times | A single story looked like a pattern |
| Outlets | Publisher named in its own articles counted as a mention | Self-links |
| Catalogue rows | Satellites, infrastructure and similar reference rows paired | Spurious links |
| Claims | Leak-site claims drawn like documented links | Overstated certainty |
| Lead/lag | Textbook noise band on raw counts | 63 to 100% of unrelated series flagged |

## How a link is now decided

1. **Match** whole words only. Plurals and possessives allowed. A short number suffix is allowed (lockbit5). IPs, CVEs and hashes must match in full. Typed short names (US, UK, ICE) need capitals.
2. **Name** through one registry (`datalab_fidelity.js`, twin in `argos_entities.py`). Spellings fold to one key. A one-word brand that is also an everyday word needs cyber or ransomware context.
3. **Count** items, not copies. Duplicate headlines collapse, publishers are counted by registrable domain, and catalogue rows are excluded.
4. **Test** each pair: signed G-squared against the corpus, chi-squared (1 df) p-value, Benjamini-Hochberg false discovery rate at 5%. Marked "tested" only with q < 0.05, lift > 1 and at least 5 items.
5. **Label** the link by kind and confidence. Kinds: documented (ATT&CK, CISA KEV), leak-site claim (orange), tested text link, lead. Confidence depends on items, publishers, recency and test result, and is capped below High when untested or from one publisher.
6. **Wording** relations (who did what to whom) come from fixed rules with direction, denial and "alleged" handling. They are labels on a link, not evidence on their own.

Lead/lag on the chart tab uses log counts, weekday means removed, and a noise band set from the strongest of 15 lag bars (Bonferroni z 2.935; spread is the larger of a circular-shift estimate and a memory-adjusted 1/sqrt(nEff)).

## Measured effect

| Check | Before | After |
|---|---|---|
| "uk" items | 3,941 | 2,158 |
| "us" items | 36,267 | 20,616 |
| "apt" items | 589 | 27 |
| "ice" items | 6,696 | 176 |
| Unrelated series flagged by lead/lag (simulated, 90 days, 600 trials) | 100% | 4.2% |
| Same-day grid false flags | not measured | 5.3% |
| Real 3-day lead found | not measured | 100% |

Calibration on the one checkable set (CVE with vendor): High 100% (8 of 8), Medium 92% (113 of 123), Low 93% (51 of 55). The bands do not separate there. The key panel shows these figures; do not read the band as a probability.

## Reported origin and sponsor links

A fifth link kind: an actor linked to the country it is said to operate from, or the state said to sponsor it, from `actor_origin.json`
(see `ACTOR-ORIGIN.md`). Teal dashed line, confidence capped at Medium, labelled "reported, not proof".

## Display

Two-pane workbench: graph left, details right (stacks below about 1040 px). Graph height follows the window. Toolbar with a "More tools" panel. Arrowheads show direction. Line weight steps are absolute, so widths mean the same thing across searches. Layout warm-starts so filters move circles little (median 23 px, worst case 73 px in testing).

Exports (CSV, JSON) carry publishers, wording type, chance-check fields and weekly counts.

## Files

| File | Role |
|---|---|
| `datalab_fidelity.js` | Matching, registry, statistics, calibration, lead/lag |
| `datalab_search.js` | Query graph, scoring, drawing, panels, exports |
| `datalab.html` | Workbench styles, chart tab grid and lead/lag |
| `datalab_3d.js` | 3D view reads the same link ends and palette |
| `graph.html` | Tolerant name lookup, weekly sparkline, q-values |
| `argos_entities.py` | Python twin of the registry |
| `build_graph.py` | Merged spellings, de-duplication, all-pairs scoring, weekly counts |
| `build_tone_edges.py` | Shared keys, everyday-word guard, duplicate skipping |
| `tests/` | Node and Python tests (below) |

`update_all.py`, CI and JSON schemas were not touched.

## Tests

Run from the repo root:

```
node tests/datalab_fidelity.test.js        # 52 checks
python3 tests/test_entities.py             # 2,167 checks (vectors from make_entity_vectors.js)
python3 tests/test_build_graph.py
python3 tests/test_build_tone_edges.py
```

Last run: all pass. Browser pass: nine searches at 1440x900, five sizes from 390 to 2560 wide, 14 interactions, no console errors. Site `selftest.py`: 12 ok, 3 warn, 0 fail (unchanged).

## Known limits

- Builders were tested only on synthetic archives. The real archive is on the owner's PC; rebuild `graph/*` and `tone_edges.json` there and re-check.
- Few text links pass the chance test (0 to 12 per graph). Most links are leads, and are labelled so.
- Confidence bands do not separate on the CVE check above.
- Saved pins, blocklists and snapshots are migrated through `mig()`; some old keys may not match. localStorage key names are unchanged.
- Toggling a filter shifts layout slightly.
- Wording relations are rule-based and miss phrasing outside the rules.

## Not done

Nothing here is pushed. Pushing waits for the owner.
