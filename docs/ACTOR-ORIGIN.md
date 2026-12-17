# Actor country of origin and state sponsor

`actor_origin.json` carries two separate, **reported** fields per actor. Both are what public sources attribute, not proof.

| Field | Meaning |
|---|---|
| `cc` | Country the actor is said to operate from |
| `sp` | State said to sponsor the actor (MISP, from Council on Foreign Relations data) |

`sp` is present only when a source names a state. A missing `sp` means "not listed", never "not state-run". The two can differ
(a crew based in one country, backed by another), so the Actors page should label them separately.
Built by `build_actor_origin.py` (stdlib only). It does not change `actor_links.json` or any page, and it is not wired into
`update_all.py` yet.

## Sources and licence

| Source | Use | Licence |
|---|---|---|
| MISP galaxy, threat-actor cluster `country` (already cached in `misp_cache/`) | Main source | CC0 1.0 |
| ThreatActor.info actor records (github.com/WellKnitTech/ThreatActor.info) | Only records **not** marked CC BY-NC-SA | Unlicense |
| MITRE ATT&CK group ids | Join key | (c) The MITRE Corporation, reproduced with permission |

ThreatActor.info marks about 640 of its country records CC BY-NC-SA 3.0 (non-commercial, share-alike). That does not fit the
project's Apache-2.0 rule, so those records are skipped and never copied.

## Result (built 2026-12-16)

| Measure | Count |
|---|---|
| ATT&CK groups | 178 |
| Groups with a country (`cc`) | 112 |
| Groups with a named state sponsor (`sp`) | 54 |
| Groups where sources disagree | 0 |
| Other actors with a country (not in ATT&CK) | 771 |
| Other actors with a named sponsor | 29 |

## Rules

- A MISP cluster goes to an ATT&CK group by its own name first, then by a synonym that points at exactly one group.
- When several clusters match one group, only the one sharing the most names speaks for it. This stops name clashes, such as Microsoft's IRIDIUM (Sandworm) versus MISP's separate Iranian IRIDIUM cluster. If the best clusters still disagree, the group gets no country and is listed under `conflicts`.
- ThreatActor.info records join by MITRE group id (exact).
- Sources that disagree leave the group without a country and list it under `conflicts`.
- `Unknown`, `Various` and names with no ISO 3166 code are skipped and counted under `skipped`.

## Rebuild

```
python3 build_actor_origin.py --ta /path/to/ThreatActor.info/_data/actors
python3 tests/test_actor_origin.py
```

Without `--ta` the ThreatActor.info entries from the last run are kept.

## Known limits

- 66 of 178 ATT&CK groups have no country because no usable source gives one. They stay blank rather than guessed.
- Some attributions are contested (for example Strider is listed as US). Show the country as "reported", with its source.
- Several sources copy each other, so agreement between them is weaker evidence than it looks.
- In the current data the sponsor never differs from the origin, so the two fields agree wherever both exist. The split matters for future data.
- The Actors page shows a country chip on each group that has a reported origin, a "Reported origin / Reported sponsor" line in the open card (each country links to the Data Lab), a country filter, and country names in the search box. It reads `actor_origin.json` in the browser; if that file is missing the page works as before, without tags. The 66 groups with no country carry no chip. The filter also matches reported sponsors. `actors.html?cc=KP` preselects a country when the page is opened directly in the frame. The Data Lab does (below).

## In the Data Lab

`datalab_search.js` loads `actor_origin.json` and draws a **reported origin / reported sponsor** link from an actor to a country.

- Searching a country (for example Iran) adds the actors reported for it, ATT&CK groups first, up to 24.
- Searching an actor (for example APT28) adds its country, and links it to any country already in the graph.
- The line is teal and dashed, with its own legend entry. It is counted separately from documented ATT&CK and CISA links.
- Confidence is capped at Medium: one source is 0.5, two sources 0.6. Sources copy each other, so it is never High.
- The panel and the briefing export say "reported by public sources, not proof", and the label notes when no sponsor is listed.
- These links are not chance-tested; they come from a data file, not from co-mention counts.
