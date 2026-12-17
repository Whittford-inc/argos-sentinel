# Actor country of origin

`actor_origin.json` tags threat actors with a **reported** country of origin. It is what public sources attribute, not proof.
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
| Groups with a country | 112 |
| Groups where sources disagree | 0 |
| Other actors with a country (not in ATT&CK) | 771 |

## Rules

- A MISP cluster goes to an ATT&CK group by its own name first, then by a synonym that points at exactly one group.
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
- Nothing displays the country yet.
