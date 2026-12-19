# Export (argos_export.js, export.html)
Pure-JS module, no network, works in the browser and node. Formats: STIX 2.1 bundle (intrusion-set, attack-pattern, malware/tool, report, relationship), MISP event (galaxy tags, link attributes, to_ids false), ATT&CK Navigator layer 4.5 (score = selected groups using the technique), CSV (formula-injection guard).
Honesty rules: derived correlations export as `related-to`, confidence 15, "INFERRED, NOT PROOF"; reported origin goes in `x_argos_` properties; articles without a source URL are skipped; no indicators exist in the data yet so none are exported.
Limits: ATT&CK version in the Navigator layer is fixed ("16") and IDs are deterministic (FNV-based, UUID-5 shaped, not true SHA-1 UUIDv5). Tests (tests/export.test.js) check the structure of each format against the spec's required properties, not the official JSON schema (not available offline).
Selection lives in the URL (`export.html#g=G0008,G0046`).
