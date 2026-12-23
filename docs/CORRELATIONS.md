# Derived correlations (build_correlations.py -> correlations.json)
Every link is **inferred, not proof**. Shared techniques or tools do not show a common operator; the label says so on each link.
## Method
Inputs: `actor_links.json` (ATT&CK groups, techniques, software), `actor_origin.json` (reported origin), `actor_reporting.json` (articles naming each actor).
- Rarity weight per technique or tool: ln(N/df) over the 178 groups. Tools count 1.5x.
- Hubs excluded: techniques used by more than 30% of groups (11 now), tools used by 10% or more (Cobalt Strike, Impacket, Mimikatz, Net, PsExec now). They are listed in `hubs`.
- A pair is a candidate with 3 or more shared non-hub techniques, or 1 or more shared non-hub tool, or a shared article.
- Score (0-100) = 100 x overlap coefficient (shared weight / the smaller group's weight) x evidence guard min(1, shared weight / 15), plus 5 points per shared article (max 3).
  One kind of evidence alone never scores above 70. Links under 35 are dropped. Top 4 links per actor are kept.
- Confidence "medium" needs score 60+ and 8+ shared items; otherwise "low".
- Context only (never creates a link): both reported from the same country or sponsor (reported, not proof); different reported origins are shown side by side as "origin_conflict".
- Alias clashes (a name listed by two groups) become `duplicates` (possible duplicate, not merged) and are never scored as a link.
- Every link stores `parts` (points per component), `norm`, the rule, a plain "why", and sources (both ATT&CK group pages plus one URL per shared item). The build fails if a link has fewer than 2 sources, a breakdown that does not add up, or a kind other than inferred.
## Limits and failure modes
- ATT&CK usage lists are uneven: well-documented groups look similar to many others. Overlap coefficient favours small groups; the evidence guard and 70 cap reduce that but do not remove it.
- Only ATT&CK-tracked groups (178) are linked. MISP-only actors have no technique data.
- Article overlap is whole-word name co-mention (a lead). Currently few groups have reporting, so it rarely fires.
- Not yet built: shared indicators, shared CVEs, shared targets (needs sourced indicator and victimology data), temporal co-occurrence.
- Skeptic notes from the first run: Carbanak-FIN7 (known overlap) tops the list, which is a sanity check; technique-only pairs such as Stealth Falcon-OilRig deserve a source check before anyone cites them.
