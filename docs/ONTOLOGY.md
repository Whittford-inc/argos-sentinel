# Ontology (draft v0, extends argos_entities.py; not yet implemented in code)
Objects: Actor, Alias, Campaign, Malware/Tool, Technique, Vulnerability (CVE), Indicator (IP, domain, hash, URL, port), Sector, Country, Victim/Org, Article/Source.
Links: uses, targets, attributed-to, aliased-as, exploits, hosted-on, shares-infrastructure-with, reported-in, mentions, sponsored-by, originates-from.
Every object and link carries: sources (URL, date), first/last seen, confidence, and a link kind: documented (a source states it), tested (we checked it
against data with a stated test), lead (co-mention or inference). A lead is never promoted to documented by counting.
## Already in the repo
| Link | File | Kind |
|---|---|---|
| actor uses technique / tool | actor_links.json (ATT&CK) | documented |
| aliased-as | actor_links.json, misp_cache | documented |
| originates-from / sponsored-by | actor_origin.json | documented as *reported*, not proof |
| reported-in (actor to article) | actor_reporting.json | lead (whole-word co-mention) |
| actor and CVE together | convergence.json actor_cve | lead; documented only if a primary publisher is in the evidence |
## Rules
Resolution keys come from argos_entities.canon/Registry. Never merge on weak evidence: ambiguous aliases (one alias, two actors) are dropped from matching and shown as possible duplicates.
Hubs (CDNs, cloud, popular domains, benign hashes, private and reserved IPs) are down-weighted before any shared-infrastructure link is scored; such links read "inferred, not proof".
