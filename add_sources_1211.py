#!/usr/bin/env python3
"""One-off, safe to re-run: adds the 40 sources the owner supplied on 2026-12-11 (all but the Argos briefing) to sources_catalog.json,
and prints the feeds wired into update_cyber_rss.py. Standard library only."""
import json, os
H = os.path.dirname(os.path.abspath(__file__)); P = os.path.join(H, "sources_catalog.json")
G = {"Start": "Linked references", "Fortra": "Linked references", "ARTEX": "Linked references", "Cairn": "Linked references", "Intersolve": "Linked references", "Patches": "Linked references"}
L = [("CISA Known Exploited Vulnerabilities catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Start"),
("MITRE ATT&CK: Cobalt Group", "https://attack.mitre.org/groups/G0080", "Start"),
("SecurityWeek: Cobalt Strike licences revoked after Fortra incident", "https://www.securityweek.com/cobalt-strike-licenses-revoked-after-mysterious-fortra-security-incident/amp/", "Fortra"),
("BleepingComputer: Fortra revokes all Cobalt Strike licence keys", "https://bleepingcomputer.com/news/security/fortra-revokes-all-cobalt-strike-license-keys-after-cyberattack", "Fortra"),
("Help Net Security: Cobalt Strike licences revoked", "https://www.helpnetsecurity.com/2026/12/08/cobalt-strike-license-revoked-security-incident/", "Fortra"),
("The Record: Fortra revokes Cobalt Strike licences after AI-driven incident", "https://therecord.media/fortra-revokes-cobalt-strike-licenses-ai-driven-incident", "Fortra"),
("The Record: Malicious Cobalt Strike use down", "https://therecord.media/malicious-cobalt-strike-use-down", "Fortra"),
("SecurityWeek: Cobalt Strike abuse dropped 80% in two years", "https://www.securityweek.com/cobalt-strike-abuse-dropped-80-in-two-years/", "Fortra"),
("SecurityWeek: GoAnywhere MFT zero-day exploited in ransomware attacks", "https://www.securityweek.com/fortra-goanywhere-mft-zero-day-exploited-in-ransomware-attacks/", "Fortra"),
("Microsoft Security Blog: Active exploitation of CVE-2025-10035 in GoAnywhere MFT", "https://microsoft.com/en-us/security/blog/2025/10/06/investigating-active-exploitation-of-cve-2025-10035-goanywhere-managed-file-transfer-vulnerability", "Fortra"),
("Fortra advisory FI-2026-021, GoAnywhere MFT", "https://www.fortra.com/security/advisories/product-security/fi-2026-021", "Fortra"),
("Canadian Centre for Cyber Security alert AV26-1228 (via DefconLevel)", "https://www.defconlevel.com/alert/2026-12-03-fortra-security-advisory-av26-1228", "Fortra"),
("Vectra AI: ARTEX in real attacks, three campaigns since September", "https://www.vectra.ai/blog/artex-in-real-attacks-three-campaigns-since-september", "ARTEX"),
("CrowdStrike: VAPOR PANDA uses AI-driven ARTEX to scale a global espionage campaign", "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/", "ARTEX"),
("BleepingComputer: Chinese hackers use ARTEX AI against 200 orgs", "https://bleepingcomputer.com/news/security/chinese-hackers-use-artex-ai-in-automated-attacks-against-200-orgs", "ARTEX"),
("Forkast: CrowdStrike reports VAPOR PANDA used ARTEX against 200 organizations", "https://forkast.news/crowdstrike-reports-vapor-panda-used-artex-against-200-organizations/", "ARTEX"),
("CSO Online: China-linked hackers used agentic AI against 2,250 Microsoft 365 tenants", "https://www.csoonline.com/article/4239028/china-linked-hackers-used-agentic-ai-in-attack-on-2-250-microsoft-365-tenants.html", "ARTEX"),
("Dark Reading: Microsoft on Storm-0940 and the ConnectWise supply-chain attack", "https://darkreading.com/cyberattacks-data-breaches/microsoft-storm-0940-connectwise-supply-chain-attack", "ARTEX"),
("T-Minus 365: Securing third-party applications in Microsoft 365", "https://tminus365.com/secure-third-party-applications-microsoft-365/", "ARTEX"),
("Zscaler ThreatLabz: China-nexus actor weaponizes Cairn", "https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack", "Cairn"),
("BleepingComputer: Hackers use autonomous AI tool Cairn to find a zero-day (Amazon's report)", "https://bleepingcomputer.com/news/security/hackers-use-autonomous-ai-tool-cairn-to-find-zero-day-take-over-server", "Cairn"),
("Dark Reading: AI agents go from flaw discovery to root access in 11 minutes", "https://darkreading.com/cyberattacks-data-breaches/ai-agents-flaw-discovery-root-access-11-minutes", "Cairn"),
("Notebookcheck: Cairn AI agents took over a server via a zero-day flagged by CISA", "https://notebookcheck.net/Cairn-AI-agents-took-over-server-via-zero-day-flagged-by-CISA.1458774.0.html", "Cairn"),
("secnews.gr: MONAI Label zero-day and Cairn", "https://www.secnews.gr/en/752874/monai-label-zero-day-cairn/", "Cairn"),
("Feedly: CVE-2026-21229, Power BI Report Server", "https://feedly.com/cve/CVE-2026-21229", "Cairn"),
("MSRC advisory for CVE-2026-65811", "https://msrc.microsoft.com/csaf/advisories/2026/msrc_cve-2026-65811.json", "Cairn"),
("IO+: Card data copied from Intersolve", "https://ioplus.nl/en/posts/card-data-copied-from-intersolve", "Intersolve"),
("NL Times: Intersolve gift cards remain unavailable, customer funds safe", "https://nltimes.nl/2026/12/05/intersolve-gift-cards-remain-unavailable-cyberattack-customer-funds-safe", "Intersolve"),
("Cybernews: Gift cards won't work at major retailers after cyber incident", "https://cybernews.com/news/intersolve-hack-dutch-gift-card-outage/", "Intersolve"),
("Selectra: Cartes cadeaux 2026, cyberattaque Intersolve", "https://selectra.info/telecom/actualites/marche/cartes-cadeaux-2026-cyberattaque-intersolve", "Intersolve"),
("Banken.nl: Hack at Intersolve puts banks on alert", "https://www.banken.nl/nieuws/amp/27677/hack-bij-betaalinstelling-intersolve-zet-ook-banken-op-scherp", "Intersolve"),
("Help Net Security: Cloud-based techniques in gift-card fraud (Jingle Thief)", "https://www.helpnetsecurity.com/2025/10/22/cloud-based-techniques-gift-card-fraud/", "Intersolve"),
("Intel 471: Black Fraud Day and beyond", "https://www.intel471.com/blog/white-paper-preview-black-fraud-day-and-beyond", "Intersolve"),
("CrowdStrike: December 2026 Patch Tuesday analysis", "https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/", "Patches"),
("Apache announcement on oss-security", "https://openwall.com/lists/oss-security/2026/12/09/29", "Patches"),
("Web Hosting Today: Apache fixes a critical HTTP/2 flaw", "https://webhosting.today/2026/11/12/apache-fixes-a-critical-http-2-flaw-on-hosting-servers-the-panel-setup-decides-who-is-exposed/", "Patches"),
("Impress Watch: Adobe's December bulletins", "https://forest.watch.impress.co.jp/docs/news/2163058.html", "Patches"),
("PC-Welt: Adobe closes critical gaps in ColdFusion, AEM and Dreamweaver", "https://www.pcwelt.de/article/3309295/adobe-stopft-kritische-lucken-in-coldfusion-aem-und-dreamweaver.html", "Patches"),
("BleepingComputer: Ivanti warns of max-severity ITSM remote code execution flaw", "https://bleepingcomputer.com/news/security/ivanti-warns-of-max-severity-itsm-remote-code-execution-flaw", "Patches"),
("MS-ISAC advisory 2026-148: Ivanti products", "https://cisecurity.org/advisory/multiple-vulnerabilities-in-ivanti-products-could-allow-for-remote-code-execution_2026-148", "Patches")]
FEEDS = [("Vectra AI blog RSS", "https://www.vectra.ai/blog/rss.xml", "Feed address read from the footer of Vectra's own blog page; robots.txt allows it", "in use"),
("Zscaler ThreatLabz RSS", "https://www.zscaler.com/blogs/feeds/security-research", "Feed address read from the share tools on Zscaler's own blog page", "in use"),
("Banken.nl RSS", "https://www.banken.nl/rss/banken_rssfeed.xml", "Dutch banking news; feed address advertised on Banken.nl's own page", "in use")]
d = json.load(open(P, encoding="utf-8")); have = {x["url"].rstrip("/") for x in d["sources"]}; n = 0
for name, u, g in L:
    if u.rstrip("/") in have: continue
    d["sources"].append({"name": name, "url": u, "group": "Linked references", "what": "Source for the December 2026 ARTEX / Fortra story (added by the owner 2026-12-11). Headline and link only; copyright stays with the publisher.", "access": "Open web page; not fetched by Argos except through the outlet's public feed where one is listed", "use": "Reference for the " + g + " thread of the December 2026 story", "status": "catalogued"}); n += 1
for name, u, what, st in FEEDS:
    if u.rstrip("/") in have: continue
    d["sources"].append({"name": name, "url": u, "group": "Business and world news" if "Banken" in name else "Linked references", "what": what, "access": "Open public RSS; headline and link only", "use": "Cyber news feed (update_cyber_rss.py)", "status": st}); n += 1
tmp = P + ".tmp"; json.dump(d, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, indent=1); os.replace(tmp, P)
print("catalog: %d entries added, %d total" % (n, len(d["sources"])))
