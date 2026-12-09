#!/usr/bin/env python3
"""Download MITRE's official ATT&CK Enterprise data and write attack_techniques.json (technique name -> ID).
Ambiguous names (used by more than one technique) are left out. Needs internet. Then run build_news.py."""
import json,os,urllib.request,collections
d=os.path.dirname(os.path.abspath(__file__))
U="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
req=urllib.request.Request(U,headers={"User-Agent":"ArgosSentinel/1.0"})
objs=json.load(urllib.request.urlopen(req,timeout=120))["objects"]
by=collections.defaultdict(set)
for o in objs:
    if o.get("type")=="attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        for r in o.get("external_references",[]):
            if r.get("source_name")=="mitre-attack":by[o["name"]].add(r["external_id"])
out={n:next(iter(i)) for n,i in by.items() if len(i)==1}
json.dump(out,open(os.path.join(d,"attack_techniques.json"),"w",encoding="utf-8"),indent=0)
print(len(out),"techniques saved; run build_news.py")
