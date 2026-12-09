#!/usr/bin/env python3
"""Keeps wire_log.json: every news, legal and exploited-vulnerability item the site has shown, with the hour
Argos first saw it. The map's news wire uses it for hourly Rewind. Standard library only.
Items present on the very first run are stamped with their own date; new ones get the current hour (UTC)."""
import json,os,datetime as dt
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
def load(f,d):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception:return d
now=dt.datetime.now(dt.timezone.utc).replace(minute=0,second=0,microsecond=0);NOW=now.strftime("%Y-%m-%dT%H:00:00Z")
log=load("wire_log.json",{});items=log.get("items",{});first=not items
cands=[]
today=now.date()
for v in (load("kev.json",{}).get("vulnerabilities") or []):
    d=v.get("dateAdded","")
    try:age=(today-dt.date.fromisoformat(d)).days
    except Exception:continue
    if age<=30:cands.append({"d":d,"c":"Exploited","h":"%s %s (%s)"%(v.get("vendorProject",""),v.get("product",""),v.get("cveID","")),"u":"https://nvd.nist.gov/vuln/detail/"+v.get("cveID",""),"s":"CISA KEV"})
from country_aliases import is_noise
for x in [y for y in load("world_news.json",[]) if not is_noise(y.get("h",""))]:
    if x.get("h"):cands.append({"d":x.get("d",""),"c":x.get("c") or "World","h":x["h"],"u":x.get("u",""),"s":x.get("u","").split("/")[2].replace("www.","") if x.get("u","").startswith("http") else ""})
for x in load("legal_items.json",[])[:40]:
    if x.get("h"):cands.append({"d":x.get("d",""),"c":"Legal","h":x["h"],"u":x.get("u",""),"s":x.get("u","").split("/")[2].replace("www.","") if x.get("u","").startswith("http") else ""})
added=0
CUT=(now-dt.timedelta(days=45)).strftime("%Y-%m-%d")
for c in cands:
    if c["d"] and c["d"]<CUT:continue
    k=c["c"]+"|"+c["h"].lower()[:60]
    if k in items:continue
    f=(c["d"]+"T00:00:00Z") if first and c["d"] else NOW
    if f>NOW:f=NOW
    items[k]=dict(c,f=f);added+=1
cut=(now-dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:00:00Z")
items={k:v for k,v in items.items() if v["f"]>=cut or v["d"]>=cut[:10]}
json.dump({"updated":NOW,"items":items},open(P("wire_log.json"),"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
print("wire log:",len(items),"items,",added,"new this run (",NOW,")")
