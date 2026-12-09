#!/usr/bin/env python3
"""Pulls the map's embedded layer data out of globe.html into layers/*.json.
Standard library only. Re-run after globe.html changes:  python3 export_layers.py
The data is a snapshot from when globe.html was compiled (see asof in layers/index.json)."""
import re,base64,zlib,json,os,sys
HERE=os.path.dirname(os.path.abspath(__file__));OUT=os.path.join(HERE,"layers");os.makedirs(OUT,exist_ok=True)
s=open(os.path.join(HERE,"globe.html"),encoding="utf-8").read()
blobs={}
for m in re.finditer(r'(\w+)=(?:JSON\.parse\()?se\("([A-Za-z0-9+/=]+)",(\d+)\)',s):
    raw=zlib.decompress(base64.b64decode(m.group(2)+"=="),-15)
    if len(raw)!=int(m.group(3)):continue
    try:blobs[m.group(1)]=json.loads(raw)
    except ValueError:pass  # binary land mask, not a data layer
T=next(v for v in blobs.values() if isinstance(v,dict) and "layers" in v and "pts" in v)
man=[];dump=lambda n,d:json.dump(d,open(os.path.join(OUT,n+".json"),"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
def add(n,label,d,kind="",asof="",src=None,ref=None):
    dump(n,d);man.append({"file":"layers/%s.json"%n,"label":label,"kind":kind,"asof":asof,"src":src or [],"bytes":os.path.getsize(os.path.join(OUT,n+".json"))})
meta={k:v for k,v in T.items() if isinstance(v,str) and len(v)<200};add("meta","Map snapshot timestamps",meta,"meta",T.get("asof",""))
add("layer_definitions","Layer definitions (labels, kinds, sources)",T["layers"],"meta",T.get("asof",""))
LAB={k:v["label"] for k,v in T["layers"].items()}
KEYMAP={"pts":"Point layers (ransomware, botnet C2, actors, conflict, unrest, quakes, fires, disasters, outages and more; first field is the layer key)"}
for k,v in T.items():
    if (isinstance(v,str) and len(v)<200) or k=="layers":continue
    if v in ([],{}):continue
    lab=KEYMAP.get(k) or LAB.get(k) or k
    L=T["layers"].get(k,{});add("map_"+k,lab,v,L.get("kind",""),L.get("asof",""),L.get("src"))
NAMES=[("bf","country_boundaries","Country boundary polygons and names (map geometry)"),("pc","news_by_country","News items by country"),("Pa","country_security_lists","Wanted persons, designated groups, sanctions, organised-crime and WB indicators by country"),("ru","weather_cyclones_precip","Tropical cyclones and precipitation"),("mt","country_reference","Country reference, World Bank, Wikidata and V-Dem series")]
for v,n,lab in NAMES:
    if v in blobs:
        d=blobs[v];a=d.get("asof","") if isinstance(d,dict) else "";add(n,lab,d,"country",a if isinstance(a,str) else "")
for f,lab in [("conflicts.json","Conflict alerts (also used by the Conflicts page)"),("kev.json","CISA KEV catalog"),("cams.json","Camera directory"),("bases.json","Military bases"),("world.json","World reference geometry"),("trade.json","Goods trade, top partners")]:
    if os.path.exists(os.path.join(HERE,f)):man.append({"file":f,"label":lab,"kind":"file","asof":"","src":[],"bytes":os.path.getsize(os.path.join(HERE,f))})
json.dump({"note":"Snapshot embedded in globe.html at compile time; not refreshed by refresh.py. The last six entries are the site's own data files: conflicts and KEV update with Refresh; cams, bases, world and trade are static.","layers":man},open(os.path.join(OUT,"index.json"),"w",encoding="utf-8"),ensure_ascii=False,indent=1)
print(len(man),"datasets,",sum(x["bytes"] for x in man)//1024,"KB")
