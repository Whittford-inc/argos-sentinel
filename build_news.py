#!/usr/bin/env python3
"""Builds news_data.json (every record tagged by category + geography) and the landing page index.html.
Run after build_brief.py. Folder-portable: uses its own folder."""
import json,os,re,datetime,collections,html
import attack_map as AM
B=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(B,f)
TODAY=datetime.date.fromisoformat(os.environ.get("ARGOS_DATE") or datetime.date.today().isoformat())
REG={"Afghanistan":"Asia-Pacific","Pakistan":"Asia-Pacific","China":"Asia-Pacific","Hong Kong":"Asia-Pacific","India":"Asia-Pacific","Indonesia":"Asia-Pacific","Japan":"Asia-Pacific","South Korea":"Asia-Pacific","Singapore":"Asia-Pacific","Thailand":"Asia-Pacific","Vietnam":"Asia-Pacific","Malaysia":"Asia-Pacific","Philippines":"Asia-Pacific","Bangladesh":"Asia-Pacific","Australia":"Asia-Pacific","New Zealand":"Asia-Pacific","Kazakhstan":"Asia-Pacific","Uzbekistan":"Asia-Pacific",
"Iran":"Middle East","Iraq":"Middle East","Israel":"Middle East","Palestine":"Middle East","Syria":"Middle East","Yemen":"Middle East","Saudi Arabia":"Middle East","United Arab Emirates":"Middle East","Oman":"Middle East","Jordan":"Middle East","Kuwait":"Middle East","Qatar":"Middle East","Turkey":"Middle East",
"Russia":"Europe","Ukraine":"Europe","Estonia":"Europe","Lithuania":"Europe","Serbia":"Europe","Sweden":"Europe","United Kingdom":"Europe","Germany":"Europe","France":"Europe","Italy":"Europe","Spain":"Europe","Netherlands":"Europe","Belgium":"Europe","Austria":"Europe","Poland":"Europe","Portugal":"Europe","Romania":"Europe","Slovakia":"Europe","Slovenia":"Europe","Switzerland":"Europe","Ireland":"Europe","Hungary":"Europe","Czechia":"Europe","Denmark":"Europe","Finland":"Europe","Norway":"Europe",
"United States":"North America","Canada":"North America","Mexico":"North America","Guatemala":"North America","Panama":"North America",
"Argentina":"Latin America","Brazil":"Latin America","Chile":"Latin America","Colombia":"Latin America","Ecuador":"Latin America","Peru":"Latin America",
"Greece":"Europe","Libya":"Africa","Egypt":"Africa","Morocco":"Africa","Mozambique":"Africa","Nigeria":"Africa","South Africa":"Africa","Côte d'Ivoire":"Africa","Algeria":"Africa","Angola":"Africa","Benin":"Africa","Botswana":"Africa","Burkina Faso":"Africa","Burundi":"Africa","Cameroon":"Africa","Cape Verde":"Africa","Central African Republic":"Africa","Chad":"Africa","Comoros":"Africa","DR Congo":"Africa","Democratic Republic of the Congo":"Africa","Republic of the Congo":"Africa","Congo":"Africa","Djibouti":"Africa","Equatorial Guinea":"Africa","Eritrea":"Africa","Eswatini":"Africa","Ethiopia":"Africa","Gabon":"Africa","Gambia":"Africa","Ghana":"Africa","Guinea":"Africa","Guinea-Bissau":"Africa","Ivory Coast":"Africa","Kenya":"Africa","Lesotho":"Africa","Liberia":"Africa","Madagascar":"Africa","Malawi":"Africa","Mali":"Africa","Mauritania":"Africa","Mauritius":"Africa","Namibia":"Africa","Niger":"Africa","Rwanda":"Africa","Senegal":"Africa","Seychelles":"Africa","Sierra Leone":"Africa","Somalia":"Africa","South Sudan":"Africa","Sudan":"Africa","Tanzania":"Africa","Togo":"Africa","Tunisia":"Africa","Uganda":"Africa","Zambia":"Africa","Zimbabwe":"Africa","Lebanon":"Middle East","Bahrain":"Middle East","Venezuela":"Latin America","Bolivia":"Latin America","Paraguay":"Latin America","Uruguay":"Latin America","Cuba":"Latin America","Haiti":"Latin America","Dominican Republic":"Latin America","Honduras":"Latin America","El Salvador":"Latin America","Nicaragua":"Latin America","Costa Rica":"Latin America","Guyana":"Latin America","Suriname":"Latin America","Jamaica":"Latin America","Trinidad and Tobago":"Latin America","Belarus":"Europe","Moldova":"Europe","Bulgaria":"Europe","Croatia":"Europe","Latvia":"Europe","Iceland":"Europe","Luxembourg":"Europe","Malta":"Europe","Cyprus":"Europe","Albania":"Europe","North Macedonia":"Europe","Montenegro":"Europe","Bosnia and Herzegovina":"Europe","Kosovo":"Europe","Czech Republic":"Europe","North Korea":"Asia-Pacific","Taiwan":"Asia-Pacific","Myanmar":"Asia-Pacific","Cambodia":"Asia-Pacific","Laos":"Asia-Pacific","Nepal":"Asia-Pacific","Sri Lanka":"Asia-Pacific","Mongolia":"Asia-Pacific","Papua New Guinea":"Asia-Pacific","Fiji":"Asia-Pacific","Kyrgyzstan":"Asia-Pacific","Tajikistan":"Asia-Pacific","Turkmenistan":"Asia-Pacific"}
rg=lambda c:REG.get(c,"Global / unassigned")
R=[]  # [date, cat, region, country, headline, summary, url]
# cyber: CISA KEV, last 90 days (no geography in the source)
kev=json.load(open(P("kev.json"),encoding="utf-8"))["vulnerabilities"]
for v in kev:
    d=datetime.date.fromisoformat(v["dateAdded"])
    if (TODAY-d).days<=90:
        r=v.get("knownRansomwareCampaignUse")=="Known"
        R.append([v["dateAdded"],"Cyber","Global / unassigned","",f'{v["vendorProject"]} {v["product"]} ({v["cveID"]})'+(" · ransomware" if r else ""),(v.get("shortDescription") or "")[:300],"vulns.html"])
# conflicts
cf=json.load(open(P("conflicts.json"),encoding="utf-8"))
for e in cf["r"]:
    ts=(e[2]+29946000)*60
    d=datetime.datetime.fromtimestamp(ts,datetime.timezone.utc).strftime("%Y-%m-%d")
    c=e[8] if len(e)>8 else ""
    R.append([d,"Conflict",rg(c) if c else "Global / unassigned",c,f'{cf["t"][e[3]]} · {e[5] or "location unspecified"}',f'Automated alert, confidence {e[6]}, {e[7]} report(s). Auto-classified, not verified.',"conflicts.html"])
# legal (jurisdiction-tagged)
for x in json.load(open(P("legal_items.json"),encoding="utf-8")):
    j=x.get("j","United States");R.append([x["d"],"Legal",rg(j) if j!="European Union" else "Europe",j,x["h"],x["s"],x["u"]])
# curated world and tech news (world_news.json). RULE: every item must carry a short summary (30 to 400 chars) and a country tag.
SC={}
bad=[]
from country_aliases import is_noise
for x in [y for y in json.load(open(P("world_news.json"),encoding="utf-8")) if not is_noise(y.get("h",""))]:
    if len((x.get("s") or "").strip())<30 or len(x["s"])>400 or not x.get("j"):bad.append(x.get("h","?"))
    j=x["j"];R.append([x["d"],x["c"],rg(j) if j!="Global / unassigned" else "Global / unassigned",j if j!="Global / unassigned" else "",x["h"],x["s"],x["u"]]);SC[(x["d"],x["c"],x["h"])]=x["sc"]
if bad:raise SystemExit("world_news.json: summary missing/too short/too long or no country for: "+"; ".join(bad))
# reference data (shown in Data view): trade + threat actors
tr=json.load(open(P("trade.json"),encoding="utf-8"))
for iso,x in tr["x"].items():
    n=tr["c"][iso][2];top=", ".join(tr["c"][b][2] for b,_ in x["p"][:3] if b in tr["c"])
    R.append([str(tr["y"]),"Trade",rg(n),n,f"{n}: exports US${x['t']:.0f}B",f"Top partners: {top}. Goods exports, {tr['y']}.","globe.html"])
ah=open(P("actors.html"),encoding="utf-8").read();m=re.search(r"const D=(\[.*?\]);\n",ah,re.S) or re.search(r"const D=(\[.*?\])\s*;",ah,re.S)
for a in (json.loads(m.group(1)) if m else []):
    R.append(["","Actor","Global / unassigned","",a[0],"Also known as: "+", ".join(a[1][:6]),"actors.html"])
import hashlib
_seen=collections.Counter()
for r in R:
    k=(r[0],r[1],r[4]);_seen[k]+=1  # identical date+category+headline rows get a numbered id so each keeps its own detail and score
    r.append(hashlib.sha1(("|".join(k)+("#%d"%_seen[k] if _seen[k]>1 else "")).encode()).hexdigest()[:12])
kv={f'{v["vendorProject"]} {v["product"]} ({v["cveID"]})':v for v in kev}
lg={x["h"]:x for x in json.load(open(P("legal_items.json"),encoding="utf-8"))}
am={a[0]:a for a in (json.loads(m.group(1)) if m else [])}
for r in R:
    h=r[4].replace(" · ransomware","")
    if r[1]=="Cyber":t=AM.kev(kv[h]) if h in kv else []
    elif r[1]=="Legal":t=AM.legal(r[4],r[5])
    elif r[1]=="Actor":t=AM.actor(am[r[4]]) if r[4] in am else []
    else:t=[]
    r.append(t)
# importance score 0-100 and level: R red >=70, A amber >=50, Y yellow >=30, G green below; Legal is always P (purple); reference data (Actor, Trade) is G
CT={"Ballistic Missile Threat":45,"Terrorist Attack":45,"Missile Threat":38,"Military Strike":38,"Military Offensive":35,"Naval Incident":30,"Drone Attack":30,"Glide Bomb Threat":28,"Security Incident":22,"Drone Threat":18,"Air Raid Alert":18,"Civilian Protest":15,"FPV Drone Threat":15}
CF={"V":20,"H":15,"M":8}
def age(d):
    try:return (TODAY-datetime.date.fromisoformat(d)).days
    except Exception:return 0
def score(r):
    c,d,h,t=r[1],r[0],r[4],r[5]
    if (d,c,h) in SC:return SC[(d,c,h)]
    if c in("Actor","Trade"):return 10
    if c=="Legal":
        return 45 if re.search(r"settle|extradit|fine|arraign|lawsuit|enforce|sue",h+t,re.I) else 30
    if c=="Cyber":
        v=40+(20 if "ransomware" in h else 0)+(10 if age(d)<=7 else 0)+(10 if re.search(r"remote code|authentication bypass|unauthenticated",t,re.I) else 0)
        return min(v,95)
    if c=="Conflict":
        m=re.search(r"confidence (\w), (\d+) report",t);cf=CF.get(m.group(1),0) if m else 0;n=int(m.group(2)) if m else 1
        ty=h.split(" · ")[0];v=CT.get(ty,10)+cf+min(n,6)*3-(20 if age(d)>30 else 10 if age(d)>7 else 0)
        return max(5,min(v,95))
    return 20
LV=lambda v:"R" if v>=70 else "A" if v>=50 else "Y" if v>=30 else "G"
for r in R:
    v=score(r);r.append(v);r.append("P" if r[1]=="Legal" else "G" if r[1] in("Actor","Trade") else LV(v))
used={i for r in R for i in r[8]}
gname={a[5].split("/groups/")[1][:5]:a[0] for a in am.values() if "/groups/G" in a[5]}
R.sort(key=lambda r:r[0],reverse=True)
out={"built":TODAY.isoformat(),"cats":["Cyber","Conflict","Legal","Trade","Actor","World","Tech"],"levels":{"R":"Red: act or brief now","A":"Amber: watch closely","Y":"Yellow: be aware","G":"Green: no threat or reference","P":"Purple: law and regulation"},"score_note":"Importance 0-100 is a rule-based score (type, confidence, report count, recency, ransomware use; curated items carry an editorial score). It is a triage aid, not a verified risk rating.","attack":{i:(("Group: "+gname[i]) if i in gname else AM.label(i)) for i in sorted(used)},"attack_note":"Actor tags come from MITRE group pages. Cyber and Legal tags are keyword rules (MITRE publishes no CVE mapping) and are a pointer, not an official mapping.","rows":R}
json.dump(out,open(P("news_data.json"),"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
print("news_data.json",len(R),"rows")
# rewind history: a snapshot of which records existed at each refresh, kept for 72 hours
NOW=datetime.datetime.now(datetime.timezone.utc);HP=P("history.json")
try:H=json.load(open(HP,encoding="utf-8"))
except Exception:H={"rows":{},"snaps":[]}
cut=(NOW-datetime.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M")
H["snaps"]=[x for x in H["snaps"] if x["t"]>=cut]
ids=sorted(r[7] for r in R);t=NOW.strftime("%Y-%m-%dT%H:%M")
if H["snaps"] and H["snaps"][-1]["ids"]==ids and (NOW-datetime.datetime.fromisoformat(H["snaps"][-1]["t"]+":00+00:00")).total_seconds()<600:H["snaps"][-1]["t"]=t
else:H["snaps"].append({"t":t,"ids":ids})
# backfill: rebuild day-end snapshots for the last 3 days from record dates so Rewind works before real snapshots accumulate
H["snaps"]=[x for x in H["snaps"] if not x.get("bf")]
for k in (3,2,1):
    dd=(TODAY-datetime.timedelta(days=k)).isoformat()
    H["snaps"].append({"t":dd+"T23:59","bf":1,"ids":sorted(r[7] for r in R if not r[0] or r[0]<=dd)})
H["snaps"].sort(key=lambda x:x["t"])
keep={i for x in H["snaps"] for i in x["ids"]}
for r in R:H["rows"][r[7]]=r
H["rows"]={i:v for i,v in H["rows"].items() if i in keep}
json.dump(H,open(HP,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
print("history",len(H["snaps"]),"snapshots")
# ---- landing page ----
cnt=collections.Counter(r[1] for r in R)
k7=sum(1 for r in R if r[1]=="Cyber" and (TODAY-datetime.date.fromisoformat(r[0])).days<=7)
rc=collections.Counter(r[2] for r in R if r[1]=="Conflict" and r[2]!="Global / unassigned").most_common(1)
topreg=rc[0] if rc else ("—",0)
latest=[r for r in R if r[1] in("Cyber","Conflict","Legal") and r[0]][:6]
e=html.escape
tpl=open(P("landing_tpl.html"),encoding="utf-8").read()
items="".join(f'<a class="li" href="news.html?cat={e(r[1])}"><span class="tag">{e(r[1])}</span><span>{e(r[4])}<small>{e(r[0])}{" · "+e(r[3]) if r[3] else ""}</small></span></a>' for r in latest)
tpl=(tpl.replace("__DATE__",TODAY.strftime("%A, %B ")+str(TODAY.day)+TODAY.strftime(", %Y")).replace("__K7__",str(k7)).replace("__CF__",str(cnt["Conflict"])).replace("__REG__",e(topreg[0])).replace("__REGN__",str(topreg[1])).replace("__LG__",str(cnt["Legal"])).replace("__ITEMS__",items))
open(P("index.html"),"w",encoding="utf-8").write('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Argos Sentinel</title><meta http-equiv="refresh" content="0;url=pulse.html"><meta name="color-scheme" content="dark"><style>html{background:#000}</style></head><body><script>location.replace("pulse.html"+location.search+location.hash)</script><a href="pulse.html">Open Argos Pulse</a></body></html>\n')
print("index.html opens Pulse")

# ---- news hub page ----
nt=open(P("news_tpl.html"),encoding="utf-8").read()
open(P("news.html"),"w",encoding="utf-8").write(nt)
print("news.html")
