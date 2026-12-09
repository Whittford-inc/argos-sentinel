#!/usr/bin/env python3
"""Tags news to cities so the map can show where in a country the news is coming from. Offline, stdlib only. Writes city_news.json.
- Conflict alerts carry coordinates: each goes to the nearest city within 60 km (the exact place name from the source is kept in the headline).
- Other news (World, Tech, Legal, Cyber...) is matched by city name in the headline or summary, and ONLY against cities in that story's own country
  (the curated country tag, or the countries the local Llama model listed). This is the guard against Paris-the-person, Jordan-the-person and the like.
- Items the Llama model marked as noise are skipped. Stories with no country, or whose text names no known city, stay country-level only.
Gazetteer: cities.json = cities of 100,000+ people plus national capitals, from GeoNames (CC BY 4.0, geonames.org), built once with the geonamescache package."""
import json,os,re,math,collections
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
def load(f,d):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception:return d
CITIES=load("cities.json",[]);NEWS=load("news_data.json",{}).get("rows",[]);LN=(load("llm_news.json",{}) or {}).get("rows",{})
IX=load("relations_index.json",{});CF=load("conflicts.json",{"r":[],"t":[],"c":[]})
NAME2ISO={v["n"].lower():k for k,v in IX.items()};NAME2ISO.update({"palestine":"PS","occupied palestinian territories":"PS","turkey":"TR","türkiye":"TR","czech republic":"CZ","south korea":"KR","north korea":"KP","russia":"RU","united states":"US","usa":"US","uk":"GB","united kingdom":"GB","ivory coast":"CI","côte d'ivoire":"CI"})
# grid index for nearest-city lookups
G=collections.defaultdict(list)
for i,c in enumerate(CITIES):G[(int(c[2]//2),int(c[3]//2))].append(i)
def km(a,b,c,d):
    p=math.pi/180;x=(math.sin((c-a)*p/2))**2+math.cos(a*p)*math.cos(c*p)*(math.sin((d-b)*p/2))**2;return 12742*math.asin(math.sqrt(x))
def nearest(lat,lon,lim=60):
    best=None;gx,gy=int(lat//2),int(lon//2)
    for dx in(-1,0,1):
        for dy in(-1,0,1):
            for i in G.get((gx+dx,gy+dy),()):
                c=CITIES[i];d=km(lat,lon,c[2],c[3])
                if d<=lim and (best is None or d<best[0]):best=(d,i)
    return best
STOP={"Nice","Reading","Mobile","Orange","Victoria","Independence","Hope","Union","Marion","Jackson","Salem","Aurora","Warren"}
byc=collections.defaultdict(list)
for i,c in enumerate(CITIES):
    for nm in [c[0]]+(c[6] if len(c)>6 else []):
        if len(nm)>3 and nm not in STOP and nm[0].isupper():byc[c[1]].append((nm,i))
RX={}
def rx(iso):
    if iso not in RX:
        names=sorted({n for n,_ in byc[iso]},key=len,reverse=True)
        RX[iso]=(re.compile(r"(?<![A-Za-z])("+"|".join(re.escape(n) for n in names)+r")(?![A-Za-z])") if names else None,{n:i for n,i in byc[iso]})
    return RX[iso]
items=collections.defaultdict(list);stats=collections.Counter()
# conflict alerts: by coordinates
cat=CF.get("t",[]);cty=CF.get("c",[])
nid={}
for r in NEWS:
    if r[1]=="Conflict":nid.setdefault((r[0],r[4]),r)
for e in CF.get("r",[]):
    lat,lon=e[0]/100,e[1]/100;n=nearest(lat,lon)
    if not n:stats["conflict_no_city"]+=1;continue
    items[n[1]].append(["Conflict",e[5] or "",cat[e[3]] if e[3]<len(cat) else "","c",round(n[0])]);stats["conflict_tagged"]+=1
# other news: by name, inside the story's own country
conf_rows=[]
for r in NEWS:
    if r[1] in("Conflict","Actor","Trade"):continue
    l=LN.get(r[7]);
    if l and l.get("noise"):continue
    isos=l["cc"] if l and l.get("cc") else ([NAME2ISO[str(r[3]).lower()]] if str(r[3]).lower() in NAME2ISO else [])
    if not isos:stats["no_country"]+=1;continue
    text=r[4]+" "+r[5];hit=set()
    for iso in isos:
        rr,m=rx(iso)
        if rr:
            for mm in rr.findall(text):hit.add(m[mm])
    if not hit:stats["no_city_in_text"]+=1;continue
    for i in list(hit)[:3]:items[i].append([r[1],r[4],r[0],r[10],r[9],r[6],r[7]]);stats["news_tagged"]+=1
# write city_news.json: per country, tagged cities with their items plus the largest cities for context
import datetime as dt
out={};ctx_n=10
for iso in {c[1] for c in CITIES}:
    cs=[(i,c) for i,c in enumerate(CITIES) if c[1]==iso]
    tagged={i for i,_ in cs if i in items}
    ctx=sorted(cs,key=lambda t:-t[1][4])[:ctx_n]
    show=sorted(tagged|{i for i,_ in ctx})
    rows=[]
    for i in show:
        c=CITIES[i];it=items.get(i,[])
        it=sorted(it,key=lambda x:(x[0]!="Conflict",))[:15]
        rows.append([c[0],round(c[2],3),round(c[3],3),c[4],c[5],len(items.get(i,[])),it])
    if any(r[5] for r in rows):out[iso]=rows
    elif ctx:out[iso]=rows
tmp=P("city_news.json.tmp")
json.dump({"asof":dt.date.today().isoformat(),"fields":["name","lat","lon","pop","capital","count","items"],"credit":"City names and positions: GeoNames, CC BY 4.0, geonames.org","c":out},open(tmp,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
os.replace(tmp,P("city_news.json"))
print("city news:",dict(stats),"| cities with news:",len(items),"| countries:",len(out))
