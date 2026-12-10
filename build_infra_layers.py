#!/usr/bin/env python3
"""Argos Sentinel: builds infra_layers.json, the extra Infrastructure layers for the map.
  pgrid  power plants of 1,000 MW or more (WRI Global Power Plant Database, CC BY 4.0; nuclear plants are the separate 'nuke' layer)
  alpr   license-plate-reader cameras, grouped into 0.5 degree cells (from cams.json, the community DeFlock-style catalogue)
  ship   14 shipping chokepoints; live vessel counts are filled in by the page in the browser (Open Waters AIS)
Standard library only. The WRI csv is downloaded once and cached in infra_src/ (not shipped). If the download fails the previous
infra_layers.json is kept. Run: python3 build_infra_layers.py   then   python3 update_map_news.py"""
import csv,json,os,sys,urllib.request,collections,datetime
H=os.path.dirname(os.path.abspath(__file__));os.chdir(H)
WRI="https://raw.githubusercontent.com/wri/global-power-plant-database/master/output_database/global_power_plant_database.csv"
os.makedirs("infra_src",exist_ok=True);CSV="infra_src/gppd.csv"
if not os.path.exists(CSV):
    try:
        req=urllib.request.Request(WRI,headers={"User-Agent":"ArgosSentinel"});open(CSV,"wb").write(urllib.request.urlopen(req,timeout=120).read())
    except Exception as e:print("WRI download failed:",e)
today=datetime.date.today().isoformat()
layers={};pts=[]
if os.path.exists(CSV):
    n=0
    for r in csv.DictReader(open(CSV,encoding="utf-8")):
        try:mw=float(r["capacity_mw"]);la=float(r["latitude"]);lo=float(r["longitude"])
        except ValueError:continue
        if mw<1000 or r["primary_fuel"]=="Nuclear":continue
        sev=3 if mw>=4000 else 2 if mw>=2000 else 1
        own=(r.get("owner") or "").strip()
        pts.append(["pgrid",round(lo,3),round(la,3),sev,f'{r["name"]} ({r["country_long"]})',f'{r["primary_fuel"]}, {mw:,.0f} MW'+(f', owner {own}' if own else "")+(f', commissioned {r["commissioning_year"][:4]}' if r.get("commissioning_year") else ""),"https://datasets.wri.org/dataset/globalpowerplantdatabase",r["country"][:2],""]);n+=1
    layers["pgrid"]={"label":"Power plants, 1,000 MW and larger (excl. nuclear)","kind":"context","asof":"WRI database, 2021 release","src":[["WRI Global Power Plant Database (CC BY 4.0)","https://datasets.wri.org/dataset/globalpowerplantdatabase"]],"n":n}
try:
    cj=json.load(open("cams.json",encoding="utf-8"));T=cj["t"];C=cj["c"];cells=collections.defaultdict(lambda:[0,0,0,collections.Counter(),collections.Counter()])
    for r in cj["r"]:
        la,lo=r[0]/1e4,r[1]/1e4;k=(round(la*2),round(lo*2));c=cells[k];c[0]+=1;c[1]+=la;c[2]+=lo;c[3][T[r[2]]]+=1;c[4][C[r[4]] if r[4]<len(C) else ""]+=1
    n=0
    for k,c in cells.items():
        cnt=c[0];sev=3 if cnt>=300 else 2 if cnt>=50 else 1
        city=c[4].most_common(1)[0][0];mix=", ".join(f"{v} {t}" for t,v in c[3].most_common(3))
        pts.append(["alpr",round(c[2]/cnt,3),round(c[1]/cnt,3),sev,f"{cnt:,} license-plate readers near {city}" if city else f"{cnt:,} license-plate readers",mix+". Community-mapped; coverage is uneven and not an official count.","https://deflock.me/","US",""]);n+=1
    layers["alpr"]={"label":"License-plate-reader cameras (community catalogue)","kind":"context","asof":cj.get("asof") if isinstance(cj.get("asof"),str) else today,"src":[["DeFlock and community ALPR mapping (OpenStreetMap)","https://deflock.me/"]],"n":n}
except Exception as e:print("alpr skipped:",e)
CP=[("Strait of Hormuz",24,55,27.5,58.5),("Bab-el-Mandeb and Gulf of Aden",11,42,15,46),("Suez Canal and Gulf of Suez",27.5,32,31.5,34),("Malacca and Singapore Strait",.5,99,4.5,105),("Taiwan Strait",22,117,26.5,122),("Strait of Gibraltar",35,-7,37,-4),("English Channel and Dover",49.5,-2,51.5,2.5),("Rotterdam and Southern North Sea",51,2,53,5),("Danish Straits",54.5,10,57,13.5),("Bosporus and Dardanelles",39.8,26,41.5,29.5),("Black Sea, Odesa approaches",44,28.5,47,33),("Panama Canal",8,-80.5,10,-78.5),("Los Angeles and Long Beach",33,-119,34.5,-117),("Cape of Good Hope",-36,17,-33,20.5)]
for i,(nm,a,b,c,d) in enumerate(CP):
    pts.append(["ship",round((b+d)/2,2),round((a+c)/2,2),3,nm,"Live vessel count loads when the map opens (Open Waters AIS).","shipping.html","",""])
layers["ship"]={"label":"Shipping chokepoints (live vessel counts)","kind":"context","asof":"live in browser","src":[["Open Waters AIS","https://openwaters.io/"]],"n":len(CP),"cp":[[nm,a,b,c,d] for nm,a,b,c,d in CP]}
if not pts:print("nothing built");sys.exit(1)
# trade: one point per exporting country (centroid), sized by total exports; top partners in the summary. Source trade.json (World Bank WITS)
try:
    _t=json.load(open("trade.json",encoding="utf-8"));_n=0;_i3=json.load(open("iso3.json",encoding="utf-8"));_i3["ROM"]="RO"
    for _c,_e in _t["x"].items():
        if _c not in _t["c"]:continue
        la,lo,nm=_t["c"][_c];tot=_e["t"]
        top=", ".join("%s $%.0fB"%(_t["c"][q][2],v) for q,v in _e["p"][:5] if q in _t["c"])
        pts.append(["trade",round(lo,2),round(la,2),3 if tot>=500 else 2 if tot>=100 else 1,"%s exports $%s B (%s)"%(nm,format(round(tot),","),_t["y"]),"Top partners: "+top+". Select the country to draw its partner lines.","globe.html",_i3.get(_c,""),str(_t["y"])]);_n+=1
    _i3=json.load(open("iso3.json",encoding="utf-8"));_i3["ROM"]="RO"
    _tc={_i3[c]:[round(v[1],2),round(v[0],2),v[2]] for c,v in _t["c"].items() if c in _i3}
    _tf={_i3[c]:[[_i3[q],_tc[_i3[q]][0],_tc[_i3[q]][1],round(v,1),_tc[_i3[q]][2]] for q,v in e["p"] if q in _i3 and _i3[q] in _tc] for c,e in _t["x"].items() if c in _i3}
    layers["trade"]={"label":"Trade: goods exports by country (click for partner lines)","kind":"context","asof":str(_t["y"]),"src":[["World Bank WITS (UN Comtrade based)","https://wits.worldbank.org/"]],"n":_n,"c":_tc,"fl":_tf}
except Exception as e:
    print("trade layer skipped:",e)
# city: one point per city with news stories or conflict alerts (city_news.json, same data as cities.html)
try:
    _cn=json.load(open("city_news.json",encoding="utf-8"));_n=0
    for _iso,_rows in _cn["c"].items():
        for r in _rows:
            if r[5]<=0:continue
            st=[i for i in r[6] if len(i)>3 and i[3]!="c"];al=[i for i in r[6] if len(i)>3 and i[3]=="c"]
            d=" | ".join(i[1][:110] for i in st[:2])
            if al:d=(d+" | " if d else "")+"%d conflict alert%s within %s km"%(len(al),"" if len(al)==1 else "s",min(i[4] for i in al))
            pts.append(["city",round(r[2],3),round(r[1],3),3 if r[5]>=100 else 2 if r[5]>=20 else 1,"%s: %d item%s"%(r[0],r[5],"" if r[5]==1 else "s"),d,"cities.html?c="+_iso,_iso,_cn.get("asof","")]);_n+=1
    layers["city"]={"label":"Cities: where the news is coming from","kind":"context","asof":_cn.get("asof",""),"src":[["City names and positions: GeoNames, CC BY 4.0","https://www.geonames.org/"]],"n":_n}
except Exception as e:
    print("city layer skipped:",e)
json.dump({"layers":layers,"pts":pts,"built":today},open("infra_layers.json","w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
print("infra layers:",{k:v["n"] for k,v in layers.items()},os.path.getsize("infra_layers.json"),"bytes")
