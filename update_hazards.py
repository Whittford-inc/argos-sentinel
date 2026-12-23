#!/usr/bin/env python3
"""Natural-hazard feeds for Argos: USGS earthquakes (magnitude 4.5+, last 7 days) and GDACS disaster alerts.
Free, no key. Needs internet; if a feed cannot be reached it is skipped and the previous hazards.json is kept.
Writes hazards.json: {"asof","quakes":[[lat,lon,mag,place,iso_time,url,usgs_alert,tsunami]],"gdacs":[[type,level,name,country,from,url,lat,lon]],"errors":[...]}
build_alerts.py turns M6+ quakes and orange/red GDACS events from the last 48 h into alerts."""
import json,os,sys,time,datetime as dt,urllib.request
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
UA={"User-Agent":"Mozilla/5.0 (Argos Sentinel)","Accept":"application/json"}
def get(u):
    return json.loads(urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=40).read())
def quakes(d):
    out=[]
    for f in d.get("features",[]):
        p=f.get("properties") or {};g=(f.get("geometry") or {}).get("coordinates") or []
        if len(g)<2 or p.get("mag") is None:continue
        t=dt.datetime.fromtimestamp(p["time"]/1000,dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
        out.append([round(g[1],3),round(g[0],3),round(float(p["mag"]),1),str(p.get("place") or "")[:80],t,str(p.get("url") or ""),p.get("alert"),int(p.get("tsunami") or 0)])
    out.sort(key=lambda r:r[4],reverse=True);return out
def gdacs(d):
    out=[]
    for f in d.get("features",[]):
        p=f.get("properties") or {};g=(f.get("geometry") or {}).get("coordinates") or [None,None]
        u=p.get("url");u=(u.get("report") if isinstance(u,dict) else u) or ""
        lvl=str(p.get("alertlevel") or "").lower()
        out.append([str(p.get("eventtype") or ""),lvl,str(p.get("name") or p.get("title") or "")[:90],str(p.get("country") or "")[:60],str(p.get("fromdate") or "")[:16],str(u),g[1] if len(g)>1 else None,g[0] if g else None])
    return out
if __name__=="__main__":
    old={}
    try:old=json.load(open(P("hazards.json"),encoding="utf-8"))
    except Exception:pass
    res={"asof":dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),"quakes":old.get("quakes",[]),"gdacs":old.get("gdacs",[]),"errors":[]}
    ok=0
    for key,url,fn in(("quakes","https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_week.geojson",quakes),("gdacs","https://www.gdacs.org/gdacsapi/api/events/geteventlist/MAP?eventlist=EQ;TC;FL;VO;DR;WF&alertlevel=Green;Orange;Red",gdacs)):
        try:res[key]=fn(get(url));ok+=1;print(key,len(res[key]))
        except Exception as e:res["errors"].append(key+": "+str(e)[:120]);print(key,"skipped:",str(e)[:120])
        time.sleep(1)
    if not ok:print("hazards: no feed reachable; keeping the previous file");sys.exit(1)
    tmp=P("hazards.json.tmp");json.dump(res,open(tmp,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"));os.replace(tmp,P("hazards.json"))
