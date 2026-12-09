#!/usr/bin/env python3
"""Keeps a rolling history of conflict events so the tracker can look back more than the ~1 day that War-Tracker returns per run.
Merges conflicts.json into conflicts_history.json (de-duplicated, 60 days kept). Offline, stdlib only. Run after update_conflicts.py.
Row: [lat*100, lng*100, minutes since 1970, type index, country index, place, confidence, reports]; t and c are append-only name tables."""
import json,os,datetime as dt
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f);OFF=29946000;KEEP_DAYS=60
def load(f,d):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception:return d
cur=load("conflicts.json",None)
if not cur or not cur.get("r"):print("history: no conflicts.json rows, nothing to merge");raise SystemExit(0)
his=load("conflicts_history.json",{"t":[],"c":[],"r":[]})
T,Cn,R=his["t"],his["c"],his["r"]
def ix(a,v):
    if v not in a:a.append(v)
    return a.index(v)
seen={(r[0],r[1],r[2],r[3],r[5]) for r in R};add=0
for e in cur["r"]:
    ti=ix(T,cur["t"][e[3]]);ci=ix(Cn,e[8] or (cur["c"][e[4]] if e[4]<len(cur["c"]) else ""))
    t=e[2]+OFF;k=(e[0],e[1],t,ti,e[5])
    if k in seen:continue
    seen.add(k);R.append([e[0],e[1],t,ti,ci,e[5],e[6],e[7]]);add+=1
# the feed leaves the country blank for many events; fill it from the coordinates (point in country outline, else nearest outline within 150 km)
B=load("layers/country_boundaries.json",None)
if B:
    import math
    polys=[(B["names"].get(k,k),r,min(p[0] for p in r),max(p[0] for p in r),min(p[1] for p in r),max(p[1] for p in r)) for k,rs in B["c"].items() for r in rs]
    def pip(lo,la,r):
        o=False;j=len(r)-1
        for i in range(len(r)):
            if (r[i][1]>la)!=(r[j][1]>la) and lo<(r[j][0]-r[i][0])*(la-r[i][1])/(r[j][1]-r[i][1])+r[i][0]:o=not o
            j=i
        return o
    def who(la,lo):
        for n,r,x0,x1,y0,y1 in polys:
            if x0<=lo<=x1 and y0<=la<=y1 and pip(lo,la,r):return n
        best=(150,None);k=math.cos(la*math.pi/180)
        for n,r,x0,x1,y0,y1 in polys:
            if x0-3<=lo<=x1+3 and y0-3<=la<=y1+3:
                for p in r:
                    d=111*math.hypot((p[0]-lo)*k,p[1]-la)
                    if d<best[0]:best=(d,n)
        return best[1]
    memo={};fixed=0
    for r in R:
        if Cn[r[4]]=="":
            key=(round(r[0]/50),round(r[1]/50))  # about 55 km cells share a lookup
            if key not in memo:memo[key]=who(r[0]/100,r[1]/100)
            if memo[key]:r[4]=ix(Cn,memo[key]);fixed+=1
    print("history: country filled from coordinates for",fixed,"events")
newest=max(r[2] for r in R);cut=newest-KEEP_DAYS*1440
R=[r for r in R if r[2]>=cut];R.sort(key=lambda r:-r[2])
tmp=P("conflicts_history.json.tmp")
json.dump({"t":T,"c":Cn,"asof":dt.datetime.fromtimestamp(newest*60,dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),"r":R},open(tmp,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
os.replace(tmp,P("conflicts_history.json"))
print("history: +%d new, %d events kept, %.1f days covered"%(add,len(R),(newest-min(r[2] for r in R))/1440))
