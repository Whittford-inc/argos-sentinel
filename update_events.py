#!/usr/bin/env python3
"""All-countries-versus-all-countries relations from the GDELT Event Database daily files (free, no key, one file per day, about 4 to 8 MB zipped).
Every event names an acting country and a target country, the average tone of the articles reporting it, and a Goldstein score
(-10 most conflictual to +10 most cooperative). Per day and per ordered pair (A acting toward B) this keeps: events, tone, Goldstein, share of conflict events.
Outputs: relations_events/YYYYMMDD.json (one small file per day), relations_matrix.json (last 30 days vs the 30 before, every pair), relations_by_country/<ISO>.json (daily series per country).
Tone and Goldstein are weighted by how many articles mention each event. The tone is how media wrote about the events, not what governments intend, and country codes come from GDELT's automatic actor coding.
Usage: python update_events.py [--days 45] [--budget 420] [--from FOLDER]   (--from reads YYYYMMDD.export.CSV.zip files from a folder instead of the network; used for tests)"""
import json,os,sys,io,zipfile,time,gzip,urllib.request,datetime as dt,collections
H=os.path.dirname(os.path.abspath(__file__));P=lambda *f:os.path.join(H,*f)
arg=lambda k,d=None:sys.argv[sys.argv.index(k)+1] if k in sys.argv else d
DAYS=int(arg("--days",45));BUDGET=int(arg("--budget",420));SRC=arg("--from")
# Source articles behind each pair's tone: for every day, the few best-reported events per country pair with their article link.
# Kept in the bulk folder (not the repo); build_alerts.py publishes only the handful it cites. EVDAYS = how many recent days to hold.
BULK=os.environ.get("ARGOS_BULK",r"C:\Argos\bulk");EVDIR=os.path.join(BULK,"relations_evidence");EVDAYS=int(arg("--evidence-days",35))
os.makedirs(EVDIR,exist_ok=True)
def evpath(d):return os.path.join(EVDIR,d.strftime("%Y%m%d")+".json.gz")
ISO3=json.load(open(P("iso3.json"),encoding="utf-8"))
os.makedirs(P("relations_events"),exist_ok=True);os.makedirs(P("relations_by_country"),exist_ok=True)
def parse(zbytes):
    """-> {"A>B":[events,mentions,tone*mentions,goldstein*mentions,conflict_events]}"""
    out=collections.defaultdict(lambda:[0,0,0.0,0.0,0]);ev=collections.defaultdict(list)
    z=zipfile.ZipFile(io.BytesIO(zbytes));name=z.namelist()[0]
    with z.open(name) as f:
        for raw in io.TextIOWrapper(f,encoding="utf-8",errors="ignore",newline=""):
            c=raw.rstrip("\r\n").split("\t")
            if len(c)<35:continue
            a=ISO3.get(c[7]);b=ISO3.get(c[17])
            if not a or not b or a==b:continue
            try:m=max(1,int(c[31]));tone=float(c[34]);g=float(c[30]);q=int(c[29])
            except ValueError:continue
            r=out["%s>%s"%(a,b)];r[0]+=1;r[1]+=m;r[2]+=tone*m;r[3]+=g*m
            if q>=3:r[4]+=1
            u=c[57].strip() if len(c)>57 else ""  # SOURCEURL: the article the event was taken from
            if u.startswith("http") and len(u)<=300:
                L=ev["%s>%s"%(a,b)];L.append((m,tone,u))
                if len(L)>24:L.sort(key=lambda x:-x[0]);del L[10:]
    evs={}
    for k,L in ev.items():
        if out[k][0]<3:continue
        L.sort(key=lambda x:-x[0]);pick=L[:3];neg=[x for x in L if x[1]<0 and x[0]>=2 and x not in pick]
        if neg:pick.append(min(neg,key=lambda x:x[1]))  # plus the most negative of the well-reported ones
        evs[k]=[[u,round(t,1),m] for m,t,u in pick]
    return out,evs
def fetch(day):
    name=day.strftime("%Y%m%d")+".export.CSV.zip"
    if SRC:
        p=os.path.join(SRC,name);return open(p,"rb").read() if os.path.exists(p) else None
    u="https://data.gdeltproject.org/events/"+name
    try:
        with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"ArgosSentinel/1.0 (personal, open-source)"}),timeout=120) as r:return r.read()
    except Exception as e:
        print("  %s: %s"%(name,type(e).__name__+" "+str(e)[:90]));return None
today=dt.datetime.now(dt.timezone.utc).date()
want=[today-dt.timedelta(days=k) for k in range(1,DAYS+1)]  # newest first; today's file is not finished yet
t0=time.time();got=0;miss=0
for d in want:
    fp=P("relations_events",d.strftime("%Y%m%d")+".json")
    need_sum=not os.path.exists(fp);need_ev=(not os.path.exists(evpath(d))) and (today-d).days<=EVDAYS
    if not need_sum and not need_ev:continue
    if time.time()-t0>BUDGET:print("events: time budget reached, will resume next run");break
    if miss>=3:print("events: 3 downloads failed in a row; stopping (network blocked or files not published yet)");break
    z=fetch(d)
    if z is None:miss+=1;continue
    miss=0
    try:agg,evs=parse(z)
    except Exception as e:print("  parse failed",d,type(e).__name__);continue
    if need_ev:
        tmp=evpath(d)+".tmp"
        with gzip.open(tmp,"wt",encoding="utf-8") as zf:zf.write(json.dumps({"d":d.isoformat(),"p":evs},separators=(",",":")))
        os.replace(tmp,evpath(d))
    if not need_sum:print("  %s: evidence only (%d pairs)"%(d,len(evs)),flush=True);got+=1;continue
    keep={k:[v[0],v[1],round(v[2],1),round(v[3],1),v[4]] for k,v in agg.items() if v[0]>=3}  # drop pairs with fewer than 3 events that day
    tmp=fp+".tmp";json.dump({"d":d.isoformat(),"p":keep},open(tmp,"w"),separators=(",",":"));os.replace(tmp,fp);got+=1
    print("  %s: %d pairs"%(d,len(keep)),flush=True)
for f in sorted(os.listdir(EVDIR))[:-(EVDAYS+10)]:
    try:os.remove(os.path.join(EVDIR,f))
    except Exception:pass
# ---- retention: keep 120 days
files=sorted(f for f in os.listdir(P("relations_events")) if f.endswith(".json") and len(f)==13)
for f in files[:-120]:
    try:os.remove(P("relations_events",f))
    except Exception:pass
files=files[-120:]
if not files:print("events: no daily files yet");sys.exit(0)
days=[json.load(open(P("relations_events",f))) for f in files];dates=[x["d"] for x in days]
def agg(ds):
    A=collections.defaultdict(lambda:[0,0,0.0,0.0,0])
    for x in ds:
        for k,v in x["p"].items():
            r=A[k]
            for i in range(5):r[i]+=v[i]
    return A
last=days[-30:];prev=days[-60:-30]
cur=agg(last);old=agg(prev) if len(prev)>=14 else {}
def row(k,v,o):
    n,m,st,sg,cf=v;a,b=k.split(">")
    r=[a,b,n,round(st/m,2),round(sg/m,2),round(cf/n*100)]
    if o and o[0]>=10:r+=[round(o[2]/o[1],2),o[0]]
    return r
mx=[row(k,v,old.get(k)) for k,v in cur.items() if v[0]>=25]
mx.sort(key=lambda r:-r[2])
tmp=P("relations_matrix.json.tmp");json.dump({"asof":dates[-1],"first":dates[0],"days":len(dates),"cols":["a","b","events","tone","goldstein","conflict_pct","prev_tone","prev_events"],"rows":mx,
  "note":"Ordered pairs: a acting toward b, last 30 days available. prev_* = the 30 days before, when at least 14 are downloaded."},open(tmp,"w"),separators=(",",":"));os.replace(tmp,P("relations_matrix.json"))
# per-country series: for country X, every partner Y with at least 10 events in total; ab = X acting toward Y, ba = Y acting toward X
byc=collections.defaultdict(lambda:collections.defaultdict(lambda:{"ab":[None]*len(dates),"ba":[None]*len(dates)}))
tot=collections.Counter()
for i,x in enumerate(days):
    for k,v in x["p"].items():
        a,b=k.split(">");tot[k]+=v[0]
        cell=[v[0],round(v[2]/v[1],2),round(v[3]/v[1],2),round(v[4]/v[0]*100)]
        byc[a][b]["ab"][i]=cell
        if a!=b:byc[b][a]["ba"][i]=cell
for x,part in byc.items():
    ps={y:s for y,s in part.items() if tot[x+">"+y]+tot[y+">"+x]>=10}
    tmp=P("relations_by_country",x+".json.tmp");json.dump({"iso":x,"dates":dates,"cols":["events","tone","goldstein","conflict_pct"],"p":ps},open(tmp,"w"),separators=(",",":"));os.replace(tmp,P("relations_by_country",x+".json"))
print("events: %d new days, %d days on disk (%s to %s), %d pairs in the matrix, %d country files, %.0f s"%(got,len(dates),dates[0],dates[-1],len(mx),len(byc),time.time()-t0))
