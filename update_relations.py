#!/usr/bin/env python3
"""Country-pair relations from GDELT DOC 2.0 (free, no key): for each watched pair, the average news tone over time (90 days per download, accumulated run after run so history keeps growing) of A, of B, of both together,
and of the pair as reported by A's own media and by B's own media (sourcecountry filter), plus recent headlines naming both. Writes relations_data.json.
Slow and rate limited (about one request per 6 s): least recently updated pairs first, stops at --budget seconds, keeps earlier data when a request fails.
Tone is GDELT's automatic score (roughly -10 hostile to +10 friendly); it is a media-tone signal, not a measure of what governments intend.
Usage: python update_relations.py [--budget SECONDS] [--only US-IR,RU-UA]"""
import json,os,sys,time,re,urllib.request,urllib.parse
from datetime import datetime,timezone
from country_aliases import AL
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
arg=lambda k,d=None:sys.argv[sys.argv.index(k)+1] if k in sys.argv else d
t0=time.time();budget=int(arg("--budget",600));only=arg("--only");only=only.split(",") if only else None
def load(f,d):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception:return d
names={k:v["n"] for k,v in load("country_news_full.json",{"cc":{}})["cc"].items()}
idx=load("relations_index.json",{})
watch=[tuple(x) for x in load("relations_watch.json",{"pairs":[]})["pairs"]]
data=load("relations_data.json",{"pairs":{}});pairs=data.setdefault("pairs",{})
def block(iso):
    ws=(idx.get(iso,{}).get("al") or [names.get(iso,iso)])[:5]
    ws=['"%s"'%w if " " in w else w for w in ws]
    return "("+" OR ".join(ws)+")"
def src(iso):return re.sub(r"[^a-z]","",names.get(iso,iso).lower())
def left():return budget-(time.time()-t0)
def get(params):
    u="https://api.gdeltproject.org/api/v2/doc/doc?"+urllib.parse.urlencode(dict(params,format="json"))
    for i in range(3):
        if left()<=8:return None  # out of budget: stop, never overrun
        try:
            with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"ArgosSentinel/1.0 (personal, open-source)"}),timeout=max(5,min(40,left()-3))) as r:b=r.read().decode("utf-8","ignore")
            if b.strip().startswith("{"):return json.loads(b)
            time.sleep(min(12,max(0,left()-8)))
        except Exception as e:time.sleep(min(60 if "429" in str(e) else 6,max(0,left()-8)))
    return None
def pause():time.sleep(min(6,max(0,left()-8)))  # one request per ~6 s (GDELT's limit), never past the budget
def save():
    data["asof"]=datetime.now(timezone.utc).isoformat(timespec="minutes").replace("+00:00","Z")
    t=P("relations_data.json.tmp");json.dump(data,open(t,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"));os.replace(t,P("relations_data.json"))
def series(j):
    """GDELT timeline JSON -> [[YYYY-MM-DD, value], ...] (shape is not documented, so be defensive)"""
    out=[]
    try:
        for s in j.get("timeline",[])[:1]:
            for d in s.get("data",[]):
                v=d.get("value");t=str(d.get("date",""))
                if v is None or len(t)<8:continue
                out.append([t[:4]+"-"+t[4:6]+"-"+t[6:8],round(float(v),2)])
    except Exception:return []
    return out
done=0;fails=0
order=sorted([p for p in watch if (not only or "-".join(p) in only)],key=lambda p:pairs.get("-".join(p),{}).get("asof","0"))
for a,b in order:
    if left()<=8 or fails>=3:break
    key=a+"-"+b;qa,qb=block(a),block(b);base={"sourcelang":"english"}
    Q={"a":qa,"b":qb,"pair":qa+" "+qb,"pair_a_media":qa+" "+qb+" sourcecountry:"+src(a),"pair_b_media":qa+" "+qb+" sourcecountry:"+src(b)}
    cur=pairs.get(key,{"a":a,"b":b,"series":{}});ok=0
    for k,q in Q.items():
        if left()<=8:break
        j=get({"query":q+" sourcelang:english","mode":"TimelineTone","timespan":"90d"});pause()
        s=series(j) if j else []
        if s:
            m={d:v for d,v in cur["series"].get(k,[])};m.update({d:v for d,v in s})  # keep every day ever downloaded; GDELT itself only reaches back about 3 months
            cur["series"][k]=[[d,m[d]] for d in sorted(m)][-1500:];ok+=1;fails=0
        else:fails+=1
    j=get({"query":Q["pair"]+" sourcelang:english","mode":"ArtList","maxrecords":75,"sort":"DateDesc","timespan":"14d"});pause()
    if j and j.get("articles"):
        cur["arts"]=[[x.get("seendate",""),(x.get("title") or "")[:200],x.get("url",""),x.get("domain",""),x.get("sourcecountry","")] for x in j["articles"] if (x.get("url") or "").startswith("http")][:75];ok+=1
    if ok:cur["asof"]=datetime.now(timezone.utc).isoformat(timespec="minutes").replace("+00:00","Z");pairs[key]=cur;done+=1;save();print(key,"updated",ok,"of 6",flush=True)
    else:print(key,"no data (rate limit or blocked); keeping earlier copy",flush=True)
save()
print("relations: %d pairs updated in %.0f s"%(done,time.time()-t0))
sys.exit(0)
