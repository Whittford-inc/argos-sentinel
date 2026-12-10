#!/usr/bin/env python3
"""Argos Sentinel: re-scores the map's country cyber signals for EVERY country, inside globe.html (idempotent).
Why: the embedded snapshot tracked only two actors (Lazarus, APT28) and a handful of news mentions, so countries such as China scored
near zero on 'origin' simply because nothing was counted. This script recounts three signals the same way for all countries:
  act    Tracked actor attributed origin = MITRE ATT&CK groups whose own description states the country (actor_links.json, attack_origin.py)
  cnews  Named in cyber news (7d)        = distinct headlines in cyber_rss.json (last 7 days) that name the country (name, demonym, capital)
  rw     Ransomware claims (30d)         = the layer's own hourly counts (update_map_rw.py), so the score follows the layer
Each is normalised the same way as before: 100 x ln(1+count) / ln(1+highest country). Cyber = weighted sum / 4.4 (all cyber weights).
Combined = mean of cyber and physical; change is versus the stored previous-day baseline; the 7-day forecast moves by its own formula's terms.
Run after update_map_rw.py, before export_layers.py. Standard library only."""
import re,base64,zlib,json,os,math,datetime,collections,sys
H=os.path.dirname(os.path.abspath(__file__));os.chdir(H);sys.path.insert(0,H)
GP="globe.html";s=open(GP,encoding="utf-8").read()
for m in re.finditer(r'(\w+)=(?:JSON\.parse\()?se\("([A-Za-z0-9+/=]+)",(\d+)\)\)?',s):
    raw=zlib.decompress(base64.b64decode(m.group(2)+"=="),-15)
    if len(raw)!=int(m.group(3)):continue
    try:T=json.loads(raw)
    except ValueError:continue
    if isinstance(T,dict) and "layers" in T and "pts" in T:break
else:raise SystemExit("map scores: layer blob not found")
SC=T.get("scores");
if not SC or "byIso" not in SC:raise SystemExit("map scores: no scores in blob")
B=SC["byIso"];TODAY=datetime.date.today().isoformat()
BASE="map_scores_base.json"
# orig = scores as first embedded (anchor for the forecast); start = scores at the start of today (yesterday's last run); last = latest run
if os.path.exists(BASE):base=json.load(open(BASE,encoding="utf-8"))
else:base={"orig":{k:{"c":v.get("c"),"t":v.get("t"),"dt":0,"pred":v.get("pred")} for k,v in B.items()},"day":None,"start":{},"last":{}}
if "orig" not in base:base={"orig":{k:{"c":v.get("c"),"t":v.get("t"),"dt":0,"pred":v.get("pred")} for k,v in B.items()},"day":None,"start":{},"last":{}}
W={"rw":1.0,"act":.5,"cnews":.7};LAB={"rw":"Ransomware claims (30d, unverified)","act":"Tracked actor attributed origin","cnews":"Named in cyber news (7d)"}
ALLW=4.4
# country marker positions: reuse any point already placed for that country
pos={}
for p in T["pts"]:
    if len(p)>7 and p[7] and p[0] in("adv","rw","cnews","act","c2") and (p[7] not in pos or p[0]=="adv"):pos[p[7]]=(p[1],p[2])
# act: groups attributed to each country
cnt={"act":collections.Counter(),"cnews":collections.Counter(),"rw":collections.Counter()};ex=collections.defaultdict(list)
try:
    AL=json.load(open("actor_links.json",encoding="utf-8"))["groups"]
    for g in AL:
        for iso in g.get("o",[]):cnt["act"][iso]+=1;ex[iso].append(g["n"])
    if not any(g.get("o") for g in AL):print("map scores: actor_links.json has no origin data yet (run build_attack_links.py --force); act signal left as is");cnt.pop("act")
except Exception as e:print("map scores: no actor_links.json (%s); act left as is"%e);cnt.pop("act",None)
# rw: from the layer's own points
for p in T["pts"]:
    if p[0]=="rw":
        mm=re.search(r":\s*(\d+)\s+ransomware",p[4] or "")
        if mm:cnt["rw"][p[7]]+=int(mm.group(1))
# cnews: headlines in the last 7 days naming each country
NAME={k:v.get("n",k) for k,v in B.items()}
try:
    import country_aliases as CA;ALW=CA.AL
except Exception:ALW={}
EXTRA={"US":["United States","U.S.","Washington"],"GB":["United Kingdom","Britain","UK"],"RU":["Russia"],"CN":["China","PRC"],"KP":["North Korea","DPRK"],"KR":["South Korea"],"IR":["Iran","Tehran"],"IL":["Israel"],"TW":["Taiwan"]}
_tc=collections.Counter(x for v in ALW.values() for x in set(v.split()))
GEN={"south","north","east","west","central","african","asian","american","americans","arab","united","republic","islands","island"}
def words(iso):
    w=set(x for x in ALW.get(iso,"").split() if len(x)>=5 and _tc[x]==1 and x not in GEN and x not in("white","house","strait"))
    w|={NAME.get(iso,iso)};w|=set(EXTRA.get(iso,[]))
    return [x for x in w if x]
RX={iso:re.compile(r"(?<![A-Za-z])(?:%s)(?![A-Za-z])"%"|".join(re.escape(x) for x in sorted(words(iso),key=len,reverse=True)),re.I if iso not in("US","GB") else 0) for iso in list(B)+list(ALW)}
# US/GB short forms are case-sensitive so 'us' and 'uk' the words do not match
newest={}
try:
    R=json.load(open("cyber_rss.json",encoding="utf-8"))["items"];cut=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=7)).strftime("%Y-%m-%d")
    for it in R:
        if (it.get("d") or "")[:10]<cut:continue
        t=it.get("t","")
        for iso,rx in RX.items():
            if rx.search(t):
                cnt["cnews"][iso]+=1
                if iso not in newest or (it.get("d") or "")>newest[iso][0]:newest[iso]=(it.get("d") or "",t,it.get("s",""),it.get("u",""))
except Exception as e:print("map scores: no cyber_rss.json (%s); cnews left as is"%e);cnt.pop("cnews")
def norm(c,mx):return round(100*math.log1p(c)/math.log1p(mx)) if mx>0 else 0
changed={}
for k,C in cnt.items():
    mx=max(C.values()) if C else 0
    for iso,v in B.items():
        br=[b for b in v.get("br",[]) if b[0]!=k]
        c=C.get(iso,0)
        if c>0:br.append([k,LAB[k],float(c),norm(c,mx),W[k],"cyber"])
        v["br"]=br
    for iso in C:
        if iso not in B:changed.setdefault("not_in_model",[]).append(iso)
def sig(x):return 1/(1+math.exp(-x))
def lg(p):p=min(max(p,.001),.999);return math.log(p/(1-p))
first=base.get("day") is None
if base.get("day")!=TODAY:base["start"]=base.get("last") or {};base["day"]=TODAY
for iso,v in B.items():
    c=round(sum(b[3]*b[4] for b in v["br"] if b[5]=="cyber")/ALLW,1);p=v.get("p") or 0;t=round((c+p)/2,1)
    st=base["start"].get(iso) or {"c":c,"t":t}
    v["c"]=c;v["t"]=t;v["dc"]=round(c-st["c"],1);v["dt"]=round(t-st["t"],1)
    o=base["orig"].get(iso)
    if o and o.get("pred") is not None:
        z=lg(o["pred"]/100)+.035*(t-(o["t"] or 0))+.06*max(v["dt"],0);v["pred"]=int(round(100*sig(z)))
    base["last"][iso]={"c":c,"t":t}
json.dump(base,open(BASE,"w",encoding="utf-8"),separators=(",",":"))
# points for act and cnews (one per country)
def sev(n):return 3 if n>=10 else 2 if n>=3 else 1
for k in [x for x in ("act","cnews") if x in cnt]:
    T["pts"]=[p for p in T["pts"] if p[0]!=k];n=0
    for iso,c in cnt[k].most_common():
        if iso not in pos:continue
        nm=NAME.get(iso,iso)
        if k=="act":
            T["pts"].append(["act",pos[iso][0],pos[iso][1],sev(c),"%s: %d tracked threat group%s attributed to it (MITRE ATT&CK)"%(nm,c,"" if c==1 else "s"),"Attribution as stated in MITRE's own group descriptions. Examples: %s."%", ".join(ex[iso][:6]),"https://attack.mitre.org/groups/",iso,TODAY])
        else:
            d,t,sr,u=newest[iso];T["pts"].append(["cnews",pos[iso][0],pos[iso][1],sev(c),"%s: named in %d cyber news item%s (7d)"%(nm,c,"" if c==1 else "s"),"Latest: %s (%s)"%(t[:140],sr),u,iso,d[:10]]);n+=1
        n=n if k=="cnews" else n+1
    T["layers"][k]["n"]=n;T["layers"][k]["asof"]=TODAY
    if k=="act":T["layers"][k]["src"]=[["MITRE ATT&CK Groups (origin as stated in each group's description)","https://attack.mitre.org/groups/"]]
T["scores"]["model"]["rescored"]=TODAY
raw=json.dumps(T,ensure_ascii=True,separators=(",",":")).encode()
co=zlib.compressobj(9,zlib.DEFLATED,-15);b=base64.b64encode(co.compress(raw)+co.flush()).decode()
rep=m.group(0)[:m.group(0).index('se("')]+'se("%s",%d)'%(b,len(raw))+(")" if m.group(0).endswith("))") else "")
s=s[:m.start()]+rep+s[m.end():];open(GP,"w",encoding="utf-8").write(s)
top=sorted(B.items(),key=lambda kv:-kv[1]["c"])[:8]
print("map scores:",{k:len(v) for k,v in cnt.items()},"not in model:",changed.get("not_in_model"))
print("top cyber:",[(v["n"],v["c"]) for i,v in top]);print("China:",json.dumps(B.get("CN"),ensure_ascii=False)[:500])
