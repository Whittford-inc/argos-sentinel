"""Argos Sentinel: rebuild the Daily Brief. Run from the folder that holds the pages.
   python build_brief.py          -> rebuild from local files
   python build_brief.py --fetch  -> first download the latest CISA KEV list (and EPSS scores for new entries)"""
import json,email.utils,collections,datetime as dt,re,os,sys,urllib.request
B=os.path.dirname(os.path.abspath(__file__))
P=lambda n:os.path.join(B,n)
UA={"User-Agent":"ArgosSentinel/1.0 (personal threat dashboard)"}
def get(u):
    return urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=60).read()
epss=json.load(open(P("epss_at_add.json"),encoding="utf-8"))
if "--fetch" in sys.argv:
    raw=get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    j=json.loads(raw);assert j.get("vulnerabilities"),"empty KEV"
    open(P("kev.json"),"wb").write(raw);print("KEV downloaded:",len(j["vulnerabilities"]))
    need=[v["cveID"] for v in j["vulnerabilities"] if v["cveID"] not in epss]
    for i in range(0,len(need),80):
        try:
            r=json.loads(get("https://api.first.org/data/v1/epss?cve="+",".join(need[i:i+80])))
            for x in r.get("data",[]):epss[x["cve"]]=float(x["epss"])
        except Exception as e:print("EPSS lookup skipped:",e)
    json.dump(epss,open(P("epss_at_add.json"),"w",encoding="utf-8"),separators=(",",":"))
k=json.load(open(P("kev.json"),encoding="utf-8"))["vulnerabilities"]
today=dt.date.fromisoformat(os.environ["ARGOS_DATE"]) if os.environ.get("ARGOS_DATE") else dt.date.today()
d=dt.date.fromisoformat
for v in k:v["_d"]=d(v["dateAdded"])
age=lambda v:(today-v["_d"]).days
r7=[v for v in k if age(v)<=7];r30=[v for v in k if age(v)<=30];r90=[v for v in k if age(v)<=90]
rans30=[v for v in r30 if v["knownRansomwareCampaignUse"]=="Known"]
due3=[v for v in k if today<=d(v["dueDate"])<=today+dt.timedelta(days=3)]
def row(v,n=230):return [v["cveID"],v["vendorProject"],v["product"],v["dateAdded"],v["dueDate"],1 if v["knownRansomwareCampaignUse"]=="Known" else 0,round(epss[v["cveID"]]*100,1) if v["cveID"] in epss else None,(lambda t:t if len(t)<=n else t[:n].rsplit(" ",1)[0]+"…")(re.sub(r"\s+"," ",v["shortDescription"])) ]
watch=sorted(r30,key=lambda v:(v["knownRansomwareCampaignUse"]!="Known",-(epss.get(v["cveID"],0)),v["dateAdded"]))[:8]
recent=sorted(r30,key=lambda v:v["dateAdded"],reverse=True)
vend=collections.Counter(v["vendorProject"] for v in r90).most_common(5)
cf=json.load(open(P("conflicts.json"),encoding="utf-8"));tr=json.load(open(P("trade.json"),encoding="utf-8"))
off=29946000;ts=[e[2] for e in cf["r"]]
rg=collections.Counter((e[8] if len(e)>8 and e[8] else "At sea / unassigned") for e in cf["r"]);ty=collections.Counter(cf["t"][e[3]] for e in cf["r"])
places=collections.Counter(e[5] for e in cf["r"] if e[5]).most_common(8)
fl=sorted(((a,b,v) for a,x in tr["x"].items() for b,v in x["p"]),key=lambda t:-t[2])[:8]
fl=[[tr["c"][a][2],tr["c"][b][2],v] for a,b,v in fl]
ah=open(P("actors.html"),encoding="utf-8").read()
m=re.search(r"const D=(\[.*?\]);\n",ah,re.S) or re.search(r"const D=(\[.*?\])\s*;",ah,re.S);A=json.loads(m.group(1)) if m else []
idx=[["v",v["cveID"],v["vendorProject"]+" "+v["product"],"vulns.html"] for v in k]+[["a",a[0],", ".join(a[1][:4]),"actors.html"] for a in A]+[["c",c[2],"trade partners","globe.html"] for c in tr["c"].values()]
kevy=[row(v,150) for v in sorted((v for v in k if age(v)<=365),key=lambda v:v["dateAdded"],reverse=True)]
vendors=sorted({v["vendorProject"] for v in k})
data=dict(date=today.isoformat(),n7=len(r7),n30=len(r30),avg=round(len(r90)/90*7,1),rans=len(rans30),due3=len(due3),total=len(k),
 watch=[row(v) for v in watch],recent=[row(v)[:6] for v in recent[:40]],vend=vend,rg=rg.most_common(),ty=ty.most_common(5),n=len(cf["r"]),
 span=[min(ts)+off,max(ts)+off],places=places,fl=fl,groups=len(A),idx=idx,maxd=max(v["dateAdded"] for v in k),kevy=kevy,vendors=vendors,
 cf={"t":cf["t"],"c":cf["c"],"r":cf["r"],"off":off},actors=[[a[0],a[1][:6]] for a in A],tc={c:[x[2]] for c,x in tr["c"].items()},tx={a:[x["t"],x["p"][:5]] for a,x in tr["x"].items()})
try:
    _cr=json.load(open(P("country_risk.json"),encoding="utf-8"))["countries"]
    data["iso"]={c["name"]:c["iso"] for c in _cr}
    for _a,_b in (("United States","US"),("USA","US"),("UK","GB"),("Palestine","PS"),("Russia","RU"),("Türkiye","TR"),("Turkey","TR")):
        data["iso"].setdefault(_a,_b)
except Exception:data["iso"]={}
# ---- the daily round-up: one short paragraph through a cyber lens, written from the same data (no hand-written text)
def roundup():
    """The day in one paragraph, through a cyber lens. It interprets rather than repeats the four numbers beside it:
    the pace, which products were hit, the ransomware-linked flaw, the highest exploit-likelihood score, the vendor trend
    and the day's cyber stories. Every clause comes from the data; nothing is hand-written."""
    S=[]  # segments: [text, link or ""]
    nm=lambda w:(w[2] if w[2].lower().startswith(w[1].lower()) else w[1]+" "+w[2])
    seen,new=set(),[]
    for v in recent:
        vd,pr=v["vendorProject"].strip(),v["product"].strip()
        if vd.lower() in seen:continue   # one product per vendor
        seen.add(vd.lower());new.append(pr if pr.lower().startswith(vd.lower()) else (vd+" "+pr).strip())
        if len(new)==3:break
    if new:S.append(["The latest exploited flaws hit "+(", ".join(new[:-1])+" and "+new[-1] if len(new)>1 else new[0])+". ",""])
    rw=[w for w in data["watch"] if w[5]]
    if rw:
        S+=[[("The flaw tied to ransomware this month is " if data["rans"]==1 else "Those tied to ransomware this month include "),""],[nm(rw[0]),"vulns.html?q="+rw[0][0]],[" ("+rw[0][0]+"). ",""]]
    try:
        L=json.load(open(P("stories.json"),encoding="utf-8")).get("stories",[])
        last=max(x.get("updated","") for x in L) if L else ""
        cut=(dt.date.fromisoformat(last)-dt.timedelta(days=1)).isoformat() if last else ""
        notcy=re.compile(r"geopolit|natural|maritime|conflict|weather|election",re.I)
        C=[x for x in L if x.get("updated","")>=cut and not notcy.search(x.get("topic",""))]
        FAM=[("ransomware",r"ransom"),("data breaches",r"breach|leak"),("supply-chain compromises",r"supply chain"),("exploited and newly disclosed flaws",r"vulnerab|exploit|edge|web server|operating system|enterprise software|network"),
             ("identity and cloud attacks",r"identity|cloud"),("attacks on financial services",r"financ"),("AI and agent security",r"\bai\b|agent"),("critical infrastructure",r"infrastructure|industrial|\bics\b|\bot\b"),("state-linked espionage",r"espionage|state")]
        cnt=collections.Counter()
        for x in C:
            tp=x.get("topic","")
            for name,rx in FAM:
                if re.search(rx,tp,re.I):cnt[name]+=1;break
        top=cnt.most_common(3)
        if top and C:
            parts=[f"{n} ({c})" for n,c in top]
            S.append([f"Of the {len(C)} cyber stories updated in the last two days, most cover "+(", ".join(parts[:-1])+" and "+parts[-1] if len(parts)>1 else parts[0])+".",""])
    except Exception as e:print("round-up themes skipped:",e)
    return S
data["para"]=roundup()
# ---- defender and executive view: what to patch, what to hunt, what leadership should ask, what attackers did this week
def exec_view():
    X={}
    TF=(json.load(open(P("threat_feeds.json"),encoding="utf-8")) if os.path.exists(P("threat_feeds.json")) else {}).get("feeds",{})
    clean=lambda t:re.sub(r"\s*\[\d+(?:\]\[\d+)*\]","",re.sub(r"\s+"," ",str(t))).strip()
    cut=lambda t,n:t if len(t)<=n else t[:n].rsplit(" ",1)[0].rstrip(",;:")+"\u2026"
    def who(t):   # the story's subject: text before the first colon, else its leading proper-noun phrase
        t=clean(t)
        if re.search(r":\s",t[:80]):return re.split(r":\s",t,1)[0]
        out=[]
        for w in t.split():
            if out and not re.match(r"^[A-Z0-9\u00C0-\u00DE(]|^v?\d",w):break
            out.append(w)
            if len(out)==5:break
        return " ".join(out).rstrip(",;")
    dl=lambda v,key:[o if isinstance(o,dict) else {key:str(o)} for o in (v if isinstance(v,list) else [])]   # stories mix dicts and plain strings
    # patch first: exploited in the last 30 days and not yet past due, ranked by ransomware use, exploit likelihood, deadline and recency
    def score(v):
        e=epss.get(v["cveID"],0) or 0; dd=(d(v["dueDate"])-today).days
        return (3 if v["knownRansomwareCampaignUse"]=="Known" else 0)+4*e+(2 if 0<=dd<=7 else 1 if 0<=dd<=14 else 0)+(1 if age(v)<=7 else 0)
    cand=[v for v in r30 if d(v["dueDate"])>=today]
    P1=[]
    for v in sorted(cand,key=score,reverse=True)[:6]:
        e=epss.get(v["cveID"]); dd=(d(v["dueDate"])-today).days; why=[]
        if v["knownRansomwareCampaignUse"]=="Known":why.append("used by ransomware")
        if e is not None and e>=.1:why.append(f"EPSS {e*100:.0f}%")
        why.append("due today" if dd==0 else f"due in {dd} day{'s' if dd!=1 else ''}")
        if age(v)<=7:why.append("added this week")
        pr=v["product"] if v["product"].lower().startswith(v["vendorProject"].lower()) else v["vendorProject"]+" "+v["product"]
        pr=cut(re.sub(r"\s*\([A-Z]{2,6}\)","",pr),60)
        P1.append([v["cveID"],pr,v["dueDate"],why,cut(clean(re.sub(r"^"+re.escape(v["vendorProject"])+r"\s+","",v["vulnerabilityName"])),80)])
    X["patch"]=P1
    X["overdue"]=len([v for v in r90 if d(v["dueDate"])<today and today-d(v["dueDate"])<=dt.timedelta(days=30)])
    # today's cyber stories with their first takeaway and top action
    try:L=json.load(open(P("stories.json"),encoding="utf-8")).get("stories",[])
    except Exception:L=[]
    last=max((x.get("updated","") for x in L),default="")
    cut1=(d(last)-dt.timedelta(days=1)).isoformat() if last else ""
    notcy=re.compile(r"geopolit|natural|maritime|conflict|weather|election",re.I)
    C=[x for x in L if x.get("updated","")>=cut1 and not notcy.search(x.get("topic",""))]
    C=sorted(C,key=lambda x:(0 if x.get("severity")=="High" else 1,-int(x.get("updated","0").replace("-",""))))
    ST=[]
    for x in C[:6]:
        acts=sorted(dl(x.get("actions"),"a"),key=lambda a:str(a.get("priority","P9")))
        a0=acts[0] if acts else {}
        ST.append([x.get("id",""),cut(clean(x.get("title","")),200),x.get("severity",""),x.get("topic",""),cut(clean((x.get("takeaways") or [""])[0]),260),
                   [a0.get("priority",""),cut(clean(a0.get("a","")),170),a0.get("owner",""),a0.get("when","")] if a0 else None,len(x.get("iocs") or []),len(x.get("detections") or []),who(x.get("title",""))])
    X["stories"]=ST; X["nstories"]=len(C); X["nhigh"]=len([x for x in C if x.get("severity")=="High"])
    # hunt: ATT&CK techniques and ready-made detections named in today's stories, malware families seen in the last day

    tech={}
    for x in C:
        for f in dl(x.get("frameworks"),"label"):
            if str(f.get("id","")).startswith("T"):
                t=tech.setdefault(f["id"],[f.get("label",""),[]]);
                if x["id"] not in t[1]:t[1].append(x["id"])
    X["tech"]=sorted([[k,v[0],v[1][:3],len(v[1])] for k,v in tech.items()],key=lambda r:-r[3])[:8]
    X["det"]=[[x["id"],cut(clean(dd.get("title","")),110),dd.get("lang","")] for x in C for dd in dl(x.get("detections"),"title")][:6]
    X["ndet"]=sum(len(x.get("detections") or []) for x in C); X["nioc"]=sum(len(x.get("iocs") or []) for x in C)
    tfx=(TF.get("threatfox") or {}).get("tags") or {}
    X["fam"]=[[k,v] for k,v in sorted(tfx.items(),key=lambda kv:-kv[1]) if not re.match(r"unknown",k,re.I)][:6]
    # ransomware leak-site claims, last 7 days
    rw=(TF.get("ransomware") or {}).get("items") or []
    def rd(i):
        try:return d(str(i.get("d",""))[:10])
        except Exception:return None
    w7=[i for i in rw if rd(i) and (today-rd(i)).days<=7]; p7=[i for i in rw if rd(i) and 7<(today-rd(i)).days<=14]
    oldest=min([rd(i) for i in rw if rd(i)],default=None)
    if not oldest or (today-oldest).days<14:p7=[]   # the feed does not reach back two full weeks: no week-on-week figure
    agg=lambda key,rows:collections.Counter({k:v for k,v in collections.Counter((i.get(key) or "") for i in rows for _ in range(int(i.get("n") or 1))).items() if k and not re.match(r"not found|other|unknown",k,re.I)})
    X["rw"]={"n":sum(int(i.get("n") or 1) for i in w7),"prev":sum(int(i.get("n") or 1) for i in p7) if p7 else None,
             "groups":agg("g",w7).most_common(6),"sectors":agg("sector",w7).most_common(6),"countries":agg("country",w7).most_common(6)}
    # disclosures and advisories
    X["sec"]=[[cut(clean(i.get("t","")),70),i.get("u","")] for i in ((TF.get("edgar") or {}).get("items") or [])[:5]]
    gh=(TF.get("ghsa") or {}).get("items") or []
    X["ghsa"]=[len([i for i in gh if i.get("sev")=="critical"]),[[cut(clean(i.get("t","")),110),i.get("u",""),i.get("x","")] for i in gh if i.get("sev")=="critical"][:3]]
    ics=(TF.get("cisa_adv") or {}).get("items") or []
    def adv_day(v):   # advisory dates come as ISO or as mail-style "Wed, 23 Dec 2026"
        try:return d(v[:10])
        except ValueError:
            try:return email.utils.parsedate_to_datetime(v).date()
            except (TypeError,ValueError):return None
    X["ics"]=len([1 for i in ics for q in [adv_day(i.get("d") or "")] if q and (today-q).days<=7])
    # data gaps that change how far to trust today's view
    try:al=json.load(open(P("alerts.json"),encoding="utf-8")).get("alerts",[])
    except Exception:al=[]
    X["gaps"]=[cut(clean(a.get("title","")),90) for a in al if a.get("kind")=="feed"][:3]
    # daily threat level: a transparent rule, every point listed
    pts,why=0,[]
    r=data["n7"]/data["avg"] if data["avg"] else 1
    if r>=2:pts+=2;why.append("exploited-flaw additions at more than twice the usual pace")
    elif r>=1.2:pts+=1;why.append("exploited-flaw additions above the usual pace")
    if data["rans"]:pts+=1;why.append("a newly exploited flaw in ransomware use" if data["rans"]==1 else "newly exploited flaws in ransomware use")
    if X["rw"]["prev"] and X["rw"]["n"]>X["rw"]["prev"]*1.25:pts+=1;why.append("a surge in ransomware leak-site claims")
    if any(re.search(r"critical infra|industrial|ics|ot ",x[3],re.I) and x[2]=="High" for x in ST):pts+=1;why.append("a serious incident at critical infrastructure")
    X["level"]=["Elevated" if 2<=pts<=3 else "High" if pts>=4 else "Guarded",pts,why]
    # questions for leadership, built from the items above
    Q=[]
    if data["due3"] and P1:Q.append([f"Have we patched the exploited flaws with deadlines in the next 3 days, starting with {P1[0][1]} ({P1[0][0]})?","vulns.html?q="+P1[0][0]])
    rp=[p for p in P1 if "used by ransomware" in p[3]]
    if rp:Q.append([f"Do we run {rp[0][1]}? It is exploited and used by ransomware.","vulns.html?q="+rp[0][0]])
    if X["rw"]["sectors"]:Q.append([f"{X['rw']['sectors'][0][0]} is the sector most named on ransomware leak sites this week ({X['rw']['sectors'][0][1]} claims). Are any of our key suppliers or partners on those lists?","ransomware.html"])
    if data["vend"]:Q.append([f"How exposed are we to {data['vend'][0][0]}? It has the most exploited flaws in the last 90 days ({data['vend'][0][1]}).","vulns.html?q="+data['vend'][0][0]])
    X["ask"]=Q[:4]
    AC=[]
    for x in C:
        for a in sorted(dl(x.get("actions"),"a"),key=lambda a:str(a.get("priority","P9"))):
            if str(a.get("priority","")) in ("P1","P2") and a.get("a"):
                AC.append([a.get("priority"),cut(clean(a["a"]),180),a.get("owner",""),a.get("when",""),x["id"],who(x.get("title",""))]);break
    AC.sort(key=lambda a:a[0]);X["acts"]=AC[:5]
    return X
try:data["ex"]=exec_view()
except Exception as e:
    import traceback;traceback.print_exc();data["ex"]={}

tpl=open(P("brief_tpl.html"),encoding="utf-8").read()
html=tpl.replace("__DATA__",json.dumps(data,separators=(",",":")).replace("</","<\\/"))
open(P("brief.html"),"w",encoding="utf-8").write(html)
print("Brief rebuilt for",today,"| KEV through",data["maxd"],"| added 7d:",data["n7"],"| size",len(html)//1024,"KB")
try:
    import brief_feed;print("Brief feed: brief.xml,",brief_feed.write(data),"days")
except Exception as e:print("Brief feed skipped:",e)
