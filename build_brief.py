"""Argos Sentinel: rebuild the Daily Brief. Run from the folder that holds the pages.
   python build_brief.py          -> rebuild from local files
   python build_brief.py --fetch  -> first download the latest CISA KEV list (and EPSS scores for new entries)"""
import json,collections,datetime as dt,re,os,sys,urllib.request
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
tpl=open(P("brief_tpl.html"),encoding="utf-8").read()
html=tpl.replace("__DATA__",json.dumps(data,separators=(",",":")).replace("</","<\\/"))
open(P("brief.html"),"w",encoding="utf-8").write(html)
print("Brief rebuilt for",today,"| KEV through",data["maxd"],"| added 7d:",data["n7"],"| size",len(html)//1024,"KB")
try:
    import brief_feed;print("Brief feed: brief.xml,",brief_feed.write(data),"days")
except Exception as e:print("Brief feed skipped:",e)
