#!/usr/bin/env python3
"""Fetch free, open threat feeds (no keys, no paid endpoints) and write intel_feeds.json.
Stores counts, family/tag tallies and a capped list of recent indicators with their source and date.
Everything fetched is untrusted data: control characters are stripped, lengths are capped, nothing is executed.
A feed that fails is recorded as failed; nothing is invented. Run: python3 update_intel.py"""
import json,os,re,sys,csv,io,datetime,urllib.request
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
NOW=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
UA="ArgosSentinel/1 (personal, read-only)"
CLEAN=re.compile(r"[\x00-\x1f\x7f]")
def c(x,n=300):return CLEAN.sub(" ",str(x)).strip()[:n]
def get(url,cap=25_000_000):
    r=urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA}),timeout=40)
    b=r.read(cap+1)
    if len(b)>cap:raise ValueError("response too large")
    return b.decode("utf-8","replace")
def tally(it,key,n=15):
    t={}
    for x in it:
        for v in (x.get(key) or "").split(","):
            v=v.strip()
            if v:t[v]=t.get(v,0)+1
    return dict(sorted(t.items(),key=lambda a:-a[1])[:n])
def feodo(t):
    j=json.loads(t);L=j if isinstance(j,list) else j.get("blocklist",[])
    return [{"type":"ip","value":c(x.get("ip_address")),"family":c(x.get("malware")),"port":x.get("port"),"first_seen":c(x.get("first_seen")),"status":c(x.get("status"))} for x in L]
def urlhaus(t):
    out=[]
    for r in csv.reader(l for l in t.splitlines() if l and not l.startswith("#")):
        if len(r)>=7:out.append({"type":"url","value":c(r[2]),"family":c(r[6]),"threat":c(r[5]),"first_seen":c(r[1]),"status":c(r[3])})
    return out
def sslbl(t):
    out=[]
    for r in csv.reader(l for l in t.splitlines() if l and not l.startswith("#")):
        if len(r)>=3:out.append({"type":"ja3-or-cert-sha1","value":c(r[1]),"family":c(r[2]),"first_seen":c(r[0])})
    return out
def ipsum(t):
    out=[]
    for l in t.splitlines():
        if l.startswith("#") or not l.strip():continue
        p=l.split()
        if len(p)>=2 and p[1].isdigit():out.append({"type":"ip","value":c(p[0]),"lists":int(p[1])})
    return out
def openphish(t):return [{"type":"url","value":c(l),"family":"phishing"} for l in t.splitlines() if l.startswith("http")]
IPRE=re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
def iplist(t):
    out=[]
    for l in t.splitlines():
        l=l.split(";")[0].split("#")[0].strip().split()
        if l and IPRE.match(l[0]):out.append({"type":"ip","value":c(l[0],50),"family":""})
    return out
def drop(t):
    out=[]
    for l in t.splitlines():
        if l.startswith(";") or not l.strip():continue
        p=[x.strip() for x in l.split(";")]
        if IPRE.match(p[0]):out.append({"type":"cidr","value":c(p[0],50),"family":"hijacked/criminal netblock","ref":c(p[1] if len(p)>1 else "",30)})
    return out
def dshield(t):
    out=[]
    for l in t.splitlines():
        p=l.split("\t")
        if len(p)>=6 and IPRE.match(p[0].strip()):out.append({"type":"cidr","value":c(p[0].strip()+"/"+p[2].strip(),50),"family":c(p[5],4) or "?","attacks":int(p[3]) if p[3].strip().isdigit() else 0})
    return out
def domains(t):
    return [{"type":"domain","value":c(l,120),"family":"phishing"} for l in t.splitlines() if l.strip() and not l.startswith("#")]
def torexit(t):return [{"type":"ip","value":c(l,50),"family":"tor exit"} for l in t.splitlines() if IPRE.match(l.strip())]
FEEDS=[("feodo","Feodo Tracker (abuse.ch)","https://feodotracker.abuse.ch/downloads/ipblocklist.json",feodo,200),
 ("sslbl","SSL Blacklist (abuse.ch)","https://sslbl.abuse.ch/blacklist/sslblacklist.csv",sslbl,200),
 ("ipsum","IPsum (stamparm)","https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",ipsum,100),
 ("openphish","OpenPhish community feed","https://openphish.com/feed.txt",openphish,100),
 ("spamhaus_drop","Spamhaus DROP (hijacked netblocks)","https://www.spamhaus.org/drop/drop.txt",drop,200),
 ("dshield","DShield top attacking networks (SANS ISC)","https://feeds.dshield.org/block.txt",dshield,50),
 ("et_comp","Emerging Threats compromised IPs","https://rules.emergingthreats.net/blockrules/compromised-ips.txt",iplist,100),
 ("cins","CINS Army bad actors","https://cinsscore.com/list/ci-badguys.txt",iplist,100),
 ("blocklistde","blocklist.de attackers (SSH, mail, web)","https://lists.blocklist.de/lists/all.txt",iplist,100),
 ("greensnow","GreenSnow blocklist","https://blocklist.greensnow.co/greensnow.txt",iplist,100),
 ("tor_exit","Tor bulk exit nodes","https://check.torproject.org/torbulkexitlist",torexit,100),
 ("phishdb","Phishing.Database active domains","https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",domains,100)]
try:old=json.load(open("intel_feeds.json",encoding="utf-8")).get("feeds",{})
except Exception:old={}
res={};ok=0;FULLS={}
for fid,name,url,fn,cap in FEEDS:
    try:
        it=fn(get(url))
        if not it:raise ValueError("no rows parsed")
        FULLS[fid]=it
        if fid=="ipsum":it.sort(key=lambda x:-x["lists"]);top=[x for x in it if x["lists"]>=6][:cap]
        else:top=it[-cap:][::-1] if fid in("urlhaus","openphish") else it[:cap]
        res[fid]={"name":name,"url":url,"ok":True,"fetched":NOW,"count":len(it),"families":tally(it,"family"),"items":top}
        ok+=1;print("ok  ",fid,len(it))
    except Exception as ex:
        prev=old.get(fid,{})
        res[fid]={"name":name,"url":url,"ok":False,"error":c(ex,120),"fetched":prev.get("fetched"),"count":prev.get("count"),"families":prev.get("families",{}),"items":prev.get("items",[]),"stale_copy":bool(prev)}
        print("FAIL",fid,c(ex,120))
# ---- corroboration index: how many independent lists name each indicator ----
import ipaddress
from urllib.parse import urlparse
def build_index():
    ids=[f for f in FULLS];ip={};ipsum={};cidr=[];dom={}
    for k,fid in enumerate(ids):
        for x in FULLS[fid]:
            v=x.get("value","");t=x.get("type")
            if t=="ip":
                ip[v]=ip.get(v,0)|(1<<k)
                if fid=="ipsum":ipsum[v]=x.get("lists",1)
            elif t=="cidr":cidr.append([v,k])
            elif t=="domain":dom[v.lower()]=dom.get(v.lower(),0)|(1<<k)
            elif t=="url":
                try:
                    h=(urlparse(v).hostname or "").lower()
                    if h:dom[h]=dom.get(h,0)|(1<<k)
                except Exception:pass
    names={f:next((n for i,n,u,fn,cp in FEEDS if i==f),f) for f in ids}
    json.dump({"asof":NOW,"feeds":ids,"names":names,"ip":ip,"ipsum":ipsum,"cidr":cidr,"domain":dom},open("ioc_full.json","w",encoding="utf-8"),separators=(",",":"))
    cor=[]
    for a,m in ip.items():
        fs=[ids[i] for i in range(len(ids)) if m>>i&1]
        if len(fs)>=2:cor.append([a,[names[f] for f in fs],ipsum.get(a,0)])
    cor.sort(key=lambda r:(-len(r[1]),-r[2]))
    json.dump({"asof":NOW,"note":"IPs named by two or more independent lists, strongest first (capped). Full index is local only (ioc_full.json).","counts":{"ips":len(ip),"cidrs":len(cidr),"domains":len(dom),"corroborated_ips":len(cor)},"corroborated":cor[:3000]},open("ioc_index.json","w",encoding="utf-8"),separators=(",",":"))
    print("ioc index:",len(ip),"ips,",len(cidr),"cidrs,",len(dom),"domains,",len(cor),"corroborated")
try:build_index()
except Exception as ex:print("ioc index failed:",c(ex,120))
json.dump({"fetched":NOW,"note":"Open feeds, untrusted data. Indicators are listed as published by each source; verify before blocking. A failed feed keeps its previous copy and is marked ok:false.","feeds":res},open("intel_feeds.json","w",encoding="utf-8"),indent=1)
print(f"{ok}/{len(FEEDS)} feeds ok");sys.exit(0 if ok else 1)
