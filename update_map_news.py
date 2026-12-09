#!/usr/bin/env python3
"""Merges world_news.json into the map's embedded 'news by country' layer inside globe.html and (re)installs the Rewind shim.
Standard library only. Re-run after editing world_news.json:  python3 update_map_news.py
Items without an ISO country (Global) are skipped on the map. Idempotent: items it added earlier are replaced."""
import re,base64,zlib,json,os,datetime
H=os.path.dirname(os.path.abspath(__file__));GP=os.path.join(H,"globe.html")
s=open(GP,encoding="utf-8").read()
m=re.search(r'pc=JSON\.parse\(se\("([A-Za-z0-9+/=]+)",(\d+)\)\)',s)
pc=json.loads(zlib.decompress(base64.b64decode(m.group(1)+"=="),-15))
d0=datetime.date.fromisoformat(pc["d0"])
old=set(pc.get("argos_urls",[]))
for c in pc["cc"].values():
    keep=[x for x in c["it"] if x[4] not in old]
    c["tot"]-=len(c["it"])-len(keep);c["it"]=keep;c["t7"]=sum(1 for x in keep if x[0]<=6)
new=[];src=pc["src"]
for x in json.load(open(os.path.join(H,"world_news.json"),encoding="utf-8")):
    if not x.get("iso"):continue
    days=(d0-datetime.date.fromisoformat(x["d"])).days
    if days<0:continue
    dom=re.sub(r"^https?://(www\.)?","",x["u"]).split("/")[0]
    if dom not in src:src.append(dom)
    u=re.sub(r"^https?://","",x["u"])
    c=pc["cc"].setdefault(x["iso"],{"t7":0,"tot":0,"it":[]})
    c["it"].insert(0,[days,x["t"],src.index(dom),x["h"],u]);c["tot"]+=1
    if days<=6:c["t7"]+=1
    new.append(u)
pc["argos_urls"]=new
raw=json.dumps(pc,ensure_ascii=True,separators=(",",":")).encode()
co=zlib.compressobj(9,zlib.DEFLATED,-15);b=base64.b64encode(co.compress(raw)+co.flush()).decode()
s=s[:m.start()]+'pc=JSON.parse(se("%s",%d))'%(b,len(raw))+s[m.end():]
# rewind shim
SHIM='''<script>/*argos-rewind*/(function(){var L="%s",q=/[#&]h=(\\d+)/.exec(location.hash||""),q2=/[#&]back=(\\d)/.exec(location.hash||""),H=q?Math.min(72,+q[1]):(q2?+q2[1]*24:0),back=Math.floor(H/24),jp=JSON.parse,I=window.__ARGOS={back:back,hours:H,latest:L,max:3};
if(H){var D=Date,off=H*3600000,N=D.now;D.now=function(){return N.call(D)-off};var ND=function(a,b,c,d,e,f,g){var n=arguments.length;if(!(this instanceof ND))return new D(N.call(D)-off).toString();if(n===0)return new D(N.call(D)-off);if(n===1)return new D(a);return new D(a,b,c==null?1:c,d||0,e||0,f||0,g||0)};ND.prototype=D.prototype;ND.UTC=D.UTC;ND.parse=D.parse;ND.now=D.now;window.Date=ND}
function ad(s,n){var d=new Date(s+"T00:00:00Z");d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10)}
I.cut=ad(L,-back);
JSON.parse=function(){var o=jp.apply(this,arguments);try{
if(o&&o.layers&&Array.isArray(o.pts)){I.total=o.pts.length;if(back)o.pts=o.pts.filter(function(p){return !p[8]||p[8]<=I.cut});I.shown=o.pts.length}
else if(o&&o.cc&&o.d0){if(back){o.d0=ad(o.d0,-back);for(var k in o.cc){var c=o.cc[k],it=c.it.filter(function(x){return x[0]>=back});c.tot=Math.max(0,c.tot-(c.it.length-it.length));it.forEach(function(x){x[0]-=back});c.t7=it.filter(function(x){return x[0]<=6}).length;c.it=it}}}
if(o&&o.fl&&Array.isArray(o.fl.dens)&&typeof o.fl.pts==="string"){var F=o.fl;var X=new XMLHttpRequest();X.open("GET","flights_hist/index.json",false);X.send();if(X.status===200){var ks=jp.call(JSON,X.responseText),tg=new Date().toISOString().slice(0,13).replace(/[-T]/g,""),best=null;ks.forEach(function(k){if(k<=tg&&(!best||k>best))best=k});
var lim=new Date(Date.now()-(H?2:3)*3600000).toISOString().slice(0,13).replace(/[-T]/g,"");
if(best&&best>=lim){var Y=new XMLHttpRequest();Y.open("GET","flights_hist/"+best+".json",false);Y.send();if(Y.status===200){var f=jp.call(JSON,Y.responseText);F.dens=f.dens;F.pts=f.pts;F.n=f.n;F.opensky="hourly snapshot "+f.t;I.flights=best}}}}
}catch(e){}return o};
document.addEventListener("DOMContentLoaded",function(){var b=document.createElement("div");b.id="argosRw";
b.setAttribute("style","position:fixed;left:50%%;bottom:14px;transform:translateX(-50%%);z-index:99999;display:flex;align-items:center;gap:10px;padding:8px 14px;border-radius:14px;background:rgba(28,28,30,.82);-webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px);color:#f5f7fa;font:12px -apple-system,system-ui,sans-serif;border:.5px solid rgba(255,255,255,.18);max-width:94vw");
var lab=H?(H+" h back: satellites at that hour; reports dated "+I.cut+" or earlier"):"Latest ("+L+")";
b.innerHTML='<b style="font-weight:600">Rewind</b><span style="opacity:.6">72 h</span><input id="argosRs" type="range" min="0" max="72" step="1" value="'+(72-H)+'" aria-label="Rewind the map by up to 72 hours, one hour per step" style="width:180px"><span style="opacity:.6">now</span><span id="argosRt" style="min-width:150px">'+lab+'</span><span title="Hourly: satellite positions (computed from orbital elements) and, once the hourly archive has built up, flights. Dated reports (conflict, unrest, quakes, alerts, ransomware, news) move by whole days. Other live layers such as weather radar always show the latest snapshot." style="opacity:.6;cursor:help">&#9432;</span>';
document.body.appendChild(b);var r=b.querySelector("#argosRs"),t=b.querySelector("#argosRt");r.addEventListener("input",function(){var v=72-(+r.value);t.textContent=v?v+" h back":"Latest"});r.addEventListener("change",function(){var v=72-(+r.value);location.hash=v?"h="+v:"";location.reload()})});
})();</script>'''
s=re.sub(r'/\*argos-rewind\*/<script>.*?</script>','',s,flags=re.S);s=re.sub(r'<script>/\*argos-rewind\*/.*?</script>','',s,flags=re.S)
s=s.replace("<head>","<head>"+SHIM%pc["d0"],1) if "<head>" in s else s
s=re.sub(r'<style id="argos-gui">.*?</style>','',s,flags=re.S);s=re.sub(r'<script id="argos-gui-js">.*?</script>','',s,flags=re.S)
_g=os.path.join(H,"globe_gui.css")
if os.path.exists(_g):s=s.replace("</head>",'<style id="argos-gui">'+open(_g,encoding="utf-8").read()+"</style></head>",1)
_j=os.path.join(H,"globe_gui.js")
if os.path.exists(_j):s=s.replace("</head>",'<script id="argos-gui-js">'+open(_j,encoding="utf-8").read()+"</script></head>",1)
open(GP,"w",encoding="utf-8").write(s)
print("merged",len(new),"items; raw",len(raw),"bytes; shim installed for",pc["d0"])

# brand fix (eye replaces the O) for the map and the country-news page
import re as _re
_bf=open("brandfix.js",encoding="utf-8").read()
for _f in ("globe.html","country-news.html"):
    try:_t=open(_f,encoding="utf-8").read()
    except FileNotFoundError:continue
    _t=_re.sub(r'<script id="argos-brand">.*?</script>','',_t,flags=_re.S)
    _t=_t.replace("</head>",'<script id="argos-brand">'+_bf+'</script></head>',1)
    open(_f,"w",encoding="utf-8").write(_t)
print("brand fix applied")
