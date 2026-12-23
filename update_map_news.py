#!/usr/bin/env python3
"""Merges world_news.json into the map's embedded 'news by country' layer inside globe.html and (re)installs the Rewind shim.
Standard library only. Re-run after editing world_news.json:  python3 update_map_news.py
Items without an ISO country (Global) are skipped on the map. Idempotent: items it added earlier are replaced."""
import re,base64,zlib,json,os,datetime
from country_aliases import is_noise
H=os.path.dirname(os.path.abspath(__file__));GP=os.path.join(H,"globe.html")
s=open(GP,encoding="utf-8").read()
m=re.search(r'pc=JSON\.parse\(se\("([A-Za-z0-9+/=]+)",(\d+)\)\)',s)
pc=json.loads(zlib.decompress(base64.b64decode(m.group(1)+"=="),-15))
d0=datetime.date.fromisoformat(pc["d0"])
old=set(pc.get("argos_urls",[]))
for c in pc["cc"].values():
    keep=[x for x in c["it"] if x[4] not in old and not is_noise(x[3])]
    c["tot"]-=len(c["it"])-len(keep);c["it"]=keep;c["t7"]=sum(1 for x in keep if x[0]<=6)
new=[];src=pc["src"]
from country_aliases import is_noise
for x in [y for y in json.load(open(os.path.join(H,"world_news.json"),encoding="utf-8")) if not is_noise(y.get("h",""))]:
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
var st=document.createElement("style");st.textContent="body{padding-bottom:88px}@media(max-width:640px){#argosRw{flex-wrap:wrap;justify-content:center;row-gap:4px;width:calc(100vw - 24px);box-sizing:border-box}#argosRw input{width:130px!important;flex:1 1 130px}#argosRt{min-width:0!important}}";document.head.appendChild(st);
var lab=H?(H+" h back: satellites at that hour; reports dated "+I.cut+" or earlier"):"Latest ("+L+")";
b.innerHTML='<b style="font-weight:600">Rewind</b><span style="opacity:.6">72 h</span><input id="argosRs" type="range" min="0" max="72" step="1" value="'+(72-H)+'" aria-label="Rewind the map by up to 72 hours, one hour per step" style="width:180px"><span style="opacity:.6">now</span><span id="argosRt" style="min-width:150px">'+lab+'</span><span title="Hourly: satellite positions (computed from orbital elements) and, once the hourly archive has built up, flights. Dated reports (conflict, unrest, quakes, alerts, ransomware, news) move by whole days. Other live layers such as weather radar always show the latest snapshot." style="opacity:.6;cursor:help">&#9432;</span>';
document.body.appendChild(b);var r=b.querySelector("#argosRs"),t=b.querySelector("#argosRt");r.addEventListener("input",function(){var v=72-(+r.value);t.textContent=v?v+" h back":"Latest"});r.addEventListener("change",function(){var v=72-(+r.value);location.hash=v?"h="+v:"";location.reload()})});
})();</script>'''
s=re.sub(r'/\*argos-rewind\*/<script>.*?</script>','',s,flags=re.S);s=re.sub(r'<script>/\*argos-rewind\*/.*?</script>','',s,flags=re.S)
s=s.replace("<head>","<head>"+SHIM%pc["d0"],1) if "<head>" in s else s

# ---- infrastructure layers: regroup existing layers and register the new ones in the bundle's style table (idempotent)
for _k in ("nuke","base","tcam","osm","cab","cabr"):
    s=re.sub(r'(\b'+_k+r':\{c:"#[0-9a-fA-F]+",g:)"(?:context|infra)"',r'\1"infra"',s,count=1)
if "trade:{c:" not in s and "pgrid:{c:" in s:
    s=s.replace('ship:{c:"#4dd2ff",g:"infra",shape:"diamond",def:!1}','ship:{c:"#4dd2ff",g:"infra",shape:"diamond",def:!1},trade:{c:"#ffd23f",g:"econ",shape:"circle",def:!1}',1)
if "city:{c:" not in s and "trade:{c:" in s:
    s=s.replace('trade:{c:"#ffd23f",g:"econ",shape:"circle",def:!1}','trade:{c:"#ffd23f",g:"econ",shape:"circle",def:!1},city:{c:"#5ce1ff",g:"context",shape:"ring",def:!1}',1)
if "pgrid:{c:" not in s:
    s=s.replace('osm:{c:"#c8c8c8",g:"infra",shape:"cluster",def:!1}','osm:{c:"#c8c8c8",g:"infra",shape:"cluster",def:!1},pgrid:{c:"#ffa94d",g:"infra",shape:"square",def:!1},alpr:{c:"#ff6bd6",g:"infra",shape:"circle",def:!1},ship:{c:"#4dd2ff",g:"infra",shape:"diamond",def:!1},trade:{c:"#ffd23f",g:"econ",shape:"circle",def:!1}',1)
if '["econ","Economy"]' not in s:
    s=s.replace('["infra","Infrastructure"],','["infra","Infrastructure"],["econ","Economy"],',1)
if '["infra","Infrastructure"]' not in s:
    s=s.replace('_0=[["cyber","Cyber"]','_0=[["infra","Infrastructure"],["cyber","Cyber"]',1)
SHIM2='''<script>/*argos-infra*/(function(){var jp=JSON.parse,XR=window.XMLHttpRequest;
JSON.parse=function(){var o=jp.apply(this,arguments);try{
var PN=window.__PN||(window.__PN=new RegExp(__PN_SRC__,"i")),isH=function(r){return Array.isArray(r)&&typeof r[0]==="string"&&/^https?:/.test(r[1]||"")},fl=function(a){return a.filter(function(r){return !PN.test(r[0])})};
if(Array.isArray(o)&&o.length&&isH(o[0]))o=fl(o);else if(o&&typeof o==="object"&&!Array.isArray(o)&&Array.isArray(o.mkt)&&isH(o.mkt[0])){for(var kk in o)if(Array.isArray(o[kk])&&o[kk].length&&isH(o[kk][0]))o[kk]=fl(o[kk])}
if(o&&o.layers&&Array.isArray(o.pts)&&!o.__infra){o.__infra=1;if(o.macro){["mkt","cb"].forEach(function(k){if(Array.isArray(o.macro[k]))o.macro[k]=fl(o.macro[k])})}if(Array.isArray(o.news))o.news=fl(o.news);var Y=new XR();Y.open("GET","infra_layers.json",false);Y.send();
if(Y.status===200){var f=jp.call(JSON,Y.responseText);for(var k in f.layers)o.layers[k]=f.layers[k];f.pts.forEach(function(p){o.pts.push(p)});window.__ARGOS_INFRA=f;
var ships=f.pts.filter(function(p){return p[0]==="ship"}),cp=(f.layers.ship||{}).cp||[];
document.addEventListener("DOMContentLoaded",function(){cp.forEach(function(c,i){fetch("https://ais.openwaters.io/v1/vessels?bbox="+c[1]+","+c[2]+","+c[3]+","+c[4]+"&max_age=2h&max_age_moving=30m").then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(j){var v=(j.features||[]).filter(function(x){return x.geometry&&x.geometry.type==="Point"&&(!x.properties||x.properties.kind===undefined||x.properties.kind==="vessel")}),mv=v.filter(function(x){return ((x.properties||{}).sog||0)>=.5}).length,NM=function(c){c=+c;return c>=80&&c<90?"tankers":c>=70&&c<80?"cargo":c>=60&&c<70?"passenger":c==30?"fishing":c==31||c==32||c==52?"tug/tow":c==36||c==37?"pleasure":c>=40&&c<50?"high-speed":c>=20&&c<30?"wing-in-ground":c==35?"military":"other"},t={};v.forEach(function(x){var y=NM((x.properties||{}).type);t[y]=(t[y]||0)+1});var top=Object.keys(t).sort(function(a,b){return t[b]-t[a]}).slice(0,3).map(function(a){return t[a]+" "+a}).join(", ");ships[i][5]=!v.length?"No AIS vessels reported here right now. Coverage gaps are common, so this does not mean there is no traffic. Live from Open Waters AIS at "+new Date().toISOString().slice(11,16)+" UTC.":v.length+" vessels in view, "+mv+" moving"+(top?" ("+top+")":"")+(j.truncated?" (feed truncated)":"")+". Live from Open Waters AIS at "+new Date().toISOString().slice(11,16)+" UTC. Open for the full ship view."}).catch(function(){})})})}}
}catch(e){}return o};})();</script>'''
SHIM2=SHIM2.replace('__PN_SRC__',json.dumps(__import__('country_aliases').PERSONAL.pattern))
s=re.sub(r'<script>/\*argos-infra\*/.*?</script>','',s,flags=re.S)
s=s.replace("<head>","<head>"+SHIM2,1) if "<head>" in s else s
# ---- trade partner lines and highlighted partner countries (patches the bundle; idempotent)
if "__argosTr" not in s:
    _a='Object.keys(T).map(J=>{let r=lS(J);if(!r)return null;let p=nt&&vS[J]?vS[J][0]:0,s=w?fu(J):null;'
    _b='fill:w?s===null?dl?'
    _c='stroke:m&&m.kind==="adv"&&m.iso===J?"#ffffff":'
    _d='Ya.length?Ya.map((J,r)=>'
    if all(x in s for x in (_a,_b,_c,_d)):
        s=s.replace(_a,'Object.keys(T).map(J=>{let r=lS(J);if(!r)return null;let TR=window.__argosTr?window.__argosTr(m,$,y):null,p=nt&&vS[J]?vS[J][0]:0,s=w?fu(J):null;',1)
        s=s.replace(_b,'fill:TR&&TR.h[J]?(J===TR.x?"rgba(255,106,61,.55)":"rgba(255,210,63,.5)"):w?s===null?dl?',1)
        s=s.replace(_c,'stroke:TR&&TR.h[J]?"#ffd23f":m&&m.kind==="adv"&&m.iso===J?"#ffffff":',1)
        s=s.replace(_d,'window.__argosTr&&window.__argosTr(m,$,y)?window.__argosArcs(window.__argosTr(m,$,y),xt,ot,K,k.default.createElement,fS):null,'+_d,1)
    else:
        print("WARNING: trade patch anchors not found")
s=re.sub(r'<script>/\*argos-trade\*/.*?</script>','',s,flags=re.S)
s=s.replace("<head>","<head><script>/*argos-trade*/"+open(os.path.join(H,"globe_trade.js"),encoding="utf-8").read()+"</script>",1)

s=re.sub(r'<style id="argos-gui">.*?</style>','',s,flags=re.S);s=re.sub(r'<script id="argos-gui-js">.*?</script>','',s,flags=re.S)
_g=os.path.join(H,"globe_gui.css")
if os.path.exists(_g):s=s.replace("</head>",'<style id="argos-gui">'+open(_g,encoding="utf-8").read()+"</style></head>",1)
_j=os.path.join(H,"globe_gui.js")
if os.path.exists(_j):s=s.replace("</head>",'<script id="argos-gui-js">'+open(_j,encoding="utf-8").read()+"</script></head>",1)
# 7-day escalation forecast: shown only once the model has graded 30 forecasts (same rule as Pulse, hot sheets, country risk).
# The data stays in the map so forecasts keep being logged and graded; only the display is gated by window.__argosP7.
try:
    _md=json.load(open(os.path.join(H,"layers","map_scores.json"),encoding="utf-8")).get("model",{}) or {}
except Exception:_md={}
_p7=int(_md.get("graded") or 0)>=30 and _md.get("brier") is not None
s=re.sub(r'<script id="argos-p7">.*?</script>','',s,flags=re.S)
# __argosAge: amber age note next to the map's SNAPSHOT stamp once the snapshot is more than 24 hours old.
_AGE='window.__argosAge=function(z){try{var t=Date.parse(String(z).replace(" ","T").replace(/Z?$/,"Z")),h=(Date.now()-t)/36e5;if(!(h>24))return"";var d=Math.round(h/24);return" \u00b7 base layers "+(h<36?Math.round(h)+" hours":d+" days")+" old (compiled elsewhere); country news, ransomware and risk scores refresh hourly"}catch(e){return""}};'
s=s.replace("<head>",'<head><script id="argos-p7">window.__argosP7=%s;%s</script>'%("true" if _p7 else "false",_AGE),1)
s=s.replace('k.default.createElement("span",null,"SNAPSHOT ",k.default.createElement("span",{style:{color:I.ink}},t.asofZ)," (",t.asof,")")','k.default.createElement("span",null,"SNAPSHOT ",k.default.createElement("span",{style:{color:I.ink}},t.asofZ)," (",t.asof,")",k.default.createElement("span",{style:{color:"#ffb340",fontWeight:600}},window.__argosAge(t.asofZ)))',1)
s=re.sub(r'(," [^"]{1,3} ",)(k\.default\.createElement\("span",\{style:\{color:"#c6a2ff"\}\},r\.pred,"%"\))',r',...(window.__argosP7?[" · ",\2]:[])',s,count=1)
for _a,_b in [
    ('let s=w==="pred"?p.pred:p[w.slice(6)]','let s=w==="pred"?(window.__argosP7?p.pred:null):p[w.slice(6)]'),
    ('{style:{fontSize:20,fontWeight:700,color:"#c6a2ff"}},Z.pred,"%")','{style:{fontSize:20,fontWeight:700,color:"#c6a2ff"}},window.__argosP7?Z.pred+"%":"Hidden")'),
    ('i.warm?"Model warming up":"Model estimate"','window.__argosP7?(i.warm?"Model warming up":"Model estimate"):"Shown once 30 forecasts are graded"'),
    ('{style:{fontSize:30,fontWeight:700,color:"#c6a2ff"}},Z.pred,"%",','{style:{fontSize:30,fontWeight:700,color:"#c6a2ff"}},window.__argosP7?Z.pred+"%":"Hidden",'),
    ('" model estimate, next 7 days"','window.__argosP7?" model estimate, next 7 days":" until the model has graded 30 forecasts"'),
    ('il==="pred"?Gl.pred+"%"','il==="pred"?(window.__argosP7?Gl.pred+"%":"hidden")'),
    ('Purple % = 7-day escalation model estimate",t.scores','",window.__argosP7?"Purple % = 7-day escalation model estimate":"The 7-day escalation forecast is hidden until the model has graded 30 forecasts",t.scores'),
]:
    s=s.replace(_a,_b,1)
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
    # shared main menu (argos_nav.js) for these two compiled pages
    _t=_t.replace('<html>','<html lang="en">',1)
    _t=_t.replace('borderLeft:"1px solid #2a3a48",zIndex:50,','borderLeft:"1px solid #2a3a48",zIndex:100000,')
    _t=_t.replace('position:"fixed",top:0,right:0,bottom:0,width:"min(720px,100%)"','position:"fixed",top:"var(--an-h,64px)",right:0,bottom:0,width:"min(720px,100%)"')
    _t=_re.sub(r'fontSize:(?:8|9|10)(?![\d.*])','fontSize:11',_t)  # nothing below 11px
    _t=_re.sub(r'<style id="argos-touch">.*?</style>','',_t,flags=_re.S);_t=_t.replace('</head>','<style id="argos-touch">@media(pointer:coarse){a[target=_blank]{display:inline-block;padding:10px 0}}</style></head>',1)
    _t=_re.sub(r'<script id="argos-nav">.*?</script>','',_t,flags=_re.S)
    if os.path.exists("argos_nav.js"):_t=_t.replace("</head>",'<script id="argos-nav">'+open("argos_nav.js",encoding="utf-8").read()+'</script></head>',1)
    open(_f,"w",encoding="utf-8").write(_t)
print("brand fix applied")
