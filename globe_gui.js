/* Argos map: layer categories start collapsed (Cyber open) and remember what you open. Injected by update_map_news.py. */
(function(){
var KEY="argosLayerGroups",st={};
try{st=JSON.parse(localStorage.getItem(KEY)||"{}")}catch(e){}
function save(){try{localStorage.setItem(KEY,JSON.stringify(st))}catch(e){}}
var seen=new WeakSet();
function panel(){return document.querySelector("#globe>div>div:nth-child(2)>div:nth-child(1)")}
function title(b){return b.textContent.replace(/^[▾▸\s]+/,"").replace(/\s+\d+\/\d+\s*$/,"").trim()}
function open_(b){return b.textContent.trim().charAt(0)==="▾"}
function groups(p){var o=[];[].forEach.call(p.children,function(g){var b=g.firstElementChild&&g.firstElementChild.querySelector&&g.firstElementChild.querySelector("button");if(b&&/^[▾▸]/.test(b.textContent.trim()))o.push([g,b])});return o}
function apply(){
var p=panel();if(!p)return;
groups(p).forEach(function(x){var g=x[0],b=x[1];if(seen.has(g))return;seen.add(g);
var t=title(b),want=(t in st)?!st[t]:/^CYBER/i.test(t);
if(open_(b)!==want)b.click()})}
function place(){
var p=panel();if(!p)return;var kids=[].slice.call(p.children),sp=null,sc=null;
kids.forEach(function(k,i){k.style.order=String(i*10);var b=k.querySelector&&k.querySelector("button");
if(b&&/^[\u25BE\u25B8]\s*SPACE/i.test(b.textContent.trim()))sp=[k,i,b];
if(/^SATELLITE CATEGORIES/i.test((k.textContent||"").trim()))sc=[k,i]});
if(sc){var open=!sp||open_(sp[2]);sc[0].style.display=open?"":"none";
if(sp){sc[0].style.order=String(sp[1]*10+5);sc[0].style.marginLeft="10px";sc[0].style.paddingLeft="10px";sc[0].style.borderLeft=".5px solid rgba(255,255,255,.18)"}}}
var timer;function soon(){clearTimeout(timer);timer=setTimeout(function(){apply();place()},60)}
document.addEventListener("click",function(e){var p=panel();if(!p||!p.contains(e.target))return;
var b=e.target.closest&&e.target.closest("button");if(!b||!/^[▾▸]/.test(b.textContent.trim()))return;
setTimeout(function(){st[title(b)]=!open_(b);save();place()},80)},true);
function start(){new MutationObserver(soon).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});soon()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
/* News wire: all of the site's news in the ticker, with category and source filters. */
(function(){
var COL={Exploited:"#b8ff4d",Cyber:"#ff6b9a",Legal:"#c792ff",Conflict:"#ff9f43",World:"#6cb6ff",Tech:"#39d0ff",Trade:"#ffd166"},KEY="argosWire",pref={cat:"All",src:"All"};
try{pref=Object.assign(pref,JSON.parse(localStorage.getItem(KEY)||"{}"))}catch(e){}
function sv(){try{localStorage.setItem(KEY,JSON.stringify(pref))}catch(e){}}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function host(u){try{return new URL(u).hostname.replace(/^www\./,"")}catch(e){return "other"}}
function ok(u){return /^https?:\/\//i.test(u||"")}
function j(u){return fetch(u).then(function(r){return r.ok?r.json():[]}).catch(function(){return[]})}
var built=false;
function build(){
if(built)return;var tkw=document.querySelector(".tkw");if(!tkw||!tkw.firstElementChild||!tkw.querySelector("a"))return;built=true;
var row=tkw.parentElement,items=[];
[].forEach.call(tkw.querySelectorAll("a"),function(a){var b=a.querySelector("b");if(!b)return;var m=/(\d\d)-(\d\d)/.exec(b.textContent);
items.push({d:m?"2026-"+m[1]+"-"+m[2]:"",c:"Exploited",h:a.textContent.replace(b.textContent,"").trim(),u:a.href,s:"CISA KEV"})});
Promise.all([j("world_news.json"),j("legal_items.json"),j("wire_log.json")]).then(function(R){var LOG=R[2]&&R[2].items?R[2]:null;
(R[0]||[]).forEach(function(x){if(x&&x.h)items.push({d:x.d,c:x.c||"World",h:x.h,u:x.u,s:host(x.u)})});
(R[1]||[]).slice(0,25).forEach(function(x){if(x&&x.h)items.push({d:x.d,c:"Legal",h:x.h,u:x.u,s:host(x.u)})});
if(LOG){items=Object.keys(LOG.items).map(function(k){var v=LOG.items[k];return{d:v.d,c:v.c,h:v.h,u:v.u,s:v.s||"other",f:v.f}})}
var seen={};items=items.filter(function(x){var k=x.h.toLowerCase().slice(0,60);if(seen[k])return false;seen[k]=1;return true});
items.sort(function(a,b){return a.d<b.d?1:a.d>b.d?-1:0});
var bar=document.createElement("div");bar.id="argosWire";
bar.innerHTML='<div class="aw-top"><button class="aw-p" type="button" aria-label="Pause or play the news wire">Pause</button><div class="aw-v"><div class="aw-t"></div></div></div><div class="aw-f"><span class="aw-l">News wire</span><span class="aw-c"></span><select class="aw-s" aria-label="Filter by source"></select><label class="aw-rw">Rewind <input class="aw-r" type="range" min="0" max="72" step="1" value="0" aria-label="Rewind the news wire by hours"><span class="aw-rl">Live</span></label><span class="aw-n"></span></div>';
row.parentElement.insertBefore(bar,row);row.style.display="none";
var rg=bar.querySelector(".aw-r"),rl=bar.querySelector(".aw-rl"),back=0;var t=bar.querySelector(".aw-t"),cw=bar.querySelector(".aw-c"),sel=bar.querySelector(".aw-s"),nn=bar.querySelector(".aw-n"),pb=bar.querySelector(".aw-p");
function vis(){if(!back||!LOG)return items;var cut=new Date(Date.now()-back*36e5).toISOString();return items.filter(function(x){return !x.f||x.f<=cut})}
function cats(){var V=vis(),o={All:V.length};V.forEach(function(x){o[x.c]=(o[x.c]||0)+1});return o}
function render(){
var cc=cats();if(!(pref.cat in cc))pref.cat="All";
cw.innerHTML=Object.keys(cc).sort(function(a,b){return a=="All"?-1:b=="All"?1:cc[b]-cc[a]}).map(function(k){var on=k===pref.cat;return '<button type="button" class="aw-b'+(on?" on":"")+'" data-k="'+esc(k)+'" style="--c:'+(COL[k]||"#9aa7b4")+'">'+esc(k)+" "+cc[k]+"</button>"}).join("");
var pool=vis().filter(function(x){return pref.cat==="All"||x.c===pref.cat}),sc={};pool.forEach(function(x){sc[x.s]=(sc[x.s]||0)+1});
if(!(pref.src in sc))pref.src="All";
sel.innerHTML='<option value="All">All sources ('+pool.length+")</option>"+Object.keys(sc).sort(function(a,b){return sc[b]-sc[a]||(a<b?-1:1)}).map(function(k){return '<option value="'+esc(k)+'"'+(k===pref.src?" selected":"")+">"+esc(k)+" ("+sc[k]+")</option>"}).join("");
var show=pool.filter(function(x){return pref.src==="All"||x.s===pref.src});
nn.textContent=show.length+" shown";
var h=show.map(function(x){var col=COL[x.c]||"#9aa7b4",lab=(x.c==="Exploited"?"EXPLOITED":x.c.toUpperCase())+" · "+(x.d||"").slice(5),tx=esc(x.h);
return ok(x.u)?'<a href="'+esc(x.u)+'" target="_blank" rel="noopener noreferrer"><b style="color:'+col+'">'+esc(lab)+"</b>"+tx+"</a>":'<span><b style="color:'+col+'">'+esc(lab)+"</b>"+tx+"</span>"}).join("");
t.innerHTML='<div class="aw-g">'+h+'</div><div class="aw-g" aria-hidden="true">'+h+"</div>";
t.style.animationDuration=Math.max(30,show.length*4)+"s";
if(!show.length)t.innerHTML='<div class="aw-g"><span>No items match this filter.</span></div>'}
rg.addEventListener("input",function(){back=+rg.value;rl.textContent=back?"As of "+new Date(Date.now()-back*36e5).toLocaleString("en-US",{timeZone:"America/New_York",month:"short",day:"numeric",hour:"numeric"})+" ET ("+back+"h back)":"Live";render()});
if(!LOG){rg.parentNode.style.display="none"}
cw.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest("button[data-k]");if(!b)return;pref.cat=b.getAttribute("data-k");pref.src="All";sv();render()});
sel.addEventListener("change",function(){pref.src=sel.value;sv();render()});
pb.addEventListener("click",function(){var p=t.style.animationPlayState==="paused";t.style.animationPlayState=p?"running":"paused";pb.textContent=p?"Pause":"Play"});
render()})}
function go(){new MutationObserver(build).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});build()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",go);else go();
})();
/* Highlight the country that is open in the dossier. */
(function(){
var cur=null,curName="",lastClick=null,lastT=0;
function dossierName(){var bs=document.querySelectorAll("#globe button"),n=null;
for(var i=0;i<bs.length;i++){if(/^Close/.test(bs[i].textContent.trim())){var t=(bs[i].parentElement&&bs[i].parentElement.innerText)||"";if(/^COUNTRY INTELLIGENCE DOSSIER/i.test(t.trim())){var L=t.split("\n").map(function(x){return x.trim()}).filter(Boolean);n=(L[1]||"").replace(/[\uD83C][\uDDE6-\uDDFF]/g,"").trim();break}}}return n}
function pathFor(name){var P=document.querySelectorAll("#globe svg path"),n=name.toLowerCase(),best=null;
for(var i=0;i<P.length;i++){var t=P[i].querySelector("title");if(!t)continue;var x=t.textContent.split(":")[0].trim().toLowerCase();if(x===n){return P[i]}if(!best&&(x.indexOf(n)===0||n.indexOf(x)===0))best=P[i]}return best}
function sync(){var n=dossierName();
if(!n){if(cur){cur.classList.remove("argos-sel");cur=null;curName=""}return}
if(n===curName&&cur&&cur.isConnected)return;
if(cur)cur.classList.remove("argos-sel");
var p=(lastClick&&Date.now()-lastT<3000&&lastClick.isConnected)?lastClick:null;
if(!p||(p.querySelector("title")&&p.querySelector("title").textContent.split(":")[0].trim().toLowerCase().indexOf(n.toLowerCase().slice(0,4))!==0))p=pathFor(n);
cur=p;curName=n;if(cur)cur.classList.add("argos-sel")}
document.addEventListener("click",function(e){var p=e.target.closest&&e.target.closest("#globe svg path");if(p){lastClick=p;lastT=Date.now()}setTimeout(sync,150)},true);
function go(){new MutationObserver(function(){clearTimeout(go.t);go.t=setTimeout(sync,80)}).observe(document.getElementById("root")||document.body,{childList:true,subtree:true})}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",go);else go();
})();
/* Power grid filter: a layer-panel entry that opens the global grid explorer over the map. */
(function(){
var URL_="https://open-energy-transition.github.io/Awesome-Electrical-Grid-Mapping/";
function panel(){return document.querySelector("#globe>div>div:nth-child(2)>div:nth-child(1)")}
function ov(){var o=document.getElementById("argosGrid");if(o)return o;
o=document.createElement("div");o.id="argosGrid";o.hidden=true;
o.innerHTML='<div class="ag-h"><b>Global grid explorer</b><a href="'+URL_+'" target="_blank" rel="noopener noreferrer">Open in new tab</a><button type="button" aria-label="Close grid explorer">Close ✕</button></div><iframe title="Global grid explorer" referrerpolicy="no-referrer" sandbox="allow-scripts allow-same-origin allow-popups allow-forms"></iframe><div class="ag-f">Open Energy Transition / MapYourGrid, CC0. Shows grid data coverage, not live status.</div>';
o.querySelector("button").onclick=function(){set(false)};document.body.appendChild(o);return o}
function set(on){var o=ov(),f=o.querySelector("iframe");o.hidden=!on;if(on&&!f.src)f.src=URL_;
var b=document.getElementById("argosGridBtn2");if(b){b.setAttribute("aria-pressed",on?"true":"false");b.classList.toggle("on",on)}}
function ensure(){var p=panel();if(!p||document.getElementById("argosGridBtn"))return;
var w=document.createElement("div");w.id="argosGridBtn";w.style.order="9999";
w.innerHTML='<button type="button" aria-pressed="false">⚡ POWER GRID · explorer</button>';
w.firstChild.onclick=function(){set(document.getElementById("argosGrid")?document.getElementById("argosGrid").hidden:true)};
w.firstChild.id="argosGridBtn2";p.appendChild(w)}
function chk(){var p=panel();if(p&&!p.querySelector("#argosGridBtn"))ensure()}
function start(){new MutationObserver(function(){setTimeout(chk,80)}).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});chk()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
document.addEventListener("keydown",function(e){if(e.key==="Escape"){var o=document.getElementById("argosGrid");if(o&&!o.hidden)set(false)}});
})();
/* Country dossier: list the country's news in the News tab itself instead of linking out. Data: country_news_full.json. */
(function(){
var DATA=null,loading=false,CC={};
function load(cb){if(DATA)return cb();if(loading)return;loading=true;fetch("country_news_full.json").then(function(r){return r.ok?r.json():null}).then(function(d){DATA=d||{cc:{},cats:[]};
(DATA.cats||[]).forEach(function(c){CC[c[0]]=[c[1],c[2]]});cb()}).catch(function(){DATA={cc:{},cats:[]};cb()})}
function byName(n){n=n.toLowerCase();for(var k in DATA.cc)if(DATA.cc[k].n.toLowerCase()===n){DATA.cc[k].iso=k;return DATA.cc[k]}return null}
var LIVE={};function live(iso,cb){if(iso in LIVE)return cb(LIVE[iso]);fetch("country_news/"+iso+".json").then(function(r){return r.ok?r.json():null}).then(function(j){LIVE[iso]=j&&j.items?j:null;cb(LIVE[iso])}).catch(function(){LIVE[iso]=null;cb(null)})}
function nu(u){return String(u||"").replace(/^https?:\/\//i,"").replace(/^www\./i,"").replace(/[?#].*$/,"").replace(/\/$/,"").toLowerCase()}
function merged(rec,lv){if(!lv||!lv.items.length)return rec.it;var seen={},out=[];lv.items.forEach(function(x){var k=nu(x[2]);if(seen[k])return;seen[k]=1;out.push([x[0],x[4],x[3],x[1],x[2],x[5]])});rec.it.forEach(function(x){var k=nu(x[4]);if(seen[k])return;seen[k]=1;out.push(x)});out.sort(function(a,b){return a[0]<b[0]?1:a[0]>b[0]?-1:0});return out}
function when(d){if(d.length>10){var t=new Date(d);if(!isNaN(t))return t.toLocaleString([],{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"})}return fmt(d)}
function fmt(d){var p=d.split("-"),m=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];return m[+p[1]-1]+" "+(+p[2])}
function link(u){u=String(u||"");if(!/^https?:\/\//i.test(u))u="https://"+u;try{var x=new URL(u);return /^https?:$/.test(x.protocol)?x.href:""}catch(e){return ""}}
function find(){var all=document.querySelectorAll("#globe div,#globe span");for(var i=0;i<all.length;i++){var e=all[i];if(e.children.length===0&&/^\s*RECENT NEWS ABOUT /i.test(e.textContent)&&e.textContent.length<90)return e}return null}
function render(lab,lv0){var m=/RECENT NEWS ABOUT (.+?) ·/i.exec(lab.textContent);if(!m)return;var name=m[1].trim(),box=lab.parentElement;if(!box)return;
var ex=document.getElementById("argosCN");if(ex&&ex.getAttribute("data-n")===name&&ex.parentElement===box)return;if(ex)ex.remove();
var rec0=byName(name);if(!rec0)return;if(lv0===undefined){live(rec0.iso,function(lv){render(lab,lv||null)});return}var rec={n:rec0.n,tot:rec0.tot,iso:rec0.iso,it:merged(rec0,lv0),lv:lv0};if(!rec.it.length)return;
var w=document.createElement("div");w.id="argosCN";w.setAttribute("data-n",name);var hs=document.createElement("a");hs.className="cn-hot";hs.href="hotsheet.html?c="+encodeURIComponent(rec.iso);hs.target="_blank";hs.rel="noopener";hs.textContent="Country hot sheet for "+rec.n+": what is going on and why it matters \u2192";var old=document.querySelector("a.cn-hot");if(old&&old.parentNode)old.parentNode.removeChild(old);if(lab&&lab.parentNode)lab.parentNode.insertBefore(hs,lab);else w.appendChild(hs);
var h=document.createElement("div");h.className="cn-h";h.textContent="News about "+rec.n+": "+rec.it.length+" headlines"+(rec.lv?" ("+rec.lv.items.length+" live with times, updated "+when(rec.lv.asof)+"; the rest from the 90-day archive, dates only)":" from the 90-day archive (capped; dates only)")+". \u201cRelevant\u201d keeps stories that name the country, its people or its leaders.";w.appendChild(h);
var cl=document.createElement("a");cl.className="cn-cities";cl.href="cities.html?c="+encodeURIComponent(rec.iso);cl.target="_blank";cl.rel="noopener";cl.textContent="Where in "+rec.n+" is this coming from? Open the city view \u2192";w.appendChild(cl);
var bar=document.createElement("div");bar.className="cn-b";var scope=rec.it.some(function(x){return x[5]})?"rel":"all",cur="all",lim=40;var list=document.createElement("div");list.className="cn-l";
function pool(){return rec.it.filter(function(x){return scope==="all"||x[5]})}
function bars(){bar.textContent="";var P=pool(),cnt={},nr=rec.it.filter(function(x){return x[5]}).length;P.forEach(function(x){cnt[x[1]]=(cnt[x[1]]||0)+1});
function chip(label,on,fn){var b=document.createElement("button");b.type="button";b.textContent=label;if(on)b.className="on";b.onclick=fn;bar.appendChild(b)}
chip("Relevant "+nr,scope==="rel",function(){scope="rel";cur="all";lim=40;bars();draw()});chip("Everything "+rec.it.length,scope==="all",function(){scope="all";cur="all";lim=40;bars();draw()});
var sp=document.createElement("span");sp.className="cn-sp";bar.appendChild(sp);
chip("All types",cur==="all",function(){cur="all";lim=40;bars();draw()});(DATA.cats||[]).forEach(function(c){if(cnt[c[0]])chip(c[1]+" "+cnt[c[0]],cur===c[0],function(){cur=c[0];lim=40;bars();draw()})})}
w.appendChild(bar);w.appendChild(list);
function draw(){list.textContent="";var rows=pool().filter(function(x){return cur==="all"||x[1]===cur});
rows.slice(0,lim).forEach(function(x){var r=document.createElement("div");r.className="cn-r";var d=document.createElement("span");d.className="cn-d";d.textContent=when(x[0]);
var c=document.createElement("span");c.className="cn-c";var ct=CC[x[1]]||["Other","#8a9aa8"];c.textContent=ct[0];c.style.color=ct[1];c.style.borderColor=ct[1];
var u=link(x[4]),t=u?document.createElement("a"):document.createElement("span");t.className="cn-t";t.textContent=x[3];if(u){t.href=u;t.target="_blank";t.rel="noopener noreferrer"}
var s=document.createElement("span");s.className="cn-s";s.textContent=x[2];r.appendChild(d);r.appendChild(c);r.appendChild(t);r.appendChild(s);list.appendChild(r)});
if(rows.length>lim){var m=document.createElement("button");m.type="button";m.className="cn-m";m.textContent="Show "+Math.min(40,rows.length-lim)+" more ("+(rows.length-lim)+" left)";m.onclick=function(){lim+=40;draw()};list.appendChild(m)}}
bars();draw();var after=box.querySelector("a[href*='country-news']");var at=after?after.parentElement:null;
if(at&&at.parentElement===box&&at.nextSibling)box.insertBefore(w,at.nextSibling);else box.appendChild(w)}
function tick(){var lab=find();var ex=document.getElementById("argosCN");if(!lab){if(ex)ex.remove();return}load(function(){render(lab)})}
var t;function soon(){clearTimeout(t);t=setTimeout(tick,120)}
function start(){new MutationObserver(soon).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});soon()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
/* Country dossier: a handle to collapse the side panel so the whole globe is visible, and bring it back. */
(function(){
var btn=null,col=false,last=null;
function find(){var a=document.querySelectorAll('body div[style*="position: fixed"]');for(var i=0;i<a.length;i++){var e=a[i];if(e.id!=="argosDsc"&&/^Country intelligence dossier/.test((e.textContent||"").trim()))return e}return null}
function paint(p){
 if(!btn){btn=document.createElement("button");btn.id="argosDsc";btn.type="button";
  btn.setAttribute("style","position:fixed;z-index:100001;top:calc(var(--an-h,64px) + 12px);min-height:44px;min-width:44px;padding:8px 12px;border-radius:12px 0 0 12px;border:1px solid #2a3a48;border-right:0;background:#0c1218;color:#d7e1ea;font:600 13px -apple-system,system-ui,sans-serif;cursor:pointer;box-shadow:-6px 0 20px rgba(0,0,0,.5);transition:right .25s ease");
  btn.addEventListener("click",function(){col=!col;var q=find();if(q)paint(q)});document.body.appendChild(btn)}
 var w=p.getBoundingClientRect().width||Math.min(720,innerWidth);
 p.style.transition="transform .25s ease";p.style.transform=col?"translateX(100%)":"";
 var full=!col&&w>=innerWidth-8; /* phone: panel is full width, so float the handle over it */
 btn.style.top=full?"auto":"calc(var(--an-h,64px) + 12px)";btn.style.bottom=full?"96px":"auto";
 btn.style.borderRadius=full?"12px":"12px 0 0 12px";btn.style.borderRightWidth=full?"1px":"0";
 btn.style.right=col?"0":full?"12px":w+"px";
 btn.textContent=col?"◀ Dossier":"Hide ▶";
 btn.setAttribute("aria-label",col?"Show country dossier":"Hide country dossier to see the globe");
 btn.setAttribute("aria-expanded",String(!col))}
function sync(){var p=find();
 if(!p){if(btn){btn.remove();btn=null}col=false;last=null;return}
 if(p!==last){last=p;col=false}
 if(col){if(p.style.transform!=="translateX(100%)")paint(p)}else if(!btn||p.style.transform)paint(p);else{paint(p)}}
var t;function soon(){clearTimeout(t);t=setTimeout(sync,80)}
function start(){new MutationObserver(soon).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});addEventListener("resize",soon);soon()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
/* Argos forecasts strip: hides the third-party prediction-market card and shows predictions.json instead */
(function(){
  var data=null,busy=false;
  function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
  function card(x){var an=x.method==="analyst";
    return '<div class="ap-c"><div><span class="ap-k'+(an?' an':'')+'">'+(an?'Analyst':'Model')+'</span><span class="ap-m">settles '+esc(x.resolves)+'</span></div>'+
      '<div class="ap-q">'+esc(x.q)+'</div><div class="ap-p">'+Math.round(x.p*100)+'%</div>'+
      '<div class="ap-b">'+esc(x.basis)+(x.why?' <b>Adjustment:</b> '+esc(x.why):'')+'</div></div>'}
  function render(){
    var g=document.getElementById("globe");if(!g||!data)return;
    var old=[].filter.call(g.querySelectorAll("div"),function(d){return d.id!=="argosPred"&&d.parentElement&&d.parentElement.parentElement===g&&/^\s*Prediction markets/i.test(d.textContent||"")&&d.children.length});
    old.forEach(function(d){if(d.style.display!=="none")d.style.display="none"});
    var host=old[0]||null;if(!host)return;
    var el=document.getElementById("argosPred");
    if(!el){el=document.createElement("div");el.id="argosPred";host.parentNode.insertBefore(el,host.nextSibling)}
    if(el.dataset.built===data.built)return;el.dataset.built=data.built;
    var t=data.track||{},tr=function(k,n){var r=t[k]||{};return r.n?n+': '+r.n+' settled, Brier '+r.brier:n+': none settled yet'};
    el.innerHTML='<div class="ap-h"><span class="ap-t">Argos forecasts</span><span class="ap-n">Built '+esc(data.built)+' · issued once, settled from Argos data · '+esc(tr("model","Model"))+' · '+esc(tr("analyst","Analyst"))+' · Brier 0 is perfect, 0.25 is a coin flip</span></div><div class="ap-g">'+(data.open||[]).map(card).join("")+'</div>';
  }
  function load(){fetch("predictions.json?"+Date.now()).then(function(r){return r.json()}).then(function(d){data=d;render()}).catch(function(){})}
  function start(){load();setInterval(load,600000);new MutationObserver(function(){if(busy)return;busy=true;setTimeout(function(){busy=false;render()},300)}).observe(document.body,{childList:true,subtree:true})}
  if(document.body)start();else document.addEventListener("DOMContentLoaded",start);
})();

/* Deep link: globe.html?layers=sat switches the satellite layer on (used by the orbiting satellite on Pulse). */
(function(){
var m=/[?&]layers=([^&#]*)/.exec(location.search);if(!m||!/(^|,)sat(,|$)/.test(decodeURIComponent(m[1])))return;
var tries=0,done=false;
function sats(){return [].filter.call(document.querySelectorAll("#globe button"),function(b){return /^Satellites \(full/i.test(b.textContent.trim())})[0]}
function tick(){
  if(done||++tries>80)return;
  var b=sats();
  if(!b){var sp=[].filter.call(document.querySelectorAll("#globe button"),function(x){return /^[▾▸]\s*Space/i.test(x.textContent.trim())})[0];if(sp&&/^▸/.test(sp.textContent.trim()))sp.click();setTimeout(tick,250);return}
  var sp2=[].filter.call(document.querySelectorAll("#globe button"),function(x){return /^[▾▸]\s*Space\s+(\d+)\/\d+/i.test(x.textContent.trim())})[0];
  var on=sp2&&/Space\s+[1-9]\d*\//i.test(sp2.textContent.trim());
  if(!on)b.click();done=true;
}
setTimeout(tick,600);
})();
