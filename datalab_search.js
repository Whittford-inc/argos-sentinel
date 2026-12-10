/* Argos universal search for the Data Lab. Client-side only: it reads JSON files the site already holds and links every hit to its source or Argos page. */
(function(){
var $=function(i){return document.getElementById(i)};
var H=function(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})};
var CACHE={};
function J(u){if(!CACHE[u])CACHE[u]=fetch(u,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).catch(function(){return null});return CACHE[u]}
function safeUrl(u){u=String(u||"");return /^https?:\/\//i.test(u)||/^[\w.\-]+\.html([?#][\w=&%.\-+]*)?$/.test(u)?u:""}
function refang(s){return String(s||"").replace(/\[\.\]|\(\.\)|\[dot\]/gi,".").replace(/^hxxp/i,"http").replace(/\[:\]/g,":").replace(/\[@\]/g,"@")}
function norm(s){return refang(s).toLowerCase()}
var ALIAS={usa:"US","u.s.":"US",america:"US","united states":"US",uk:"GB",britain:"GB","great britain":"GB",england:"GB",uae:"AE",emirates:"AE","north korea":"KP","south korea":"KR",dprk:"KP",prc:"CN",russia:"RU",ukraine:"UA",iran:"IR",israel:"IL",palestine:"PS",gaza:"PS",taiwan:"TW",syria:"SY",czechia:"CZ"};
function classify(q){var t=refang(q.trim()).toLowerCase();
 if(/^cve-\d{4}-\d{4,}$/.test(t))return{kind:"cve",v:t.toUpperCase()};
 if(/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(t))return{kind:"ip",v:t};
 if(/^[0-9a-f:]{6,39}$/.test(t)&&t.indexOf(":")>-1&&/^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$/.test(t))return{kind:"ip",v:t};
 if(/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(t))return{kind:"hash",v:t};
 if(/^(https?:\/\/)?[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(\/.*)?$/.test(t)&&/\.[a-z]{2,}(:\d+)?(\/|$)/.test(t))return{kind:"domain",v:t.replace(/^https?:\/\//,"").replace(/\/.*$/,"").replace(/:\d+$/,"")};
 return{kind:"text",v:t}}
function tokens(q){var out=[],re=/"([^"]+)"|(\S+)/g,m;q=norm(q);while((m=re.exec(q)))out.push((m[1]||m[2]).trim());return out.filter(function(x){return x.length>0})}
function hit(text,toks,or){var n=0;for(var i=0;i<toks.length;i++)if(text.indexOf(toks[i])>-1)n++;return or?n>0:n===toks.length}
function sc(title,body,toks){var s=0;toks.forEach(function(t){if(title.indexOf(t)>-1)s+=3;if(body.indexOf(t)>-1)s+=1});return s}

/* Each finder returns [{g:group,t:title,m:meta,u:url,s:score,d:date}] */
function finders(D,toks,or){var R=[],_cid="";
 function add(g,t,m,u,title,body,extra){var tl=norm(title),bl=norm(body);var all=tl+" \n"+bl;if(!hit(all,toks,or))return;R.push({g:g,id:_cid,t:t,m:m,u:safeUrl(u),s:sc(tl,bl,toks)+(extra||0),x:(title+" "+body).slice(0,1500),d:(m||"").match(/\d{4}-\d{2}-\d{2}/)?(m.match(/\d{4}-\d{2}-\d{2}/)[0]):""})}
 var nd=D.news;if(nd&&nd.rows){var lv=nd.levels||{};nd.rows.forEach(function(r){_cid=r[7];var lvl=r[10];add("News and alerts feed",r[4],[r[0],r[1],r[2],r[3]].filter(Boolean).join(" · ")+(lvl&&lvl!=="G"?" · "+(lv[lvl]||lvl).split(":")[0]:""),/^https?:/.test(r[6])?r[6]:r[6],r[4]+" "+r[2],r[5]+" "+r[1],(r[9]||0)/60)});
  _cid="";var at=nd.attack||{};Object.keys(at).forEach(function(k){var n=String(at[k]).replace(/^Group:\s*/,"");add("Threat actors (MITRE ATT&CK)",n,k+" · MITRE group page","actors.html?q="+encodeURIComponent(n),n,k,6)})}
 var st=D.stories;if(st&&st.stories)st.stories.forEach(function(s){var body=[s.topic,(s.takeaways||[]).join(" "),(s.iocs||[]).map(function(i){return i.value}).join(" "),(s.sources||[]).map(function(x){return x.title}).join(" "),(s.sections||[]).map(function(x){return(x.p||[]).join(" ")}).join(" ")].join(" ");add("Threat stories",s.title,[s.updated,s.severity,s.status,s.topic].filter(Boolean).join(" · "),"stories.html#"+s.id,s.title,body,4)});
 var al=D.alerts;if(al&&al.alerts)al.alerts.forEach(function(a){add("Alerts",a.title,[a.t,a.level,(a.countries||[]).join(", ")].filter(Boolean).join(" · "),"alerts.html",a.title,a.detail+" "+(a.countries||[]).join(" "),2)});
 var cr=D.rss;if(cr&&cr.items)cr.items.forEach(function(i){add("Security news (RSS)",i.t,[i.d,i.s].filter(Boolean).join(" · "),i.u,i.t,i.s||"",0)});
 var lg=D.legal;if(Array.isArray(lg))lg.forEach(function(l){add("Legal and regulatory",l.h,[l.d,l.c,l.j,l.src].filter(Boolean).join(" · "),l.u,l.h,l.s,1)});
 var tf=D.feeds&&D.feeds.feeds;if(tf){
  (tf.ransomware&&tf.ransomware.items||[]).forEach(function(i){add("Ransomware claims",(i.g||"Unknown group")+" · "+(i.n||"")+" claims · "+(i.country||"?")+(i.sector?" · "+i.sector:""),(i.d||"")+" · leak-site claims, unverified","ransomware.html",(i.g||"")+" "+(i.country||"")+" "+(i.sector||""),(i.t||""),3)});
  ["nvd","ghsa","fedreg","edgar","cisa_adv"].forEach(function(k){var lab={nvd:"NVD vulnerabilities",ghsa:"GitHub advisories",fedreg:"Federal Register",edgar:"SEC EDGAR 8-K filings",cisa_adv:"CISA ICS advisories"}[k];(tf[k]&&tf[k].items||[]).forEach(function(i){add(lab,i.t,[i.d,i.k].filter(Boolean).join(" · "),i.u,i.t,(i.x||"")+" "+(i.k||""),1)})});
  ["threatfox","bazaar","internetdb"].forEach(function(k){var lab={threatfox:"ThreatFox indicators (abuse.ch)",bazaar:"MalwareBazaar samples (abuse.ch)",internetdb:"Corroborated IPs (Shodan InternetDB)"}[k];(tf[k]&&tf[k].items||[]).forEach(function(i){add(lab,i.t,[i.d,i.g,i.k].filter(Boolean).join(" · ")||(i.x||""),"",i.t,(i.g||"")+" "+(i.x||"")+" "+(i.k||""),2)})})}
 var kv=D.kev;if(kv&&kv.vulnerabilities)kv.vulnerabilities.forEach(function(v){add("CISA Known Exploited Vulnerabilities",v.cveID+" · "+v.vendorProject+" "+v.product+": "+v.vulnerabilityName,"Added "+v.dateAdded+" · due "+v.dueDate+(v.knownRansomwareCampaignUse==="Known"?" · used by ransomware":""),"https://nvd.nist.gov/vuln/detail/"+v.cveID,v.cveID+" "+v.vendorProject+" "+v.product+" "+v.vulnerabilityName,v.shortDescription,3)});
 var pc=D.pre;if(pc&&pc.items)pc.items.forEach(function(i){add("War precursors",i.title||i.t||((i.kind||"")+" · "+(i.country||"")),[i.tier,i.country,i.d||i.date].filter(Boolean).join(" · "),i.u||i.url||"conflicts.html",(i.title||i.t||"")+" "+(i.kind||"")+" "+(i.country||""),(i.detail||"")+" "+(i.iso||""),2)});
 var cn=D.cnews;if(cn){(cn.world||[]).forEach(function(w){add("Conflict news",w.h,[w.d,w.j].filter(Boolean).join(" · "),w.u||"conflicts.html",w.h,w.j||"",1)});(cn.latest||[]).forEach(function(a){add("Conflict news",a[2],[a[0],a[1]].join(" · "),a[3]||"conflicts.html",a[2],a[1],0)})}
 var sy=D.sym;if(sy&&sy.rows)sy.rows.forEach(function(r){var tl=norm(r[0]+" "+r[1]);if(!hit(tl,toks,or))return;R.push({g:"Listed stocks and ETFs",t:r[0]+" · "+r[1],m:[r[2],r[3],r[4]?"ETF":"Stock"].join(" · "),u:"https://finance.yahoo.com/quote/"+encodeURIComponent(r[0]),s:(norm(r[0])===toks[0]?8:0)+sc(norm(r[0]),norm(r[1]),toks),d:""})});
 [D.idx,D.stat].forEach(function(IX){if(!IX||!IX.rows)return;IX.rows.forEach(function(r){var lo=r._l;if(!lo){lo=r._l=[norm(r[1]),norm(r[2])]}var all=lo[0]+" \n"+lo[1];if(!hit(all,toks,or))return;R.push({g:r[0],t:r[1],m:[r[2],r[4]].filter(Boolean).join(" · "),u:safeUrl(r[3]),s:sc(lo[0],lo[1],toks),x:r[1]+" "+r[2],d:r[4]||""})})});
 return R}

function satCard(sats){if(!sats.length)return"";var own={},cat={};sats.forEach(function(x){var p=String(x.m).split(" · ");cat[p[0]]=(cat[p[0]]||0)+1;var o=(p[1]||"").replace(/\s*\([A-Z0-9]+\)\s*$/,"")||"owner unknown";own[o]=(own[o]||0)+1});
 var top=function(m,n){return Object.keys(m).sort(function(a,b){return m[b]-m[a]}).slice(0,n).map(function(k){return H(k)+" <b>"+m[k].toLocaleString()+"</b>"}).join(" · ")};
 return '<div class="sx-card"><div class="sx-h"><b>Satellites: '+sats.length.toLocaleString()+' match</b> <span class="sx-m">from the map satellite layer (CelesTrak elements)</span></div><div class="sx-m" style="margin-top:4px">By owner country: '+top(own,10)+'</div><div class="sx-m" style="margin-top:4px">By type: '+top(cat,6)+'</div><div class="sx-m" style="margin-top:6px">Owner is the registered operator or launching state, not who uses the service. Many mega-constellation satellites carry no name in the source data, so a name search can undercount them.</div><div class="sx-lk"><a href="globe.html">Open the map</a></div></div>'}

function countryHit(q,CR){if(!CR||!CR.countries)return null;var t=norm(q).trim();var iso=ALIAS[t]||(t.length===2?t.toUpperCase():null);var best=null;CR.countries.forEach(function(c){var n=c.name.toLowerCase();if(c.iso===iso||n===t||(t.length>=4&&n.indexOf(t)===0))best=best||c});return best}
function bar(v){v=Math.max(0,Math.min(100,v||0));return '<span class="sx-bar"><i style="width:'+v+'%"></i></span>'}
function countryCard(c,HS,AL){var h=HS&&HS.sheets&&HS.sheets[c.iso],go=(h&&h.go)||[],why=(h&&h.why)||[];
 var alerts=(AL&&AL.alerts||[]).filter(function(a){return(a.countries||[]).indexOf(c.name)>-1}).slice(0,4);
 var f=function(x){return x==null?"–":Number(x).toFixed(1)};
 return '<div class="sx-card"><div class="sx-h"><b>'+H(c.name)+'</b> <span class="sx-m">'+H(c.iso)+' · country</span></div>'+
 '<div class="sx-grid"><div>Combined<b>'+f(c.total)+'</b>'+bar(c.total)+'</div><div>Cyber<b>'+f(c.cyber)+'</b>'+bar(c.cyber)+'</div><div>Cyber, targeted<b>'+f(c.cyber_target)+'</b>'+bar(c.cyber_target)+'</div><div>Cyber, origin<b>'+f(c.cyber_origin)+'</b>'+bar(c.cyber_origin)+'</div><div>Physical<b>'+f(c.physical)+'</b>'+bar(c.physical)+'</div><div>Change vs yesterday<b>'+(c.d_total==null?"–":(c.d_total>0?"+":"")+f(c.d_total))+'</b></div></div>'+
 (go.length?'<ul class="sx-ul">'+go.slice(0,3).map(function(x){return"<li>"+H(String(x).replace(/\s*\[\d+\]/g,""))+"</li>"}).join("")+"</ul>":"")+
 (why.length?'<div class="sx-m" style="margin-top:6px">'+why.slice(0,3).map(function(w){return H(w.t)}).join(" ")+"</div>":"")+
 '<div class="sx-m" style="margin-top:6px">Top signals: '+H((c.signals||[]).slice(0,5).map(function(s){return s.name+" ("+s.count+")"}).join("; ")||"none")+"</div>"+
 (alerts.length?'<div class="sx-m" style="margin-top:6px">Alerts: '+alerts.map(function(a){return H(a.title)}).join(" · ")+"</div>":"")+
 '<div class="sx-lk"><a href="hotsheet.html?c='+encodeURIComponent(c.iso)+'">Country hot sheet</a><a href="country-risk.html">Country risk table</a><a href="conflicts.html">Conflicts map</a><a href="news.html">News</a><a href="relations.html">Relations</a></div></div>'}
function iocCard(cl,IO,api,HITS){var rows=[];
 if(IO&&IO.corroborated)IO.corroborated.forEach(function(r){if(r[0]===cl.v)rows.push({f:"Corroborated IP index",d:"Named by "+r[1].length+" independent lists: "+r[1].join(", ")})});
 (api&&api.hits||[]).forEach(function(x){rows.push({f:x.feed,d:x.detail})});
 var n=rows.length,verdict=n?'<span class="sx-bad">Found in '+n+' source'+(n>1?"s":"")+"</span>":'<span class="sx-ok">Not found in any list this page can read</span>';
 return '<div class="sx-card"><div class="sx-h"><b>'+H(cl.v)+'</b> <span class="sx-m">'+H(cl.kind==="ip"?"IP address":cl.kind==="domain"?"domain":"file hash")+" · indicator</span></div><div class=\"sx-v\">"+verdict+"</div>"+rows.map(function(r){return'<div class="sx-row"><b>'+H(r.f)+'</b><div class="sx-m">'+H(r.d)+"</div></div>"}).join("")+
 '<div class="sx-m" style="margin-top:6px">A hit means a list names it, not that it is proven malicious. Several independent lists naming the same indicator is stronger evidence. Absence is weak evidence: feeds only list what their sensors have seen. '+(api?"":"The full local index (about 390,000 domains and 160,000 IPs) is only searched when the local Argos server is running; this page checked the published subset.")+'</div><div class="sx-lk"><a href="lookup.html">Indicator lookup</a></div></div>'}
function cveCard(cl,KEV){var v=KEV&&KEV.vulnerabilities&&KEV.vulnerabilities.filter(function(x){return x.cveID===cl.v})[0];
 return '<div class="sx-card"><div class="sx-h"><b>'+H(cl.v)+'</b> <span class="sx-m">CVE</span></div>'+(v?'<div class="sx-v"><span class="sx-bad">On the CISA exploited-vulnerabilities list</span></div><div class="sx-row"><b>'+H(v.vendorProject+" "+v.product)+"</b><div>"+H(v.vulnerabilityName)+'</div><div class="sx-m">'+H(v.shortDescription)+'</div><div class="sx-m">Added '+H(v.dateAdded)+" · federal due date "+H(v.dueDate)+(v.knownRansomwareCampaignUse==="Known"?" · known ransomware use":"")+'</div><div class="sx-m">Required action: '+H(v.requiredAction)+"</div></div>":'<div class="sx-v">Not on the CISA exploited-vulnerabilities list</div><div class="sx-m">That does not mean it is safe: the list holds only vulnerabilities with confirmed exploitation that CISA has added.</div>')+'<div class="sx-lk"><a href="https://nvd.nist.gov/vuln/detail/'+H(cl.v)+'" target="_blank" rel="noopener noreferrer">NVD record</a><a href="vulns.html">Vulnerabilities page</a></div></div>'}

var LIM=6;
function render(groups,intro,cards,note){var order=Object.keys(groups).sort(function(a,b){return groups[b][0].s-groups[a][0].s||groups[b].length-groups[a].length});var tot=0;order.forEach(function(k){tot+=groups[k].length});
 var out=(cards||"")+'<div id="sx-gr" class="sx-gr"></div>'+'<p class="sx-m" style="margin:10px 0">'+H(intro)+" "+tot+" matching item"+(tot===1?"":"s")+" across "+order.length+" source type"+(order.length===1?"":"s")+"."+(note?" "+H(note):"")+"</p>";
 order.forEach(function(k,gi){var a=groups[k];a.sort(function(x,y){return y.s-x.s||String(y.d).localeCompare(String(x.d))});
  out+='<details class="sx-g"'+(gi<3?" open":"")+'><summary><b>'+H(k)+'</b> <span class="sx-m">'+a.length+"</span></summary>"+a.slice(0,LIM).map(row).join("")+(a.length>LIM?'<div class="sx-more" data-k="'+gi+'"><button type="button">Show '+(a.length-LIM)+' more</button></div>':"")+"</details>"});
 $("sx-o").innerHTML=out;
 [].forEach.call($("sx-o").querySelectorAll(".sx-more button"),function(b,i){b.onclick=function(){var k=order[+b.parentNode.dataset.k],a=groups[k];b.parentNode.outerHTML=a.slice(LIM,LIM+60).map(row).join("")+(a.length>LIM+60?'<div class="sx-m">Showing the first '+(LIM+60)+". Narrow the search to see the rest.</div>":"")}})}
function row(r){var t=H(r.t).slice(0,300);return '<div class="sx-row">'+(r.u?'<a href="'+H(r.u)+'"'+(/^https?:/.test(r.u)?' target="_blank" rel="noopener noreferrer"':"")+">"+t+"</a>":"<span>"+t+"</span>")+'<div class="sx-m">'+H(r.m||"")+"</div></div>"}

/* ---------- relationship diagram ---------- */
var TYPES={hub:{n:"Data source (what matched)",c:"#8E8E93",l:"D"},mw:{n:"Malware family",c:"#FF5FA2",l:"W"},sc:{n:"Sector",c:"#FFD60A",l:"T"},tq:{n:"ATT&CK technique",c:"#64D2FF",l:"K"},it:{n:"Matching record",c:"#D1D1D6",l:""},lm:{n:"Model-tagged name (Llama, checked against the text)",c:"#7DD3C0",l:"L"},co:{n:"Country",c:"#5CE1FF",l:"C"},cve:{n:"CVE",c:"#FF7A66",l:"V"},ac:{n:"Threat actor",c:"#B8FF4D",l:"A"},rg:{n:"Ransomware group",c:"#FF9F0A",l:"R"},ip:{n:"IP address",c:"#BF5AF2",l:"I"},vd:{n:"Vendor",c:"#0A84FF",l:"M"},st:{n:"Story",c:"#C7C7CC",l:"S"},q:{n:"Your search",c:"#FFFFFF",l:"?"}};
function esc2(s){return String(s).replace(/[.*+?^${}()|[\]\\]/g,"\\$&")}
function mkRe(names,cs){names=names.filter(Boolean);if(!names.length)return null;return new RegExp("(?:^|[^A-Za-z0-9])("+names.map(esc2).join("|")+")(?![A-Za-z0-9])",cs?"g":"gi")}
var STOP={software:1,vulnerabilities:1,access:1,remote:1,tools:1,group:1,threat:1,windows:1,linux:1,network:1,system:1,research:1,security:1,average:1,control:1,play:1,safe:1,cloak:1,hunters:1,lynx:1,mind:1};
var COAL={"united states":"US","america":"US","american":"US","americans":"US","u.s.":"US","britain":"GB","british":"GB","united kingdom":"GB","england":"GB","russian":"RU","russians":"RU","iranian":"IR","iranians":"IR","chinese":"CN","israeli":"IL","israelis":"IL","ukrainian":"UA","ukrainians":"UA","north korean":"KP","north korea":"KP","south korea":"KR","south korean":"KR","german":"DE","french":"FR","indian":"IN","japanese":"JP","saudi":"SA","turkish":"TR","turkiye":"TR","pakistani":"PK","syrian":"SY","iraqi":"IQ","lebanese":"LB","yemeni":"YE","houthi":"YE","houthis":"YE","palestinian":"PS","gaza":"PS","taiwanese":"TW","emirates":"AE","dprk":"KP","prc":"CN","kremlin":"RU","moscow":"RU","tehran":"IR","beijing":"CN","kyiv":"UA","pyongyang":"KP"};
var COCS={"US":"US","USA":"US","U.S.":"US","UK":"GB","UAE":"AE","DPRK":"KP"};
function extractors(D){var ex={},nm={};
 if(D.cr&&D.cr.countries)D.cr.countries.forEach(function(c){var n=c.name.toLowerCase();if(n.length>=4)nm[n]=c.iso});Object.keys(COAL).forEach(function(k){nm[k]=COAL[k]});
 var cname={};if(D.cr&&D.cr.countries)D.cr.countries.forEach(function(c){cname[c.iso]=c.name});
 ex.cname=cname;
 ex.co=D.cr?{re:mkRe(Object.keys(nm)),map:function(m){var iso=nm[m.toLowerCase()];return iso?{k:"co:"+iso,l:cname[iso]||iso}:null}}:null;
 ex.cocs=new RegExp("(?:^|[^A-Za-z0-9.])("+Object.keys(COCS).map(esc2).join("|")+")(?![A-Za-z0-9])","g");
 var at=D.news&&D.news.attack,acn={};if(at)Object.keys(at).forEach(function(k){var n=String(at[k]).replace(/^Group:\s*/,"").trim();if(n.length>=4&&!STOP[n.toLowerCase()])acn[n]=1});ex.ac=at?{re:mkRe(Object.keys(acn),true),map:function(m){return{k:"ac:"+m.toLowerCase(),l:m}}}:null;
 var rg={};((D.feeds&&D.feeds.feeds&&D.feeds.feeds.ransomware&&D.feeds.feeds.ransomware.items)||[]).forEach(function(i){if(i.g&&i.g.length>=3&&!STOP[i.g.toLowerCase()])rg[i.g.toLowerCase()]=i.g});ex.rg={re:mkRe(Object.keys(rg)),map:function(m){return{k:"rg:"+m.toLowerCase(),l:rg[m.toLowerCase()]||m}}};
 var mw={};["threatfox","bazaar"].forEach(function(k){((D.feeds&&D.feeds.feeds&&D.feeds.feeds[k]&&D.feeds.feeds[k].items)||[]).forEach(function(i){var g=String(i.g||"").trim();if(g.length>=4&&!STOP[g.toLowerCase()]&&!/^(n\/a|unknown|none)$/i.test(g))mw[g.toLowerCase()]=g})});ex.mw={re:mkRe(Object.keys(mw)),map:function(m){return{k:"mw:"+m.toLowerCase(),l:mw[m.toLowerCase()]||m}}};
 var vd={};((D.kev&&D.kev.vulnerabilities)||[]).forEach(function(v){var n=String(v.vendorProject||"").toLowerCase();if(n.length>=4)vd[n]=v.vendorProject});ex.vd={re:mkRe(Object.keys(vd)),map:function(m){return{k:"vd:"+m.toLowerCase(),l:vd[m.toLowerCase()]||m}}};
 return ex}
function entsOf(rec,ex,D){var set={},x=rec.x||"",m;
 var cre=/CVE-\d{4}-\d{4,}/gi;while((m=cre.exec(x)))set["cve:"+m[0].toUpperCase()]={k:"cve:"+m[0].toUpperCase(),l:m[0].toUpperCase()};
 var ire=/\b(?:\d{1,3}\.){3}\d{1,3}\b/g;while((m=ire.exec(x)))set["ip:"+m[0]]={k:"ip:"+m[0],l:m[0]};
 var tre=/\bT1\d{3}(?:\.\d{3})?\b/g;while((m=tre.exec(x)))set["tq:"+m[0]]={k:"tq:"+m[0],l:m[0]};
 var are=/\b(APT\s?\d{1,2}|UNC\d{3,4}|FIN\d{1,2}|TA\d{3}|Storm-\d{4}|DEV-\d{4})\b/g;while((m=are.exec(x))){var an=m[1].replace(/\s/g,"");set["ac:"+an.toLowerCase()]={k:"ac:"+an.toLowerCase(),l:an}}
 ["co","ac","rg","mw","vd"].forEach(function(t){var e=ex[t];if(!e||!e.re)return;e.re.lastIndex=0;var mm,seen=0;while((mm=e.re.exec(x))&&seen<14){seen++;var o=e.map(mm[1]);if(o)set[o.k]=o}});
 if(ex.cocs){ex.cocs.lastIndex=0;var cm;while((cm=ex.cocs.exec(x))){var iso=COCS[cm[1]];if(iso)set["co:"+iso]={k:"co:"+iso,l:ex.cname[iso]||iso}}}
 if(rec.g==="Ransomware claims"){var p=String(rec.t).split(" · ");if(p[2]&&/^[A-Z]{2}$/.test(p[2])){set["co:"+p[2]]={k:"co:"+p[2],l:ex.cname[p[2]]||p[2]}}if(p[3]&&p[3].length>2)set["sc:"+p[3].toLowerCase()]={k:"sc:"+p[3].toLowerCase(),l:p[3]};if(p[0]&&p[0]!=="Unknown group")set["rg:"+p[0].toLowerCase()]={k:"rg:"+p[0].toLowerCase(),l:p[0]}}
 var L=D._llm&&((D._llm.rows&&rec.id&&D._llm.rows[rec.id])||(D._llm.byurl&&rec.u&&D._llm.byurl[rec.u]));
 if(L&&!L.noise){var xl=x.toLowerCase();(L.ent||[]).forEach(function(e){var nm=String(e.name||"").trim();if(nm.length<3||e.type==="country"||!/^[A-Z0-9]/.test(nm)||/(ian|ish|ese|eli)$/.test(nm))return;D._llmSeen=(D._llmSeen||0)+1;if(xl.indexOf(nm.toLowerCase())<0){D._llmDrop=(D._llmDrop||0)+1;return}var k="lm:"+nm.toLowerCase();if(set[k]||Object.keys(set).some(function(o){return set[o].l.toLowerCase()===nm.toLowerCase()}))return;set[k]={k:k,l:nm,lm:1}})}
 if(rec.g==="Threat stories")set["st:"+rec.t]={k:"st:"+rec.t,l:rec.t};
 return set}
/* Graph: centre = your search; hubs = one per kind of data that matched; entities = countries, actors, groups, malware, CVEs, techniques, IPs, vendors, sectors, stories; items = the best matching records. */
function buildGraph(recs,qk,ql,D,counts){var ex=extractors(D),nodes={},edges={};
 function node(k,t,l){if(!nodes[k])nodes[k]={k:k,t:t,l:l,n:0,rec:[]};return nodes[k]}
 function edge(a,b,idx){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=edges[id]||(edges[id]={a:lo,b:hi,w:0,rec:[]});idx.forEach(function(i){if(e.rec.indexOf(i)<0){e.rec.push(i);e.w++}})}
 var qt=qk.split(":")[0];node(qk,qt,ql).n=recs.length;
 var hubIdx={},ent={};
 recs.forEach(function(r,i){(hubIdx[r.g]=hubIdx[r.g]||[]).push(i);var es=entsOf(r,ex,D);Object.keys(es).forEach(function(k){if(k===qk)return;var e=ent[k]||(ent[k]={o:es[k],rec:[],grp:{}});e.rec.push(i);e.grp[r.g]=1;r._e=r._e||[];r._e.push(k)})});
 var CYB=/ransomware|security news|threat|alerts|exploited|threatfox|malwarebazaar|indicators|ioc|nvd|github advisories|ics|advisor|wire log|stories|actors|precursors|c2|corroborated|attack/i,cnt=function(g){return(counts&&counts[g])||hubIdx[g].length};
 var all=Object.keys(hubIdx),cy=all.filter(function(g){return CYB.test(g)}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,9),ot=all.filter(function(g){return cy.indexOf(g)<0}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,7),hubs=cy.concat(ot);
 hubs.forEach(function(g){var h=node("hub:"+g,"hub",g);h.n=(counts&&counts[g])||hubIdx[g].length;h.rec=hubIdx[g].slice();edge(qk,"hub:"+g,hubIdx[g])});
 var QUOTA={co:10,ac:6,rg:6,mw:5,cve:6,tq:4,ip:4,vd:4,sc:4,st:4,lm:4},used={};
 var ks=Object.keys(ent).sort(function(a,b){var A=ent[a],B=ent[b];return(B.rec.length+2*Object.keys(B.grp).length)-(A.rec.length+2*Object.keys(A.grp).length)}).filter(function(k){var t=k.split(":")[0];used[t]=(used[t]||0)+1;return used[t]<=(QUOTA[t]||3)}).slice(0,40);
 var keep={};ks.forEach(function(k){keep[k]=1;var e=ent[k],n=node(k,k.split(":")[0],e.o.l);n.n=e.rec.length;n.rec=e.rec.slice();
  hubs.forEach(function(g){var ix=e.rec.filter(function(i){return recs[i].g===g});if(ix.length)edge("hub:"+g,k,ix)})});
 hubs.forEach(function(g){var top=hubIdx[g].slice(0,2);top.forEach(function(i){var r=recs[i],k="it:"+i,n=node(k,"it",r.t);n.n=1;n.rec=[i];edge("hub:"+g,k,[i]);(r._e||[]).forEach(function(ek){if(keep[ek])edge(k,ek,[i])})})});
 var order={q:0,hub:1,it:3},list=Object.keys(nodes).map(function(k){return nodes[k]});
 list.sort(function(a,b){var A=a.k===qk?0:a.t==="hub"?1:a.t==="it"?3:2,B=b.k===qk?0:b.t==="hub"?1:b.t==="it"?3:2;return A-B||b.n-a.n});
 var es=Object.keys(edges).map(function(k){return edges[k]});
 return{nodes:list,edges:es,evid:recs,qk:qk}}
function layout(G,W,Hh){var N=G.nodes,idx={};N.forEach(function(n,i){idx[n.k]=i;var a=i/N.length*6.2832;n.x=W/2+Math.cos(a)*W*.3*(i?1:0);n.y=Hh/2+Math.sin(a)*Hh*.3*(i?1:0);n.vx=0;n.vy=0;n.r=n.k===G.qk?20:n.t==="hub"?Math.min(20,10+Math.sqrt(n.n)*1.1):n.t==="it"?5:Math.min(15,7+Math.sqrt(n.n)*2)});
 var E=G.edges.map(function(e){return{a:idx[e.a],b:idx[e.b],w:e.w}});
 for(var it=0;it<320;it++){var cool=1-it/320;
  for(var i=0;i<N.length;i++)for(var j=i+1;j<N.length;j++){var dx=N[i].x-N[j].x,dy=N[i].y-N[j].y,d2=dx*dx+dy*dy+.01,d=Math.sqrt(d2),f=Math.min(40,5200/d2*(1+(N[i].r+N[j].r)/30));var fx=dx/d*f,fy=dy/d*f;N[i].vx+=fx;N[i].vy+=fy;N[j].vx-=fx;N[j].vy-=fy}
  E.forEach(function(e){var A=N[e.a],B=N[e.b],dx=B.x-A.x,dy=B.y-A.y,d=Math.sqrt(dx*dx+dy*dy)+.01,L=70+110/Math.sqrt(e.w),f=(d-L)*.02*Math.min(3,1+Math.log(e.w+1)*.4);var fx=dx/d*f,fy=dy/d*f;A.vx+=fx;A.vy+=fy;B.vx-=fx;B.vy-=fy});
  N.forEach(function(n,i){n.vx+=(W/2-n.x)*.004;n.vy+=(Hh/2-n.y)*.004;if(i===0){n.x=W/2;n.y=Hh/2;n.vx=n.vy=0;return}n.x+=Math.max(-12,Math.min(12,n.vx))*cool;n.y+=Math.max(-12,Math.min(12,n.vy))*cool;n.vx*=.55;n.vy*=.55;n.x=Math.max(n.r+(W<520?46:30),Math.min(W-n.r-(W<520?46:30),n.x));n.y=Math.max(n.r+14,Math.min(Hh-n.r-14,n.y))})}
 return N}
function drawGraph(G,host,D2){
 if(!G||G.nodes.length<3){host.innerHTML='<p class="sx-m">Not enough connected items to draw a relationship diagram for this search.</p>';return}
 var W=Math.max(300,Math.min(host.clientWidth||760,980)),nar=W<520,Hh=Math.round(nar?W*1.25:Math.max(340,Math.min(560,W*.72)));if(nar){var kp={};G.nodes.slice(0,26).forEach(function(n){kp[n.k]=1});G={nodes:G.nodes.slice(0,26),edges:G.edges.filter(function(e){return kp[e.a]&&kp[e.b]}),evid:G.evid,qk:G.qk}}
 var N=layout(G,W,Hh),byk={};N.forEach(function(n){byk[n.k]=n});
 var maxw=Math.max.apply(null,G.edges.map(function(e){return e.w}));
 var svg='<svg id="sx-svg" viewBox="0 0 '+W+" "+Hh+'" width="100%" role="img" aria-label="Relationship diagram: items that are named together in the search results">';
 G.edges.forEach(function(e,i){var A=byk[e.a],B=byk[e.b];svg+='<line class="sx-e'+((A.t==="lm"||B.t==="lm")?" sx-lm":"")+'" data-i="'+i+'" x1="'+A.x.toFixed(1)+'" y1="'+A.y.toFixed(1)+'" x2="'+B.x.toFixed(1)+'" y2="'+B.y.toFixed(1)+'" stroke-width="'+(1+4*e.w/maxw).toFixed(1)+'"/><line class="sx-eh" data-i="'+i+'" x1="'+A.x.toFixed(1)+'" y1="'+A.y.toFixed(1)+'" x2="'+B.x.toFixed(1)+'" y2="'+B.y.toFixed(1)+'"/>'});
 N.forEach(function(n,i){var T=TYPES[n.k===G.qk&&n.t==="q"?"q":n.t]||TYPES.q,lab=n.l.length>(W<520?15:26)?n.l.slice(0,(W<520?14:25))+"…":n.l;svg+='<g class="sx-n" data-k="'+H(n.k)+'" tabindex="0" role="button" aria-label="'+H(T.n+": "+n.l+", named in "+n.n+" items")+'"><circle cx="'+n.x.toFixed(1)+'" cy="'+n.y.toFixed(1)+'" r="'+n.r.toFixed(1)+'" fill="'+T.c+'" fill-opacity="'+(n.k===G.qk?.95:.82)+'" stroke="'+(n.k===G.qk?"#fff":"rgba(0,0,0,.45)")+'" stroke-width="'+(n.k===G.qk?3:1)+'"/><text class="sx-tl" x="'+n.x.toFixed(1)+'" y="'+(n.y+4).toFixed(1)+'" text-anchor="middle">'+T.l+'</text><text class="sx-lb" x="'+n.x.toFixed(1)+'" y="'+(n.y+n.r+13).toFixed(1)+'" text-anchor="middle">'+(n.t==="it"?"":H(lab))+'</text><title>'+H(n.l)+'</title></g>'});
 svg+="</svg>";
 var present={};N.forEach(function(n){present[n.t==="q"?"q":n.t]=1});
 var leg='<div class="sx-leg">'+Object.keys(TYPES).filter(function(k){return present[k]&&k!=="q"}).map(function(k){return'<span><i style="background:'+TYPES[k].c+'"></i>'+TYPES[k].l+" "+TYPES[k].n+"</span>"}).join("")+'<span><i style="background:#fff;border:2px solid #888"></i>Centre: your search</span></div>';
 var lst=G.edges.slice().sort(function(a,b){return b.w-a.w}).slice(0,40).map(function(e){return"<li>"+H(byk[e.a].l)+" and "+H(byk[e.b].l)+": named together in "+e.w+" item"+(e.w>1?"s":"")+"</li>"}).join("");
 host.innerHTML='<div class="sx-gh"><b>How these results relate</b> <span class="sx-m">Two items are joined when the same article, alert, story or feed entry names both. Line width is how many items name both. Click a circle or a line to see the evidence.</span></div>'+svg+leg+'<div id="sx-ev" class="sx-evp"></div><details class="sx-lst"><summary>Show the relationships as a list</summary><ul>'+lst+'</ul></details><p class="sx-m">'+(D2&&D2._llmSeen?"Dashed lines and L circles come from the local Llama model, which tags news items with organisations, people and places. Each name was kept only if it appears in the item text; "+(D2._llmDrop||0)+" of "+D2._llmSeen+" model tags were dropped because the text does not contain them. Model tags still make mistakes, so check the evidence. ":"")+'Names are matched as text, so a place name or product that is also a common word can create a false link. Check the evidence before relying on a connection. Being named together is not proof that two things are connected.</p>';
 var svgel=$("sx-svg"),ev=$("sx-ev");
 function clear(){[].forEach.call(svgel.querySelectorAll(".sx-n,.sx-e"),function(x){x.classList.remove("dim","on")})}
 function showRecs(title,idxs,extra){var seen={},rows=[];idxs.forEach(function(i){var r=G.evid[i];if(r&&!seen[r.g+r.t]){seen[r.g+r.t]=1;rows.push(r)}});rows.sort(function(a,b){return b.s-a.s});ev.innerHTML='<div class="sx-eh2"><b>'+H(title)+"</b> <span class=\"sx-m\">"+rows.length+" item"+(rows.length===1?"":"s")+"</span>"+(extra||"")+"</div>"+rows.slice(0,8).map(function(r){return row(r)+'<div class="sx-m" style="margin:-4px 0 4px">'+H(r.g)+"</div>"}).join("")+(rows.length>8?'<div class="sx-m">Showing 8 of '+rows.length+".</div>":"")}
 [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){var go=function(){var k=g.getAttribute("data-k"),n=byk[k];clear();var nb={};nb[k]=1;[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){var e=G.edges[+l.getAttribute("data-i")];if(e.a===k||e.b===k){l.classList.add("on");nb[e.a]=1;nb[e.b]=1}else l.classList.add("dim")});[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(!nb[m.getAttribute("data-k")])m.classList.add("dim")});
  var btn=n.t==="st"||n.t==="it"||n.t==="hub"||n.k===G.qk?"":' <button type="button" class="sx-ex" data-s="'+H(n.l)+'">Search “'+H(n.l.slice(0,30))+'”</button>';showRecs(n.l,n.rec,btn);var b=ev.querySelector("[data-s]");if(b)b.onclick=function(){$("sx-q").value=b.getAttribute("data-s");run(b.getAttribute("data-s"));$("sx-q").scrollIntoView({block:"center"})}};g.onclick=go;g.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();go()}}});
 [].forEach.call(svgel.querySelectorAll(".sx-eh"),function(l){l.onclick=function(){var e=G.edges[+l.getAttribute("data-i")];clear();[].forEach.call(svgel.querySelectorAll(".sx-e"),function(x){x.classList.add("dim")});svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.remove("dim");svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.add("on");[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){var k=m.getAttribute("data-k");if(k!==e.a&&k!==e.b)m.classList.add("dim")});showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec)}});
 ev.innerHTML='<p class="sx-m">Click a circle or a line to see the items behind it.</p>'}

var busy=0,LAST=null,LASTD=null;
async function run(q){q=q.trim();if(!q)return;var my=++busy;$("sx-o").innerHTML='<p class="sx-m">Searching…</p>';try{history.replaceState(null,"","#q="+encodeURIComponent(q))}catch(e){}
 var cl=classify(q),toks=tokens(q);if(cl.kind==="domain"||cl.kind==="ip"||cl.kind==="hash"||cl.kind==="cve")toks=[cl.v.toLowerCase()];
 var need={news:"news_data.json",stories:"stories.json",alerts:"alerts.json",rss:"cyber_rss.json",legal:"legal_items.json",feeds:"threat_feeds.json",pre:"precursors.json",cnews:"conflict_news.json"};
 var isId=cl.kind!=="text";if(!isId||cl.kind==="cve")need.kev="kev.json";if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")need.ioc="ioc_index.json";
 need.cr="country_risk.json";need.idx="search_index.json";need.llm="llm_news.json";need.stat="search_static.json";if(cl.kind==="text"){need.hs="hotsheets.json";if(toks.join(" ").length<=40)need.sym="symbols.json"}
 var keys=Object.keys(need),vals=await Promise.all(keys.map(function(k){return J(need[k])}));var D={};keys.forEach(function(k,i){D[k]=vals[i]});
 var api=null;if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash"){try{var r=await fetch("/api/ioc?q="+encodeURIComponent(cl.v),{cache:"no-store"});if(r.ok){var d=await r.json();if(d&&Array.isArray(d.hits))api=d}}catch(e){}}
 if(my!==busy)return;D._llm=D.llm;
 var cards="",c=cl.kind==="text"?countryHit(q,D.cr):null;
 if(c)cards+=countryCard(c,D.hs,D.alerts);
 if(cl.kind==="cve")cards+=cveCard(cl,D.kev);
 if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")cards+=iocCard(cl,D.ioc,api);
 var or=false,res=finders(D,toks,false);
 if(c){var extra=finders(D,[c.name.toLowerCase()],false);var seen={};res.concat(extra).forEach(function(x){seen[x.g+"|"+x.t+"|"+x.u]=x});res=Object.keys(seen).map(function(k){return seen[k]});
  (D.feeds&&D.feeds.feeds&&D.feeds.feeds.ransomware&&D.feeds.feeds.ransomware.items||[]).forEach(function(i){if(i.country===c.iso)res.push({g:"Ransomware claims",t:(i.g||"Unknown group")+" · "+(i.n||"")+" claims · "+(i.sector||""),m:(i.d||"")+" · leak-site claims against victims in "+c.name+", unverified",u:"ransomware.html",s:3,d:i.d||""})})}
 var note="";if(!res.length&&toks.length>1){res=finders(D,toks,true);or=true;note="No item contained every word, so these match at least one."}
 var g={};res.forEach(function(x){(g[x.g]=g[x.g]||[]).push(x)});
 if(g["Satellites"])cards+=satCard(g["Satellites"]);
 var what=c?"Detected: country.":cl.kind==="cve"?"Detected: CVE.":cl.kind==="ip"?"Detected: IP address.":cl.kind==="domain"?"Detected: domain.":cl.kind==="hash"?"Detected: file hash.":"Searching words across every source.";
 if(!res.length&&!cards){$("sx-o").innerHTML='<p class="sx-m">Nothing found for “'+H(q)+'”. Argos can only find what its feeds hold. Try a shorter or different spelling, or the other name for an actor or product.</p>';return}
 render(g,what,cards,note);
 var qk=c?"co:"+c.iso:cl.kind==="cve"?"cve:"+cl.v:cl.kind==="ip"?"ip:"+cl.v:"q:"+toks.join(" "),ql=c?c.name:cl.kind==="cve"||cl.kind==="ip"?cl.v:q;
 var gcount={};Object.keys(g).forEach(function(k){gcount[k]=g[k].length});var gin=[];Object.keys(g).forEach(function(k){gin=gin.concat(g[k].slice().sort(function(a,b){return b.s-a.s}).slice(0,150))});LASTD=D;D._llmSeen=0;D._llmDrop=0;try{LAST=buildGraph(gin,qk,ql,D,gcount);drawGraph(LAST,$("sx-gr"),D)}catch(e){$("sx-gr").innerHTML=""}}

function init(){var f=$("sx-f");if(!f)return;var rt;addEventListener("resize",function(){clearTimeout(rt);rt=setTimeout(function(){if(LAST&&$("sx-gr"))drawGraph(LAST,$("sx-gr"),LASTD)},250)});f.onsubmit=function(e){e.preventDefault();run($("sx-q").value)};
 [].forEach.call(document.querySelectorAll(".sx-ex"),function(b){b.onclick=function(){$("sx-q").value=b.textContent;run(b.textContent)}});
 var m=/[#&]q=([^&]*)/.exec(location.hash);if(m){var q=decodeURIComponent(m[1]);$("sx-q").value=q;run(q)}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init);else init()})();
