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
 function node(k,t,l){if(!nodes[k])nodes[k]={k:k,t:t,l:l,n:0,rec:[],hop:1};return nodes[k]}
 function edge(a,b,idx){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=edges[id]||(edges[id]={a:lo,b:hi,w:0,rec:[]});idx.forEach(function(i){if(e.rec.indexOf(i)<0){e.rec.push(i);e.w++}})}
 var qt=qk.split(":")[0];node(qk,qt,ql).n=recs.length;
 var hubIdx={},ent={};
 recs.forEach(function(r,i){(hubIdx[r.g]=hubIdx[r.g]||[]).push(i);var es=entsOf(r,ex,D);Object.keys(es).forEach(function(k){if(k===qk)return;var e=ent[k]||(ent[k]={o:es[k],rec:[],grp:{}});e.rec.push(i);e.grp[r.g]=1;r._e=r._e||[];r._e.push(k)})});
 var CYB=/ransomware|security news|threat|alerts|exploited|threatfox|malwarebazaar|indicators|ioc|nvd|github advisories|ics|advisor|wire log|stories|actors|precursors|c2|corroborated|attack/i,cnt=function(g){return(counts&&counts[g])||hubIdx[g].length};
 var all=Object.keys(hubIdx),cy=all.filter(function(g){return CYB.test(g)}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,9),ot=all.filter(function(g){return cy.indexOf(g)<0}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,7),hubs=cy.concat(ot);
 hubs.forEach(function(g){var h=node("hub:"+g,"hub",g);h.n=(counts&&counts[g])||hubIdx[g].length;h.rec=hubIdx[g].slice();edge(qk,"hub:"+g,hubIdx[g])});
 var QUOTA={co:10,ac:6,rg:6,mw:5,cve:6,tq:4,ip:4,vd:4,sc:4,st:4,lm:4},used={};
 var ks=Object.keys(ent).sort(function(a,b){var A=ent[a],B=ent[b];return(B.rec.length+2*Object.keys(B.grp).length)-(A.rec.length+2*Object.keys(A.grp).length)}).filter(function(k){return!/^(not found|ceo|payload|unknown|other|n\/a|none|null)$/i.test(String(ent[k].o.l).trim())&&!/^20\d\d\b/.test(String(ent[k].o.l))}).filter(function(k){var t=k.split(":")[0];used[t]=(used[t]||0)+1;return used[t]<=(QUOTA[t]||3)}).slice(0,40);
 var keep={};ks.forEach(function(k){keep[k]=1;var e=ent[k],n=node(k,k.split(":")[0],e.o.l);n.n=e.rec.length;n.rec=e.rec.slice();
  hubs.forEach(function(g){var ix=e.rec.filter(function(i){return recs[i].g===g});if(ix.length)edge("hub:"+g,k,ix)})});
 hubs.forEach(function(g){var top=hubIdx[g].slice(0,2);top.forEach(function(i){var r=recs[i],k="it:"+i,n=node(k,"it",r.t);n.n=1;n.rec=[i];edge("hub:"+g,k,[i]);(r._e||[]).forEach(function(ek){if(keep[ek])edge(k,ek,[i])})})});
 var order={q:0,hub:1,it:3},list=Object.keys(nodes).map(function(k){return nodes[k]});
 list.sort(function(a,b){var A=a.k===qk?0:a.t==="hub"?1:a.t==="it"?3:2,B=b.k===qk?0:b.t==="hub"?1:b.t==="it"?3:2;return A-B||b.n-a.n});
 var es=Object.keys(edges).map(function(k){return edges[k]});
 return{nodes:list,edges:es,evid:recs,qk:qk,emap:edges,ex:ex,maxHop:1,depth:1}}
function gedge(G,a,b,idx){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=G.emap[id]||(G.emap[id]={a:lo,b:hi,w:0,rec:[]});idx.forEach(function(i){if(e.rec.indexOf(i)<0){e.rec.push(i);e.w++}})}
/* Second and third level: take the strongest entities already found, search every source for each, and add the new names those records mention. */
async function expandGraph(G,D,hop,only){
 var byk={};G.nodes.forEach(function(n){byk[n.k]=n});
 var pr={ac:0,rg:0,mw:0,cve:1,vd:1,tq:2,ip:2,lm:2,co:4,sc:5};
 var prev=G.nodes.filter(function(n){return(n.hop||1)===hop-1&&n.t!=="hub"&&n.t!=="it"&&n.t!=="q"&&n.t!=="st"&&n.k!==G.qk&&!n.done&&String(n.l).length>=3}).sort(function(a,b){return(pr[a.t]==null?3:pr[a.t])-(pr[b.t]==null?3:pr[b.t])||b.n-a.n});
 var seeds=[],nco=0;prev.forEach(function(n){if(seeds.length>=8)return;if(n.t==="co"){if(nco>=2)return;nco++}seeds.push(n)});
 if(only)seeds=[only];
 var cand={};
 for(var si=0;si<seeds.length;si++){var sd=seeds[si];sd.done=1;await new Promise(function(r){setTimeout(r,0)});
  var nl=norm(sd.l),wb=new RegExp("(?:^|[^a-z0-9])"+esc2(nl)+"(?![a-z0-9])","i");
  var rs=finders(D,[nl],false).filter(function(r){return wb.test(r.x||r.t)});rs.sort(function(a,b){return b.s-a.s});rs=rs.slice(0,sd.t==="co"?60:120);
  rs.forEach(function(r){var idx=G.evid.length;G.evid.push(r);var es=entsOf(r,G.ex,D);Object.keys(es).forEach(function(k){if(k===sd.k||k===G.qk)return;var ex0=byk[k];if(ex0){if(ex0.t!=="hub"&&ex0.t!=="it")gedge(G,sd.k,k,[idx]);return}var c=cand[k]||(cand[k]={o:es[k],rec:[],sd:{}});c.rec.push(idx);(c.sd[sd.k]=c.sd[sd.k]||[]).push(idx)})})}
 var QUOTA={co:5,ac:5,rg:4,mw:4,cve:5,tq:2,ip:3,vd:4,sc:2,lm:3,st:2},used={};
 Object.keys(cand).sort(function(a,b){var A=cand[a],B=cand[b];return(B.rec.length+3*Object.keys(B.sd).length)-(A.rec.length+3*Object.keys(A.sd).length)}).filter(function(k){return!/^(not found|ceo|payload|unknown|other|n\/a|none|null)$/i.test(String(cand[k].o.l).trim())&&!/^20\d\d\b/.test(String(cand[k].o.l))}).filter(function(k){var t=k.split(":")[0];used[t]=(used[t]||0)+1;return used[t]<=(QUOTA[t]||2)}).slice(0,22).forEach(function(k){var c=cand[k],n={k:k,t:k.split(":")[0],l:c.o.l,n:c.rec.length,rec:c.rec.slice(),hop:hop};G.nodes.push(n);byk[k]=n;Object.keys(c.sd).forEach(function(s2){gedge(G,s2,k,c.sd[s2])})});
 G.edges=Object.keys(G.emap).map(function(k){return G.emap[k]});if(!only)G.autoHop=hop;G.maxHop=Math.max(G.maxHop||1,hop);try{await structLinks(G,D)}catch(e){}}
function viewOf(G,depth,nar,ui){ui=ui||{};var hide=ui.hide||{},days=ui.days||0,minw=ui.minw||1;
 var ns=G.nodes.filter(function(n){return(n.hop||1)<=depth&&(n.k===G.qk||n.t==="hub"||n.t==="it"||!hide[n.t])}),nm={};ns.forEach(function(n){nm[n.k]=n});
 var es=[];G.edges.forEach(function(e){var A=nm[e.a],B=nm[e.b];if(!A||!B)return;var rec=e.rec;if(days&&!e.s){rec=rec.filter(function(i){return inWin(G.evid[i],days)});if(!rec.length)return}
  var w=(days&&!e.s)?rec.length:e.w;if(!e.s&&A.t!=="it"&&B.t!=="it"&&w<minw)return;es.push({a:e.a,b:e.b,w:w,rec:rec,s:e.s,lab:e.lab})});
 var deg={};es.forEach(function(e){deg[e.a]=1;deg[e.b]=1});ns=ns.filter(function(n){return n.k===G.qk||deg[n.k]});
 var rk=function(n){return n.k===G.qk?0:n.t==="hub"?1:n.t==="it"?4:2+((n.hop||1)>1?(n.hop||1)-1:0)};
 ns.sort(function(a,b){return rk(a)-rk(b)||b.n-a.n});
 if(nar){var hb=0;ns=ns.filter(function(n){return n.t!=="it"}).filter(function(n){if(n.t==="hub"){hb++;return hb<=8}return true}).slice(0,36)}
 var kp={};ns.forEach(function(n){kp[n.k]=1});return{nodes:ns,edges:es.filter(function(e){return kp[e.a]&&kp[e.b]}),evid:G.evid,qk:G.qk}}
async function structLinks(G,D){var byk={};G.nodes.forEach(function(n){byk[n.k]=n});
 function sedge(a,b,lab){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=G.emap[id]||(G.emap[id]={a:lo,b:hi,w:1,rec:[]});e.s=1;e.lab=lab;if(!e.w)e.w=1}
 var K=D.kev||(G.nodes.some(function(n){return n.t==="cve"})?await J("kev.json"):null),kv=K&&K.vulnerabilities;
 if(kv){var by={};kv.forEach(function(v){by[v.cveID]=v});var added=0;G.nodes.slice().forEach(function(n){if(n.t!=="cve")return;var v=by[n.l];if(!v||!v.vendorProject)return;var vk="vd:"+String(v.vendorProject).toLowerCase(),vn=byk[vk];
  if(!vn){if(added>=6)return;added++;vn={k:vk,t:"vd",l:v.vendorProject,n:1,rec:[],hop:n.hop||1};G.nodes.push(vn);byk[vk]=vn}
  sedge(n.k,vk,"CISA lists "+n.l+" as exploited in "+v.vendorProject+(v.product?" "+v.product:""))})}
 var R=await J("relations_data.json");if(R&&R.pairs)Object.keys(R.pairs).forEach(function(k){var p=R.pairs[k],a="co:"+p.a,b="co:"+p.b;if(byk[a]&&byk[b]){var ps=p.series&&p.series.pair,last=ps&&ps.length?ps[ps.length-1][1]:null;sedge(a,b,"Tracked country pair"+(last!=null?", latest media tone "+last:""))}});
 G.edges=Object.keys(G.emap).map(function(k){return G.emap[k]})}
function layout(G,W,Hh){var N=G.nodes,idx={};N.forEach(function(n,i){idx[n.k]=i;var a=i/N.length*6.2832,hr=(n.hop||1)===1?.26:(n.hop||1)===2?.38:.45;n.x=W/2+Math.cos(a)*W*hr*(i?1:0);n.y=Hh/2+Math.sin(a)*Hh*hr*(i?1:0);n.vx=0;n.vy=0;n.r=n.k===G.qk?20:n.t==="hub"?Math.min(20,10+Math.sqrt(n.n)*1.1):n.t==="it"?5:Math.min(15,7+Math.sqrt(n.n)*2)});
 var E=G.edges.map(function(e){return{a:idx[e.a],b:idx[e.b],w:e.w}});
 for(var it=0;it<320;it++){var cool=1-it/320;
  for(var i=0;i<N.length;i++)for(var j=i+1;j<N.length;j++){var dx=N[i].x-N[j].x,dy=N[i].y-N[j].y,d2=dx*dx+dy*dy+.01,d=Math.sqrt(d2),f=Math.min(40,5200/d2*(1+(N[i].r+N[j].r)/30));var fx=dx/d*f,fy=dy/d*f;N[i].vx+=fx;N[i].vy+=fy;N[j].vx-=fx;N[j].vy-=fy}
  E.forEach(function(e){var A=N[e.a],B=N[e.b],dx=B.x-A.x,dy=B.y-A.y,d=Math.sqrt(dx*dx+dy*dy)+.01,L=70+110/Math.sqrt(e.w),f=(d-L)*.02*Math.min(3,1+Math.log(e.w+1)*.4);var fx=dx/d*f,fy=dy/d*f;A.vx+=fx;A.vy+=fy;B.vx-=fx;B.vy-=fy});
  N.forEach(function(n,i){n.vx+=(W/2-n.x)*.004;n.vy+=(Hh/2-n.y)*.004;if(i===0){n.x=W/2;n.y=Hh/2;n.vx=n.vy=0;return}n.x+=Math.max(-12,Math.min(12,n.vx))*cool;n.y+=Math.max(-12,Math.min(12,n.vy))*cool;n.vx*=.55;n.vy*=.55;n.x=Math.max(n.r+(W<520?46:30),Math.min(W-n.r-(W<520?46:30),n.x));n.y=Math.max(n.r+14,Math.min(Hh-n.r-14,n.y))})}
 return N}
function inWin(r,days){if(!days)return true;var t=Date.parse(r&&r.d);return t>0&&Date.now()-t<=days*864e5}
function findPath(G,a,b,thru){var adj={},nm={};G.nodes.forEach(function(n){nm[n.k]=n});
 G.edges.forEach(function(e,i){var c=e.s?.5:1+1/Math.max(1,e.w);(adj[e.a]=adj[e.a]||[]).push([e.b,c,i]);(adj[e.b]=adj[e.b]||[]).push([e.a,c,i])});
 var dist={},prev={},done={},q=[a];dist[a]=0;
 while(q.length){q.sort(function(x,y){return dist[x]-dist[y]});var u=q.shift();if(done[u])continue;done[u]=1;if(u===b)break;if(u!==a&&!thru(nm[u]))continue;
  (adj[u]||[]).forEach(function(x){var v=x[0];if(done[v])return;var d=dist[u]+x[1];if(dist[v]==null||d<dist[v]){dist[v]=d;prev[v]=[u,x[2]];q.push(v)}})}
 if(dist[b]==null)return null;var ns=[b],es=[],c=b;while(c!==a){var p=prev[c];es.unshift(p[1]);ns.unshift(p[0]);c=p[0]}return{nodes:ns,edges:es}}
function dl(name,mime,data){var b=new Blob([data],{type:mime}),a=document.createElement("a");a.href=URL.createObjectURL(b);a.download=name;document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},800)}
function csvCell(v){v=String(v==null?"":v);return/[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}
function fname(q,ext){return"argos-data-lab-"+String(q||"search").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,40)+"."+ext}
function pngOf(svgEl,name,cap){var cl=svgEl.cloneNode(true),src=svgEl.querySelectorAll("*"),dst=cl.querySelectorAll("*"),props=["fill","fill-opacity","stroke","stroke-width","stroke-dasharray","opacity","font-size","font-family","font-weight","text-anchor"];
 for(var i=0;i<src.length;i++){var cs=getComputedStyle(src[i]),s="";props.forEach(function(p){s+=p+":"+cs.getPropertyValue(p)+";"});dst[i].setAttribute("style",s)}
 var vb=svgEl.viewBox.baseVal,w=vb.width,h=vb.height,sc=2;cl.setAttribute("xmlns","http://www.w3.org/2000/svg");cl.setAttribute("width",w);cl.setAttribute("height",h);
 var url=URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(cl)],{type:"image/svg+xml"})),img=new Image();
 img.onload=function(){var c=document.createElement("canvas");c.width=w*sc;c.height=(h+30)*sc;var x=c.getContext("2d");x.fillStyle="#08090C";x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,w*sc,h*sc);x.fillStyle="#F5F7FA";x.font=(12*sc)+"px sans-serif";x.fillText(cap,12*sc,(h+20)*sc);URL.revokeObjectURL(url);c.toBlob(function(b){if(b)dl(name,"image/png",b)},"image/png")};img.src=url}
function drawGraph(G0,host,D2,depth){
 var ui=G0&&(G0.ui||(G0.ui={hide:{},minw:1,days:0,mode:"",pa:null,pb:null}));
 var G=G0;depth=depth||(G0&&G0.depth)||1;
 if(!G||G.nodes.length<3){host.innerHTML='<p class="sx-m">Not enough connected items to draw a relationship diagram for this search.</p>';return}
 var W=Math.max(300,Math.min(host.clientWidth||760,980)),nar=W<520,Hh=Math.round(nar?W*1.25:Math.max(340,Math.min(560,W*.72)));G=viewOf(G0,depth,nar,ui);
 var N=layout(G,W,Hh),byk={};N.forEach(function(n){byk[n.k]=n});
 var maxw=Math.max.apply(null,G.edges.map(function(e){return e.w}).concat([1]));
 var allk={};G0.nodes.forEach(function(n){allk[n.k]=n});var mx=1;G0.edges.forEach(function(e){var A=allk[e.a],B=allk[e.b];if(A&&B&&A.t!=="it"&&B.t!=="it"&&!e.s)mx=Math.max(mx,e.w)});mx=Math.min(10,mx);
 var svg='<svg id="sx-svg" viewBox="0 0 '+W+" "+Hh+'" width="100%" role="img" aria-label="Relationship diagram: items that are named together in the search results">';
 G.edges.forEach(function(e,i){var A=byk[e.a],B=byk[e.b],xa=A.x.toFixed(1),ya=A.y.toFixed(1),xb=B.x.toFixed(1),yb=B.y.toFixed(1);svg+='<line class="sx-e'+((A.t==="lm"||B.t==="lm")?" sx-lm":"")+(Math.max(A.hop||1,B.hop||1)>1?" sx-x2":"")+(e.s?" sx-st":"")+'" data-i="'+i+'" x1="'+xa+'" y1="'+ya+'" x2="'+xb+'" y2="'+yb+'" stroke-width="'+(e.s?3:1+4*e.w/maxw).toFixed(1)+'"/><line class="sx-eh" data-i="'+i+'" x1="'+xa+'" y1="'+ya+'" x2="'+xb+'" y2="'+yb+'"/>'});
 G.edges.forEach(function(e){var A=byk[e.a],B=byk[e.b];if(!e.s&&(e.w<3||A.t==="it"||B.t==="it"||A.t==="hub"||B.t==="hub"))return;svg+='<text class="sx-ew" x="'+((A.x+B.x)/2).toFixed(1)+'" y="'+((A.y+B.y)/2+3).toFixed(1)+'" text-anchor="middle">'+(e.s?"●":e.w)+'</text>'});
 N.forEach(function(n,i){var T=TYPES[n.k===G.qk&&n.t==="q"?"q":n.t]||TYPES.q,lab=n.l.length>(W<520?15:26)?n.l.slice(0,(W<520?14:25))+"…":n.l;svg+='<g class="sx-n sx-h'+(n.hop||1)+'" data-k="'+H(n.k)+'" tabindex="0" role="button" aria-label="'+H(T.n+": "+n.l+", named in "+n.n+" items")+'"><circle cx="'+n.x.toFixed(1)+'" cy="'+n.y.toFixed(1)+'" r="'+n.r.toFixed(1)+'" fill="'+T.c+'" fill-opacity="'+(n.k===G.qk?.95:.82)+'" stroke="'+(n.k===G.qk?"#fff":"rgba(0,0,0,.45)")+'" stroke-width="'+(n.k===G.qk?3:1)+'"/><text class="sx-tl" x="'+n.x.toFixed(1)+'" y="'+(n.y+4).toFixed(1)+'" text-anchor="middle">'+T.l+'</text><text class="sx-lb" x="'+n.x.toFixed(1)+'" y="'+(n.y+n.r+13).toFixed(1)+'" text-anchor="middle">'+(n.t==="it"?"":H(lab))+'</text><title>'+H(n.l)+'</title></g>'});
 svg+="</svg>";
 var present={};N.forEach(function(n){present[n.t==="q"?"q":n.t]=1});
 var leg='<div class="sx-leg">'+Object.keys(TYPES).filter(function(k){return present[k]&&k!=="q"}).map(function(k){return'<span><i style="background:'+TYPES[k].c+'"></i>'+TYPES[k].l+" "+TYPES[k].n+"</span>"}).join("")+'<span><i style="background:#fff;border:2px solid #888"></i>Centre: your search</span><span><i style="background:#B8FF4D"></i>Green line: documented link from a data source</span><span>Number on a line: items naming both</span></div>';
 var lst=G.edges.slice().sort(function(a,b){return b.w-a.w}).slice(0,40).map(function(e){return"<li>"+H(byk[e.a].l)+" and "+H(byk[e.b].l)+": "+(e.s?"documented link ("+H(e.lab)+")":"named together in "+e.w+" item"+(e.w>1?"s":""))+"</li>"}).join("");
 var tp={};G0.nodes.forEach(function(n){if(n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&TYPES[n.t])tp[n.t]=1});
 var chips=Object.keys(tp).map(function(t){return'<button type="button" class="sx-chip" data-t="'+t+'" aria-pressed="'+(!ui.hide[t])+'">'+H(t==="lm"?"Model-tagged":TYPES[t].n)+'</button>'}).join("");
 var crumb=CR.length?'<div class="sx-crumb sx-m">Came from: '+CR.map(function(c,i){return'<button type="button" class="sx-chip" data-c="'+i+'">'+H(c.length>24?c.slice(0,23)+"…":c)+'</button> › '}).join("")+'<b>'+H(CURQ)+'</b></div>':"";
 host.innerHTML=crumb+'<div class="sx-depth" role="group" aria-label="How many steps of connections to show">'+[1,2,3].map(function(d){return'<button type="button" data-d="'+d+'" aria-pressed="'+(d===depth)+'">'+['1 · Direct','2 · Secondary','3 · Tertiary'][d-1]+'</button>'}).join('')+'<span class="sx-m" id="sx-dst">'+(depth>1?'Lighter circles and dotted lines are one more step away from your search.':'')+'</span></div>'
 +'<div class="sx-tools" role="group" aria-label="Show or hide kinds of items"><span class="sx-m">Show:</span>'+chips+'<button type="button" class="sx-chip" data-pre="cyber">Cyber only</button><button type="button" class="sx-chip" data-pre="all">All kinds</button></div>'
 +'<div class="sx-tools"><label class="sx-m">Links backed by at least <input type="range" id="sx-minw" min="1" max="'+mx+'" value="'+Math.min(ui.minw,mx)+'" aria-label="Minimum number of items behind a link"> <b id="sx-minv">'+Math.min(ui.minw,mx)+'</b> item(s)</label><span class="sx-m">Time:</span>'+[[0,"All"],[7,"7 days"],[30,"30 days"],[90,"90 days"]].map(function(p){return'<button type="button" class="sx-chip" data-days="'+p[0]+'" aria-pressed="'+(ui.days===p[0])+'">'+p[1]+'</button>'}).join("")+(ui.days?'<span class="sx-m">Undated items (satellites, reference data) are left out while a time filter is on.</span>':"")+'</div>'
 +'<div class="sx-tools"><button type="button" class="sx-chip" id="sx-pathb" aria-pressed="'+(ui.mode==="path")+'">Find path between two items</button><span class="sx-m" id="sx-pathm">'+(ui.mode==="path"?"Click the first item, then the second.":"")+'</span><button type="button" class="sx-chip" id="sx-zi" aria-label="Zoom in">Zoom in ＋</button><button type="button" class="sx-chip" id="sx-zo" aria-label="Zoom out">Zoom out －</button><button type="button" class="sx-chip" id="sx-zr">Fit to view</button><span style="flex:1"></span><button type="button" class="sx-chip" id="sx-dpng">Download image</button><button type="button" class="sx-chip" id="sx-dcsv">Download CSV</button><button type="button" class="sx-chip" id="sx-djson">Download JSON</button></div>'
 +'<div class="sx-gh"><b>How these results relate</b> <span class="sx-m">Two items are joined when the same article, alert, story or feed entry names both. Green lines are documented links from a data source (CISA\'s exploited list, tracked country pairs). Click a circle or a line to see the evidence. Double-click a circle to make it the new centre. Scroll to zoom and drag to move around.</span></div>'+(G.edges.length?"":'<p class="sx-m">No links meet the current filters. Lower the minimum, widen the time window or show more kinds.</p>')+svg+leg+'<div id="sx-ev" class="sx-evp"></div><details class="sx-lst"><summary>Show the relationships as a list</summary><ul>'+lst+'</ul></details><p class="sx-m">'+(D2&&D2._llmSeen?"Dashed lines and L circles come from the local Llama model, which tags news items with organisations, people and places. Each name was kept only if it appears in the item text; "+(D2._llmDrop||0)+" of "+D2._llmSeen+" model tags were dropped because the text does not contain them. Model tags still make mistakes, so check the evidence. ":"")+'Names are matched as text, so a place name or product that is also a common word can create a false link. Check the evidence before relying on a connection. Being named together is not proof that two things are connected.</p>';
 var svgel=$("sx-svg"),ev=$("sx-ev"),re=function(){drawGraph(G0,host,D2,depth)};
 /* zoom and pan: scroll wheel or buttons to zoom, drag to move */
 ui.z=ui.z||1;if(ui.cx==null){ui.cx=W/2;ui.cy=Hh/2}
 function applyVB(){var z=Math.max(1,Math.min(8,ui.z)),w=W/z,h=Hh/z;ui.z=z;ui.cx=Math.max(w/2,Math.min(W-w/2,ui.cx));ui.cy=Math.max(h/2,Math.min(Hh-h/2,ui.cy));svgel.setAttribute("viewBox",(ui.cx-w/2).toFixed(1)+" "+(ui.cy-h/2).toFixed(1)+" "+w.toFixed(1)+" "+h.toFixed(1));svgel.style.touchAction=z>1?"none":"";svgel.style.cursor=z>1?"grab":""}
 function zoomAt(f,fx,fy){ui.auto=false;var z0=ui.z,w0=W/z0,h0=Hh/z0,px=ui.cx-w0/2+fx*w0,py=ui.cy-h0/2+fy*h0,z1=Math.max(1,Math.min(8,z0*f)),w1=W/z1,h1=Hh/z1;ui.z=z1;ui.cx=px-fx*w1+w1/2;ui.cy=py-fy*h1+h1/2;applyVB()}
 function fit(){var x0=1e9,x1=-1e9,y0=1e9,y1=-1e9;N.forEach(function(n){var lw=n.t==="it"?0:Math.min(n.l.length,W<520?15:26)*3.4;x0=Math.min(x0,n.x-n.r-Math.max(6,lw));x1=Math.max(x1,n.x+n.r+Math.max(6,lw));y0=Math.min(y0,n.y-n.r-6);y1=Math.max(y1,n.y+n.r+(n.t==="it"?6:22))});
  var bw=(x1-x0)*1.04,bh=(y1-y0)*1.04;ui.z=Math.max(1,Math.min(8,W/bw,Hh/bh));ui.cx=(x0+x1)/2;ui.cy=(y0+y1)/2}
 if(ui.auto!==false)fit();
 applyVB();
 svgel.addEventListener("wheel",function(e){e.preventDefault();var r=svgel.getBoundingClientRect();zoomAt(e.deltaY<0?1.25:.8,(e.clientX-r.left)/r.width,(e.clientY-r.top)/r.height)},{passive:false});
 $("sx-zi").onclick=function(){zoomAt(1.5,.5,.5)};$("sx-zo").onclick=function(){zoomAt(1/1.5,.5,.5)};$("sx-zr").onclick=function(){ui.auto=true;fit();applyVB()};
 var drag=null,moved=false;
 svgel.addEventListener("pointerdown",function(e){if(ui.z<=1||e.button>0)return;drag={x:e.clientX,y:e.clientY,cx:ui.cx,cy:ui.cy,id:e.pointerId};moved=false});
 svgel.addEventListener("pointermove",function(e){if(!drag)return;var dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(!moved&&Math.abs(dx)+Math.abs(dy)<5)return;if(!moved){moved=true;ui.auto=false;try{svgel.setPointerCapture(drag.id)}catch(x){}svgel.style.cursor="grabbing"}var r=svgel.getBoundingClientRect(),w=W/ui.z,h=Hh/ui.z;ui.cx=drag.cx-dx*w/r.width;ui.cy=drag.cy-dy*h/r.height;applyVB()});
 var endDrag=function(){drag=null;svgel.style.cursor=ui.z>1?"grab":"";setTimeout(function(){moved=false},0)};
 svgel.addEventListener("pointerup",endDrag);svgel.addEventListener("pointercancel",endDrag);
 svgel.addEventListener("click",function(e){if(moved){e.stopPropagation();e.preventDefault()}},true);
 [].forEach.call(host.querySelectorAll(".sx-depth button"),function(b){b.onclick=async function(){var d=+b.getAttribute("data-d"),st=$("sx-dst");if(d>(G0.autoHop||1)){st.textContent="Expanding connections…";try{for(var h=(G0.autoHop||1)+1;h<=d;h++)await expandGraph(G0,D2,h)}catch(e){}}G0.depth=d;drawGraph(G0,host,D2,d)}});
 [].forEach.call(host.querySelectorAll("[data-t]"),function(b){b.onclick=function(){var t=b.getAttribute("data-t");ui.hide[t]=!ui.hide[t];re()}});
 [].forEach.call(host.querySelectorAll("[data-pre]"),function(b){b.onclick=function(){ui.hide={};if(b.getAttribute("data-pre")==="cyber")["co","sc","st","lm","ip"].forEach(function(t){ui.hide[t]=1});re()}});
 [].forEach.call(host.querySelectorAll("[data-days]"),function(b){b.onclick=function(){ui.days=+b.getAttribute("data-days");re()}});
 [].forEach.call(host.querySelectorAll("[data-c]"),function(b){b.onclick=function(){var i=+b.getAttribute("data-c"),t=CR[i];CR=CR.slice(0,i);viaNode=2;$("sx-q").value=t;run(t)}});
 var sl=$("sx-minw");sl.oninput=function(){$("sx-minv").textContent=sl.value};sl.onchange=function(){ui.minw=+sl.value;re()};
 $("sx-pathb").onclick=function(){ui.mode=ui.mode==="path"?"":"path";ui.pa=ui.pb=null;re()};
 function ptsOf(e){return(e.rec||[]).map(function(i){var r=G.evid[i];return r?{title:r.t,source:r.g,url:r.u||"",date:r.d||""}:null}).filter(Boolean)}
 $("sx-dpng").onclick=function(){pngOf(svgel,fname(CURQ,"png"),"Argos Sentinel · Data Lab · "+CURQ+" · "+new Date().toISOString().slice(0,10)+" · links are items naming both, not proof")};
 $("sx-dcsv").onclick=function(){var rows=[["from","from_kind","to","to_kind","link","items","step","example_titles","example_urls"]];G.edges.forEach(function(e){var A=byk[e.a],B=byk[e.b],ev2=ptsOf(e).slice(0,3);rows.push([A.l,TYPES[A.t]?TYPES[A.t].n:A.t,B.l,TYPES[B.t]?TYPES[B.t].n:B.t,e.s?"documented: "+e.lab:"named together",e.w,Math.max(A.hop||1,B.hop||1),ev2.map(function(x){return x.title}).join(" | "),ev2.map(function(x){return x.url}).join(" | ")])});dl(fname(CURQ,"csv"),"text/csv;charset=utf-8","﻿"+rows.map(function(r){return r.map(csvCell).join(",")}).join("\r\n"))};
 $("sx-djson").onclick=function(){dl(fname(CURQ,"json"),"application/json",JSON.stringify({query:CURQ,generated:new Date().toISOString(),note:"Links are items that name both things, or documented links from a data source. They are not proof that two things are connected.",steps_shown:depth,nodes:G.nodes.map(function(n){return{id:n.k,kind:n.t,label:n.l,step:n.hop||1,items:n.n}}),edges:G.edges.map(function(e){return{from:e.a,to:e.b,documented:!!e.s,label:e.lab||null,items:e.w,evidence:ptsOf(e).slice(0,10)}})},null,1))};
 function clear(){[].forEach.call(svgel.querySelectorAll(".sx-n,.sx-e"),function(x){x.classList.remove("dim","on","pick")})}
 function gOf(k){var r=null;[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(m.getAttribute("data-k")===k)r=m});return r}
 function showRecs(title,idxs,extra){var seen={},rows=[];idxs.forEach(function(i){var r=G.evid[i];if(r&&inWin(r,ui.days)&&!seen[r.g+r.t]){seen[r.g+r.t]=1;rows.push(r)}});rows.sort(function(a,b){return b.s-a.s});ev.innerHTML='<div class="sx-eh2"><b>'+H(title)+"</b> <span class=\"sx-m\">"+rows.length+" item"+(rows.length===1?"":"s")+"</span>"+(extra||"")+"</div>"+rows.slice(0,8).map(function(r){return row(r)+'<div class="sx-m" style="margin:-4px 0 4px">'+H(r.g)+"</div>"}).join("")+(rows.length>8?'<div class="sx-m">Showing 8 of '+rows.length+".</div>":"")}
 function pathPick(k){var m=$("sx-pathm");clear();
  if(!ui.pa||ui.pb){ui.pa=k;ui.pb=null;var g0=gOf(k);if(g0)g0.classList.add("pick");m.textContent="First item: "+byk[k].l+". Now click the second.";return}
  if(k===ui.pa)return;ui.pb=k;
  var strict=function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&n.k!==G.qk},P=findPath(G,ui.pa,k,strict),via="";
  if(!P){P=findPath(G,ui.pa,k,function(){return true});via=P?" (only joined through your search centre or a data-source node)":""}
  if(!P){m.textContent="";ev.innerHTML='<p class="sx-m">No link found between these two within what is shown. Try 3 · Tertiary, lower the minimum, widen the time window or show more kinds.</p>';return}
  var onE={},onN={};P.edges.forEach(function(i){onE[i]=1});P.nodes.forEach(function(x){onN[x]=1});
  [].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){l.classList.add(onE[+l.getAttribute("data-i")]?"on":"dim")});[].forEach.call(svgel.querySelectorAll(".sx-n"),function(g2){if(!onN[g2.getAttribute("data-k")])g2.classList.add("dim")});
  var A=byk[ui.pa],B=byk[ui.pb],ids=[],ol='<ol class="sx-m" style="padding-left:18px;margin:2px 0 6px">';
  P.edges.forEach(function(ei,j){var e=G.edges[ei];ids=ids.concat(e.rec);ol+="<li>"+H(byk[P.nodes[j]].l)+" — "+H(byk[P.nodes[j+1]].l)+": "+(e.s?"documented link ("+H(e.lab)+")":"named together in "+e.w+" item"+(e.w>1?"s":""))+"</li>"});ol+="</ol>";
  showRecs("Path: "+A.l+" → "+B.l,ids,'<span class="sx-m"> '+P.edges.length+" step"+(P.edges.length>1?"s":"")+via+"</span>");var h2=ev.querySelector(".sx-eh2");if(h2)h2.insertAdjacentHTML("afterend",ol);m.textContent="Click any item to start a new path."}
 [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){var go=function(){var k=g.getAttribute("data-k"),n=byk[k];if(ui.mode==="path"&&n.t!=="it"){pathPick(k);return}clear();var nb={};nb[k]=1;[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){var e=G.edges[+l.getAttribute("data-i")];if(e.a===k||e.b===k){l.classList.add("on");nb[e.a]=1;nb[e.b]=1}else l.classList.add("dim")});[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(!nb[m.getAttribute("data-k")])m.classList.add("dim")});
   var plain=n.t==="st"||n.t==="it"||n.t==="hub"||n.k===G.qk,btn=plain?"":' <button type="button" class="sx-ex" data-s="'+H(n.l)+'">Make this the centre: search “'+H(n.l.slice(0,30))+'”</button>',xb=(plain||n.done||(n.hop||1)>=3)?"":' <button type="button" class="sx-ex" data-x="1">Expand this item one more step</button>';
   showRecs(n.l,n.rec,btn+xb);var nbs=[];G.edges.forEach(function(e){var o=e.a===k?e.b:e.b===k?e.a:null;if(o&&byk[o]&&byk[o].t!=="it")nbs.push([byk[o],e.w])});nbs.sort(function(a,b){return b[1]-a[1]});var hd=ev.querySelector(".sx-eh2");if(hd&&nbs.length)hd.insertAdjacentHTML("afterend",'<div class="sx-m" style="margin:2px 0 6px">Connected to: '+nbs.slice(0,10).map(function(x){return H(x[0].l)+((x[0].hop||1)>1?" (step "+x[0].hop+")":"")}).join(" · ")+"</div>");
   var b=ev.querySelector("[data-s]");if(b)b.onclick=function(){viaNode=1;$("sx-q").value=b.getAttribute("data-s");run(b.getAttribute("data-s"));$("sx-q").scrollIntoView({block:"center"})};
   var bx=ev.querySelector("[data-x]");if(bx)bx.onclick=async function(){bx.textContent="Expanding…";bx.disabled=true;var h=(n.hop||1)+1;try{await expandGraph(G0,D2,h,n)}catch(e){}n.done=1;G0.depth=Math.max(depth,h);drawGraph(G0,host,D2,G0.depth)}};
  g.onclick=go;g.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();go()}};
  g.ondblclick=function(){var n=byk[g.getAttribute("data-k")];if(!n||n.t==="st"||n.t==="it"||n.t==="hub"||n.k===G.qk)return;viaNode=1;$("sx-q").value=n.l;run(n.l);$("sx-q").scrollIntoView({block:"center"})}});
 [].forEach.call(svgel.querySelectorAll(".sx-eh"),function(l){l.onclick=function(){var e=G.edges[+l.getAttribute("data-i")];clear();[].forEach.call(svgel.querySelectorAll(".sx-e"),function(x){x.classList.add("dim")});svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.remove("dim");svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.add("on");[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){var k=m.getAttribute("data-k");if(k!==e.a&&k!==e.b)m.classList.add("dim")});showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec,e.lab?'<div class="sx-m">Documented link: '+H(e.lab)+"</div>":"")}});
 ev.innerHTML='<p class="sx-m">Click a circle or a line to see the items behind it.</p>'}

 var CR=[],CURQ="",viaNode=0;
 var busy=0,LAST=null,LASTD=null;
async function run(q){q=q.trim();if(!q)return;var my=++busy;if(viaNode===1){if(CURQ&&q!==CURQ)CR.push(CURQ)}else if(viaNode!==2)CR=[];viaNode=0;CURQ=q;$("sx-o").innerHTML='<p class="sx-m">Searching…</p>';try{history.replaceState(null,"","#q="+encodeURIComponent(q))}catch(e){}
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
 var gcount={};Object.keys(g).forEach(function(k){gcount[k]=g[k].length});var gin=[];Object.keys(g).forEach(function(k){gin=gin.concat(g[k].slice().sort(function(a,b){return b.s-a.s}).slice(0,150))});LASTD=D;D._llmSeen=0;D._llmDrop=0;try{LAST=buildGraph(gin,qk,ql,D,gcount);try{await structLinks(LAST,D)}catch(e){}drawGraph(LAST,$("sx-gr"),D,1);var G0=LAST;(async function(){try{await expandGraph(G0,D,2);if(my===busy&&LAST===G0){G0.depth=2;drawGraph(G0,$("sx-gr"),D,2)}}catch(e){}})()}catch(e){$("sx-gr").innerHTML=""}}

function init(){var f=$("sx-f");if(!f)return;var rt;addEventListener("resize",function(){clearTimeout(rt);rt=setTimeout(function(){if(LAST&&$("sx-gr"))drawGraph(LAST,$("sx-gr"),LASTD)},250)});f.onsubmit=function(e){e.preventDefault();run($("sx-q").value)};
 [].forEach.call(document.querySelectorAll(".sx-ex"),function(b){b.onclick=function(){$("sx-q").value=b.textContent;run(b.textContent)}});
 var m=/[#&]q=([^&]*)/.exec(location.hash);if(m){var q=decodeURIComponent(m[1]);$("sx-q").value=q;run(q)}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init);else init()})();
