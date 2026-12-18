/* Argos universal search for the Data Lab. Client-side only: it reads JSON files the site already holds and links every hit to its source or Argos page. */
(function(){
var $=function(i){return document.getElementById(i)};
var H=function(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})};
var CACHE={};
var ARCH="https://raw.githubusercontent.com/Whittford-inc/argos-labels-archive/main/";
function archJ(p){return fetch(ARCH+p+".gz").then(function(r){if(!r.ok)throw 0;return new Response(r.body.pipeThrough(new DecompressionStream("gzip"))).json()})}
function labJ(p){if(window.__argosArchOnly)return archJ(p);return fetch(p,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).catch(function(){window.__argosArchOnly=1;return archJ(p)})}
function J(u){if(!CACHE[u])CACHE[u]=(/^labels_all\//.test(u)?labJ(u):fetch(u,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()})).catch(function(){return null});return CACHE[u]}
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
function tokens(q){var out=[],raw=[],re=/"([^"]+)"|(\S+)/g,m;q=refang(q);while((m=re.exec(q))){var t=(m[1]||m[2]).trim();if(t.length){out.push(t.toLowerCase());raw.push(t)}}out.raw=raw;return out}
/* A search word matches whole words only, so "uk" no longer matches "Ukraine" and "apt" no longer matches "adapt" (rules in datalab_fidelity.js).
   A country word also matches its demonym (iran, iranian). A word typed in capitals (US, ICE, WHO) matches the capitals only. */
var ISO2N={};
function altsOf(t){var iso=ALIAS[t]||COAL[t]||ISO2N[t];if(!iso||t.length<4)return null;var st=t.slice(0,4),o=[t];Object.keys(COAL).forEach(function(k){if(COAL[k]===iso&&k!==t&&k.slice(0,4)===st)o.push(k)});return o}
function mt(toks){return toks._m||(toks._m=AF.matcher(toks,toks.raw,altsOf))}
function hit(text,toks,or,raw){var M=mt(toks),n=M.count(text,raw);return or?n>0:n===M.n}
function sc(title,body,toks,rt,rb){return mt(toks).score(title,body,rt,rb)}

/* Each finder returns [{g:group,t:title,m:meta,u:url,s:score,d:date}]. ref:1 marks a reference or catalogue row (a satellite, a power plant, a country
   fact sheet, a live aircraft position). Those rows can be found and can name things, but two names in one catalogue row are not evidence
   that the two are linked, so they are left out of pair counting and out of the corpus used to test pairs. */
var REFG=/^(Flights|Military aircraft|Traffic cameras|Local places|Listed stocks|Map points)/;
function finders(D,toks,or){var R=[],_cid="",CAPS=mt(toks).caps;
 function add(g,t,m,u,title,body,extra){var tl=norm(title),bl=norm(body);var all=tl+" \n"+bl;if(!hit(all,toks,or,CAPS?title+" \n"+body:null))return;R.push({g:g,id:_cid,t:t,m:m,u:safeUrl(u),s:sc(tl,bl,toks,CAPS?title:null,CAPS?body:null)+(extra||0),x:(title+"\n"+body).slice(0,1500),d:(m||"").match(/\d{4}-\d{2}-\d{2}/)?(m.match(/\d{4}-\d{2}-\d{2}/)[0]):""})}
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
 [D.idx,D.stat].forEach(function(IX){if(!IX||!IX.rows)return;IX.rows.forEach(function(r){var lo=r._l;if(!lo){lo=r._l=[norm(r[1]),norm(r[2])]}var all=lo[0]+" \n"+lo[1];if(!hit(all,toks,or,CAPS?r[1]+" \n"+r[2]:null))return;R.push({g:r[0],t:r[1],m:[r[2],r[4]].filter(Boolean).join(" · "),u:safeUrl(r[3]),s:sc(lo[0],lo[1],toks,CAPS?r[1]:null,CAPS?r[2]:null),x:r[1]+"\n"+r[2],d:r[4]||"",ref:IX===D.stat||REFG.test(r[0])?1:0})})});
 var LB=D.lab;if(LB&&LB.rows){var lt=toks.filter(function(t){return LB.skip.indexOf(t)<0}),cnt=0;LB.rows.forEach(function(r){if(cnt>=300)return;var lo=r._l;if(!lo){lo=r._l=[norm(r[1]),norm(r[2])]}if(lt.length&&!hit(lo[0]+" \n"+lo[1],lt,or))return;cnt++;R.push({g:r[0],t:r[1],m:[r[2],r[4]].filter(Boolean).join(" · "),u:safeUrl(r[3]),s:lt.length?sc(lo[0],lo[1],lt):0,x:r[1]+"\n"+r[2],d:r[4]||""})})}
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
var TYPES={hub:{n:"Data source (what matched)",c:"#8E8E93",l:"D"},mw:{n:"Malware family",c:"#FF5FA2",l:"W"},sc:{n:"Sector",c:"#FFD60A",l:"T"},tq:{n:"ATT&CK technique",c:"#64D2FF",l:"K"},ta:{n:"ATT&CK tactic",c:"#FFB86B",l:"X"},it:{n:"Matching record",c:"#D1D1D6",l:""},lm:{n:"Model-tagged name (Llama, checked against the text)",c:"#7DD3C0",l:"L"},co:{n:"Country",c:"#5CE1FF",l:"C"},cve:{n:"CVE",c:"#FF7A66",l:"V"},ac:{n:"Threat actor",c:"#B8FF4D",l:"A"},rg:{n:"Ransomware group",c:"#FF9F0A",l:"R"},ip:{n:"IP address",c:"#BF5AF2",l:"I"},vd:{n:"Vendor",c:"#0A84FF",l:"M"},st:{n:"Story",c:"#C7C7CC",l:"S"},q:{n:"Your search",c:"#FFFFFF",l:"?"}};
/* Circle colours come from the site's design tokens (argos_tokens.css); the hex values above are the fallback. */
var TOK={hub:"--a-ink-3",mw:"--a-pink",sc:"--a-mint",tq:"--a-indigo",ta:"--a-purple",it:"--a-ink-2",lm:"--a-ink-2",co:"--a-teal",cve:"--a-red",ac:"--a-iris",rg:"--a-orange",ip:"--a-yellow",vd:"--a-blue",st:"--a-ink-3",q:"--a-ink"},TOKD=0;
function tokCols(){if(TOKD)return;TOKD=1;try{var cs=getComputedStyle(document.documentElement);Object.keys(TOK).forEach(function(k){var v=cs.getPropertyValue(TOK[k]).trim();if(v&&TYPES[k])TYPES[k].c=v});["--a-teal","--a-iris","--a-red","--a-yellow","--a-purple","--a-orange","--a-blue","--a-pink"].forEach(function(t,i){var v=cs.getPropertyValue(t).trim();if(v)CPAL[i]=v})}catch(e){}}
function esc2(s){return String(s).replace(/[.*+?^${}()|[\]\\]/g,"\\$&")}
/* The pattern for a list of names. re.fw holds the first word of every name, so a record that contains none of them skips the pattern. */
function mkRe(names,cs){names=names.filter(Boolean);if(!names.length)return null;var re=new RegExp("(?:^|[^A-Za-z0-9])("+names.map(esc2).join("|")+")(?![A-Za-z0-9])",cs?"g":"gi"),fw=new Set();names.forEach(function(n){var w=String(n).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)[0];if(w)fw.add(w);else fw.all=1});re.fw=fw;return re}
var STOP={software:1,vulnerabilities:1,access:1,remote:1,tools:1,group:1,threat:1,windows:1,linux:1,network:1,system:1,research:1,security:1,average:1,control:1,play:1,safe:1,cloak:1,hunters:1,lynx:1,mind:1};
var COAL={"united states":"US","america":"US","american":"US","americans":"US","u.s.":"US","britain":"GB","british":"GB","united kingdom":"GB","england":"GB","russian":"RU","russians":"RU","iranian":"IR","iranians":"IR","chinese":"CN","israeli":"IL","israelis":"IL","ukrainian":"UA","ukrainians":"UA","north korean":"KP","north korea":"KP","south korea":"KR","south korean":"KR","german":"DE","french":"FR","indian":"IN","japanese":"JP","saudi":"SA","turkish":"TR","turkiye":"TR","pakistani":"PK","syrian":"SY","iraqi":"IQ","lebanese":"LB","yemeni":"YE","houthi":"YE","houthis":"YE","palestinian":"PS","gaza":"PS","taiwanese":"TW","emirates":"AE","dprk":"KP","prc":"CN","kremlin":"RU","moscow":"RU","tehran":"IR","beijing":"CN","kyiv":"UA","pyongyang":"KP"};
var COCS={"US":"US","USA":"US","U.S.":"US","UK":"GB","UAE":"AE","DPRK":"KP"};
function extractors(D){if(D._ex)return D._ex;var ex={},nm={};AF.registry(D);
 if(D.cr&&D.cr.countries)D.cr.countries.forEach(function(c){var n=c.name.toLowerCase();if(n.length>=4){nm[n]=c.iso;ISO2N[n]=c.iso}});Object.keys(COAL).forEach(function(k){nm[k]=COAL[k]});
 var cname={};if(D.cr&&D.cr.countries)D.cr.countries.forEach(function(c){cname[c.iso]=c.name});
 ex.cname=cname;
 ex.co=D.cr?{re:mkRe(Object.keys(nm)),map:function(m){var iso=nm[m.toLowerCase()];return iso?{k:"co:"+iso,l:cname[iso]||iso}:null}}:null;
 ex.cocs=new RegExp("(?:^|[^A-Za-z0-9.])("+Object.keys(COCS).map(esc2).join("|")+")(?![A-Za-z0-9])","g");
 var at=D.news&&D.news.attack,acn={};if(at)Object.keys(at).forEach(function(k){var n=String(at[k]).replace(/^Group:\s*/,"").trim();if(n.length>=4&&!STOP[n.toLowerCase()])acn[n]=1});ex.ac=at?{re:mkRe(Object.keys(acn),true),map:function(m){return{k:"ac:"+m.toLowerCase(),l:m}}}:null;
 var rg={};((D.feeds&&D.feeds.feeds&&D.feeds.feeds.ransomware&&D.feeds.feeds.ransomware.items)||[]).forEach(function(i){if(i.g&&i.g.length>=3&&!STOP[i.g.toLowerCase()])rg[i.g.toLowerCase()]=i.g});ex.rg={re:mkRe(Object.keys(rg)),map:function(m){return{k:"rg:"+m.toLowerCase(),l:rg[m.toLowerCase()]||m}}};
 var mw={};["threatfox","bazaar"].forEach(function(k){((D.feeds&&D.feeds.feeds&&D.feeds.feeds[k]&&D.feeds.feeds[k].items)||[]).forEach(function(i){var g=String(i.g||"").trim();if(g.length>=4&&!STOP[g.toLowerCase()]&&!/^(n\/a|none|unknown.*)$/i.test(g))mw[g.toLowerCase()]=g})});ex.mw={re:mkRe(Object.keys(mw)),map:function(m){return{k:"mw:"+m.toLowerCase(),l:mw[m.toLowerCase()]||m}}};
 var vd={};((D.kev&&D.kev.vulnerabilities)||[]).forEach(function(v){var n=String(v.vendorProject||"").toLowerCase();if(n.length>=4)vd[n]=v.vendorProject});ex.vd={re:mkRe(Object.keys(vd)),map:function(m){return{k:"vd:"+m.toLowerCase(),l:vd[m.toLowerCase()]||m}}};

 var AL=D.al,I=alIdx(AL),CW={Empire:1,Spark:1,Cannon:1,Mythic:1,Sliver:1,Rover:1,Ghost:1,Carbon:1,Machete:1,Strider:1,Fighter:1,Bumble:1};
 if(I){var acm={};AL.groups.forEach(function(g){[g.n].concat(g.a).forEach(function(a){a=String(a).trim();if(a.length<4||STOP[a.toLowerCase()]||CW[a])return;if(!/[\d\s-]/.test(a)&&a.length<6)return;acm[a]=g.n})});
  ex.ac={re:mkRe(Object.keys(acm),true),map:function(m){var c=acm[m]||m;return{k:"ac:"+c.toLowerCase(),l:c}}};
  var swm={};AL.soft.forEach(function(sf){[sf.n].concat(sf.a).forEach(function(a){a=String(a).trim();if(a.length<6||STOP[a.toLowerCase()]||CW[a]||!/^[A-Z0-9]/.test(a)||(sf.k==="tool"&&/^[a-z]/.test(a)))return;swm[a]=sf.n})});
  ex.mw2={re:mkRe(Object.keys(swm),true),map:function(m){var c=swm[m]||m;return{k:"mw:"+c.toLowerCase(),l:c}}}}
 try{Object.defineProperty(D,"_ex",{value:ex,enumerable:false,configurable:true})}catch(e){}
 return ex}
function entsOf(rec,ex,D){var set={},x=rec.x||"",m,words=null;
 function may(re){var fw=re.fw;if(!fw||fw.all)return true;if(!words)words=x.toLowerCase().split(/[^a-z0-9]+/);for(var i=0;i<words.length;i++)if(fw.has(words[i]))return true;return false}
 var cre=/CVE-\d{4}-\d{4,}/gi;while((m=cre.exec(x)))set["cve:"+m[0].toUpperCase()]={k:"cve:"+m[0].toUpperCase(),l:m[0].toUpperCase()};
 var ire=/\b(?:\d{1,3}\.){3}\d{1,3}\b/g;while((m=ire.exec(x)))if(AF.validIp(m[0],x,m.index))set["ip:"+m[0]]={k:"ip:"+m[0],l:m[0],ok:1};
 var tre=/\bT1\d{3}(?:\.\d{3})?\b/g;while((m=tre.exec(x)))set["tq:"+m[0]]={k:"tq:"+m[0],l:m[0]};
 var are=/\b(APT\s?\d{1,2}|UNC\d{3,4}|FIN\d{1,2}|TA\d{3}|Storm-\d{4}|DEV-\d{4})\b/g;while((m=are.exec(x))){var an=m[1].replace(/\s/g,""),ao=ex.ac&&ex.ac.map?ex.ac.map(an):null;if(ao)set[ao.k]=ao;else set["ac:"+an.toLowerCase()]={k:"ac:"+an.toLowerCase(),l:an}}
 ["co","ac","rg","mw","mw2","vd"].forEach(function(t){var e=ex[t];if(!e||!e.re||!may(e.re))return;e.re.lastIndex=0;var mm,seen=0;while((mm=e.re.exec(x))&&seen<14){seen++;var o=e.map(mm[1]);if(o){var pv=set[o.k];o.m=pv&&pv.m&&!AF.oneWord(pv.m)?pv.m:mm[1];set[o.k]=o}}});
 if(ex.cocs){ex.cocs.lastIndex=0;var cm;while((cm=ex.cocs.exec(x))){var iso=COCS[cm[1]];if(iso)set["co:"+iso]={k:"co:"+iso,l:ex.cname[iso]||iso}}}
 if(rec.g==="Ransomware claims"){var p=String(rec.t).split(" · ");if(p[2]&&/^[A-Z]{2}$/.test(p[2])){set["co:"+p[2]]={k:"co:"+p[2],l:ex.cname[p[2]]||p[2]}}if(p[3]&&p[3].length>2)set["sc:"+p[3].toLowerCase()]={k:"sc:"+p[3].toLowerCase(),l:p[3]};if(p[0]&&p[0]!=="Unknown group")set["rg:"+p[0].toLowerCase()]={k:"rg:"+p[0].toLowerCase(),l:p[0]}}
 var L=D._llm&&((D._llm.rows&&rec.id&&D._llm.rows[rec.id])||(D._llm.byurl&&rec.u&&D._llm.byurl[rec.u]));
 if(L&&!L.noise){var xl=x.toLowerCase();(L.ent||[]).forEach(function(e){var nm=String(e.name||"").trim();if(nm.length<3||e.type==="country"||!/^[A-Z0-9]/.test(nm)||/(ian|ish|ese|eli)$/.test(nm))return;D._llmSeen=(D._llmSeen||0)+1;if(!AF.tokRe(nm.toLowerCase()).test(xl)){D._llmDrop=(D._llmDrop||0)+1;return}var k="lm:"+nm.toLowerCase();if(set[k]||Object.keys(set).some(function(o){return set[o].l.toLowerCase()===nm.toLowerCase()}))return;set[k]={k:k,l:nm,lm:1}})}
 if(rec.g==="Threat stories")set["st:"+rec.t]={k:"st:"+rec.t,l:rec.t};
 return AF.resolve(set,rec,D)}
/* ---------- identity, corpus and scoring helpers (rules in datalab_fidelity.js) ---------- */
/* Old saved keys ("mw:lockbit 3.0") map to the one identity now used ("rg:lockbit"). */
function mig(k){k=String(k||"");var i=k.indexOf(":");if(i<1)return k;var t=k.slice(0,i);return /^(ac|mw|rg|vd|lm)$/.test(t)?AF.key(t,k.slice(i+1)):k}
/* ATT&CK entries for a node: a group, or one or more software entries merged into one view (LockBit 2.0 and 3.0). */
function grpOf(n,I){var R=AF.cur;if(R&&R.g[n.k])return R.g[n.k];if(n.t!=="ac"||!I)return null;var c=[n.q,n.l].concat(n.names||[]);for(var i=0;i<c.length;i++){var g=c[i]&&I.g[String(c[i]).toLowerCase()];if(g)return g}return null}
function softOf(n,I){var R=AF.cur,L=(R&&R.s[n.k])||[];if(!L.length&&n.t==="mw"&&I){var c=[n.q,n.l].concat(n.names||[]);for(var i=0;i<c.length&&!L.length;i++){var s=c[i]&&I.s[String(c[i]).toLowerCase()];if(s)L=[s]}}if(!L.length)return null;if(L.length===1)return L[0];var seen={},m={n:n.l,t:[],u:L[0].u,k:L[0].k,a:[],all:L};L.forEach(function(s){s.t.forEach(function(x){if(!seen[x]){seen[x]=1;m.t.push(x)}})});return m}
function isGrp(n){return n.t==="ac"||(n.t==="rg"&&AF.cur&&!!AF.cur.g[n.k])}
function isSoft(n){return n.t==="mw"||(n.t==="rg"&&AF.cur&&!!AF.cur.s[n.k])}
/* Every surface form a node can take in text, used to read the wording between two names. */
function namesOf(n){var o=(n.names||[]).slice();[n.q,n.l].forEach(function(x){if(x&&o.indexOf(x)<0)o.push(String(x))});if(n.t==="co"){var iso=n.k.slice(3);Object.keys(COAL).forEach(function(k){if(COAL[k]===iso)o.push(k)});Object.keys(COCS).forEach(function(k){if(COCS[k]===iso)o.push(k)})}return o}
/* The corpus is every record Argos holds for a search of this kind. It is built once per page visit, in the background. */
var CKEYS=["news","stories","alerts","rss","legal","feeds","kev","pre","cnews","idx","stat","al","llm","cr"];
function csig(D){return"c2:"+CKEYS.map(function(k){return D[k]?1:0}).join("")}
function corpusOf(D){return D&&AF.corp&&AF.corp.sig===csig(D)?AF.corp:null}
function startCorpus(D,onProgress){var sig=csig(D);if(AF.corp&&AF.corp.sig===sig)return Promise.resolve(AF.corp);var Dc=Object.create(D);Dc.lab=null;Dc.sym=null;Dc._llmSeen=0;Dc._llmDrop=0;return AF.buildCorpus(Dc,{finders:finders,extractors:extractors,entsOf:entsOf},sig,onProgress).catch(function(){return null})}
/* Separate items behind a set of records: copies of one article count once; publishers, dates and weeks are kept. */
function aggOf(G,idx){var seen={},pubs={},ds=[],newest="";(idx||[]).forEach(function(i){var r=G.evid[i];if(!r)return;var dk=AF.dupKey(r.t,r.u);if(seen[dk])return;seen[dk]=1;pubs[AF.pub(r)]=1;if(r.d){var d=String(r.d).slice(0,10);if(/^\d{4}-\d\d-\d\d$/.test(d)){ds.push(d);if(d>newest)newest=d}}});ds.sort();return{w:Object.keys(seen).length,pubs:Object.keys(pubs).length,pl:Object.keys(pubs),ds:ds,newest:newest}}
function wkOf(ds){var wk={};(ds||[]).forEach(function(d){var w=AF.weekOf(d);if(w)wk[w]=(wk[w]||0)+1});return wk}
/* Scores every link between two named things: separate items, publishers, dates, the test against the whole corpus
   (how much more often the pair appears together than chance, with the false-discovery rate held at 5% across the links
   in this graph) and what the wording between the two names says. Run again whenever the graph changes. */
/* Items found for this search can lie outside the corpus (the machine-labelled news for a country is loaded per search).
   Those extra items are added to every cell of the table, so the corpus never undercounts what is on screen. */
function pairStat(C,a,b,w){var A=C.post[a],B=C.post[b];if(!A||!B)return null;var c=AF.inter(A,B),x=Math.max(0,w-c),st=AF.g2(c+x,A.length+x,B.length+x,C.N+x);st.c=c+x;st.na=A.length+x;st.nb=B.length+x;return st}
function scoreEdges(G,D){var C=corpusOf(D),byk={},fam=[],now=Date.now();G.nodes.forEach(function(n){byk[n.k]=n});
 var ent=function(n){return n&&n.t!=="hub"&&n.t!=="it"};
 G.edges.forEach(function(e){var A=byk[e.a],B=byk[e.b];if(!ent(A)||!ent(B))return;
  var ag=aggOf(G,e.rec);e.pubs=ag.pubs;e.ds=ag.ds;e.n1=ag.w;var r7=0,p30=0;ag.ds.forEach(function(d){var a=(now-Date.parse(d))/864e5;if(a<=7)r7++;else if(a<=37)p30++});e.r7=r7;e.p30=p30;
  if(e.s)return;
  e.w=Math.max(1,ag.w);var star=e.a===G.qk||e.b===G.qk,st=null;
  /* a link to the search itself asks: is this name more common in the results than in the data as a whole? */
  if(C){if(star){var k=e.a===G.qk?e.b:e.a,nq=Math.max(G.nq||1,e.w),df=Math.max(C.df(k),e.w);st=AF.g2(e.w,nq,df,Math.max(C.N,nq));st.c=e.w;st.na=nq;st.nb=df}else st=pairStat(C,e.a,e.b,e.w)}
  e.star=star?1:0;e.cg=st?st.c:null;e.lift=st?st.lift:null;e.g2=st?st.g2:null;e.p=st?st.p:null;e.na=st?st.na:null;e.nb=st?st.nb:null;e.q=null;if(st)fam.push(e);
  e.rel=null;if(!star&&A.t!=="q"&&B.t!=="q"&&A.t!=="st"&&B.t!=="st"){var rl=AF.relTally((e.rec||[]).map(function(i){return G.evid[i]}),{t:A.t==="rg"?"rg":A.t,names:namesOf(A)},{t:B.t,names:namesOf(B)});if(rl){rl.fromK=rl.from==="a"?e.a:rl.from==="b"?e.b:"";e.rel=rl}}});
 AF.bh(fam);
 G.edges.forEach(function(e){if(!e.s)e.tested=e.q!=null&&AF.tested({q:e.q,lift:e.lift,cg:e.cg,w:e.w})?1:0});
 G.corp=!!C;G.cN=C?C.N:0;G.cal=C?C.cal:null}
/* Graph: centre = your search; hubs = one per kind of data that matched; entities = countries, actors, groups, malware, CVEs, techniques, IPs, vendors, sectors, stories; items = the best matching records. */
function buildGraph(recs,qk,ql,D,counts){var ex=extractors(D),nodes={},edges={},C=corpusOf(D);
 function node(k,t,l){if(!nodes[k])nodes[k]={k:k,t:t,l:l,n:0,rec:[],hop:1};return nodes[k]}
 function edge(a,b,idx){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=edges[id]||(edges[id]={a:lo,b:hi,w:0,rec:[]});idx.forEach(function(i){if(e.rec.indexOf(i)<0){e.rec.push(i);e.w++}})}
 var qt=qk.split(":")[0];node(qk,qt,ql).n=recs.length;
 var hubIdx={},ent={},dks=[],allDk={};
 recs.forEach(function(r,i){r._e=[];var dk=dks[i]=AF.dupKey(r.t,r.u);allDk[dk]=1;(hubIdx[r.g]=hubIdx[r.g]||[]).push(i);var es=entsOf(r,ex,D);Object.keys(es).forEach(function(k){if(k===qk)return;var o=es[k],e=ent[k]||(ent[k]={o:o,rec:[],grp:{},dk:{},names:{}});e.rec.push(i);e.grp[r.g]=1;e.dk[dk]=1;(o.names||[]).forEach(function(x){e.names[x]=1});r._e.push(k)})});
 var NQ=Math.max(1,Object.keys(allDk).length);
 var CYB=/ransomware|security news|threat|alerts|exploited|threatfox|malwarebazaar|indicators|ioc|nvd|github advisories|ics|advisor|wire log|stories|actors|precursors|c2|corroborated|attack/i,cnt=function(g){return(counts&&counts[g])||hubIdx[g].length};
 var all=Object.keys(hubIdx),cy=all.filter(function(g){return CYB.test(g)}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,9),ot=all.filter(function(g){return cy.indexOf(g)<0}).sort(function(a,b){return cnt(b)-cnt(a)}).slice(0,7),hubs=cy.concat(ot);
 hubs.forEach(function(g){var h=node("hub:"+g,"hub",g);h.n=(counts&&counts[g])||hubIdx[g].length;h.rec=hubIdx[g].slice();edge(qk,"hub:"+g,hubIdx[g])});
 /* Which names to show. With the corpus ready, a name ranks by how much more often it turns up in these results than in
    Argos's data as a whole, so names that are everywhere (a big country, a big vendor) no longer crowd out the specific ones.
    Names seen in two or more separate items come first. Before the corpus is ready, the rank is by count. */
 var QUOTA={co:10,ac:6,rg:6,mw:5,cve:6,tq:4,ip:4,vd:4,sc:4,st:4,lm:4},used={},BAN=/^(not found|ceo|payload|unknown|other|n\/a|none|null)$/i;
 var cand=Object.keys(ent).filter(function(k){var l=String(ent[k].o.l).trim();return!BAN.test(l)&&!/^20\d\d\b/.test(l)});
 cand.forEach(function(k){var e=ent[k];e.a=Object.keys(e.dk).length;if(C){var df=Math.max(C.df(k),e.a);e.st=AF.g2(e.a,NQ,df,Math.max(C.N,NQ));e.st.df=df;e.score=(e.a>=2?1e6:0)+e.st.g2+e.a*1e-3}else e.score=e.rec.length+2*Object.keys(e.grp).length});
 var ks=cand.slice().sort(function(a,b){return ent[b].score-ent[a].score}).filter(function(k){var t=k.split(":")[0];used[t]=(used[t]||0)+1;return used[t]<=(QUOTA[t]||3)}).slice(0,40);
 var keep={};ks.forEach(function(k){keep[k]=1;var e=ent[k],n=node(k,k.split(":")[0],e.o.l);n.n=e.rec.length;n.rec=e.rec.slice();n.names=Object.keys(e.names);n.a=e.a;if(e.st)n.st=e.st;
  hubs.forEach(function(g){var ix=e.rec.filter(function(i){return recs[i].g===g});if(ix.length)edge("hub:"+g,k,ix)})});
 hubs.forEach(function(g){var top=hubIdx[g].slice(0,2);top.forEach(function(i){var r=recs[i],k="it:"+i,n=node(k,"it",r.t);n.n=1;n.rec=[i];edge("hub:"+g,k,[i]);(r._e||[]).forEach(function(ek){if(keep[ek])edge(k,ek,[i])})})});
 /* Pairs: two names in the same item. An item that lists many names (a round-up) pairs only its eight most specific ones.
    A pair needs two separate items (copies of one article count once). With the corpus ready, pairs that appear together
    no more often than chance are left out, and the rest are ranked by strength of association, not by raw count. */
 var pc={};recs.forEach(function(r,i){if(r.ref)return;var es=(r._e||[]).filter(function(k){return keep[k]}).sort(function(a,b){return ent[b].score-ent[a].score}).slice(0,8),dk=dks[i];for(var x=0;x<es.length;x++)for(var y=x+1;y<es.length;y++){var a=es[x]<es[y]?es[x]:es[y],b=es[x]<es[y]?es[y]:es[x],id=a+"|"+b,p=pc[id]||(pc[id]={a:a,b:b,idx:[],dk:{}});p.idx.push(i);p.dk[dk]=1}});
 var P=Object.keys(pc).map(function(k){return pc[k]}).filter(function(p){p.w=Object.keys(p.dk).length;return p.w>=2}),below=0;
 if(C){P.forEach(function(p){p.st=pairStat(C,p.a,p.b,p.w)});P=P.filter(function(p){if(p.st&&p.st.lift<1){below++;return false}return true});P.sort(function(p,q){return(q.st?q.st.g2:0)-(p.st?p.st.g2:0)||q.w-p.w})}else P.sort(function(p,q){return q.w-p.w});
 P.slice(0,90).forEach(function(p){edge(p.a,p.b,p.idx)});
 ks.forEach(function(k){edge(qk,k,ent[k].rec)});
 var list=Object.keys(nodes).map(function(k){return nodes[k]});
 list.sort(function(a,b){var A=a.k===qk?0:a.t==="hub"?1:a.t==="it"?3:2,B=b.k===qk?0:b.t==="hub"?1:b.t==="it"?3:2;return A-B||b.n-a.n});
 var es=Object.keys(edges).map(function(k){return edges[k]});
 return{nodes:list,edges:es,evid:recs,qk:qk,emap:edges,ex:ex,maxHop:1,depth:1,nq:NQ,total:{ents:cand.length,pairs:P.length+below,below:below}}}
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
  var nms=(sd.t==="co"?[sd.l]:namesOf(sd)).map(function(x){return norm(x)}).filter(function(x,i,a){return x.length>=3&&a.indexOf(x)===i}).slice(0,4),uq={};
  nms.forEach(function(nl){finders(D,[nl],false).forEach(function(r){var id=r.g+"|"+r.t+"|"+r.u;if(!uq[id])uq[id]=r})});
  var rs=Object.keys(uq).map(function(k){return uq[k]}).filter(function(r){return!r.ref});rs.sort(function(a,b){return b.s-a.s});rs=rs.slice(0,sd.t==="co"?60:120);
  rs.forEach(function(r){var idx=G.evid.length;G.evid.push(r);var es=entsOf(r,G.ex,D);Object.keys(es).forEach(function(k){if(k===sd.k||k===G.qk)return;var ex0=byk[k];if(ex0){if(ex0.t!=="hub"&&ex0.t!=="it")gedge(G,sd.k,k,[idx]);return}var c=cand[k]||(cand[k]={o:es[k],rec:[],sd:{}});c.rec.push(idx);(c.sd[sd.k]=c.sd[sd.k]||[]).push(idx)})})}
 var QUOTA={co:5,ac:5,rg:4,mw:4,cve:5,tq:2,ip:3,vd:4,sc:2,lm:3,st:2},used={};
 Object.keys(cand).sort(function(a,b){var A=cand[a],B=cand[b];return(B.rec.length+3*Object.keys(B.sd).length)-(A.rec.length+3*Object.keys(A.sd).length)}).filter(function(k){return!/^(not found|ceo|payload|unknown|other|n\/a|none|null)$/i.test(String(cand[k].o.l).trim())&&!/^20\d\d\b/.test(String(cand[k].o.l))}).filter(function(k){var t=k.split(":")[0];used[t]=(used[t]||0)+1;return used[t]<=(QUOTA[t]||2)}).slice(0,22).forEach(function(k){if(byk[k])return;var c=cand[k],n={k:k,t:k.split(":")[0],l:c.o.l,n:c.rec.length,rec:c.rec.slice(),hop:hop,names:(c.o.names||[]).slice()};G.nodes.push(n);byk[k]=n;Object.keys(c.sd).forEach(function(s2){gedge(G,s2,k,c.sd[s2])})});
 seeds.forEach(function(sd){docNeighbors(G,D,sd,hop,byk)});
 G.edges=Object.keys(G.emap).map(function(k){return G.emap[k]});if(!only)G.autoHop=hop;G.maxHop=Math.max(G.maxHop||1,hop);try{await structLinks(G,D)}catch(e){}}
function blockSet(){var o={};(LS("argos.dl.block")||[]).forEach(function(k){o[mig(k)]=1});return o}
function cleanSrc(G){var typ={};G.nodes.forEach(function(n){typ[n.k]=n.t});var drop=function(k){return typ[k]==="hub"||typ[k]==="it"},der={},keep=[];
 G.edges.forEach(function(e){var da=drop(e.a),db=drop(e.b);if(!da&&!db){keep.push(e);return}if(da&&db)return;var x=da?e.b:e.a;if(x===G.qk)return;var d=der[x]||(der[x]={});e.rec.forEach(function(i){d[i]=1})});
 Object.keys(der).forEach(function(x){var ex=false;keep.forEach(function(e){if((e.a===G.qk&&e.b===x)||(e.b===G.qk&&e.a===x))ex=true});if(!ex){var rec=Object.keys(der[x]).map(Number);keep.push({a:G.qk,b:x,w:rec.length,rec:rec})}});
 var C={};for(var p in G)C[p]=G[p];C.nodes=G.nodes.filter(function(n){return!drop(n.k)});C.edges=keep;return C}
function viewOf(G,depth,nar,ui){ui=ui||{};if(ui.noSrc)G=cleanSrc(G);var hide=ui.hide||{},days=ui.days||0,minw=ui.minw||1;
 var blk=blockSet(),fk=ui.focus&&ui.msel&&Object.keys(ui.msel).length?ui.msel:null;var ns=G.nodes.filter(function(n){return(n.hop||1)<=depth&&(n.k===G.qk||n.t==="hub"||n.t==="it"||!hide[n.t])&&(n.k===G.qk||!blk[n.k])&&(!fk||n.k===G.qk||fk[n.k])}),nm={};ns.forEach(function(n){nm[n.k]=n});
 var es=[];G.edges.forEach(function(e){var A=nm[e.a],B=nm[e.b];if(!A||!B)return;var rec=e.rec,ag=null;if(days&&!e.s){rec=rec.filter(function(i){return inWin(G.evid[i],days)});if(!rec.length)return;ag=aggOf(G,rec)}
  var w=ag?ag.w:e.w;if(!e.s&&A.t!=="it"&&B.t!=="it"&&w<minw)return;
  var ne={a:e.a,b:e.b,w:w,rec:rec,s:e.s,lab:e.lab,ty:e.ty,src:e.src,from:e.from,lift:e.lift,r7:e.r7,p30:e.p30,pubs:ag?ag.pubs:e.pubs,ds:ag?ag.ds:e.ds,n1:e.n1,cg:e.cg,q:e.q,g2:e.g2,na:e.na,nb:e.nb,star:e.star,tested:e.tested,rel:e.rel};ne.cf=confOf(G,ne);
  if(ui.strong&&!e.s&&A.t!=="it"&&B.t!=="it"&&A.t!=="hub"&&B.t!=="hub"&&e.a!==G.qk&&e.b!==G.qk&&!e.tested)return;
  var f="",und=false;rec.forEach(function(i){var r=G.evid[i];if(!r)return;if(r.d){if(!f||r.d<f)f=r.d}else und=true});ne.first=(e.s||und)?"":f;es.push(ne)});
 var deg={};es.forEach(function(e){deg[e.a]=1;deg[e.b]=1});ns=ns.filter(function(n){return n.k===G.qk||deg[n.k]});
 var rk=function(n){return n.k===G.qk?0:n.t==="hub"?1:n.t==="it"?4:2+((n.hop||1)>1?(n.hop||1)-1:0)};
 ns.sort(function(a,b){return rk(a)-rk(b)||b.n-a.n});
 if(nar){var hb=0;ns=ns.filter(function(n){return n.t!=="it"}).filter(function(n){if(n.t==="hub"){hb++;return hb<=8}return true}).slice(0,36)}
 var kp={};ns.forEach(function(n){kp[n.k]=1});es=es.filter(function(e){return kp[e.a]&&kp[e.b]});
 var nf={};es.forEach(function(e){[e.a,e.b].forEach(function(k){if(nf[k]==null)nf[k]=e.first;else if(nf[k]!==""&&(e.first===""||e.first<nf[k]))nf[k]=e.first})});ns.forEach(function(n){n.first=n.k===G.qk?"":(nf[n.k]||"")});
 return{nodes:ns,edges:es,evid:G.evid,qk:G.qk,cN:G.cN,corp:G.corp,nq:G.nq}}
async function structLinks0(G,D){var byk={};G.nodes.forEach(function(n){byk[n.k]=n});
 var K=D.kev||(G.nodes.some(function(n){return n.t==="cve"})?await J("kev.json"):null),kv=K&&K.vulnerabilities,KU="https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
 if(kv){var by={};kv.forEach(function(v){by[v.cveID]=v});var added=0;G.nodes.slice().forEach(function(n){if(n.t!=="cve")return;var v=by[n.l];if(!v||!v.vendorProject)return;var vk=AF.key("vd",v.vendorProject),vn=byk[vk];
  if(!vn){if(added>=6)return;added++;vn={k:vk,t:"vd",l:v.vendorProject,n:1,rec:[],hop:n.hop||1,doc:1};G.nodes.push(vn);byk[vk]=vn}
  sedge(G,n.k,vk,"exploited in","CISA lists "+n.l+" as exploited in the wild in "+v.vendorProject+(v.product?" "+v.product:""),KU)})}
 var R=await J("relations_data.json");if(R&&R.pairs)Object.keys(R.pairs).forEach(function(k){var p=R.pairs[k],a="co:"+p.a,b="co:"+p.b;if(byk[a]&&byk[b]){var ps=p.series&&p.series.pair,last=ps&&ps.length?ps[ps.length-1][1]:null;sedge(G,a,b,"tracked pair","Country pair tracked by Argos"+(last!=null?", latest media tone "+last:""),"relations.html")}});
 var AL=D.al,I=alIdx(AL);
 if(I){var TAC=AL.tac||[],TT=AL.tt||{},bsh={},gidx={};TAC.forEach(function(t){bsh[t.s]=t});AL.groups.forEach(function(g){gidx[g.id]=g});
  var tn0=G.nodes.filter(function(n){return n.t==="tq"});tn0.forEach(function(n){if(!n.q){n.q=n.l;if(AL.tech[n.l])n.l=n.l+" "+AL.tech[n.l]}});
  var addT=0;tn0.forEach(function(t){(TT[t.q]||[]).forEach(function(sh){var T=bsh[sh];if(!T)return;var k="ta:"+sh,tnode=byk[k];if(!tnode){if(addT>=4)return;addT++;tnode={k:k,t:"ta",l:T.n+" ("+T.id+")",q:sh,n:1,rec:[],hop:t.hop||1,doc:1};G.nodes.push(tnode);byk[k]=tnode}sedge(G,t.k,k,"part of","ATT&CK lists technique "+t.q+" under the tactic "+T.n,T.u)})});
  G.nodes.filter(function(n){return n.t==="ta"}).forEach(function(tn1){var sh=tn1.q||String(tn1.k).slice(3),T=bsh[sh];if(!T)return;tn1.q=sh;
   if(tn1.k===G.qk)((AL.ta||{})[sh]||[]).slice(0,8).forEach(function(r){var g=gidx[r.g];if(!g)return;var ak=AF.key("ac",g.n);if(!byk[ak]){var an={k:ak,t:ak.split(":")[0],l:g.n,q:g.n,n:1,rec:[],hop:1,doc:1};G.nodes.push(an);byk[ak]=an}});
   G.nodes.filter(isGrp).forEach(function(a){var g=grpOf(a,I);if(!g)return;var hit=g.t.filter(function(x){return(TT[x]||[]).indexOf(sh)>-1});if(!hit.length)return;var e=sedge(G,a.k,tn1.k,"tactic use","ATT&CK documents "+g.n+" as using "+hit.length+" technique"+(hit.length>1?"s":"")+" in "+T.n+" ("+hit.slice(0,5).join(", ")+"). Derived through those techniques; actors are ranked higher when their techniques are ones few other actors use.",g.u);e.w=Math.max(1,Math.min(8,hit.length))})});
  var gn=G.nodes.filter(isGrp),sn=G.nodes.filter(isSoft),tn=G.nodes.filter(function(n){return n.t==="tq"});
  tn.forEach(function(n){if(!n.q){n.q=n.l;if(AL.tech[n.l])n.l=n.l+" "+AL.tech[n.l]}});
  gn.forEach(function(a){var g=grpOf(a,I);if(!g)return;a.mid=g.id;var ts={};g.t.forEach(function(t){ts[t]=1});tn.forEach(function(t){if(ts[t.q])sedge(G,a.k,t.k,"uses","ATT&CK documents "+g.n+" as using technique "+t.q+(AL.tech[t.q]?" ("+AL.tech[t.q]+")":""),g.u)});
   var ss={};g.s.forEach(function(s){ss[AF.key("mw",s)]=1});sn.forEach(function(m){if(m.k===a.k)return;var s=softOf(m,I);if(s&&ss[m.k])sedge(G,a.k,m.k,"uses","ATT&CK documents "+g.n+" as using "+s.n,g.u)})});
  sn.forEach(function(m){var s=softOf(m,I);if(!s)return;var ts={};s.t.forEach(function(t){ts[t]=1});tn.forEach(function(t){if(ts[t.q])sedge(G,m.k,t.k,"uses","ATT&CK documents "+s.n+" as using technique "+t.q,s.u)})})}
 var cl={};G.evid.forEach(function(r,i){if(r.g!=="Ransomware claims")return;var p=String(r.t).split(" · ");if(!p[0]||p[0]==="Unknown group")return;var rk=AF.key("rg",p[0]);if(!byk[rk])return;if(p[2]&&/^[A-Z]{2}$/.test(p[2])&&byk["co:"+p[2]])(cl[rk+"|co:"+p[2]]=cl[rk+"|co:"+p[2]]||[]).push(i);if(p[3]&&byk["sc:"+p[3].toLowerCase()])(cl[rk+"|sc:"+p[3].toLowerCase()]=cl[rk+"|sc:"+p[3].toLowerCase()]||[]).push(i)});
 Object.keys(cl).forEach(function(k){var a=k.split("|"),e=sedge(G,a[0],a[1],"claims","Leak-site claims by "+byk[a[0]].l+" against "+(a[1].slice(0,2)==="co"?"victims in ":"the sector ")+byk[a[1]].l+" (unverified)","ransomware.html");cl[k].forEach(function(i){if(e.rec.indexOf(i)<0)e.rec.push(i)});e.w=Math.max(1,e.rec.length)});
 G.edges=Object.keys(G.emap).map(function(k){return G.emap[k]})}
function dslug(x){return String(x||"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")}
/* Definition links: objects are related when a sourced definition (data/definitions.json: MITRE ATT&CK, CISA KEV, NVD) names another object in the graph,
   for example a group's definition naming a malware family, a tool, another group or a country. Read from the definition text, so it is documented
   by the source, but it is a mention, not proof of a campaign. */
var DEFS=null;
function loadDefs(){if(DEFS)return DEFS;DEFS=fetch("data/definitions.json").then(function(r){return r.ok?r.json():null}).then(function(j){if(!j||!j.entries)return null;var al={};Object.keys(j.alias||{}).forEach(function(k){if(k.indexOf("a:")!==0)return;var id=j.alias[k];(al[id]=al[id]||[]).push(k.slice(2))});var tx={};return{E:j.entries,A:j.alias,al:al,tx:tx}}).catch(function(){return null});return DEFS}
var DGEN={software:1,tools:1,group:1,threat:1,windows:1,linux:1,network:1,system:1,research:1,security:1,average:1,control:1,remote:1,access:1,cloak:1,hunters:1,lynx:1,mind:1,play:1,safe:1,pass:1,boot:1,lock:1,ace:1,net:1,cmd:1,tor:1,port:1,data:1,file:1,time:1,sample:1,agent:1,shell:1,proxy:1,bot:1,trojan:1,worm:1,spyware:1,ransom:1,china:1,
 "net-tools":1,"cobalt":1};
async function defLinks(G){var DB=await loadDefs();if(!DB)return;var byk={},ent={};G.nodes.forEach(function(n){byk[n.k]=n});
 G.nodes.forEach(function(n){if(n.t==="ac"||n.t==="mw"||n.t==="rg"){var id=DB.A["a:"+dslug(n.l)];var e=id&&DB.E[id];if(e)ent[n.k]={e:e,id:id}}});
 var keys=Object.keys(ent),added=0;if(!keys.length)return;
 function txt(id){return DB.tx[id]||(DB.tx[id]="-"+dslug(DB.E[id].definition)+"-")}
 function has(t,a){return a.length>=4&&!DGEN[a]&&t.indexOf("-"+a+"-")>=0}
 keys.forEach(function(k1){var A=ent[k1],t=txt(A.id);
  keys.forEach(function(k2){if(k1===k2||A.id===ent[k2].id||added>=80)return;var B=ent[k2],names=(DB.al[B.id]||[]).concat([dslug(byk[k2].l)]),hit=names.filter(function(a){return has(t,a)})[0];
   if(hit){(function(e){e.from=""})(sedge(G,k1,k2,"defined as related","The "+A.e.source_name+" definition of "+byk[k1].l+" names "+byk[k2].l,A.e.source_url));added++}});
  G.nodes.forEach(function(n){if(n.t!=="co"||added>=80)return;var a=dslug(n.l);if(has(t,a)){(function(e){e.from=""})(sedge(G,k1,n.k,"defined as related","The "+A.e.source_name+" definition of "+byk[k1].l+" names "+n.l,A.e.source_url));added++}})})}
async function structLinks(G,D){try{await structLinks0(G,D)}catch(e){}try{originLinks(G,D)}catch(e){}try{await defLinks(G)}catch(e){}G.edges=Object.keys(G.emap).map(function(k){return G.emap[k]});scoreEdges(G,D)}
/* Reported origin and sponsor. actor_origin.json (MISP galaxy, CC0; ThreatActor.info records not marked NC-SA) says which country an actor is
   said to operate from (cc) and which state is said to sponsor it (sp). A link says public sources report it. It is not proof, and an actor
   with no sp is "not listed", not "not state-run". */
function docWord(e){return/^reported/.test(e.ty||"")?"reported, not proof":"documented"}
function ogIdx(O,AL){if(O._ix)return O._ix;var gidx={};((AL&&AL.groups)||[]).forEach(function(g){gidx[g.id]=g});var nm={},bad={},byIso={},byId={};
 function add(e,names){e.names=names;[e.cc,e.sp].forEach(function(L){L.forEach(function(c){var a=byIso[c]||(byIso[c]=[]);if(a.indexOf(e)<0)a.push(e)})});if(e.id)byId[e.id]=e;
  names.forEach(function(x){var k=String(x).toLowerCase();if(k.length<3)return;if(nm[k]&&nm[k]!==e)bad[k]=1;else nm[k]=e})}
 Object.keys(O.groups||{}).forEach(function(id){var o=O.groups[id],g=gidx[id];add({n:o.n,id:id,cc:o.cc||[],sp:o.sp||[],t:g?g.t.length:0,s:o.s||[]},[o.n].concat(g?(g.a||[]).concat(g.o||[]):[]))});
 (O.other||[]).forEach(function(o){add({n:o.n,id:"",cc:o.cc||[],sp:o.sp||[],t:0,s:o.s||[]},[o.n].concat(o.a||[]))});
 Object.keys(bad).forEach(function(k){delete nm[k]});
 Object.keys(byIso).forEach(function(c){byIso[c].sort(function(a,b){return(b.id?1:0)-(a.id?1:0)||b.t-a.t||(a.n<b.n?-1:1)})});
 return O._ix={nm:nm,byIso:byIso,byId:byId}}
function ogEdge(G,ak,iso,e,cname){var isC=e.cc.indexOf(iso)>-1,isS=e.sp.indexOf(iso)>-1,ty=isC&&isS?"reported origin and sponsor":isC?"reported origin":"reported sponsor",
 src=e.s.indexOf("misp")>-1?"https://www.misp-project.org/galaxy.html#_threat_actor":"https://github.com/WellKnitTech/ThreatActor.info",
 by=[e.s.indexOf("misp")>-1?"the MISP galaxy":"",e.s.indexOf("ta")>-1?"ThreatActor.info":""].filter(Boolean).join(" and "),
 lab="Public sources report "+e.n+(isC?" as operating from "+cname:"")+(isC&&isS?" and as sponsored by "+cname:isS?" as sponsored by "+cname:"")+" (from "+by+"). A report, not proof."+(isS?"":" No sponsoring state is listed, which does not mean it is not state-run.");
 var ed=sedge(G,ak,"co:"+iso,ty,lab,src);ed.ns=e.s.length;return ed}
function originLinks(G,D){var O=D.og;if(!O||!O.groups)return;var AL=D.al,I=alIdx(AL),X=ogIdx(O,AL),byk={},CAP=24;G.nodes.forEach(function(n){byk[n.k]=n});
 function find(a){var g=I?grpOf(a,I):null;if(g&&X.byId[g.id])return X.byId[g.id];var c=[a.q,a.l].concat(a.names||[]);for(var i=0;i<c.length;i++){var e=c[i]&&X.nm[String(c[i]).toLowerCase()];if(e)return e}return null}
 var q=G.qk&&byk[G.qk];G.ogMore=0;
 if(q&&q.t==="co"){var iso=q.k.slice(3),L=X.byIso[iso]||[];G.ogMore=Math.max(0,L.length-CAP);L.slice(0,CAP).forEach(function(e){var k=AF.key("ac",e.n),n=byk[k];
   if(!n){n={k:k,t:k.split(":")[0],l:e.n,q:e.n,n:1,rec:[],hop:1,doc:1,names:e.names.slice(0,8)};G.nodes.push(n);byk[k]=n}})}
 if(q&&(q.t==="ac"||isGrp(q))){var qe=find(q),cn0=(G.ex&&G.ex.cname)||{};if(qe)qe.cc.concat(qe.sp).forEach(function(c){var kk="co:"+c;if(!byk[kk]){var cn={k:kk,t:"co",l:cn0[c]||c,n:1,rec:[],hop:1,doc:1};G.nodes.push(cn);byk[kk]=cn}})}
 G.nodes.slice().forEach(function(a){if(a.t!=="ac"&&!isGrp(a))return;var e=find(a);if(!e)return;var seen={};e.cc.concat(e.sp).forEach(function(c){if(seen[c])return;seen[c]=1;var cn=byk["co:"+c];if(cn)ogEdge(G,a.k,c,e,cn.l)})})}
/* ATT&CK knowledge for an item that was expanded: the software a group is documented as using, or the groups documented as using a piece of software. */
function docNeighbors(G,D,sd,hop,byk){var AL=D.al,I=alIdx(AL);if(!I)return;var R=AF.cur||{label:{}};
 function nn(k,l){if(!byk[k]){var n={k:k,t:k.split(":")[0],l:R.label[k]||l,n:1,rec:[],hop:hop,doc:1};G.nodes.push(n);byk[k]=n}return byk[k]}
 var g=isGrp(sd)?grpOf(sd,I):null;
 if(g){var ss=g.s.map(function(n){return I.s[n.toLowerCase()]}).filter(Boolean).sort(function(a,b){return(a.k==="malware"?0:1)-(b.k==="malware"?0:1)||b.t.length-a.t.length}).slice(0,4);
  ss.forEach(function(s){var k=AF.key("mw",s.n);if(k===sd.k)return;nn(k,s.n);sedge(G,sd.k,k,"uses","ATT&CK documents "+g.n+" as using "+s.n,s.u||g.u)})}
 var sf=isSoft(sd)?softOf(sd,I):null;
 if(sf){var seen={},gs=[];(sf.all||[sf]).forEach(function(s){(I.su[s.n.toLowerCase()]||[]).forEach(function(x){if(!seen[x.id]){seen[x.id]=1;gs.push(x)}})});
  gs.slice(0,3).forEach(function(x){var k=AF.key("ac",x.n);if(k===sd.k)return;nn(k,x.n);sedge(G,k,sd.k,"uses","ATT&CK documents "+x.n+" as using "+sd.l,x.u)})}}
/* Force layout. Positions are remembered per item (as a share of the canvas), so a filter, a new step or a resize moves things
   a little instead of reshuffling the whole picture. A new item starts beside the items it is linked to. Forces scale with the
   canvas area, so a bigger canvas spreads the graph out. No randomness: the same graph always draws the same way. */
function hash32(s){var h=2166136261;for(var i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619)}return h>>>0}
function layout(G,W,Hh,pos){var N=G.nodes,idx={},k=Math.max(.45,Math.min(2.4,W*Hh/548800)),ks=Math.sqrt(k),known=0;pos=pos||{};
 N.forEach(function(n,i){idx[n.k]=i;n.vx=0;n.vy=0;n.r=n.k===G.qk?20:n.t==="hub"?Math.min(20,10+Math.sqrt(n.n)*1.1):n.t==="it"?5:Math.min(15,7+Math.sqrt(n.n)*2);var p=pos[n.k];if(p&&i){n.x=p[0]*W;n.y=p[1]*Hh;n.old=1;known++}else n.old=0});
 var adj=N.map(function(){return[]});G.edges.forEach(function(e){var a=idx[e.a],b=idx[e.b];if(a==null||b==null)return;adj[a].push(b);adj[b].push(a)});
 N.forEach(function(n,i){if(n.old)return;if(!i){n.x=W/2;n.y=Hh/2;return}var sx=0,sy=0,c=0;adj[i].forEach(function(j){if(j&&N[j].old){sx+=N[j].x;sy+=N[j].y;c++}});var a=(hash32(n.k)%360)/360*6.2832;
  if(c&&known>2){n.x=sx/c+Math.cos(a)*48*ks;n.y=sy/c+Math.sin(a)*48*ks}else{var a2=i/N.length*6.2832,hr=(n.hop||1)===1?.26:(n.hop||1)===2?.38:.45;n.x=W/2+Math.cos(a2)*W*hr;n.y=Hh/2+Math.sin(a2)*Hh*hr}});
 var warm=N.length>1&&known>=(N.length-1)*.6,IT=warm?80:320,T0=warm?.4:1,padX=W<520?46:30;
 var E=G.edges.map(function(e){return{a:idx[e.a],b:idx[e.b],w:Math.max(1,e.w||1)}});
 for(var it=0;it<IT;it++){var cool=T0*(1-it/IT);
  for(var i=0;i<N.length;i++)for(var j=i+1;j<N.length;j++){var dx=N[i].x-N[j].x,dy=N[i].y-N[j].y,d2=dx*dx+dy*dy+.01,d=Math.sqrt(d2),f=Math.min(40,5200*k/d2*(1+(N[i].r+N[j].r)/30));var fx=dx/d*f,fy=dy/d*f;N[i].vx+=fx;N[i].vy+=fy;N[j].vx-=fx;N[j].vy-=fy}
  E.forEach(function(e){var A=N[e.a],B=N[e.b],dx=B.x-A.x,dy=B.y-A.y,d=Math.sqrt(dx*dx+dy*dy)+.01,L=(70+110/Math.sqrt(e.w))*ks,f=(d-L)*.02*Math.min(3,1+Math.log(e.w+1)*.4);var fx=dx/d*f,fy=dy/d*f;A.vx+=fx;A.vy+=fy;B.vx-=fx;B.vy-=fy});
  N.forEach(function(n,i){n.vx+=(W/2-n.x)*.004;n.vy+=(Hh/2-n.y)*.004;if(i===0){n.x=W/2;n.y=Hh/2;n.vx=n.vy=0;return}n.x+=Math.max(-12,Math.min(12,n.vx))*cool;n.y+=Math.max(-12,Math.min(12,n.vy))*cool;n.vx*=.55;n.vy*=.55;n.x=Math.max(n.r+padX,Math.min(W-n.r-padX,n.x));n.y=Math.max(n.r+14,Math.min(Hh-n.r-24,n.y))})}
 N.forEach(function(n){pos[n.k]=[n.x/W,n.y/Hh]});
 return N}
function inWin(r,days){if(!days)return true;var t=Date.parse(r&&r.d);return t>0&&Date.now()-t<=days*864e5}
function findPath(G,a,b,thru){var adj={},nm={};G.nodes.forEach(function(n){nm[n.k]=n});
 G.edges.forEach(function(e,i){var c=e.cf!=null?.25+(1-e.cf)*1.5:(e.s?.5:1+1/Math.max(1,e.w));(adj[e.a]=adj[e.a]||[]).push([e.b,c,i]);(adj[e.b]=adj[e.b]||[]).push([e.a,c,i])});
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
function LS(k,v){try{if(v===undefined){var s=localStorage.getItem(k);return s?JSON.parse(s):null}localStorage.setItem(k,JSON.stringify(v))}catch(e){}return null}
function trunc(s,n){s=String(s||"");return s.length>n?s.slice(0,n-1)+"…":s}
function defUI(){return{hide:{st:1},noSrc:1,msel:{},focus:0,minw:1,days:0,mode:"",pa:null,pb:null,strong:0,clus:0,thin:0,hlnew:0,pins:{},auto:true,more:0}}
function alIdx(AL){if(!AL||!AL.groups||AL._i)return AL&&AL._i;var i={g:{},s:{},su:{}};AL.groups.forEach(function(g){i.g[g.n.toLowerCase()]=g});AL.groups.forEach(function(g){g.a.forEach(function(a){var k=a.toLowerCase();if(!i.g[k])i.g[k]=g})});
 AL.soft.forEach(function(s){i.s[s.n.toLowerCase()]=s});AL.soft.forEach(function(s){s.a.forEach(function(a){var k=a.toLowerCase();if(!i.s[k])i.s[k]=s})});
 AL.groups.forEach(function(g){g.s.forEach(function(sn){var s=i.s[sn.toLowerCase()];if(s){(i.su[s.n.toLowerCase()]=i.su[s.n.toLowerCase()]||[]).push(g)}})});AL._i=i;return i}
/* A documented link. The first name is the one that acts (the actor that uses, the CVE that is exploited in, the group that claims), so the arrow can point the right way. */
function sedge(G,a,b,ty,lab,src){var lo=a<b?a:b,hi=a<b?b:a,id=lo+"|"+hi,e=G.emap[id]||(G.emap[id]={a:lo,b:hi,w:1,rec:[]});e.s=1;e.ty=ty;e.lab=lab;e.src=src||e.src||"";e.from=ty==="tracked pair"?"":a;if(!e.w)e.w=1;return e}
/* How much to trust a link. Documented links score high. A text link rises with more separate items, more separate publishers
   and fresher dates, and is capped below High unless it passes the test against the whole corpus (datalab_fidelity.js). */
function confOf(G,e){if(e.s&&/^reported/.test(e.ty||""))return e.ns>1?.6:.5;if(e.s&&e.ty==="defined as related")return .7;if(e.s)return e.ty==="claims"?.62:e.ty==="tactic use"?.78:.92;var ds=e.ds,pubs=e.pubs;if(ds==null||pubs==null){var ag=aggOf(G,e.rec);ds=ag.ds;pubs=ag.pubs}var newest=ds&&ds.length?Date.parse(ds[ds.length-1]):0,age=newest?(Date.now()-newest)/864e5:null;return AF.conf({w:Math.max(1,e.w),pubs:pubs,age:age,q:e.q,lift:e.lift,cg:e.cg})}
function pubName(r){return AF.pub(r).replace(/^feed:(.*)$/,"$1 (Argos feed)")}
function emeta(G,e){var fs="",ls="",sr={};if(e.s){var h="";try{h=new URL(e.src).hostname.replace(/^www\./,"")}catch(x){}sr[h||"documented reference"]=1}else{(e.rec||[]).forEach(function(i){var r=G.evid[i];if(!r)return;sr[pubName(r)]=1;var t=Date.parse(r.d);if(!isNaN(t)){var d=new Date(t).toISOString().slice(0,10);if(!fs||d<fs)fs=d;if(!ls||d>ls)ls=d}})}return{fs:fs,ls:ls,sr:Object.keys(sr)}}
function band(c){return c<.35?"Low":c<.65?"Medium":"High"}
function fmtN(x){return Number(x||0).toLocaleString()}
function timesTxt(l){return l>=10?Math.round(l)+" times":l.toFixed(1)+" times"}
/* The link type read from the wording, with its direction, and any denial kept apart. */
function relLabel(e){var r=e.rel;return r&&r.n>=2&&r.n*3>=r.of?r.ty:""}
function relTxt(e,A,B){var r=e.rel;if(!r||(!r.n&&!r.denied))return"";var o="";
 if(r.n){var F=r.fromK===e.a?A:r.fromK===e.b?B:null,T=F===A?B:F===B?A:null;o+="<b>Wording:</b> "+r.n+" of the "+r.of+" item"+(r.of>1?"s":"")+" read "+(r.n===1?"says ":"say ")+(F?H(F.l)+" <b>"+H(r.ty)+"</b> "+H(T.l):H(A.l)+" and "+H(B.l)+": <b>"+H(r.ty)+"</b>"+(r.both?" (in both directions)":""))+(r.alleged?" ("+r.alleged+" worded as alleged or reported)":"")+". "}
 if(r.denied)o+=r.denied+" item"+(r.denied>1?"s report":" reports")+" a denial, or says there is no evidence. ";
 return"<p>"+o+'<span class="sx-m">Read by rule from the sentence that names both, so open the item before relying on it.</span></p>'}
function whyHTML(G,e,A,B){var m=emeta(G,e),o='<div class="sx-why">';
 if(e.s){o+="<p><b>"+(e.ty==="claims"?"Leak-site claim, unverified":/^reported/.test(e.ty||"")?"Reported by public sources, not proof":"Documented link")+"</b> ("+H(e.ty||"")+"). "+H(e.lab||"")+(e.src?' <a href="'+H(safeUrl(e.src))+'" target="_blank" rel="noopener">Source</a>':"")+"</p>";if(e.n1)o+="<p>Also named together in "+e.n1+" item"+(e.n1>1?"s":"")+" here.</p>";return o+"</div>"}
 var np=e.pubs||m.sr.length;
 o+="<p><b>Named together</b> in "+e.w+" separate item"+(e.w>1?"s":"")+" from "+np+" publisher"+(np>1?"s":"")+(m.fs?" (first "+H(m.fs)+(m.ls&&m.ls!==m.fs?", latest "+H(m.ls):"")+")":"")+".</p>";
 var t="";
 if(e.q==null)t=G.corp?"This pair could not be checked against the rest of Argos's data, so treat it as a lead.":"Not yet checked against the rest of Argos's data.";
 else{var X=e.a===G.qk?B:A;
  t=e.star?H(X.l)+" is named in "+e.w+" of the "+fmtN(e.na)+" items matching your search, and in "+fmtN(e.nb)+" of the "+fmtN(G.cN)+" items Argos holds. ":"Across the "+fmtN(G.cN)+" items Argos holds, both are named in "+fmtN(e.cg)+", "+H(A.l)+" in "+fmtN(e.na)+" and "+H(B.l)+" in "+fmtN(e.nb)+". ";
  t+=e.lift>=1.2?"That is "+timesTxt(e.lift)+" what chance predicts. ":"That is about what chance predicts. ";
  t+=e.tested?"<b>Passes</b> the check for chance pairings.":(e.cg!=null&&e.cg<5)?"<b>Too few items to test</b> (fewer than 5), so treat it as a lead.":"<b>Does not pass</b> the check for chance pairings, so treat it as a lead."}
 o+="<p>"+t+"</p>"+relTxt(e,A,B);
 o+="<p>Confidence <b>"+band(e.cf)+"</b> ("+Math.round(e.cf*100)+"%). Publishers: "+H(m.sr.slice(0,6).join(", "))+(m.sr.length>6?" and "+(m.sr.length-6)+" more":"")+".</p>";
 var sp=e.ds&&e.ds.length>1?AF.spark(wkOf(e.ds),12):"";if(sp)o+='<p class="sx-spk">'+sp+'<span class="sx-m">Items per week, last 12 weeks to '+H(e.ds[e.ds.length-1])+"</span></p>";
 var T=LASTD&&LASTD.tone,tp=tonePair(T,e.a,e.b);if(tp&&T.base)o+='<p class="sx-m">Tone of the '+fmtN(tp[0])+" archived articles naming both: "+tp[1]+" (all cyber coverage averages "+T.base.mean+"; lower is more negative).</p>";
 var an=namesOf(A).map(function(x){return x.toLowerCase()}),bn=namesOf(B).map(function(x){return x.toLowerCase()}),snip="",first=function(xl,L){var b=-1;L.forEach(function(n){if(n.length<2)return;var i=xl.indexOf(n);if(i>-1&&(b<0||i<b))b=i});return b};
 var bestD=1e9,bx="",b0=0,b1=0;for(var j=0;j<e.rec.length&&j<24;j++){var r=G.evid[e.rec[j]];if(!r)continue;var x=String(r.x||r.t),xl=x.toLowerCase(),pa=first(xl,an),pb=first(xl,bn);if(pa<0||pb<0)continue;var d=Math.abs(pa-pb);if(d<bestD){bestD=d;bx=x;b0=Math.min(pa,pb);b1=Math.max(pa,pb)}}
 if(bx){var a0=Math.max(0,b0-50),a1=Math.min(bx.length,Math.max(a0+200,Math.min(b1+70,a0+300)));snip=H((a0?"…":"")+bx.slice(a0,a1).replace(/\s+/g," ")+(a1<bx.length?"…":""));(A.names||[]).concat(B.names||[]).concat([A.l,B.l]).filter(function(n,i2,a2){return n&&String(n).length>1&&a2.indexOf(n)===i2}).sort(function(p,q){return q.length-p.length}).forEach(function(nm){snip=snip.replace(new RegExp("(^|[^\\w<>/])("+esc2(H(String(nm)))+")(?![\\w>])","ig"),function(_,p1,p2){return p1+"<mark>"+p2+"</mark>"})})}
 return o+(snip?'<div class="sx-snip">'+snip+"</div>":"")+"</div>"}
/* tone_edges.json built before the identity merge has one key per spelling. Its keys are mapped to the merged ones when read, and
   two old spellings of one pair or name are added together (article-weighted mean), so the page works with either file. */
function toneIdx(T){if(!T||T._p)return T;var P={},Em={},add=function(M,id,v){var o=M[id];if(!o){M[id]=v.slice();return}var n=o[0]+v[0];if(n){o[1]=+((o[1]*o[0]+v[1]*v[0])/n).toFixed(2);o[0]=n}};
 Object.keys(T.pairs||{}).forEach(function(k){var p=k.split("|");if(p.length!==2)return;var x=mig(p[0]),y=mig(p[1]);if(x!==y)add(P,x<y?x+"|"+y:y+"|"+x,T.pairs[k])});
 Object.keys(T.ent||{}).forEach(function(k){add(Em,mig(k),T.ent[k])});
 try{Object.defineProperty(T,"_p",{value:P,enumerable:false});Object.defineProperty(T,"_e",{value:Em,enumerable:false})}catch(e){}return T}
function tonePair(T,a,b){T=toneIdx(T);return T&&T._p?T._p[a<b?a+"|"+b:b+"|"+a]||null:null}
function toneEnt(T,k){T=toneIdx(T);return T&&T._e?T._e[k]||null:null}
function srcCount(G,n){var s={};(n.rec||[]).forEach(function(i){var r=G.evid[i];if(r)s[AF.pub(r)]=1});return Object.keys(s).length}
/* Clusters (label propagation on the entity-to-entity links) and bridge items (betweenness across clusters). */
function clusterize(G){var ns=G.nodes.filter(function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&n.k!==G.qk}),idx={};ns.forEach(function(n,i){idx[n.k]=i});
 var adj=ns.map(function(){return[]});G.edges.forEach(function(e){var a=idx[e.a],b=idx[e.b];if(a==null||b==null)return;var w=e.s?3:e.w;adj[a].push([b,w]);adj[b].push([a,w])});
 var lab=ns.map(function(_,i){return i});
 for(var it=0;it<12;it++){var ch=0;for(var i=0;i<ns.length;i++){var sc={};adj[i].forEach(function(x){sc[lab[x[0]]]=(sc[lab[x[0]]]||0)+x[1]});var best=lab[i],bs=-1;Object.keys(sc).forEach(function(l){l=+l;if(sc[l]>bs||(sc[l]===bs&&l<best)){bs=sc[l];best=l}});if(bs>0&&best!==lab[i]){lab[i]=best;ch++}}if(!ch)break}
 var gm={};ns.forEach(function(n,i){(gm[lab[i]]=gm[lab[i]]||[]).push(n)});
 var groups=Object.keys(gm).map(function(k){return gm[k]}).filter(function(g){return g.length>=3}).sort(function(a,b){return b.length-a.length}).slice(0,8),cid={};groups.forEach(function(g,i){g.forEach(function(n){cid[n.k]=i})});
 var N=ns.length,bc=[];for(var z=0;z<N;z++)bc.push(0);
 for(var s=0;s<N;s++){var S=[],P=[],sg=[],d=[];for(z=0;z<N;z++){P.push([]);sg.push(0);d.push(-1)}sg[s]=1;d[s]=0;var Q=[s];for(var qi=0;qi<Q.length;qi++){var v=Q[qi];S.push(v);adj[v].forEach(function(x){var w=x[0];if(d[w]<0){d[w]=d[v]+1;Q.push(w)}if(d[w]===d[v]+1){sg[w]+=sg[v];P[w].push(v)}})}var dl=[];for(z=0;z<N;z++)dl.push(0);while(S.length){var w2=S.pop();P[w2].forEach(function(v2){dl[v2]+=sg[v2]/sg[w2]*(1+dl[w2])});if(w2!==s)bc[w2]+=dl[w2]}}
 var br=ns.map(function(n,i){var cs={};adj[i].forEach(function(x){var c=cid[ns[x[0]].k];if(c!=null)cs[c]=1});return{n:n,b:bc[i]/2,c:Object.keys(cs).length}}).filter(function(x){return x.b>0&&x.c>=2}).sort(function(a,b){return b.b-a.b}).slice(0,6);
 return{cid:cid,groups:groups,bridges:br}}
var CPAL=["#5CE1FF","#B8FF4D","#FF7A66","#FFD60A","#BF5AF2","#FF9F0A","#64D2FF","#FF5FA2"];
/* A written briefing. Every claim carries a numbered source; nothing is stated that the graph does not hold. */
function briefing(G,CL,ui,q){var refs=[],rmap={};function ref(u,t,g,d){var k=(u||"")+"|"+t;if(rmap[k]==null){refs.push({u:u||"",t:t,g:g||"",d:d||""});rmap[k]=refs.length}return rmap[k]}
 var byk={};G.nodes.forEach(function(n){byk[n.k]=n});var L=[];
 L.push("# Argos Sentinel briefing: "+q,"","Generated "+new Date().toISOString().slice(0,16).replace("T"," ")+" UTC from items matching “"+q+"” in Argos's own feeds. A link means sources name two things together, or a public reference documents the relationship. It is not proof that they are connected.","");
 var docs=G.edges.filter(function(e){return e.s}).sort(function(a,b){return b.cf-a.cf});
 if(docs.length){L.push("## Documented relationships"+(docs.some(function(e){return/^reported/.test(e.ty||"")})?" and reports (reports are not proof)":""));docs.slice(0,12).forEach(function(e){L.push("- "+byk[e.a].l+" and "+byk[e.b].l+": "+e.lab+" ["+ref(e.src,e.ty==="exploited in"?"CISA Known Exploited Vulnerabilities catalog":e.ty==="uses"?"MITRE ATT&CK knowledge base":e.ty==="claims"?"Ransomware leak-site claims (unverified)":/^reported/.test(e.ty||"")?"Reported by public sources, not proof: "+(e.ty||""):"Documented link: "+(e.ty||""),e.ty==="claims"?"Argos ransomware feed":"Reference data")+"]")});L.push("")}
 var tx=G.edges.filter(function(e){var A=byk[e.a],B=byk[e.b];return!e.s&&e.rec.length&&A.t!=="it"&&B.t!=="it"&&A.t!=="hub"&&B.t!=="hub"&&e.a!==G.qk&&e.b!==G.qk}).sort(function(a,b){return b.cf*Math.log(2+b.w)-a.cf*Math.log(2+a.w)});
 if(tx.length){L.push("## Strongest connections found in the text");tx.slice(0,10).forEach(function(e){var rs=e.rec.map(function(i){return G.evid[i]}).filter(Boolean).sort(function(x,y){return(y.d||"")>(x.d||"")?1:-1}),r=rs[0],sr={};rs.forEach(function(x){sr[x.g]=1});var ns=Object.keys(sr).length;L.push("- "+byk[e.a].l+" and "+byk[e.b].l+": named together in "+e.w+" item"+(e.w>1?"s":"")+" from "+ns+" source"+(ns>1?"s":"")+"; confidence "+band(e.cf).toLowerCase()+(r?". Latest: "+trunc(r.t,90)+" ("+r.g+(r.d?", "+r.d:"")+") ["+ref(r.u,r.t,r.g,r.d)+"]":""))});L.push("")}
 if(CL&&CL.groups.length){L.push("## Clusters (grouped by Argos from shared mentions)");CL.groups.forEach(function(g,i){L.push("- Cluster "+(i+1)+": "+g.slice().sort(function(a,b){return b.n-a.n}).slice(0,6).map(function(n){return n.l}).join(", "))});if(CL.bridges.length)L.push("- Items that join clusters: "+CL.bridges.slice(0,4).map(function(x){return x.n.l+" (joins "+x.c+" clusters)"}).join(", "));L.push("")}
 var thin=G.nodes.filter(function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&!n.doc&&n.rec.length&&srcCount(G,n)<=1}).slice(0,8);
 if(thin.length){L.push("## Thin evidence (one publisher only)");thin.forEach(function(n){var r=G.evid[n.rec[0]];L.push("- "+n.l+(r?" ["+ref(r.u,r.t,r.g,r.d)+"]":""))});L.push("")}
 var pk=Object.keys(ui.pins||{});if(pk.length){L.push("## Pinned items and notes");pk.forEach(function(k){L.push("- "+ui.pins[k].l+(ui.pins[k].note?": "+ui.pins[k].note:""))});L.push("")}
 L.push("## Sources");refs.forEach(function(r,i){L.push("["+(i+1)+"] "+trunc(r.t,120)+(r.g?" — "+r.g:"")+(r.d?", "+r.d:"")+(r.u?" — "+r.u:""))});if(!refs.length)L.push("(no sources cited)");
 return L.join("\n")}
function stateHash(CURQ,depth,ui){var p=["q="+encodeURIComponent(CURQ),"d="+depth],h=Object.keys(ui.hide||{}).filter(function(k){return ui.hide[k]});p.push("hide="+h.join(","));if(!ui.noSrc)p.push("src=1");if(ui.minw>1)p.push("minw="+ui.minw);if(ui.days)p.push("days="+ui.days);["strong","clus","thin"].forEach(function(k){if(ui[k])p.push(k+"=1")});
 var pk=Object.keys(ui.pins||{});if(pk.length)p.push("pins="+pk.map(function(k){return encodeURIComponent(k)+"~"+encodeURIComponent(ui.pins[k].l)+"~"+encodeURIComponent(ui.pins[k].note||"")}).join("|"));return"#"+p.join("&")}
function parseHash(hs){var o={},m=String(hs||"").replace(/^#/,"").split("&");m.forEach(function(kv){var i=kv.indexOf("=");if(i<0)return;var k=kv.slice(0,i),v=kv.slice(i+1);try{o[k]=k==="pins"?v:decodeURIComponent(v)}catch(e){}});return o}
function applyPending(G0,P){var u=G0.ui=G0.ui||defUI();if(P.hide!==undefined){u.hide={};P.hide.split(",").forEach(function(k){if(k)u.hide[k]=1})}if(P.src)u.noSrc=0;if(P.minw)u.minw=Math.max(1,+P.minw||1);if(P.days)u.days=+P.days||0;["strong","clus","thin"].forEach(function(k){if(P[k])u[k]=1});
 if(P.pins)P.pins.split("|").forEach(function(s){var a=s.split("~");try{if(a[0])u.pins[mig(decodeURIComponent(a[0]))]={l:decodeURIComponent(a[1]||""),note:decodeURIComponent(a[2]||"")}}catch(e){}});u.auto=true}
/* Line width is an absolute scale, so a width means the same thing in every graph: 1 item, 2-4, 5-9, 10-19, 20 or more. */
function wstep(w){return w>=20?5.6:w>=10?4.4:w>=5?3.2:w>=2?2.1:1.2}
function drawGraph(G0,host,D2,depth){
 var ui=G0&&(G0.ui||(G0.ui=defUI()));
 var G=G0;depth=depth||(G0&&G0.depth)||1;if(ui&&ui._tlt){clearInterval(ui._tlt);ui._tlt=0}
 if(!G||G.nodes.length<3){host.innerHTML='<p class="sx-m">Not enough connected items to draw a relationship diagram for this search.</p>';return}
 tokCols();
 /* Size. On a wide screen the graph sits beside a panel for evidence and takes most of the window height, drawn at its real
    size (one unit = one pixel). On a narrow screen the panel goes underneath. Inside a hub page the window is the outer one. */
 var HW=host.clientWidth||760,two=HW>=1040,SIDE=two?Math.max(340,Math.min(400,Math.round(HW*.27))):0,W=Math.max(300,HW-(two?SIDE+16:0)),nar=W<520,vh=window.innerHeight||800;
 try{if(window.top!==window&&window.top.innerHeight)vh=Math.min(vh,window.top.innerHeight)}catch(e){}
 var Hh=Math.round(nar?Math.max(360,Math.min(W*1.25,vh-120)):Math.max(420,Math.min(900,vh-236,W*.9)));
 G=viewOf(G0,depth,nar,ui);
 /* a search that names nothing else (often an IP, hash or domain) would draw one lone circle: show which data sources hold it instead */
 if(ui.noSrc&&!ui._srcAuto&&G.nodes.length<=1&&G0.nodes.length>=3){ui._srcAuto=1;ui.noSrc=0;G=viewOf(G0,depth,nar,ui)}
 var CL=clusterize(G),brk={};CL.bridges.forEach(function(b){brk[b.n.k]=b});
 G0.pos=G0.pos||{};var N=layout(G,W,Hh,G0.pos),byk={};N.forEach(function(n){byk[n.k]=n});
 var allk={};G0.nodes.forEach(function(n){allk[n.k]=n});var mx=1;G0.edges.forEach(function(e){var A=allk[e.a],B=allk[e.b];if(A&&B&&A.t!=="it"&&B.t!=="it"&&!e.s)mx=Math.max(mx,e.w)});mx=Math.min(10,mx);
 var prevSet=G0.prev&&G0.prev.nodes?G0.prev.nodes.reduce(function(o,k){o[mig(k)]=1;return o},{}):null,newN=[];
 if(prevSet)N.forEach(function(n){if(n.t!=="it"&&n.t!=="hub"&&n.k!==G.qk&&(n.hop||1)<=2&&!prevSet[n.k])newN.push(n)});
 var isEnt=function(n){return n.t!=="hub"&&n.t!=="it"};
 /* Labels. Each name goes under its circle unless another circle or label is already there; then above, right or left.
    A name with no free spot is hidden until its circle is pointed at, focused, selected, pinned or highlighted. */
 var boxes=N.map(function(n){return[n.x-n.r-2,n.y-n.r-2,n.x+n.r+2,n.y+n.r+2]}),LMAX=W<520?15:26,
  free=function(b){if(b[0]<2||b[2]>W-2||b[1]<2||b[3]>Hh-2)return false;for(var i=0;i<boxes.length;i++){var c=boxes[i];if(b[0]<c[2]&&b[2]>c[0]&&b[1]<c[3]&&b[3]>c[1])return false}return true};
 N.slice().sort(function(a,b){return(a.k===G.qk?0:1)-(b.k===G.qk?0:1)||(a.hop||1)-(b.hop||1)||b.n-a.n}).forEach(function(n){n.lh=0;var w=Math.min(n.l.length,LMAX)*6.5+8,h=15,c=[[n.x-w/2,n.y+n.r+2,"middle",n.x,n.y+n.r+13],[n.x-w/2,n.y-n.r-h-1,"middle",n.x,n.y-n.r-5],[n.x+n.r+3,n.y-h/2,"start",n.x+n.r+5,n.y+4],[n.x-n.r-3-w,n.y-h/2,"end",n.x-n.r-5,n.y+4]];n.lp=c[0];if(n.t==="it")return;
  for(var i=0;i<c.length;i++){var b=[c[i][0],c[i][1],c[i][0]+w,c[i][1]+h];if(free(b)){boxes.push(b);n.lp=c[i];return}}n.lh=1});
 /* a line stops at the edge of each circle so an arrowhead is never hidden under one */
 function seg(A,B){var dx=B.x-A.x,dy=B.y-A.y,d=Math.sqrt(dx*dx+dy*dy)||1,ux=dx/d,uy=dy/d,ra=Math.max(0,Math.min(A.r+1.5,d/2-1)),rb=Math.max(0,Math.min(B.r+1.5,d/2-1));return[(A.x+ux*ra).toFixed(1),(A.y+uy*ra).toFixed(1),(B.x-ux*rb).toFixed(1),(B.y-uy*rb).toFixed(1)]}
 var AR='viewBox="0 0 10 10" refX="9.2" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto"';
 var svg='<svg id="sx-svg" viewBox="0 0 '+W+" "+Hh+'" width="100%" style="aspect-ratio:'+W+"/"+Hh+'" role="img" aria-label="Relationship diagram: items that are named together in the search results. The same relationships are listed under the diagram."><defs><marker id="sx-ar" '+AR+'><path class="sx-arh" d="M0 1.2 10 5 0 8.8z"/></marker><marker id="sx-ard" '+AR+'><path class="sx-arh d" d="M0 1.2 10 5 0 8.8z"/></marker><marker id="sx-arc" '+AR+'><path class="sx-arh c" d="M0 1.2 10 5 0 8.8z"/></marker><marker id="sx-aro" '+AR+'><path class="sx-arh o" d="M0 1.2 10 5 0 8.8z"/></marker></defs>';
 /* Line style says what kind of link it is: coloured = documented by a public reference; solid grey = named together and passes
    the check for chance pairings; dashed = named together, a lead only. An arrow shows who acts on whom, from the reference or
    from the wording. The text label shows on hover or when the line is selected. */
 G.edges.forEach(function(e,i){var A=byk[e.a],B=byk[e.b],ee=isEnt(A)&&isEnt(B),rl=e.s?"":relLabel(e),fk=e.s?(e.from||""):(rl&&e.rel.fromK)||"",F=fk===e.b?B:A,T=fk===e.b?A:B,p=seg(F,T),c=e.s?(e.ty==="claims"?.6:1):e.tested?.5+.4*e.cf:.26+.45*e.cf,
   cl=e.s&&e.ty==="claims",og=e.s&&/^reported/.test(e.ty||""),cls="sx-e"+(cl?" sx-cl":og?" sx-og":e.s?" sx-st":!ee?" sx-sr":e.tested?" sx-ok":" sx-tt"),sw=cl?wstep(e.w):og?1.9:e.s?2.4:wstep(e.w),
   tip=(e.s?(e.ty?e.ty+": ":""):rl?rl+" (from the wording): ":"")+F.l+(fk?" → ":" — ")+T.l+" · "+(e.s?(cl?e.w+" leak-site claim"+(e.w>1?"s":"")+", unverified":og?"reported by public sources, not proof":"documented"):e.w+" item"+(e.w>1?"s":"")+(ee?(e.tested?", passes the chance check":e.q==null?", not yet checked":", a lead"):""))+" · confidence "+band(e.cf)+(e.lift!=null&&e.lift>=1.2&&!e.s?" · "+timesTxt(e.lift)+" what chance predicts":""),
   lab=ee?(e.s?H(e.ty||""):(rl?H(rl)+" · ":"")+e.w):"",xy=' x1="'+p[0]+'" y1="'+p[1]+'" x2="'+p[2]+'" y2="'+p[3]+'"';
  svg+='<g class="sx-eg"><line class="'+cls+'" data-i="'+i+'" data-a="'+H(e.a)+'" data-b="'+H(e.b)+'" style="--c:'+c.toFixed(2)+'"'+xy+' stroke-width="'+sw.toFixed(1)+'"'+(fk?' marker-end="url(#sx-ar'+(cl?"c":og?"o":e.s?"d":"")+')"':"")+'/><line class="sx-eh" data-i="'+i+'"'+xy+'><title>'+H(tip)+'</title></line>'+(lab?'<text class="sx-ew" data-i="'+i+'" x="'+((+p[0]+ +p[2])/2).toFixed(1)+'" y="'+((+p[1]+ +p[3])/2-4).toFixed(1)+'" text-anchor="middle">'+lab+'</text>':"")+'</g>'});
 (LS("argos.dl.links")||[]).forEach(function(p){var A=byk[mig(p[0])],B=byk[mig(p[1])];if(A&&B)svg+='<line class="sx-usl" x1="'+A.x.toFixed(1)+'" y1="'+A.y.toFixed(1)+'" x2="'+B.x.toFixed(1)+'" y2="'+B.y.toFixed(1)+'"><title>Linked by you: '+H(A.l+" — "+B.l)+'</title></line>'});
 N.forEach(function(n,i){var T=TYPES[n.k===G.qk&&n.t==="q"?"q":n.t]||TYPES.q,lab=n.l.length>(W<520?15:26)?n.l.slice(0,(W<520?14:25))+"…":n.l,ci=ui.clus?CL.cid[n.k]:null,fill=ci!=null?CPAL[ci%8]:T.c,cls="sx-n sx-h"+(n.hop||1)+(ui.pins[n.k]?" pin":"")+(ui.msel&&ui.msel[n.k]?" sel":"")+(ui.hlnew&&prevSet&&newN.indexOf(n)>=0?" nw":"")+(ui.thin&&n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&!n.doc&&n.rec.length&&srcCount(G,n)<=1?" thin":"")+(ui.clus&&brk[n.k]?" br":"");svg+='<g class="'+cls+'" data-k="'+H(n.k)+'" tabindex="0" role="button" aria-label="'+H(T.n+": "+n.l+", named in "+n.n+" items")+'"><circle cx="'+n.x.toFixed(1)+'" cy="'+n.y.toFixed(1)+'" r="'+n.r.toFixed(1)+'" fill="'+fill+'" fill-opacity="'+(n.k===G.qk?.95:n.t==="it"?.5:.9)+'" stroke="'+(n.k===G.qk?"#fff":"rgba(0,0,0,.45)")+'" stroke-width="'+(n.k===G.qk?3:1)+'"/><text class="sx-tl" x="'+n.x.toFixed(1)+'" y="'+(n.y+4).toFixed(1)+'" text-anchor="middle">'+T.l+'</text><text class="sx-lb'+(n.lh?" lh":"")+'" x="'+n.lp[3].toFixed(1)+'" y="'+n.lp[4].toFixed(1)+'" text-anchor="'+n.lp[2]+'">'+(n.t==="it"?"":H(lab))+'</text><title>'+H(n.l)+'</title></g>'});
 svg+="</svg>";
 var present={};N.forEach(function(n){present[n.t==="q"?"q":n.t]=1});
 var ln=function(c,arrow){return'<svg class="sx-ln" viewBox="0 0 34 10" width="34" height="10" aria-hidden="true"><line class="sx-e '+c+'" style="--c:.9" x1="1" y1="5" x2="'+(arrow?31:33)+'" y2="5" stroke-width="2.2"'+(arrow?' marker-end="url(#sx-kr'+(c==="sx-st"?"d":c==="sx-cl"?"c":c==="sx-og"?"o":"")+')"':"")+'/></svg>'};
 var leg='<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>'+["","d","c","o"].map(function(x){return'<marker id="sx-kr'+x+'" '+AR+'><path class="sx-arh'+(x?" "+x:"")+'" d="M0 1.2 10 5 0 8.8z"/></marker>'}).join("")+'</defs></svg><div class="sx-leg">'+Object.keys(TYPES).filter(function(k){return present[k]&&k!=="q"}).map(function(k){return'<span><i style="background:'+TYPES[k].c+'">'+TYPES[k].l+'</i>'+H(TYPES[k].n)+"</span>"}).join("")+'<span><i style="background:'+TYPES.q.c+';outline:2px solid #fff;outline-offset:-2px">?</i>Centre: your search</span></div>'
  +'<ul class="sx-lnk"><li>'+ln("sx-st",1)+'Documented by a public reference (MITRE ATT&amp;CK, CISA). Hover for its type.</li>'+(G.edges.some(function(e){return e.s&&/^reported/.test(e.ty||"")})?'<li>'+ln("sx-og",1)+'Reported by public sources: the country an actor is said to operate from, or the state said to sponsor it (MISP, ThreatActor.info). A report, not proof.</li>':"")+(G.edges.some(function(e){return e.s&&e.ty==="claims"})?'<li>'+ln("sx-cl",1)+'Leak-site claim by a ransomware group against a country or sector. Unverified.</li>':"")+'<li>'+ln("sx-ok")+'Named together, and passes the check for chance pairings.</li><li>'+ln("sx-tt")+'Named together: a lead. Too few items, or no more often than chance.</li><li>'+ln("sx-tt",1)+'Arrow: who acts on whom, from the reference or from the wording.</li><li>'+ln("sx-sr")+'Thin line to your search'+(ui.noSrc?"":" or a data source")+': named in the results.</li></ul>'
  +'<p class="sx-m">Thicker means more separate items: 1, 2 to 4, 5 to 9, 10 to 19, 20 or more. Copies of one article count once. Fainter means lower confidence. On the timeline, a line thickens as items add up and fades to dots when nothing new came in the four weeks before the date.</p>'
  +(G0.cal?'<p class="sx-m"><b>How often each band is right.</b> '+H(AF.calText(G0.cal))+'</p>':"");
 var dirTxt=function(e){var rl=e.s?"":relLabel(e),fk=e.s?(e.from||""):(rl&&e.rel.fromK)||"",F=fk===e.b?byk[e.b]:byk[e.a],T=fk===e.b?byk[e.a]:byk[e.b];return H(F.l)+(fk?" → ":" and ")+H(T.l)+": "+(e.s?(e.ty==="claims"?"claims (leak site, unverified)":H(e.ty)+" ("+docWord(e)+")"):(rl?H(rl)+" (from the wording), ":"")+"named together in "+e.w+" item"+(e.w>1?"s":"")+(isEnt(F)&&isEnt(T)&&!e.star?(e.tested?", passes the chance check":", a lead"):""))+", confidence "+band(e.cf)};
 var lst=G.edges.slice().sort(function(a,b){return b.cf-a.cf}).slice(0,40).map(function(e){return"<li>"+dirTxt(e)+"</li>"}).join("");
 var tp={};G0.nodes.forEach(function(n){if(n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&TYPES[n.t])tp[n.t]=1});
 var chips=Object.keys(tp).map(function(t){return'<button type="button" class="sx-chip" data-t="'+t+'" aria-pressed="'+(!ui.hide[t])+'">'+H(t==="lm"?"Model-tagged":TYPES[t].n)+'</button>'}).join("");
 var crumb=CR.length?'<div class="sx-crumb sx-m">Came from: '+CR.map(function(c,i){return'<button type="button" class="sx-chip" data-c="'+i+'">'+H(c.length>24?c.slice(0,23)+"…":c)+'</button> › '}).join("")+'<b>'+H(CURQ)+'</b></div>':"";
 var W2=LS("argos.dl.watch")||[],watched=W2.some(function(x){return x.q===CURQ});
 var newbar="";if(G0.prev){var pd=new Date(G0.prev.t).toISOString().slice(0,10),nr=G0.evid.filter(function(r){return r.d&&r.d>pd}).length;newbar='<div class="sx-new sx-m"><b>Since you last searched this ('+H(new Date(G0.prev.t).toLocaleString())+'):</b> '+newN.length+' new item'+(newN.length===1?"":"s")+' in the diagram, '+nr+' record'+(nr===1?"":"s")+' dated after then. '+(newN.length?'<button type="button" class="sx-chip" id="sx-hln" aria-pressed="'+(!!ui.hlnew)+'">Highlight what is new</button>':"")+'</div>'}else if(G0.firstTime)newbar='<div class="sx-new sx-m">First time you have searched this. Argos will mark what changed the next time you look.</div>';
 /* counts: what is shown out of what was found */
 var nEnt=N.filter(function(n){return isEnt(n)&&n.k!==G.qk}).length,lk=G.edges.filter(function(e){return isEnt(byk[e.a])&&isEnt(byk[e.b])&&e.a!==G.qk&&e.b!==G.qk}),nCl=lk.filter(function(e){return e.s&&e.ty==="claims"}).length,nOg=lk.filter(function(e){return e.s&&/^reported/.test(e.ty||"")}).length,nDoc=lk.filter(function(e){return e.s}).length-nCl-nOg,nOk=lk.filter(function(e){return!e.s&&e.tested}).length,tot=G0.total||{ents:nEnt,below:0};
 var count='<p class="sx-count sx-m" id="sx-count">Showing <b>'+nEnt+"</b> of "+fmtN(Math.max(tot.ents,nEnt))+" names found and <b>"+lk.length+"</b> link"+(lk.length===1?"":"s")+" between them: "+nDoc+" documented"+(nOg?", "+nOg+" reported by public sources (origin or sponsor)":"")+(nCl?", "+nCl+" leak-site claim"+(nCl>1?"s":""):"")+", "+nOk+" named together that pass the chance check, "+(lk.length-nDoc-nCl-nOg-nOk)+" named together that are leads."+(tot.below?" "+tot.below+" pair"+(tot.below>1?"s were":" was")+" left out for appearing together no more often than chance.":"")+(G0.corp?"":' <span id="sx-cst">Links are still being checked against the rest of the data.</span>')+"</p>";
 var moreOn=Object.keys(ui.hide).filter(function(k){return ui.hide[k]&&k!=="st"&&tp[k]}).length+(ui.minw>1?1:0)+(ui.clus?1:0)+(ui.thin?1:0)+(ui.mode?1:0)+(ui.noSrc?0:1)+(ui.an?1:0);
 var bar='<div class="sx-tb" role="toolbar" aria-label="Graph view"><div class="sx-depth" role="group" aria-label="How many steps of connections to show">'+[1,2,3].map(function(d){return'<button type="button" data-d="'+d+'" aria-pressed="'+(d===depth)+'">'+['1 · Direct','2 · Secondary','3 · Tertiary'][d-1]+'</button>'}).join('')+'</div>'
  +'<div class="sx-seg" role="group" aria-label="Time window"><span class="sx-m">Time</span>'+[[0,"All"],[7,"7 d"],[30,"30 d"],[90,"90 d"]].map(function(p){return'<button type="button" class="sx-chip" data-days="'+p[0]+'" aria-pressed="'+(ui.days===p[0])+'"'+(p[0]?' aria-label="Last '+p[0]+' days"':"")+'>'+p[1]+'</button>'}).join("")+'</div>'
  +'<button type="button" class="sx-chip" id="sx-strong" aria-pressed="'+(!!ui.strong)+'" title="Show only documented links and links that pass the check for chance pairings">Tested only</button><button type="button" class="sx-chip" id="sx-mtb" aria-expanded="'+(!!ui.more)+'" aria-controls="sx-mt">More tools'+(moreOn?' <span class="sx-badge">'+moreOn+" on</span>":"")+'</button><span class="sx-sp"></span>'
  +'<div class="sx-zoom" role="group" aria-label="Zoom"><button type="button" class="sx-chip" id="sx-zo" aria-label="Zoom out">－</button><button type="button" class="sx-chip" id="sx-zi" aria-label="Zoom in">＋</button><button type="button" class="sx-chip" id="sx-zr">Fit</button></div></div>'
  +'<div class="sx-hint sx-m"><span id="sx-dst">'+(depth>1?'Lighter circles are one more step away from your search. ':'')+'</span><span id="sx-pathm">'+(ui.mode==="path"?"Click the first item, then the second.":"")+'</span>'+(ui.days?'<span>Undated items (satellites, reference data) are left out while a time filter is on.</span>':"")+'</div>';
 var more='<div class="sx-mt" id="sx-mt"'+(ui.more?"":" hidden")+'>'
  +'<div class="sx-tools" role="group" aria-label="Show or hide kinds of items"><span class="sx-m">Show:</span>'+chips+'<button type="button" class="sx-chip" data-pre="cyber">Cyber only</button><button type="button" class="sx-chip" data-pre="all">All kinds</button><button type="button" class="sx-chip" id="sx-src" aria-pressed="'+(!ui.noSrc)+'" title="Show or hide the data-source circles and individual records">Data sources</button><button type="button" class="sx-chip" id="sx-multib" aria-pressed="'+(ui.mode==="multi")+'" title="Click circles to select any number. On a computer you can also hold Shift and click.">Select several</button>'+((LS("argos.dl.block")||[]).length?'<button type="button" class="sx-chip" id="sx-unblk">Restore '+(LS("argos.dl.block")||[]).length+' hidden tag(s)</button>':"")+'</div>'
  +'<div class="sx-tools"><label class="sx-m">Links backed by at least <input type="range" id="sx-minw" min="1" max="'+mx+'" value="'+Math.min(ui.minw,mx)+'" aria-label="Minimum number of items behind a link"> <b id="sx-minv">'+Math.min(ui.minw,mx)+'</b> item(s)</label><button type="button" class="sx-chip" id="sx-clus" aria-pressed="'+(!!ui.clus)+'">Colour by cluster</button><button type="button" class="sx-chip" id="sx-thin" aria-pressed="'+(!!ui.thin)+'">Mark thin evidence</button><button type="button" class="sx-chip" id="sx-pathb" aria-pressed="'+(ui.mode==="path")+'">Find path between two items</button><button type="button" class="sx-chip" id="sx-analyze" aria-pressed="'+(!!ui.an)+'">Analyze network</button></div>'
  +'<div class="sx-tools"><button type="button" class="sx-chip" id="sx-watchb" aria-pressed="'+watched+'">'+(watched?"Watching":"Watch this search")+'</button><button type="button" class="sx-chip" id="sx-savei">Save investigation</button><button type="button" class="sx-chip" id="sx-link">Copy link to this view</button><button type="button" class="sx-chip" id="sx-brief">Write briefing</button><button type="button" class="sx-chip" id="sx-dpng">Download image</button><button type="button" class="sx-chip" id="sx-dcsv">Download CSV</button><button type="button" class="sx-chip" id="sx-djson">Download JSON</button></div></div>';
 host.innerHTML=crumb+newbar+'<div class="sx-wb'+(two?" two":"")+'"'+(two?' style="--side:'+SIDE+'px"':"")+'><div class="sx-main"><h3 class="a-sr">How these results relate</h3>'+bar+more+'<div id="sx-an" aria-live="polite"></div>'+(G.edges.length?"":'<p class="sx-m">No links meet the current filters. Lower the minimum, widen the time window or show more kinds.</p>')+svg+'<div id="sx-tlw"></div>'+count+'</div>'
  +'<aside class="sx-side" aria-label="Evidence and key"'+(two?' style="max-height:'+(Hh+128)+'px"':"")+'><div id="sx-ev" class="sx-evp" aria-live="polite"></div><div id="sx-sel"></div><div id="sx-pins"></div><details class="sx-key"'+(two?" open":"")+'><summary>Key</summary>'+leg+'</details></aside></div>'
  +'<div id="sx-sug"></div><div id="sx-emg"></div><div id="sx-brief-o"></div><div id="sx-ins"></div><details class="sx-lst"><summary>Show the relationships as a list</summary><ul>'+lst+'</ul></details><p class="sx-m">'+(D2&&D2._llmSeen?"L circles come from the local Llama model, which tags news items with organisations, people and places. Each name was kept only if it appears in the item text as a whole word; "+(D2._llmDrop||0)+" of "+D2._llmSeen+" model tags were dropped because the text does not contain them. Model tags still make mistakes, so check the evidence. ":"")+'A name is matched as a whole word against reference lists (MITRE ATT&amp;CK, CISA KEV, the ransomware and malware feeds, country names), and different spellings of one thing are merged into one circle. A one-word name that is also an everyday word is kept only when the text around it is about cyber activity. Documented links come from MITRE ATT&amp;CK and CISA reference data. Being named together is not proof that two things are connected: check the evidence.</p>';
 var mtb=$("sx-mtb");if(mtb)mtb.onclick=function(){ui.more=ui.more?0:1;$("sx-mt").hidden=!ui.more;mtb.setAttribute("aria-expanded",!!ui.more)};
 var svgel=$("sx-svg"),ev=$("sx-ev"),re=function(){hashW();drawGraph(G0,host,D2,depth)};
 function hashW(){try{history.replaceState(null,"",stateHash(CURQ,depth,ui))}catch(e){}}
 ui.z=ui.z||1;if(ui.cx==null){ui.cx=W/2;ui.cy=Hh/2}
 function applyVB(){var z=Math.max(1,Math.min(8,ui.z)),w=W/z,h=Hh/z;ui.z=z;ui.cx=Math.max(w/2,Math.min(W-w/2,ui.cx));ui.cy=Math.max(h/2,Math.min(Hh-h/2,ui.cy));svgel.setAttribute("viewBox",(ui.cx-w/2).toFixed(1)+" "+(ui.cy-h/2).toFixed(1)+" "+w.toFixed(1)+" "+h.toFixed(1));svgel.style.touchAction=z>1?"none":"";svgel.style.cursor=z>1?"grab":""}
 function zoomAt(f,fx,fy){ui.auto=false;var z0=ui.z,w0=W/z0,h0=Hh/z0,px=ui.cx-w0/2+fx*w0,py=ui.cy-h0/2+fy*h0,z1=Math.max(1,Math.min(8,z0*f)),w1=W/z1,h1=Hh/z1;ui.z=z1;ui.cx=px-fx*w1+w1/2;ui.cy=py-fy*h1+h1/2;applyVB()}
 function fit(){var x0=1e9,x1=-1e9,y0=1e9,y1=-1e9;N.forEach(function(n){var lw=n.t==="it"?0:Math.min(n.l.length,W<520?15:26)*3.4;x0=Math.min(x0,n.x-n.r-Math.max(6,lw));x1=Math.max(x1,n.x+n.r+Math.max(6,lw));y0=Math.min(y0,n.y-n.r-6);y1=Math.max(y1,n.y+n.r+(n.t==="it"?6:22))});var bw=(x1-x0)*1.04,bh=(y1-y0)*1.04;ui.z=Math.max(1,Math.min(8,W/bw,Hh/bh));ui.cx=(x0+x1)/2;ui.cy=(y0+y1)/2}
 if(ui.auto!==false)fit();applyVB();
 svgel.addEventListener("wheel",function(e){e.preventDefault();var r=svgel.getBoundingClientRect();zoomAt(e.deltaY<0?1.25:.8,(e.clientX-r.left)/r.width,(e.clientY-r.top)/r.height)},{passive:false});
 $("sx-zi").onclick=function(){zoomAt(1.5,.5,.5)};$("sx-zo").onclick=function(){zoomAt(1/1.5,.5,.5)};$("sx-zr").onclick=function(){ui.auto=true;fit();applyVB()};
 var drag=null,moved=false;
 svgel.addEventListener("pointerdown",function(e){if(ui.z<=1||e.button>0)return;drag={x:e.clientX,y:e.clientY,cx:ui.cx,cy:ui.cy,id:e.pointerId};moved=false});
 svgel.addEventListener("pointermove",function(e){if(!drag)return;var dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(!moved&&Math.abs(dx)+Math.abs(dy)<5)return;if(!moved){moved=true;ui.auto=false;try{svgel.setPointerCapture(drag.id)}catch(x){}svgel.style.cursor="grabbing"}var r=svgel.getBoundingClientRect(),w=W/ui.z,h=Hh/ui.z;ui.cx=drag.cx-dx*w/r.width;ui.cy=drag.cy-dy*h/r.height;applyVB()});
 var endDrag=function(){drag=null;svgel.style.cursor=ui.z>1?"grab":"";setTimeout(function(){moved=false},0)};
 svgel.addEventListener("pointerup",endDrag);svgel.addEventListener("pointercancel",endDrag);
 svgel.addEventListener("click",function(e){if(moved){e.stopPropagation();e.preventDefault()}},true);
 [].forEach.call(host.querySelectorAll(".sx-depth button"),function(b){b.onclick=async function(){var d=+b.getAttribute("data-d"),st=$("sx-dst");if(d>(G0.autoHop||1)){st.textContent="Expanding connections…";try{for(var h=(G0.autoHop||1)+1;h<=d;h++)await expandGraph(G0,D2,h)}catch(e){}}G0.depth=d;G0.want=d;depth=d;hashW();drawGraph(G0,host,D2,d)}});
 [].forEach.call(host.querySelectorAll("[data-t]"),function(b){b.onclick=function(){var t=b.getAttribute("data-t");ui.hide[t]=!ui.hide[t];re()}});
 [].forEach.call(host.querySelectorAll("[data-pre]"),function(b){b.onclick=function(){ui.hide={};if(b.getAttribute("data-pre")==="cyber"){["co","sc","st","lm","ip"].forEach(function(t){ui.hide[t]=1});ui.noSrc=1}else ui.noSrc=0;re()}});
 $("sx-src").onclick=function(){ui.noSrc=ui.noSrc?0:1;re()};$("sx-multib").onclick=function(){ui.mode=ui.mode==="multi"?"":"multi";re()};var ub=$("sx-unblk");if(ub)ub.onclick=function(){LS("argos.dl.block",[]);re()};
 [].forEach.call(host.querySelectorAll("[data-days]"),function(b){b.onclick=function(){ui.days=+b.getAttribute("data-days");re()}});
 [].forEach.call(host.querySelectorAll("[data-c]"),function(b){b.onclick=function(){var i=+b.getAttribute("data-c"),t=CR[i];CR=CR.slice(0,i);viaNode=2;$("sx-q").value=t;run(t)}});
 var sl=$("sx-minw");sl.oninput=function(){$("sx-minv").textContent=sl.value};sl.onchange=function(){ui.minw=+sl.value;re()};
 $("sx-strong").onclick=function(){ui.strong=ui.strong?0:1;re()};$("sx-clus").onclick=function(){ui.clus=ui.clus?0:1;re()};$("sx-thin").onclick=function(){ui.thin=ui.thin?0:1;re()};
 var hlb=$("sx-hln");if(hlb)hlb.onclick=function(){ui.hlnew=ui.hlnew?0:1;re()};   // named hlb so it no longer overwrites the hl() highlighter below
 $("sx-pathb").onclick=function(){ui.mode=ui.mode==="path"?"":"path";ui.pa=ui.pb=null;re()};
 function runAn(){var h=$("sx-an");if(!h)return;if(window.sxAnalyze)window.sxAnalyze(G,byk,h,TYPES);else h.innerHTML='<p class="sx-m">The analysis tools did not load.</p>'}
 $("sx-analyze").onclick=function(){ui.an=ui.an?0:1;this.setAttribute("aria-pressed",!!ui.an);if(ui.an)runAn();else $("sx-an").innerHTML=""};if(ui.an)runAn();
 $("sx-watchb").onclick=function(){var Wl=LS("argos.dl.watch")||[],i=-1;Wl.forEach(function(x,j){if(x.q===CURQ)i=j});if(i>=0)Wl.splice(i,1);else Wl.push({q:CURQ,t:Date.now()});LS("argos.dl.watch",Wl);var on=i<0;this.setAttribute("aria-pressed",on);this.textContent=on?"Watching":"Watch this search";renderWatch()};
 $("sx-savei").onclick=function(){var inv=LS("argos.dl.inv")||[];inv.unshift({name:CURQ+" · "+new Date().toISOString().slice(0,10),h:stateHash(CURQ,depth,ui),t:Date.now()});LS("argos.dl.inv",inv.slice(0,30));renderInv();this.textContent="Saved";var b=this;setTimeout(function(){b.textContent="Save investigation"},1600)};
 $("sx-link").onclick=function(){hashW();var b=this,u=location.href;(navigator.clipboard?navigator.clipboard.writeText(u):Promise.reject()).then(function(){b.textContent="Link copied"},function(){b.textContent="Copy it from the address bar"});setTimeout(function(){b.textContent="Copy link to this view"},2000)};
 $("sx-brief").onclick=function(){var md=briefing(G,CL,ui,CURQ),o=$("sx-brief-o");o.innerHTML='<details class="sx-lst" open><summary>Briefing (every claim has a numbered source)</summary><textarea class="sx-ta" readonly rows="16" aria-label="Briefing text">'+H(md)+'</textarea><div class="sx-tools"><button type="button" class="sx-chip" id="sx-bcopy">Copy</button><button type="button" class="sx-chip" id="sx-bdl">Download as Markdown</button></div></details>';$("sx-bcopy").onclick=function(){var b=this;(navigator.clipboard?navigator.clipboard.writeText(md):Promise.reject()).then(function(){b.textContent="Copied"},function(){var t=o.querySelector("textarea");t.select();b.textContent="Select and copy"});setTimeout(function(){b.textContent="Copy"},1600)};$("sx-bdl").onclick=function(){dl(fname(CURQ+" briefing","md"),"text/markdown;charset=utf-8",md)};o.scrollIntoView({block:"nearest"})};
 function ptsOf(e){return(e.rec||[]).map(function(i){var r=G.evid[i];return r?{title:r.t,source:r.g,url:r.u||"",date:r.d||""}:null}).filter(Boolean)}
 $("sx-dpng").onclick=function(){pngOf(svgel,fname(CURQ,"png"),"Argos Sentinel · Data Lab · "+CURQ+" · "+new Date().toISOString().slice(0,10)+" · links are items naming both, not proof")};
 $("sx-dcsv").onclick=function(){var rows=[["from","from_kind","to","to_kind","link","link_type","confidence","items","step","example_titles","example_urls","first_seen","last_seen","publishers","publisher_count","acts_from","wording_type","wording_items","denials","passes_chance_check","times_chance","items_with_both_in_all_data"]];G.edges.forEach(function(e){var A=byk[e.a],B=byk[e.b],ev2=ptsOf(e).slice(0,3),mm=emeta(G,e),rl=e.rel||{},fk=e.s?(e.from||""):(rl.fromK||"");rows.push([A.l,TYPES[A.t]?TYPES[A.t].n:A.t,B.l,TYPES[B.t]?TYPES[B.t].n:B.t,e.s?"documented: "+e.lab:"named together",e.ty||"named together",band(e.cf)+" "+Math.round(e.cf*100)+"%",e.w,Math.max(A.hop||1,B.hop||1),ev2.map(function(x){return x.title}).join(" | "),ev2.map(function(x){return x.url}).join(" | ")||e.src||"",mm.fs,mm.ls,mm.sr.join(" | "),e.s?"":(e.pubs||mm.sr.length),fk&&byk[fk]?byk[fk].l:"",rl.n?rl.ty:"",rl.n||"",rl.denied||"",e.s?"":e.q==null?"not checked":e.tested?"yes":"no",e.lift!=null&&!e.s?e.lift.toFixed(2):"",e.cg!=null&&!e.s?e.cg:""])});dl(fname(CURQ,"csv"),"text/csv;charset=utf-8","﻿"+rows.map(function(r){return r.map(csvCell).join(",")}).join("\r\n"))};
 $("sx-djson").onclick=function(){dl(fname(CURQ,"json"),"application/json",JSON.stringify({query:CURQ,generated:new Date().toISOString(),note:"Links are items that name both things, or documented links from a public reference. They are not proof that two things are connected. chance_check compares how often two names appear together with how often chance predicts, across all the items Argos holds, with the false-discovery rate held at 5% over the links in this graph.",steps_shown:depth,pins:ui.pins,nodes:G.nodes.map(function(n){return{id:n.k,kind:n.t,label:n.l,step:n.hop||1,items:n.n,sources:srcCount(G,n),cluster:CL.cid[n.k]!=null?CL.cid[n.k]+1:null}}),edges:G.edges.map(function(e){var mm=emeta(G,e),rl=e.rel;return{from:e.a,to:e.b,documented:!!e.s,type:e.ty||"named together",label:e.lab||null,source:e.src||null,acts_from:(e.s?e.from:rl&&rl.fromK)||null,confidence:+e.cf.toFixed(2),items:e.w,publishers:mm.sr,wording:rl&&(rl.n||rl.denied)?{type:rl.ty||null,items:rl.n,alleged:rl.alleged,denials:rl.denied,items_read:rl.of}:null,chance_check:e.s?null:e.q==null?null:{passes:!!e.tested,times_chance:e.lift==null?null:+e.lift.toFixed(2),items_with_both:e.cg,false_discovery_q:+e.q.toPrecision(3),all_items:G0.cN||null},items_per_week:e.ds&&e.ds.length?wkOf(e.ds):null,evidence:ptsOf(e).slice(0,10),first_seen:mm.fs||null,last_seen:mm.ls||null}})},null,1))};
 function clear(){[].forEach.call(svgel.querySelectorAll(".sx-n,line.sx-e"),function(x){x.classList.remove("dim","on","pick")})}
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
  P.edges.forEach(function(ei,j){var e=G.edges[ei];ids=ids.concat(e.rec);ol+="<li>"+H(byk[P.nodes[j]].l)+" — "+H(byk[P.nodes[j+1]].l)+": "+(e.s?H(e.ty)+" ("+docWord(e)+": "+H(e.lab)+")":"named together in "+e.w+" item"+(e.w>1?"s":""))+", confidence "+band(e.cf)+"</li>"});ol+="</ol>";
  showRecs("Path: "+A.l+" → "+B.l,ids,'<span class="sx-m"> '+P.edges.length+" step"+(P.edges.length>1?"s":"")+via+"</span>");var h2=ev.querySelector(".sx-eh2");if(h2)h2.insertAdjacentHTML("afterend",ol);m.textContent="Click any item to start a new path."}
 function renderPins(){var o=$("sx-pins"),ks=Object.keys(ui.pins);if(!ks.length){o.innerHTML="";return}o.innerHTML='<details class="sx-lst" open><summary>Pinned items and notes ('+ks.length+')</summary>'+ks.map(function(k,i){return'<div class="sx-pinrow"><b>'+H(ui.pins[k].l)+'</b> <input type="text" maxlength="200" data-pk="'+i+'" value="'+H(ui.pins[k].note||"")+'" placeholder="Add a note" aria-label="Note for '+H(ui.pins[k].l)+'"> <button type="button" class="sx-chip" data-pu="'+i+'">Unpin</button></div>'}).join("")+'</details>';
  [].forEach.call(o.querySelectorAll("[data-pk]"),function(inp){inp.oninput=function(){ui.pins[ks[+inp.getAttribute("data-pk")]].note=inp.value;clearTimeout(ui._hw);ui._hw=setTimeout(hashW,400)}});
  [].forEach.call(o.querySelectorAll("[data-pu]"),function(b){b.onclick=function(){var k=ks[+b.getAttribute("data-pu")];delete ui.pins[k];var g1=gOf(k);if(g1)g1.classList.remove("pin");renderPins();hashW()}})}
 function hideTag(k){var b=LS("argos.dl.block")||[];if(b.indexOf(k)<0)b.push(k);LS("argos.dl.block",b);if(ui.msel)delete ui.msel[k];hashW();re()}
 function selNodes(){return Object.keys(ui.msel||{}).filter(function(k){return byk[k]}).map(function(k){return byk[k]})}
 function hl(nodeSet,edgeSet){clear();[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(!nodeSet[m.getAttribute("data-k")])m.classList.add("dim")});[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){l.classList.add(edgeSet[+l.getAttribute("data-i")]?"on":"dim")})}
 function toggleSel(k){ui.msel=ui.msel||{};if(ui.msel[k])delete ui.msel[k];else ui.msel[k]=1;var g1=gOf(k);if(g1)g1.classList.toggle("sel",!!ui.msel[k]);renderSel()}
 function selStats(S){var ic={};S.forEach(function(n){var seen={};n.rec.forEach(function(i){if(!seen[i]){seen[i]=1;ic[i]=(ic[i]||0)+1}})});var multi=Object.keys(ic).filter(function(i){return ic[i]>=2}).map(Number).sort(function(a,b){return ic[b]-ic[a]});return{ic:ic,multi:multi,all:multi.filter(function(i){return ic[i]===S.length})}}
 var selHL=0;
 function selHighlight(S){if(S.length<2){if(selHL){clear();selHL=0}return}
  var onE={},onN={},strict=function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&n.k!==G.qk};S.forEach(function(n){onN[n.k]=1});
  for(var x=0;x<S.length;x++)for(var y=x+1;y<S.length;y++){var a=S[x].k,b=S[y].k,hit=0;G.edges.forEach(function(e,i){if((e.a===a&&e.b===b)||(e.a===b&&e.b===a)){onE[i]=1;hit=1}});
   if(!hit){var P=findPath(G,a,b,strict)||findPath(G,a,b,function(){return true});if(P){P.edges.forEach(function(i){onE[i]=1});P.nodes.forEach(function(k){onN[k]=1})}}}
  clear();selHL=1;[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){l.classList.add(onE[+l.getAttribute("data-i")]?"on":"dim")});
  [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){if(!onN[g.getAttribute("data-k")])g.classList.add("dim")})}
 function renderSel(){var o=$("sx-sel"),S=selNodes();selHighlight(S);if(!S.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Selected ('+S.length+')</summary><div class="sx-tools">'+S.map(function(n){return'<button type="button" class="sx-chip" data-rm="'+H(n.k)+'" title="Remove from selection">'+H(n.l)+' ×</button>'}).join("")+'</div><div class="sx-tools"><button type="button" class="sx-chip" id="sx-s-con">What connects them</button><button type="button" class="sx-chip" id="sx-s-among">Links among them</button><button type="button" class="sx-chip" id="sx-s-focus" aria-pressed="'+(!!ui.focus)+'">Show only these</button><button type="button" class="sx-chip" id="sx-s-pin">Pin all</button><button type="button" class="sx-chip" id="sx-s-search">Search them together</button><button type="button" class="sx-chip" id="sx-s-chart">Chart together</button><button type="button" class="sx-chip" id="sx-s-res">Send to research</button><button type="button" class="sx-chip" id="sx-s-exp">Export</button><button type="button" class="sx-chip" id="sx-s-prompt">Build article prompt</button><button type="button" class="sx-chip" id="sx-s-link">Link selected</button><button type="button" class="sx-chip" id="sx-s-unlink">Remove my links</button><button type="button" class="sx-chip" id="sx-s-clear">Clear</button></div><div id="sx-s-out" class="sx-m" aria-live="polite"></div></details>';
  var out=$("sx-s-out");
  [].forEach.call(o.querySelectorAll("[data-rm]"),function(b){b.onclick=function(){toggleSel(b.getAttribute("data-rm"))}});
  $("sx-s-res").onclick=function(){var st=selStats(S);out.innerHTML='<p>Open a dossier for one of them, or download a story-candidate file listing the items that name two or more of the selection.</p><div class="sx-tools">'+S.filter(function(n){return n.t!=="st"}).slice(0,8).map(function(n){return'<a class="sx-chip" style="text-decoration:none" target="_top" href="research.html#v=dossier&h='+encodeURIComponent("q="+encodeURIComponent(String(n.q||n.l)))+'">Dossier: '+H(n.l)+'</a>'}).join("")+'<button type="button" class="sx-chip" id="sx-s-cand">Download story candidate</button></div>';
   $("sx-s-cand").onclick=function(){var pubs={},it=st.multi.slice(0,40).map(function(i){var r=G.evid[i]||{};try{if(r.u)pubs[new URL(r.u).hostname]=1}catch(e){}return{title:r.t,url:r.u||"",date:r.d||"",group:r.g,names_in_selection:st.ic[i]}});
    dl(fname(CURQ+" story candidate","json"),"application/json",JSON.stringify({kind:"story-candidate",note:"A to-do, not a story. Open every URL yourself before citing it. Argos rules: at least two opened sources from different publishers, no unsourced claims, copy indicators exactly as a source lists them.",query:CURQ,saved:new Date().toISOString(),selected:S.map(function(n){return n.l}),distinct_publishers:Object.keys(pubs).length,meets_two_publisher_rule:Object.keys(pubs).length>=2,items:it},null,1))}};
  $("sx-s-link").onclick=function(){var ks=S.map(function(n){return n.k}),UL=LS("argos.dl.links")||[],seen={};UL.forEach(function(p){seen[p[0]+"|"+p[1]]=1});var add=0;for(var x=0;x<ks.length;x++)for(var y=x+1;y<ks.length;y++){var pr=[ks[x],ks[y]].sort();if(!seen[pr.join("|")]){UL.push(pr);add++}}LS("argos.dl.links",UL);re()};
  $("sx-s-prompt").onclick=function(){var st=selStats(S),names=S.map(function(n){return n.l}),ks={};S.forEach(function(n){ks[n.k]=n});
   var idx=(st.multi.length?st.multi:Object.keys(st.ic).map(Number).sort(function(a,b){return st.ic[b]-st.ic[a]})).slice(0,25),pubs={};
   var lines=idx.map(function(i,j){var r=G.evid[i]||{};try{if(r.u)pubs[new URL(r.u).hostname]=1}catch(e){}return(j+1)+". "+(r.t||"(untitled)")+" | "+(r.g||"")+" | "+(r.d||"n/a")+" | "+(r.u||"no URL")+" | names "+st.ic[i]+" of the selection"});
   var kn=function(n){return(TYPES[n.t]?TYPES[n.t].n:n.t)},ev1=function(r){return"    - "+(r.t||"(untitled)")+" | "+(r.g||"")+" | "+(r.d||"n/a")+" | "+(r.u||"no URL")},
   nodeBlk=S.map(function(n){var rs=(n.rec||[]).map(function(i){return G.evid[i]}).filter(Boolean),ds=rs.map(function(r){return Date.parse(r.d)}).filter(function(x){return!isNaN(x)}).sort();return"- "+n.l+" ("+kn(n)+"): "+(n.n||rs.length)+" items from "+srcCount(G,n)+" publishers"+(ds.length?", first seen "+new Date(ds[0]).toISOString().slice(0,10)+", last seen "+new Date(ds[ds.length-1]).toISOString().slice(0,10):"")}),
   eb=[],seenE={};
   for(var x=0;x<S.length;x++)for(var y=x+1;y<S.length;y++){var a1=S[x].k,b1=S[y].k,found=0;G.edges.forEach(function(e,i){if((e.a===a1&&e.b===b1)||(e.a===b1&&e.b===a1)){found=1;if(!seenE[i]){seenE[i]=1;eb.push([e,0])}}});
    if(!found){var P=findPath(G,a1,b1,function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&n.k!==G.qk})||findPath(G,a1,b1,function(){return true});if(P)P.edges.forEach(function(i){if(!seenE[i]){seenE[i]=1;eb.push([G.edges[i],1])}})}}
   var corr=eb.map(function(q){var e=q[0],A=byk[e.a],B=byk[e.b],m=emeta(G,e),rs=(e.rec||[]).map(function(i){return G.evid[i]}).filter(Boolean).slice(0,6);
    return"- "+A.l+" ("+kn(A)+") <-> "+B.l+" ("+kn(B)+")"+(q[1]?" [indirect: stepping-stone link on the shortest chain between selected points]":"")+"\n    Evidence: "+(e.s?(/^reported/.test(e.ty||"")?"reported by public sources, not proof (":"documented by a public reference (")+(e.lab||e.ty||"reference")+")":e.w+" item"+(e.w===1?"":"s")+" name both")+"; confidence "+band(e.cf)+" ("+Math.round(e.cf*100)+"%)"+(e.lift!=null?"; "+(e.lift>=1.2?e.lift.toFixed(1)+"x more often than chance":"about as often as chance"):"")+(m.fs?"; seen "+m.fs+" to "+m.ls:"")+(m.sr.length?"; feeds: "+m.sr.slice(0,6).join(", "):"")+(rs.length?"\n    Items naming both:\n"+rs.map(ev1).join("\n"):"")});
   var allI={};eb.forEach(function(q){(q[0].rec||[]).forEach(function(i){allI[i]=1})});idx.forEach(function(i){allI[i]=1});var uSeen={},urls=[];Object.keys(allI).map(Number).forEach(function(i){var r=G.evid[i];if(r&&r.u&&!uSeen[r.u]){uSeen[r.u]=1;urls.push((urls.length+1)+". "+r.u+"  ("+(r.t||"untitled").slice(0,90)+(r.g?", "+r.g:"")+(r.d?", "+r.d:"")+")")}});
   var ARG="ARGOS SENTINEL LINKS:\n- Code and data: https://github.com/Whittford-inc/argos-sentinel\n- Data repositories: https://github.com/Whittford-inc/argos-sentinel-data and https://github.com/Whittford-inc/ARGOS-Data\n- Live site: https://whittford-inc.github.io/argos-sentinel/\n- This Data Lab view: https://whittford-inc.github.io/argos-sentinel/datalab.html"+(location.hash||"")+"\n\n";
   var mine=(LS("argos.dl.links")||[]).filter(function(p){return ks[p[0]]&&ks[p[1]]}).map(function(p){return"- "+ks[p[0]].l+" <-> "+ks[p[1]].l});
   var auto=G.edges.filter(function(e){return ks[e.a]&&ks[e.b]}).map(function(e){return"- "+ks[e.a].l+" <-> "+ks[e.b].l+": "+(e.s?docWord(e)+" ("+(e.lab||e.ty||"public reference")+")":e.w+" item"+(e.w===1?"":"s")+" name both")+(e.lift!=null&&e.lift>=1.2?", "+e.lift.toFixed(1)+"x more often than chance":"")});
   var t=ARG+"You are helping me write an article for Argos Sentinel, a personal open-source threat-intelligence site.\n\nSUBJECT: how these are connected: "+names.join("; ")+".\nSearch context in the Data Lab: "+CURQ+"\n\nTHE SELECTED POINTS:\n"+nodeBlk.join("\n")+"\n\nCORRELATED DATA BETWEEN THEM (what the Data Lab found linking the points, with the items behind each link):\n"+(corr.length?corr.join("\n"):"- no direct or indirect links found in what is shown")+"\n\nLINKS I CHOSE TO MAKE:\n"+(mine.length?mine.join("\n"):"- none marked")+"\n\nLINKS THE DATA SHOWS BETWEEN THEM (a link means items name both things, or a public reference documents it; it is not proof):\n"+(auto.length?auto.join("\n"):"- none found")+"\n\nSOURCE ITEMS (title | feed | date | URL | how many selected names it mentions). "+Object.keys(pubs).length+" distinct publisher"+(Object.keys(pubs).length===1?"":"s")+" here:\n"+(lines.length?lines.join("\n"):"- no items")+"\n\nALL NEWS URLS BEHIND THE LINKS ("+urls.length+" unique, open each one before citing):\n"+(urls.length?urls.join("\n"):"- none")+"\n\nRULES:\n- Use only facts that appear in the items above. Open each URL yourself before relying on it. Say so plainly if you cannot.\n- Every claim gets a numbered source. At least two sources from different publishers for any central claim; otherwise label it unconfirmed.\n- Do not claim two things are connected just because an item names both. State what the item actually says, and where a link is only co-mention, say that.\n- Copy indicators of compromise exactly as a source lists them. Do not add, fix or guess any.\n- No speculation about attribution beyond what a source states. Mark what is assessment versus reported fact.\n\nTASK: Write a clear, technical article (about 600-900 words): a headline, a 2-sentence summary, what happened, how the selected items connect (and how strong the evidence is), what is still unknown, and a numbered source list. Plain language, no hype, no filler.";
   out.innerHTML='<p>Prompt built from your selection ('+S.length+' items, '+idx.length+' source items). Edit it, then paste it into Claude or any assistant.</p><textarea class="sx-ta" id="sx-pt" rows="16" aria-label="Article prompt"></textarea><div class="sx-tools"><button type="button" class="sx-chip" id="sx-pcopy">Copy</button><button type="button" class="sx-chip" id="sx-pdl">Download .txt</button></div>';
   var ta=$("sx-pt");ta.value=t;$("sx-pcopy").onclick=function(){ta.select();var ok=false;try{ok=document.execCommand("copy")}catch(e){}try{if(navigator.clipboard)navigator.clipboard.writeText(ta.value)}catch(e){}this.textContent=ok?"Copied":"Copy (press Ctrl+C if blocked)"};
   $("sx-pdl").onclick=function(){dl(fname(CURQ+" article prompt","txt"),"text/plain",ta.value)}};
  $("sx-s-unlink").onclick=function(){LS("argos.dl.links",[]);re()};
  $("sx-s-clear").onclick=function(){ui.msel={};ui.focus=0;re()};
  $("sx-s-focus").onclick=function(){ui.focus=ui.focus?0:1;re()};
  $("sx-s-con").onclick=function(){var ks={};S.forEach(function(n){ks[n.k]=1});var cnt={},eset={};G.edges.forEach(function(e,i){var o2=ks[e.a]&&!ks[e.b]?e.b:ks[e.b]&&!ks[e.a]?e.a:null;if(o2&&byk[o2]&&byk[o2].t!=="it"&&byk[o2].t!=="hub"&&o2!==G.qk){(cnt[o2]=cnt[o2]||{})[ks[e.a]?e.a:e.b]=1}});
   var com=Object.keys(cnt).map(function(k){return[byk[k],Object.keys(cnt[k]).length,k]}).filter(function(x){return x[1]>=2}).sort(function(a,b){return b[1]-a[1]||b[0].n-a[0].n}).slice(0,12),cs={};com.forEach(function(x){cs[x[2]]=1});
   G.edges.forEach(function(e,i){if((ks[e.a]&&(cs[e.b]||ks[e.b]))||(ks[e.b]&&cs[e.a]))eset[i]=1});var ns2={};S.forEach(function(n){ns2[n.k]=1});com.forEach(function(x){ns2[x[2]]=1});hl(ns2,eset);
   var st=selStats(S);out.innerHTML='<p>'+(st.all.length?st.all.length+' item'+(st.all.length>1?"s":"")+' name all '+S.length+' of them. ':'No single item names all '+S.length+' of them. ')+st.multi.length+' item'+(st.multi.length===1?"":"s")+' name at least two.</p>'+(com.length?'<p>Also linked to at least two of them: '+com.map(function(x){return H(x[0].l)+" ("+x[1]+" of "+S.length+")"}).join(" · ")+'.</p>':'<p>No other circle is linked to two or more of them at this depth. Try 2 · Secondary.</p>');
   showRecs("Items naming at least two of the selected",st.multi.slice(0,60),'<span class="sx-m"> most selected names first</span>')};
  $("sx-s-among").onclick=function(){var ks={};S.forEach(function(n){ks[n.k]=1});var eset={},ids=[],li=[];G.edges.forEach(function(e,i){if(ks[e.a]&&ks[e.b]){eset[i]=1;ids=ids.concat(e.rec);li.push(H(byk[e.a].l)+" — "+H(byk[e.b].l)+": "+(e.s?H(e.ty)+" ("+docWord(e)+")":"named together in "+e.w+" item"+(e.w>1?"s":"")))}});hl(ks,eset);
   out.innerHTML=li.length?'<ul style="margin:4px 0 4px 18px;padding:0"><li>'+li.join("</li><li>")+'</li></ul>':'<p>None of the selected items are linked to each other at this depth, minimum and time window.</p>';if(ids.length)showRecs("Items linking the selected",ids)};
  $("sx-s-pin").onclick=function(){S.forEach(function(n){if(n.t!=="st"&&n.t!=="it"&&n.t!=="hub"&&n.k!==G.qk){ui.pins[n.k]={l:n.l,note:""};var g1=gOf(n.k);if(g1)g1.classList.add("pin")}});renderPins();hashW();out.textContent="Pinned. Add notes under Pinned items."};
  $("sx-s-search").onclick=function(){var q=S.map(function(n){return'"'+String(n.q||n.l).replace(/"/g,"")+'"'}).join(" ");viaNode=1;$("sx-q").value=q;run(q);$("sx-q").scrollIntoView({block:"center"})};
  $("sx-s-chart").onclick=function(){if(!window.dlPickMany){out.textContent="The chart is not available on this page.";return}var c=window.dlPickMany(S.map(function(n){return n.l}));out.textContent=c?"Added "+c+" matching series to the chart in Explore and overlay.":"No chart series has a matching name. Series exist for countries, ransomware and some feeds."};
  $("sx-s-exp").onclick=function(){var st=selStats(S),ks={};S.forEach(function(n){ks[n.k]=1});var lk=G.edges.filter(function(e){return ks[e.a]&&ks[e.b]}).map(function(e){return{from:byk[e.a].l,to:byk[e.b].l,type:e.ty||"named together",items:e.w}});
   var it=st.multi.map(function(i){var r=G.evid[i]||{};return{names_in_selection:st.ic[i],title:r.t,url:r.u||"",date:r.d||"",source:r.g}});
   dl(fname(CURQ+" selection","json"),"application/json",JSON.stringify({query:CURQ,generated:new Date().toISOString(),note:"Links are items that name both things. They are not proof that two things are related.",selected:S.map(function(n){return{label:n.l,kind:n.t,items:n.n}}),links_among_selected:lk,items_naming_two_or_more:it},null,1))}}
 function edgeSrc(e){if(e.pubs!=null)return e.pubs;var q={};e.rec.forEach(function(i){var r=G.evid[i];if(r)q[AF.pub(r)]=1});return Object.keys(q).length}
 function renderSug(){var o=$("sx-sug");if(!o)return;var ok=function(n){return n&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"&&n.k!==G.qk};
  var L=G.edges.map(function(e,i){return[e,i]}).filter(function(x){var e=x[0];return ok(byk[e.a])&&ok(byk[e.b])&&(e.s||e.tested||(e.w>=2&&edgeSrc(e)>=2))}).map(function(x){var e=x[0];return[e,x[1],(e.lift==null?1:Math.min(e.lift,8))*e.cf*(e.s?1.2:e.tested?1.5:.6)]}).sort(function(a,b){return b[2]-a[2]}).slice(0,6);
  if(!L.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Worth a look: strongest links between the things found</summary><ul style="margin:6px 0 6px 18px;padding:0">'+L.map(function(x,j){var e=x[0];return'<li>'+H(byk[e.a].l)+' + '+H(byk[e.b].l)+': '+(e.s?H(e.ty)+' (documented)':'together in '+e.w+' separate item'+(e.w>1?"s":"")+' from '+edgeSrc(e)+' publisher'+(edgeSrc(e)>1?"s":""))+(e.lift!=null&&e.lift>=1.2&&!e.s?', '+timesTxt(e.lift)+' what chance predicts':'')+(e.s?"":e.tested?", passes the chance check":", a lead")+(relLabel(e)?', wording: '+H(relLabel(e)):"")+', confidence '+band(e.cf)+' <button type="button" class="sx-ex" data-sg="'+j+'">Select both and show evidence</button></li>'}).join("")+'</ul><p class="sx-m">Ranked by how much more often two things appear together than chance across all the data Argos holds, how many separate publishers agree, and how recent. Copies of the same article count once. A link is not proof of a relationship.</p></details>';
  [].forEach.call(o.querySelectorAll("[data-sg]"),function(b){b.onclick=function(){var x=L[+b.getAttribute("data-sg")],e=x[0];ui.msel=ui.msel||{};ui.msel[e.a]=1;ui.msel[e.b]=1;[e.a,e.b].forEach(function(k){var g1=gOf(k);if(g1)g1.classList.add("sel")});renderSel();var nk={},ek={};nk[e.a]=1;nk[e.b]=1;ek[x[1]]=1;hl(nk,ek);showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec)}})}
 function renderEmg(){var o=$("sx-emg");if(!o)return;var ok=function(n){return n&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"&&n.k!==G.qk};
  var L=G.edges.map(function(e,i){return[e,i]}).filter(function(x){var e=x[0];return !e.s&&ok(byk[e.a])&&ok(byk[e.b])&&e.r7>=2&&e.r7/7>=2*((e.p30||0)/30)}).sort(function(a,b){return b[0].r7-a[0].r7}).slice(0,4);
  if(!L.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Emerging this week</summary><ul style="margin:6px 0 6px 18px;padding:0">'+L.map(function(x,j){var e=x[0];return'<li>'+H(byk[e.a].l)+' + '+H(byk[e.b].l)+': '+e.r7+' separate item'+(e.r7>1?"s":"")+' in the last 7 days, against '+(e.p30||0)+' in the 30 days before <button type="button" class="sx-ex" data-eg="'+j+'">Select both and show evidence</button></li>'}).join("")+'</ul><p class="sx-m">Pairs that are being named together at least twice as often as before. Copies of the same article count once.</p></details>';
  [].forEach.call(o.querySelectorAll("[data-eg]"),function(b){b.onclick=function(){var x=L[+b.getAttribute("data-eg")],e=x[0];ui.msel=ui.msel||{};ui.msel[e.a]=1;ui.msel[e.b]=1;[e.a,e.b].forEach(function(k){var g1=gOf(k);if(g1)g1.classList.add("sel")});renderSel();var nk={},ek={};nk[e.a]=1;nk[e.b]=1;ek[x[1]]=1;hl(nk,ek);showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec)}})}
 renderPins();renderSel();renderSug();renderEmg();
 [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){var go=function(){var k=g.getAttribute("data-k"),n=byk[k];if(ui.mode==="path"&&n.t!=="it"){pathPick(k);return}clear();var nb={};nb[k]=1;[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){var e=G.edges[+l.getAttribute("data-i")];if(e.a===k||e.b===k){l.classList.add("on");nb[e.a]=1;nb[e.b]=1}else l.classList.add("dim")});[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(!nb[m.getAttribute("data-k")])m.classList.add("dim")});
   var plain=n.t==="st"||n.t==="it"||n.t==="hub"||n.k===G.qk,sq=String(n.q||n.l),btn=plain?"":' <button type="button" class="sx-ex" data-s="'+H(sq)+'">Make this the centre: search “'+H(sq.slice(0,30))+'”</button>',xb=(plain||n.done||(n.hop||1)>=3)?"":' <button type="button" class="sx-ex" data-x="1">Expand this item one more step</button>',pb=plain?"":' <button type="button" class="sx-ex" data-p="1">'+(ui.pins[k]?"Unpin":"Pin with a note")+'</button>';
   var hb=plain?"":' <button type="button" class="sx-ex" data-sel="1">'+(ui.msel&&ui.msel[k]?"Remove from selection":"Add to selection")+'</button> <button type="button" class="sx-ex" data-hide="1">Hide this tag</button>'+(/^(co|ac|rg|mw|vd|lm)$/.test(n.t)?' <a class="sx-ex" href="graph.html#e='+encodeURIComponent(n.l)+'" title="The link graph is built from the labelled news archive. A name is only there if the labeler found it in at least three articles.">Open in the link graph</a>':"");
   showRecs(n.l,n.rec,btn+xb+pb+hb);var nbs=[];G.edges.forEach(function(e){var o=e.a===k?e.b:e.b===k?e.a:null;if(o&&byk[o]&&byk[o].t!=="it")nbs.push([byk[o],e.w,e])});nbs.sort(function(a,b){return b[1]-a[1]});var hd=ev.querySelector(".sx-eh2");
   if(hd){var info='<div class="sx-m" style="margin:2px 0 6px">'+(n.rec.length||n.doc?"Sources: "+(n.doc&&!n.rec.length?"MITRE ATT&amp;CK reference data":srcCount(G,n)+" separate publisher"+(srcCount(G,n)===1?"":"s")+(srcCount(G,n)<=1&&!n.doc?" (thin evidence)":"")):"")+(function(){var te=toneEnt(D2&&D2.tone,k);return te&&D2.tone.base?" · Tone of the "+fmtN(te[0])+" archived articles naming it: "+te[1]+" (all cyber coverage averages "+D2.tone.base.mean+")":""})()+(n.names&&n.names.length>1?" · Also written as: "+H(n.names.filter(function(x){return x!==n.l}).slice(0,5).join(", ")):"")+(n.st&&G0.cN?" · In "+n.a+" of the "+fmtN(G0.nq)+" items matching your search and "+fmtN(n.st.df)+" of the "+fmtN(G0.cN)+" items Argos holds"+(n.st.lift>=1.2?" ("+timesTxt(n.st.lift)+" what chance predicts)":""):"")+"</div>"+(nbs.length?'<div class="sx-m" style="margin:2px 0 6px">Connected to: '+nbs.slice(0,10).map(function(x){return H(x[0].l)+((x[0].hop||1)>1?" (step "+x[0].hop+")":"")+(x[2].ty?" ["+H(x[2].ty)+"]":"")}).join(" · ")+"</div>":"");hd.insertAdjacentHTML("afterend",info)}
   var bh=ev.querySelector("[data-hide]");if(bh)bh.onclick=function(){hideTag(k)};var bsl=ev.querySelector("[data-sel]");if(bsl)bsl.onclick=function(){toggleSel(k);bsl.textContent=ui.msel[k]?"Remove from selection":"Add to selection"};var b=ev.querySelector("[data-s]");if(b)b.onclick=function(){viaNode=1;$("sx-q").value=b.getAttribute("data-s");run(b.getAttribute("data-s"));$("sx-q").scrollIntoView({block:"center"})};
   var bp=ev.querySelector("[data-p]");if(bp)bp.onclick=function(){if(ui.pins[k]){delete ui.pins[k];g.classList.remove("pin");bp.textContent="Pin with a note"}else{ui.pins[k]={l:n.l,note:""};g.classList.add("pin");bp.textContent="Unpin"}renderPins();hashW();if(ui.pins[k]){var ip=document.querySelector('#sx-pins [data-pk="'+Object.keys(ui.pins).indexOf(k)+'"]');if(ip)ip.focus()}};
   var bx=ev.querySelector("[data-x]");if(bx)bx.onclick=async function(){bx.textContent="Expanding…";bx.disabled=true;var h=(n.hop||1)+1;try{await expandGraph(G0,D2,h,n)}catch(e){}n.done=1;G0.depth=Math.max(depth,h);depth=G0.depth;hashW();drawGraph(G0,host,D2,G0.depth)}};
  var okSel=function(k){var n=byk[k];return n&&n.k!==G.qk&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"};
  g.onclick=function(e){var k=g.getAttribute("data-k");if(okSel(k)&&(ui.mode==="multi"||e.shiftKey||e.ctrlKey||e.metaKey)){e.preventDefault();toggleSel(k);return}go()};
  g.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();var k=g.getAttribute("data-k");if(e.shiftKey&&okSel(k))toggleSel(k);else go()}};
  g.oncontextmenu=function(e){var k=g.getAttribute("data-k");if(!okSel(k))return;e.preventDefault();hideTag(k)};
  g.ondblclick=function(){var n=byk[g.getAttribute("data-k")];if(!n||n.t==="st"||n.t==="it"||n.t==="hub"||n.k===G.qk)return;viaNode=1;var sq=String(n.q||n.l);$("sx-q").value=sq;run(sq);$("sx-q").scrollIntoView({block:"center"})}});
 [].forEach.call(svgel.querySelectorAll("line.sx-eh"),function(l){l.onclick=function(){var e=G.edges[+l.getAttribute("data-i")];clear();[].forEach.call(svgel.querySelectorAll(".sx-e"),function(x){x.classList.add("dim")});svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.remove("dim");svgel.querySelector('.sx-e[data-i="'+l.getAttribute("data-i")+'"]').classList.add("on");[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){var k=m.getAttribute("data-k");if(k!==e.a&&k!==e.b)m.classList.add("dim")});showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec);var h2=ev.querySelector(".sx-eh2");if(h2)h2.insertAdjacentHTML("afterend",whyHTML(G,e,byk[e.a],byk[e.b]))}});
 ev.innerHTML='<p class="sx-m"><b>Evidence.</b> Click a circle or a line to see the items behind it and why the two are linked. Double-click a circle to make it the new centre. Scroll to zoom, drag to move.</p>';
 /* insights: clusters, bridges, thin evidence, what is new */
 var ins="";if(CL.groups.length){ins+='<details class="sx-lst" open><summary>Clusters and bridge items</summary><ul>'+CL.groups.map(function(g,i){return'<li><i class="sx-sw" style="background:'+CPAL[i%8]+'"></i><b>Cluster '+(i+1)+'</b> ('+g.length+' items): '+g.slice().sort(function(a,b){return b.n-a.n}).slice(0,6).map(function(n){return H(n.l)}).join(", ")+"</li>"}).join("")+"</ul>"+(CL.bridges.length?'<p class="sx-m"><b>Bridge items</b> sit on many shortest paths between clusters, so they are worth a look: '+CL.bridges.map(function(b){return H(b.n.l)+" (joins "+b.c+" clusters)"}).join(", ")+".</p>":"")+'<p class="sx-m">Clusters are groups of items that are linked to each other more than to the rest. Argos computes them from the links shown. Turn on “Colour by cluster” to see them.</p></details>'}
 var thinL=G.nodes.filter(function(n){return n.t!=="q"&&n.t!=="hub"&&n.t!=="it"&&!n.doc&&n.rec.length&&srcCount(G,n)<=1});
 if(thinL.length)ins+='<details class="sx-lst"><summary>Thin evidence ('+thinL.length+' items rest on one publisher only)</summary><p class="sx-m">'+thinL.slice(0,30).map(function(n){return H(n.l)}).join(", ")+(thinL.length>30?", …":"")+'. Treat these as leads, not findings. “Mark thin evidence” outlines them in the diagram.</p></details>';
 if(newN.length)ins+='<details class="sx-lst"><summary>What is new since you last looked ('+newN.length+')</summary><p class="sx-m">'+newN.slice(0,30).map(function(n){return H(n.l)}).join(", ")+(newN.length>30?", …":"")+"</p></details>";
 $("sx-ins").innerHTML=ins;
 /* timeline: reveal the diagram as it grew, without re-laying it out */
 var ds=[];G.edges.forEach(function(e){if(e.first)ds.push(e.first)});ds.sort();
 if(ds.length>=2&&ds[ds.length-1]>ds[0]){var maxD=Date.parse(ds[ds.length-1]),minD=Math.max(Date.parse(ds[0]),maxD-180*864e5),span=Math.round((maxD-minD)/864e5);
  if(span>=2){$("sx-tlw").innerHTML='<div class="sx-tools sx-tl2" title="Lines thicken as items add up and fade to dots when nothing new came in the four weeks before the date. Undated items stay visible."><button type="button" class="sx-chip" id="sx-tlp">▶ Play timeline</button><label class="sx-m">Show what existed by <input type="range" id="sx-tl" min="0" max="'+span+'" value="'+span+'" aria-label="Timeline: show links first seen up to this date"> <b id="sx-tld">now</b></label></div>';
   var tl=$("sx-tl"),tld=$("sx-tld");function setTl(v){var up=new Date(minD+v*864e5).toISOString().slice(0,10);tld.textContent=v>=span?"now":up;var all=v>=span;
    var lo4=new Date(Date.parse(up)-28*864e5).toISOString().slice(0,10);
    [].forEach.call(svgel.querySelectorAll(".sx-e,.sx-eh,.sx-ew"),function(el){var e=G.edges[+el.getAttribute("data-i")];if(!e)return;el.style.visibility=(!all&&e.first&&e.first>up)?"hidden":"";
     if(!e.s&&e.ds&&e.ds.length&&el.classList.contains("sx-e")){if(all){el.setAttribute("stroke-width",wstep(e.w).toFixed(1));el.classList.remove("old")}else{var c=0,rc=0;for(var z=0;z<e.ds.length;z++)if(e.ds[z]<=up){c++;if(e.ds[z]>lo4)rc++}el.setAttribute("stroke-width",wstep(Math.max(1,c)).toFixed(1));el.classList.toggle("old",c>0&&!rc)}}});
    [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g3){var n=byk[g3.getAttribute("data-k")];g3.style.visibility=(!all&&n&&n.first&&n.first>up)?"hidden":""})}
   tl.oninput=function(){setTl(+tl.value)};
   $("sx-tlp").onclick=function(){var b=this;if(ui._tlt){clearInterval(ui._tlt);ui._tlt=0;b.textContent="▶ Play timeline";return}var v=+tl.value>=span?0:+tl.value;b.textContent="❚❚ Pause";ui._tlt=setInterval(function(){v+=Math.max(1,Math.round(span/60));if(v>=span){v=span;clearInterval(ui._tlt);ui._tlt=0;b.textContent="▶ Play timeline"}tl.value=v;setTl(v)},120)}}}
}

var CR=[],CURQ="",viaNode=0;
var PEND=null;
function renderWatch(){var host=$("sx-wl");if(!host)return;var Wl=LS("argos.dl.watch")||[];if(!Wl.length){host.innerHTML="";return}
 host.innerHTML='<div class="sx-tools" role="group" aria-label="Watchlist"><b class="sx-m">Watchlist</b>'+Wl.map(function(x,i){return'<span class="sx-wi"><button type="button" class="sx-chip" data-w="'+i+'">'+H(trunc(x.q,28))+'</button><span class="sx-badge" id="sx-wb'+i+'">checking…</span><button type="button" class="sx-chip" data-wx="'+i+'" aria-label="Stop watching '+H(x.q)+'">×</button></span>'}).join("")+'</div><p class="sx-m" style="margin:0 0 6px">“New” counts records dated after the day you last opened that search.</p>';
 [].forEach.call(host.querySelectorAll("[data-w]"),function(b){b.onclick=function(){var q=Wl[+b.getAttribute("data-w")].q;$("sx-q").value=q;viaNode=0;run(q)}});
 [].forEach.call(host.querySelectorAll("[data-wx]"),function(b){b.onclick=function(){Wl.splice(+b.getAttribute("data-wx"),1);LS("argos.dl.watch",Wl);renderWatch();checkWatch()}})}
/* Machine-labeled news: when the query names a country, load that country's labeled articles (labels_all/<CC>_<n>.json, newest first, up to 12 chunks = 24,000 articles) and search them too. */
var LABIDX=null;
async function labRows(q){try{if(!LABIDX)LABIDX=await J("labels_all/index.json");if(!LABIDX||!LABIDX.cc)return null;var nq=" "+norm(q).replace(/["']/g," ").replace(/\s+/g," ")+" ",hits=[];
 Object.keys(LABIDX.cc).forEach(function(k){var n=norm(LABIDX.cc[k].n);if(n.length>2&&nq.indexOf(" "+n+" ")>-1)hits.push(k)});if(!hits.length)return null;hits=hits.slice(0,2);var rows=[],skip=[],total=0,got=0;
 for(var h=0;h<hits.length;h++){var info=LABIDX.cc[hits[h]],nm=norm(info.n);skip.push(nm);nm.split(" ").forEach(function(w){skip.push(w)});total+=info.rows;var ks=[];for(var c=0;c<Math.min(info.chunks,12);c++)ks.push(c);
  var parts=await Promise.all(ks.map(function(c){return J("labels_all/"+hits[h]+"_"+c+".json")}));parts.forEach(function(p){if(p)p.forEach(function(x){rows.push(["Machine-labeled news ("+info.n+")",x[1],String(x[4]).replace(/_/g," ")+" · tone "+(x[5]>0?"+":"")+x[5]+" · "+x[3],"https://"+x[2],x[0]]);got++})})}
 return{rows:rows,skip:skip,total:total,got:got}}catch(e){return null}}
async function quickNew(it){var cl=classify(it.q),toks=tokens(it.q);if(cl.kind==="domain"||cl.kind==="ip"||cl.kind==="hash"||cl.kind==="cve")toks=[cl.v.toLowerCase()];
 var need={news:"news_data.json",stories:"stories.json",alerts:"alerts.json",rss:"cyber_rss.json",legal:"legal_items.json",feeds:"threat_feeds.json",pre:"precursors.json",cnews:"conflict_news.json",cr:"country_risk.json",idx:"search_index.json",stat:"search_static.json",kev:"kev.json"};
 var keys=Object.keys(need),vals=await Promise.all(keys.map(function(k){return J(need[k])})),D={};keys.forEach(function(k,i){D[k]=vals[i]});
 var res=finders(D,toks,false);if(!res.length&&toks.length>1)res=finders(D,toks,true);var day=new Date(it.t).toISOString().slice(0,10);
 return{n:res.length,newN:res.filter(function(r){return r.d&&r.d>day}).length}}
async function checkWatch(){var Wl=LS("argos.dl.watch")||[];for(var i=0;i<Wl.length;i++){var el=$("sx-wb"+i);try{var r=await quickNew(Wl[i]);if(el){el.textContent=r.n?(r.newN?r.newN+" new":"no change"):"nothing found";el.className="sx-badge"+(r.newN?" hot":"")}}catch(e){if(el)el.textContent="could not check"}}}
function renderInv(){var host=$("sx-inv");if(!host)return;var L=LS("argos.dl.inv")||[];if(!L.length){host.innerHTML="";return}
 host.innerHTML='<details class="sx-lst"><summary>Saved investigations ('+L.length+')</summary><ul class="sx-invl">'+L.map(function(x,i){return'<li><button type="button" class="sx-chip" data-io="'+i+'">Open</button> '+H(x.name)+' <button type="button" class="sx-chip" data-id="'+i+'" aria-label="Delete '+H(x.name)+'">Delete</button></li>'}).join("")+"</ul></details>";
 [].forEach.call(host.querySelectorAll("[data-io]"),function(b){b.onclick=function(){var P=parseHash(L[+b.getAttribute("data-io")].h);if(!P.q)return;PEND=P;$("sx-q").value=P.q;viaNode=0;run(P.q)}});
 [].forEach.call(host.querySelectorAll("[data-id]"),function(b){b.onclick=function(){L.splice(+b.getAttribute("data-id"),1);LS("argos.dl.inv",L);renderInv()}})}

 var busy=0,LAST=null,LASTD=null;
async function run(q){q=q.trim();if(!q)return;var my=++busy;if(viaNode===1){if(CURQ&&q!==CURQ)CR.push(CURQ)}else if(viaNode!==2)CR=[];viaNode=0;CURQ=q;$("sx-o").innerHTML='<p class="sx-m">Searching…</p>';if(!(PEND&&PEND.q===q)){try{history.replaceState(null,"","#q="+encodeURIComponent(q))}catch(e){}}
 var cl=classify(q),toks=tokens(q);if(cl.kind==="domain"||cl.kind==="ip"||cl.kind==="hash"||cl.kind==="cve")toks=[cl.v.toLowerCase()];
 var need={news:"news_data.json",stories:"stories.json",alerts:"alerts.json",rss:"cyber_rss.json",legal:"legal_items.json",feeds:"threat_feeds.json",pre:"precursors.json",cnews:"conflict_news.json"};
 need.kev="kev.json";need.tone="tone_edges.json";if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")need.ioc="ioc_index.json";
 need.al="actor_links.json";need.og="actor_origin.json";need.cr="country_risk.json";need.idx="search_index.json";need.llm="llm_news.json";need.stat="search_static.json";if(cl.kind==="text"){need.hs="hotsheets.json";if(toks.join(" ").length<=40)need.sym="symbols.json"}
 var keys=Object.keys(need),vals=await Promise.all(keys.map(function(k){return J(need[k])}));var D={};keys.forEach(function(k,i){D[k]=vals[i]});if(cl.kind==="text")D.lab=await labRows(q);
 var api=null;if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash"){try{var r=await fetch("/api/ioc?q="+encodeURIComponent(cl.v),{cache:"no-store"});if(r.ok){var d=await r.json();if(d&&Array.isArray(d.hits))api=d}}catch(e){}}
 if(my!==busy)return;D._llm=D.llm;alIdx(D.al);AF.registry(D);
 var cards="",c=cl.kind==="text"?countryHit(q,D.cr):null;
 if(c)cards+=countryCard(c,D.hs,D.alerts);
 if(cl.kind==="cve")cards+=cveCard(cl,D.kev);
 if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")cards+=iocCard(cl,D.ioc,api);
 var or=false,res=finders(D,toks,false);
 if(c){var extra=finders(D,[c.name.toLowerCase()],false);var seen={};res.concat(extra).forEach(function(x){seen[x.g+"|"+x.t+"|"+x.u]=x});res=Object.keys(seen).map(function(k){return seen[k]});
  (D.feeds&&D.feeds.feeds&&D.feeds.feeds.ransomware&&D.feeds.feeds.ransomware.items||[]).forEach(function(i){if(i.country===c.iso)res.push({g:"Ransomware claims",t:(i.g||"Unknown group")+" · "+(i.n||"")+" claims · "+(i.sector||""),m:(i.d||"")+" · leak-site claims against victims in "+c.name+", unverified",u:"ransomware.html",s:3,d:i.d||""})})}
 var I0=cl.kind==="text"&&!c?alIdx(D.al):null,ag=I0&&I0.g[q.toLowerCase()]||null,aliasNote="";
 if(ag){var sa={};res.forEach(function(x){sa[x.g+"|"+x.t+"|"+x.u]=x});var al2=[ag.n].concat(ag.a).filter(function(a){return a.length>=4&&a.toLowerCase()!==q.toLowerCase()}).slice(0,8);al2.forEach(function(a){finders(D,tokens(a),false).forEach(function(x){sa[x.g+"|"+x.t+"|"+x.u]=x})});res=Object.keys(sa).map(function(k){return sa[k]});aliasNote="This is the threat actor "+ag.n+" (ATT&CK "+ag.id+"). Argos also searched its other names: "+al2.join(", ")+"."}
 var tcx=null;if(cl.kind==="text"&&!c&&!ag&&D.al&&D.al.tac){var ql0=q.trim().toLowerCase();D.al.tac.forEach(function(t){if(t.n.toLowerCase()===ql0||t.id.toLowerCase()===ql0||t.s===ql0.replace(/\s+/g,"-"))tcx=t})}
 if(tcx){aliasNote="This is the ATT&CK tactic "+tcx.n+" ("+tcx.id+"), the goal behind a group of techniques. Actors linked to it are ranked by how many of their documented techniques fall in this tactic, counting techniques that few actors use more heavily.";var gid={};D.al.groups.forEach(function(g){gid[g.id]=g});((D.al.ta||{})[tcx.s]||[]).slice(0,12).forEach(function(r){var g=gid[r.g];if(g)res.push({g:"Threat actors (MITRE ATT&CK)",t:g.n,m:g.id+" · "+r.n+" documented technique"+(r.n>1?"s":"")+" in "+tcx.n+" ("+r.t.join(", ")+")",u:"actors.html?q="+encodeURIComponent(g.n),x:g.n,d:"",s:6})})}
 var note="";if(!res.length&&toks.length>1){res=finders(D,toks,true);or=true;note="No item contained every word, so these match at least one."}
 if(aliasNote)note=(note?note+" ":"")+aliasNote;
 var g={};res.forEach(function(x){(g[x.g]=g[x.g]||[]).push(x)});
 if(g["Satellites"])cards+=satCard(g["Satellites"]);
 var what=c?"Detected: country.":cl.kind==="cve"?"Detected: CVE.":cl.kind==="ip"?"Detected: IP address.":cl.kind==="domain"?"Detected: domain.":cl.kind==="hash"?"Detected: file hash.":"Searching words across every source.";
 if(!res.length&&!cards){$("sx-o").innerHTML='<p class="sx-m">Nothing found for “'+H(q)+'”. Argos can only find what its feeds hold. Try a shorter or different spelling, or the other name for an actor or product.</p>';return}
 render(g,what,cards,note);
 var qe=cl.kind==="text"&&!c&&!ag&&!tcx?AF.entityOf(q):null;   // a search that is exactly one known name becomes that item, so it is not drawn twice
 var qk=c?"co:"+c.iso:ag?AF.key("ac",ag.n):tcx?"ta:"+tcx.s:cl.kind==="cve"?"cve:"+cl.v:cl.kind==="ip"?"ip:"+cl.v:qe?qe.k:"q:"+toks.join(" "),ql=c?c.name:ag?ag.n:tcx?tcx.n+" ("+tcx.id+")":cl.kind==="cve"||cl.kind==="ip"?cl.v:qe?qe.l:q;
 var gcount={};Object.keys(g).forEach(function(k){gcount[k]=g[k].length});var gin=[];Object.keys(g).forEach(function(k){gin=gin.concat(g[k].slice().sort(function(a,b){return b.s-a.s}).slice(0,150))});LASTD=D;
 var snapKey="argos.dl.snap."+qk,P0=(PEND&&PEND.q===q)?PEND:null,prev0=LS(snapKey)||(ag?LS("argos.dl.snap.ac:"+ag.n.toLowerCase()):null),gr=$("sx-gr");PEND=null;
 /* One build = choose the names, add documented links, score every link, draw, then expand to the wanted depth and draw again.
    When the corpus finishes after a first draw, the graph is rebuilt once with the same view settings and positions. */
 async function build(old){D._llmSeen=0;D._llmDrop=0;var G0=buildGraph(gin,qk,ql,D,gcount);G0.sel=!!corpusOf(D);G0.prev=prev0;G0.firstTime=!prev0;if(old){G0.ui=old.ui;G0.pos=old.pos}else if(P0)applyPending(G0,P0);
  var d0=old?Math.max(old.want||1,old.depth||1):Math.max(1,Math.min(3,P0&&+P0.d||2));G0.want=d0;LAST=G0;
  await structLinks(G0,D);if(my!==busy||LAST!==G0)return;
  if(!old)drawGraph(G0,gr,D,1);
  for(var h=2;h<=d0;h++){await expandGraph(G0,D,h);if(my!==busy||LAST!==G0)return}
  G0.depth=d0;drawGraph(G0,gr,D,d0);
  LS(snapKey,{t:Date.now(),nodes:G0.nodes.filter(function(n){return n.t!=="it"&&n.t!=="hub"&&(n.hop||1)<=2}).map(function(n){return n.k})});
  if(!old){var Wl=LS("argos.dl.watch")||[],ch=false;Wl.forEach(function(x){if(x.q===q){x.t=Date.now();ch=true}});if(ch){LS("argos.dl.watch",Wl);renderWatch();checkWatch()}}}
 var cp=startCorpus(D,function(f){var el=$("sx-cst");if(el)el.textContent="Checking links against the rest of the data: "+Math.round(f*100)+"%."});
 if(!corpusOf(D)){gr.innerHTML='<p class="sx-m" id="sx-cst">Building the link graph…</p>';await Promise.race([cp,new Promise(function(ok){setTimeout(ok,2500)})]);if(my!==busy)return}
 build(null).catch(function(){gr.innerHTML=""});
 cp.then(function(C){if(C&&my===busy&&LAST&&LAST.qk===qk&&!LAST.sel)build(LAST).catch(function(){})})}

function init(){var f=$("sx-f");if(!f)return;var rt;addEventListener("resize",function(){clearTimeout(rt);rt=setTimeout(function(){if(LAST&&$("sx-gr"))drawGraph(LAST,$("sx-gr"),LASTD)},250)});f.onsubmit=function(e){e.preventDefault();run($("sx-q").value)};
 [].forEach.call(document.querySelectorAll(".sx-ex"),function(b){b.onclick=function(){$("sx-q").value=b.textContent;run(b.textContent)}});
 var wl=document.createElement("div");wl.id="sx-wl";f.parentNode.insertBefore(wl,f.nextSibling);var iv=document.createElement("div");iv.id="sx-inv";f.parentNode.insertBefore(iv,wl.nextSibling);renderWatch();renderInv();checkWatch();
 var P=parseHash(location.hash);if(P.q){PEND=P;$("sx-q").value=P.q;run(P.q)}
 addEventListener("hashchange",function(){var P=parseHash(location.hash);if(P.q&&P.q!==CURQ){PEND=P;$("sx-q").value=P.q;run(P.q)}})}
window.__sx={finders:finders,entsOf:entsOf,extractors:extractors,tokens:tokens,last:function(){return LAST},data:function(){return LASTD},corpus:function(){return AF.corp}};
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init);else init()})();
