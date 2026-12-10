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
function finders(D,toks,or){var R=[];
 function add(g,t,m,u,title,body,extra){var tl=norm(title),bl=norm(body);var all=tl+" \n"+bl;if(!hit(all,toks,or))return;R.push({g:g,t:t,m:m,u:safeUrl(u),s:sc(tl,bl,toks)+(extra||0),d:(m||"").match(/\d{4}-\d{2}-\d{2}/)?(m.match(/\d{4}-\d{2}-\d{2}/)[0]):""})}
 var nd=D.news;if(nd&&nd.rows){var lv=nd.levels||{};nd.rows.forEach(function(r){var lvl=r[10];add("News and alerts feed",r[4],[r[0],r[1],r[2],r[3]].filter(Boolean).join(" · ")+(lvl&&lvl!=="G"?" · "+(lv[lvl]||lvl).split(":")[0]:""),/^https?:/.test(r[6])?r[6]:r[6],r[4]+" "+r[2],r[5]+" "+r[1],(r[9]||0)/60)});
  var at=nd.attack||{};Object.keys(at).forEach(function(k){var n=String(at[k]).replace(/^Group:\s*/,"");add("Threat actors (MITRE ATT&CK)",n,k+" · MITRE group page","actors.html?q="+encodeURIComponent(n),n,k,6)})}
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
 return R}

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
 var out=(cards||"")+'<p class="sx-m" style="margin:10px 0">'+H(intro)+" "+tot+" matching item"+(tot===1?"":"s")+" across "+order.length+" source type"+(order.length===1?"":"s")+"."+(note?" "+H(note):"")+"</p>";
 order.forEach(function(k,gi){var a=groups[k];a.sort(function(x,y){return y.s-x.s||String(y.d).localeCompare(String(x.d))});
  out+='<details class="sx-g"'+(gi<3?" open":"")+'><summary><b>'+H(k)+'</b> <span class="sx-m">'+a.length+"</span></summary>"+a.slice(0,LIM).map(row).join("")+(a.length>LIM?'<div class="sx-more" data-k="'+gi+'"><button type="button">Show '+(a.length-LIM)+' more</button></div>':"")+"</details>"});
 $("sx-o").innerHTML=out;
 [].forEach.call($("sx-o").querySelectorAll(".sx-more button"),function(b,i){b.onclick=function(){var k=order[+b.parentNode.dataset.k],a=groups[k];b.parentNode.outerHTML=a.slice(LIM,LIM+60).map(row).join("")+(a.length>LIM+60?'<div class="sx-m">Showing the first '+(LIM+60)+". Narrow the search to see the rest.</div>":"")}})}
function row(r){var t=H(r.t).slice(0,300);return '<div class="sx-row">'+(r.u?'<a href="'+H(r.u)+'"'+(/^https?:/.test(r.u)?' target="_blank" rel="noopener noreferrer"':"")+">"+t+"</a>":"<span>"+t+"</span>")+'<div class="sx-m">'+H(r.m||"")+"</div></div>"}

var busy=0;
async function run(q){q=q.trim();if(!q)return;var my=++busy;$("sx-o").innerHTML='<p class="sx-m">Searching…</p>';try{history.replaceState(null,"","#q="+encodeURIComponent(q))}catch(e){}
 var cl=classify(q),toks=tokens(q);if(cl.kind==="domain"||cl.kind==="ip"||cl.kind==="hash"||cl.kind==="cve")toks=[cl.v.toLowerCase()];
 var need={news:"news_data.json",stories:"stories.json",alerts:"alerts.json",rss:"cyber_rss.json",legal:"legal_items.json",feeds:"threat_feeds.json",pre:"precursors.json",cnews:"conflict_news.json"};
 var isId=cl.kind!=="text";if(!isId||cl.kind==="cve")need.kev="kev.json";if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")need.ioc="ioc_index.json";
 need.cr="country_risk.json";if(cl.kind==="text"){need.hs="hotsheets.json";if(toks.join(" ").length<=40)need.sym="symbols.json"}
 var keys=Object.keys(need),vals=await Promise.all(keys.map(function(k){return J(need[k])}));var D={};keys.forEach(function(k,i){D[k]=vals[i]});
 var api=null;if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash"){try{var r=await fetch("/api/ioc?q="+encodeURIComponent(cl.v),{cache:"no-store"});if(r.ok){var d=await r.json();if(d&&Array.isArray(d.hits))api=d}}catch(e){}}
 if(my!==busy)return;
 var cards="",c=cl.kind==="text"?countryHit(q,D.cr):null;
 if(c)cards+=countryCard(c,D.hs,D.alerts);
 if(cl.kind==="cve")cards+=cveCard(cl,D.kev);
 if(cl.kind==="ip"||cl.kind==="domain"||cl.kind==="hash")cards+=iocCard(cl,D.ioc,api);
 var or=false,res=finders(D,toks,false);
 if(c){var extra=finders(D,[c.name.toLowerCase()],false);var seen={};res.concat(extra).forEach(function(x){seen[x.g+"|"+x.t+"|"+x.u]=x});res=Object.keys(seen).map(function(k){return seen[k]});
  (D.feeds&&D.feeds.feeds&&D.feeds.feeds.ransomware&&D.feeds.feeds.ransomware.items||[]).forEach(function(i){if(i.country===c.iso)res.push({g:"Ransomware claims",t:(i.g||"Unknown group")+" · "+(i.n||"")+" claims · "+(i.sector||""),m:(i.d||"")+" · leak-site claims against victims in "+c.name+", unverified",u:"ransomware.html",s:3,d:i.d||""})})}
 var note="";if(!res.length&&toks.length>1){res=finders(D,toks,true);or=true;note="No item contained every word, so these match at least one."}
 var g={};res.forEach(function(x){(g[x.g]=g[x.g]||[]).push(x)});
 var what=c?"Detected: country.":cl.kind==="cve"?"Detected: CVE.":cl.kind==="ip"?"Detected: IP address.":cl.kind==="domain"?"Detected: domain.":cl.kind==="hash"?"Detected: file hash.":"Searching words across every source.";
 if(!res.length&&!cards){$("sx-o").innerHTML='<p class="sx-m">Nothing found for “'+H(q)+'”. Argos can only find what its feeds hold. Try a shorter or different spelling, or the other name for an actor or product.</p>';return}
 render(g,what,cards,note)}

function init(){var f=$("sx-f");if(!f)return;f.onsubmit=function(e){e.preventDefault();run($("sx-q").value)};
 [].forEach.call(document.querySelectorAll(".sx-ex"),function(b){b.onclick=function(){$("sx-q").value=b.textContent;run(b.textContent)}});
 var m=/[#&]q=([^&]*)/.exec(location.hash);if(m){var q=decodeURIComponent(m[1]);$("sx-q").value=q;run(q)}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init);else init()})();
