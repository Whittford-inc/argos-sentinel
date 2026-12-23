/* Argos Sentinel: Data Lab extras, added on top of datalab_search.js without changing it.
   1. EPSS and KEV shown next to every CVE in the results. 2. Source-type filter chips. 3. "Save story candidate" file
   built from the hits on screen. 4. Search tips and recent searches. Same-folder JSON only; nothing is sent anywhere. */
(function(){
var $=function(i){return document.getElementById(i)};
var H=function(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})};
function ls(k){try{return JSON.parse(localStorage.getItem(k)||"null")}catch(e){return null}}
function lsw(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function j(u){return fetch(u,{cache:"no-store"}).then(function(r){return r.ok?r.json():null}).catch(function(){return null})}
var EP=null,KV=null,loaded=false;
function load(){if(loaded)return loaded;loaded=Promise.all([j("epss.json"),j("kev.json"),j("vulnrichment.json")]).then(function(r){EP=(r[0]&&r[0].scores)||{};VR=(r[2]&&r[2].cves)||{};KV={};((r[1]||{}).vulnerabilities||[]).forEach(function(x){KV[x.cveID]=x})});return loaded}
var CAT=[["Research papers",/arxiv|research paper|preprint/i],["Exploited vulnerabilities",/kev|exploited|vulnerab|cve/i],["Argos stories and alerts",/stor|alert/i],["Advisories and CERTs",/psirt|cert|advisor|ncsc|acsc|bsi|cisa/i],["Ransomware",/ransom/i],["News and blogs",/news|blog|feed|rss|wire|headline|legal/i]];
function catOf(n){for(var i=0;i<CAT.length;i++)if(CAT[i][1].test(n))return CAT[i][0];return "Other"}
var VR={};function vrTxt(c){var v=VR[c];if(!v||!v.exploitation)return"";return"CISA SSVC: exploitation "+v.exploitation+(v.automatable?", automatable "+v.automatable:"")+(v.technical_impact?", technical impact "+v.technical_impact:"")}
function epssTxt(c){var e=EP[c],k=KV[c];var a=[];if(e)a.push("EPSS "+(e.epss*100).toFixed(1)+"% (top "+Math.max(0.1,((1-e.pct)*100)).toFixed(1)+"%)");else a.push("EPSS not held");if(k)a.push("on CISA KEV, due "+k.dueDate+(k.knownRansomwareCampaignUse==="Known"?", ransomware use known":""));var vt=vrTxt(c);if(vt)a.push(vt);return a.join(" · ")}
function annotate(){var o=$("sx-o");if(!o)return;
 [].forEach.call(o.querySelectorAll(".sx-card"),function(c){if(c.getAttribute("data-ep"))return;var b=c.querySelector(".sx-h b");if(!b||!/^CVE-\d{4}-\d{4,7}$/.test(b.textContent.trim()))return;c.setAttribute("data-ep","1");var d=document.createElement("div");d.className="sx-m";d.style.margin="6px 0";d.innerHTML="<b>Exploit probability:</b> "+H(epssTxt(b.textContent.trim()))+". EPSS is the chance of exploitation in the next 30 days, not proof it happens.";c.appendChild(d)});
 var n=0;[].forEach.call(o.querySelectorAll(".sx-row"),function(r){if(r.getAttribute("data-ep")||n>80)return;var m=r.textContent.match(/CVE-\d{4}-\d{4,7}/);r.setAttribute("data-ep","1");if(!m)return;n++;var s=document.createElement("div");s.className="sx-m";s.textContent=m[0]+": "+epssTxt(m[0]);r.appendChild(s)})}
function chips(){var o=$("sx-o");if(!o||$("dlp-chips"))return;var gs=[].slice.call(o.querySelectorAll("details.sx-g"));if(gs.length<2)return;
 var map={};gs.forEach(function(d){var b=d.querySelector("summary b");var c=catOf(b?b.textContent:"");d.setAttribute("data-cat",c);map[c]=(map[c]||0)+1});
 var cats=Object.keys(map);if(cats.length<2)return;
 var box=document.createElement("div");box.id="dlp-chips";box.className="sx-tools";box.setAttribute("role","group");box.setAttribute("aria-label","Filter by source type");
 box.innerHTML='<span class="sx-m">Source type:</span> <button type="button" class="sx-chip" data-c="" aria-pressed="true">All</button>'+cats.map(function(c){return '<button type="button" class="sx-chip" data-c="'+H(c)+'" aria-pressed="false">'+H(c)+" ("+map[c]+")</button>"}).join("");
 var first=gs[0];first.parentNode.insertBefore(box,first);
 box.onclick=function(e){var b=e.target.closest("button[data-c]");if(!b)return;var v=b.getAttribute("data-c");[].forEach.call(box.querySelectorAll("button"),function(x){x.setAttribute("aria-pressed",x===b?"true":"false")});gs.forEach(function(d){d.style.display=!v||d.getAttribute("data-cat")===v?"":"none"})}}
function story(){var o=$("sx-o");if(!o||$("dlp-story")||!$("sx-watchb"))return;var w=$("sx-watchb");var b=document.createElement("button");b.type="button";b.className="sx-chip";b.id="dlp-story";b.textContent="Save story candidate";b.title="Downloads a JSON file listing the sources found for this search. It is a to-do for a story, not a story.";
 b.onclick=function(){var q=($("sx-q")||{}).value||"",hits=[];[].forEach.call(o.querySelectorAll("details.sx-g"),function(d){var g=(d.querySelector("summary b")||{}).textContent||"";[].forEach.call(d.querySelectorAll(".sx-row a[href^='http']"),function(a){if(hits.length<20)hits.push({title:a.textContent.trim().slice(0,200),url:a.href,group:g})})});
  var pubs={};hits.forEach(function(x){try{pubs[new URL(x.url).hostname]=1}catch(e){}});
  var doc={kind:"story-candidate",note:"A to-do, not a story. Open every URL yourself before citing it. Argos rules: at least two opened sources from different publishers, no unsourced claims, copy indicators exactly as a source lists them.",query:q,saved:new Date().toISOString(),distinct_publishers:Object.keys(pubs).length,meets_two_publisher_rule:Object.keys(pubs).length>=2,hits:hits};
  var a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(doc,null,2)],{type:"application/json"}));a.download="story-candidate-"+q.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,40)+".json";document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(a.href)},2000);b.textContent="Saved (see Downloads)"};
 w.parentNode.insertBefore(b,w.nextSibling)}
function recent(){var h=$("dlp-rec");if(!h)return;var r=ls("argos.dl.recent")||[];h.innerHTML=r.length?'<span class="sx-m">Recent:</span> '+r.map(function(q){return '<button type="button" class="sx-ex" data-q="'+H(q)+'">'+H(q)+"</button>"}).join(" ")+' <button type="button" class="sx-ex" data-clear="1">Clear</button>':""}
function remember(q){q=String(q||"").trim();if(!q)return;var r=(ls("argos.dl.recent")||[]).filter(function(x){return x!==q});r.unshift(q);lsw("argos.dl.recent",r.slice(0,8));recent()}
var NAMES=null,NSET={};
function names(){if(NAMES)return NAMES;NAMES=Promise.all([j("actor_links.json"),j("country_risk.json")]).then(function(r){var a=r[0]||{},out={};(a.groups||[]).forEach(function(g){[g.n].concat(g.a||[]).forEach(function(x){x=String(x||"").trim();if(x.length>=4&&x.length<=40)out[x]=1})});(a.soft||[]).forEach(function(g){var x=String(g.n||"").trim();if(x.length>=4)out[x]=1});((r[1]||{}).countries||[]).forEach(function(c){if(c.name)out[c.name]=1});var l=Object.keys(out).sort();l.forEach(function(x){NSET[x.toLowerCase()]=x});return l});return NAMES}
function lev(a,b){var m=a.length,n=b.length,d=[],i,k;for(i=0;i<=m;i++){d[i]=[i]}for(k=1;k<=n;k++)d[0][k]=k;for(i=1;i<=m;i++)for(k=1;k<=n;k++)d[i][k]=Math.min(d[i-1][k]+1,d[i][k-1]+1,d[i-1][k-1]+(a.charAt(i-1)===b.charAt(k-1)?0:1));return d[m][n]}
function typeahead(){var q=$("sx-q");if(!q||!q.form||q.getAttribute("list"))return;var dl=document.createElement("datalist");dl.id="sx-names";document.body.appendChild(dl);q.setAttribute("list","sx-names");
 q.addEventListener("focus",function(){names().then(function(l){if(dl.childNodes.length)return;dl.innerHTML=l.slice(0,6000).map(function(x){return'<option value="'+H(x)+'">'}).join("")})},{once:true});
 var hint=document.createElement("div");hint.id="dlp-dym";hint.className="sx-m";hint.style.margin="6px 0";q.form.parentNode.insertBefore(hint,q.form.nextSibling);
 q.form.addEventListener("submit",function(){hint.innerHTML="";var v=q.value.trim();if(v.length<4||/\s/.test(v)||/^[\d.:]+$/.test(v)||/^CVE-/i.test(v))return;names().then(function(l){var lv=v.toLowerCase();if(NSET[lv])return;var best=null,bd=3;l.forEach(function(x){var y=x.toLowerCase();if(Math.abs(y.length-lv.length)>2)return;var dd=lev(lv,y);if(dd<bd){bd=dd;best=x}});if(best)hint.innerHTML='Did you mean <button type="button" class="sx-ex" data-dym="'+H(best)+'">'+H(best)+'</button>?'})});
 hint.onclick=function(e){var b=e.target.closest("[data-dym]");if(!b)return;q.value=b.getAttribute("data-dym");if(q.form.requestSubmit)q.form.requestSubmit();else q.form.dispatchEvent(new Event("submit",{cancelable:true}))}}
function setup(){typeahead();var f=$("sx-f");if(!f||$("dlp-tips"))return;
 var box=document.createElement("div");box.id="dlp-tips";box.innerHTML='<div id="dlp-rec" style="margin:8px 0"></div><details class="sx-lst"><summary>Search tips</summary><ul class="sx-m"><li>Several words must all match. If nothing matches all of them, Argos shows items matching any word and says so.</li><li>Put words in quotes to match an exact phrase, for example "zero day".</li><li>Paste a CVE id, IP address, domain or file hash and Argos detects it and checks the indicator feeds and KEV.</li><li>A country name or code opens its card; a threat-actor name also searches its other names.</li><li>The address of this page holds your search, so you can bookmark or share it. Use the source-type chips to narrow results.</li></ul></details>';
 f.parentNode.insertBefore(box,f.nextSibling);
 box.onclick=function(e){var b=e.target.closest("button");if(!b)return;if(b.getAttribute("data-clear")){lsw("argos.dl.recent",[]);recent();return}var q=b.getAttribute("data-q");if(q){$("sx-q").value=q;f.requestSubmit?f.requestSubmit():f.dispatchEvent(new Event("submit",{cancelable:true}))}};
 f.addEventListener("submit",function(){remember($("sx-q").value)});recent();
 var m=/[#&]q=([^&]*)/.exec(location.hash);if(m)try{remember(decodeURIComponent(m[1]))}catch(e){}}
var t;function tick(){clearTimeout(t);t=setTimeout(function(){setup();load().then(function(){annotate()});chips();story()},250)}
function start(){var o=$("sx-o");if(!o){setTimeout(start,400);return}setup();new MutationObserver(tick).observe(o,{childList:true,subtree:true});tick()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
