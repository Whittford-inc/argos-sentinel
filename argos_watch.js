/* Argos Sentinel: watched searches as alerts. Reads the searches saved with "Watch this search" in Data Lab
   (localStorage argos.dl.watch) and checks them against small local files (cyber_rss, stories, kev). A hit is
   new when its date is after the day the search was watched and after the last time you marked it seen.
   Window API: argosWatchHits() -> Promise of [{q, t, items:[{t,u,s,d}]}]; argosWatchSeen(q). No network beyond same-folder JSON. */
(function(){
if(window.argosWatchHits)return;
function ls(k){try{return JSON.parse(localStorage.getItem(k)||"null")}catch(e){return null}}
function j(u){return fetch(u,{cache:"no-store"}).then(function(r){return r.ok?r.json():null}).catch(function(){return null})}
function toks(q){var o=[],re=/"([^"]+)"|(\S+)/g,m;q=String(q||"").toLowerCase();while((m=re.exec(q)))o.push((m[1]||m[2]).trim());return o.filter(Boolean)}
window.argosWatchSeen=function(q){var s=ls("argos.dl.watchseen")||{};s[q]=new Date().toISOString();try{localStorage.setItem("argos.dl.watchseen",JSON.stringify(s))}catch(e){}};
window.argosWatchHits=function(){
 var W=ls("argos.dl.watch")||[];if(!W.length)return Promise.resolve([]);
 var seen=ls("argos.dl.watchseen")||{};
 return Promise.all([j("cyber_rss.json"),j("stories.json"),j("kev.json")]).then(function(r){
  var pool=[];
  ((r[0]||{}).items||[]).forEach(function(x){pool.push({t:x.t,u:x.u,s:x.s||"Feed",d:String(x.d||"")})});
  ((r[1]||{}).stories||[]).forEach(function(x){pool.push({t:x.title,u:"stories.html#"+x.id,s:"Threat story",d:String(x.updated||""),x:(x.takeaways||[]).join(" ")})});
  ((r[2]||{}).vulnerabilities||[]).forEach(function(x){pool.push({t:x.cveID+" "+x.vendorProject+" "+x.product+" "+x.vulnerabilityName,u:"vulns.html",s:"CISA KEV",d:String(x.dateAdded||""),x:x.shortDescription||""})});
  return W.map(function(w){
   var tk=toks(w.q),since=new Date(Math.max(w.t||0,0)).toISOString();
   if(seen[w.q]&&seen[w.q]>since)since=seen[w.q];
   var items=pool.filter(function(p){var h=(p.t+" "+(p.x||"")).toLowerCase();return p.d>since.slice(0,p.d.length>10?16:10)&&tk.length&&tk.every(function(t){return h.indexOf(t)>-1})});
   return {q:w.q,t:w.t,items:items.slice(0,10),n:items.length};
  });
 });
};
})();
