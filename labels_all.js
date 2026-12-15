/* News page: under the selected country, a panel listing EVERY machine-labeled article for it (labels_all/<CC>_<n>.json, built by build_labels_all.py),
loaded in chunks only when opened. Machine labels, may be wrong. Only runs on country-news.html. */
(function(){
if(window.__argosAll||!/country-news\.html$/i.test(location.pathname))return;window.__argosAll=1;
var ARCH="https://raw.githubusercontent.com/Whittford-inc/argos-labels-archive/main/";
function archJ(p){return fetch(ARCH+p+".gz").then(function(r){if(!r.ok)throw 0;return new Response(r.body.pipeThrough(new DecompressionStream("gzip"))).json()})}
function labJ(p){if(window.__argosArchOnly)return archJ(p);return fetch(p,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).catch(function(){window.__argosArchOnly=1;return archJ(p)})}
var IDX=null,cache={},E=function(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})};
function nm(s){return String(s||"").replace(/_/g," ")}
function lnk(u){return /^https?:\/\//i.test(u)?u:"https://"+u}
function chunk(cc,k,cb){var key=cc+"_"+k;if(cache[key])return cb(cache[key]);labJ("labels_all/"+key+".json").then(function(j){cache[key]=j;cb(j)}).catch(function(){cb([])})}
function build(cc,info,host){
 var w=document.createElement("div");w.id="argosAll";w.setAttribute("data-cc",cc);
 w.style.cssText="margin:12px 0;padding:10px 12px;border:1px solid #2a3a48;border-radius:10px;background:#0f161d;color:#d7e1ea;font:13px system-ui,sans-serif";
 var b=document.createElement("button");b.type="button";b.style.cssText="all:unset;cursor:pointer;color:#39d0ff;font-weight:600";
 b.textContent="All machine-labeled articles for "+info.n+": "+info.rows.toLocaleString()+" (show)";w.appendChild(b);
 var n=document.createElement("div");n.style.cssText="font-size:11px;color:#8a9aa8;margin-top:4px";n.textContent="Headlines and links from the labeled news dataset, newest first. Topic and tone are machine drafts and may be wrong.";w.appendChild(n);
 var L=document.createElement("div");L.style.display="none";w.appendChild(L);var shown=0,k=0,open=false;
 function more(){var want=50;(function go(){if(want<=0)return;chunk(cc,k,function(rows){var base=shown-k*IDX.chunk;if(base>=rows.length&&k+1<info.chunks){k++;return go()}
  var part=rows.slice(Math.max(0,base),Math.max(0,base)+want);part.forEach(function(x){var r=document.createElement("div");r.style.cssText="display:flex;gap:8px;align-items:baseline;padding:3px 0;border-top:1px solid #1f2c38";
   r.innerHTML='<span style="color:#8a9aa8;min-width:78px">'+E(x[0])+'</span><span style="color:#c6a2ff;min-width:92px;font-size:11px">'+E(nm(x[4]))+'</span><a style="color:#d7e1ea" target="_blank" rel="noopener noreferrer" href="'+E(lnk(x[2]))+'">'+E(x[1])+'</a><span style="color:#5d6d7b;font-size:11px">'+E(x[3])+' · tone '+(x[5]>0?"+":"")+x[5]+'</span>';L.insertBefore(r,mm)});
  shown+=part.length;want=0;mm.style.display=shown<info.rows?"":"none"})})()}
 var mm=document.createElement("button");mm.type="button";mm.textContent="Show 50 more";mm.style.cssText="margin-top:8px;padding:4px 10px;border-radius:8px;border:1px solid #2a3a48;background:#16212b;color:#d7e1ea;cursor:pointer";mm.onclick=function(){k=Math.floor(shown/IDX.chunk);more()};L.appendChild(mm);
 b.onclick=function(){open=!open;L.style.display=open?"":"none";if(open&&!shown){k=0;more()}};
 return w}
function tick(){if(!IDX)return;var leaf=[].slice.call(document.querySelectorAll("main span")).filter(function(e){return !e.children.length&&/items in the archive/.test(e.textContent)})[0];
 var ex=document.getElementById("argosAll");if(!leaf){if(ex)ex.remove();return}
 var h=leaf.previousElementSibling;var name=h?h.textContent.trim():"";var cc=null;for(var k in IDX.cc)if(IDX.cc[k].n===name){cc=k;break}
 if(!cc){if(ex)ex.remove();return}if(ex&&ex.getAttribute("data-cc")===cc)return;if(ex)ex.remove();
 var box=leaf.parentElement&&leaf.parentElement.parentElement;if(!box||!box.parentElement)return;box.parentElement.insertBefore(build(cc,IDX.cc[cc]),box.nextSibling)}
var t;function soon(){clearTimeout(t);t=setTimeout(tick,150)}
labJ("labels_all/index.json").then(function(j){if(!j)return;IDX=j;new MutationObserver(soon).observe(document.body,{childList:true,subtree:true});soon()}).catch(function(){});
})();
