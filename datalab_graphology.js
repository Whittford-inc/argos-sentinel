/* Data Lab: "Analyze network". Loads graphology (MIT) only when asked, then finds communities (Louvain) and bridge items (betweenness)
   in the links currently shown. Runs in the browser; nothing is sent anywhere. Confidence scores weight the links. */
(function(){
var loading=null;
function load(src){return new Promise(function(ok,no){var s=document.createElement("script");s.src=src;s.onload=ok;s.onerror=function(){no(new Error("could not load "+src))};document.head.appendChild(s)})}
function ready(){if(window.graphology&&window.graphologyLibrary)return Promise.resolve();
 loading=loading||load("vendor/graphology/graphology.umd.min.js?v=1").then(function(){return load("vendor/graphology/graphology-library.min.js?v=1")});return loading}
function H(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
window.sxAnalyze=function(G,byk,host,TYPES){
 host.innerHTML='<p class="sx-m">Loading the analysis tools (a small file, loaded once)…</p>';
 ready().then(function(){
  var Graph=window.graphology.Graph||window.graphology,L=window.graphologyLibrary,g=new Graph({type:"undirected",multi:false});
  var ent=function(n){return n.t!=="hub"&&n.t!=="it"};
  G.nodes.forEach(function(n){if(!g.hasNode(n.k))g.addNode(n.k,{l:n.l,t:n.t,q:n.k===G.qk})});
  G.edges.forEach(function(e){if(e.a===e.b||!g.hasNode(e.a)||!g.hasNode(e.b))return;var w=Math.max(.05,e.cf||.3);if(g.hasEdge(e.a,e.b))return;g.addUndirectedEdge(e.a,e.b,{weight:w})});
  if(g.order<4||g.size<3){host.innerHTML='<p class="sx-m">Not enough links shown to analyze. Widen the filters or add a step.</p>';return}
  var lou=L.communitiesLouvain,comm=lou(g,{getEdgeWeight:"weight",resolution:1}),btw=L.metrics.centrality.betweenness(g,{normalized:true});
  var deg={};g.forEachNode(function(k){var s=0;g.forEachEdge(k,function(e,at){s+=at.weight});deg[k]=s});
  var groups={};Object.keys(comm).forEach(function(k){(groups[comm[k]]=groups[comm[k]]||[]).push(k)});
  var tn=function(t){return TYPES&&TYPES[t]?TYPES[t].n:t};
  var lab=function(k){var n=byk[k];return n?H(n.l):H(k)};
  var kind=function(k){var n=byk[k];return n?H(tn(n.t)):""};
  var cl=Object.keys(groups).map(function(id){var m=groups[id].filter(function(k){return byk[k]&&ent(byk[k])});m.sort(function(a,b){return deg[b]-deg[a]});return{id:id,all:groups[id].length,m:m}}).filter(function(c){return c.m.length>=2}).sort(function(a,b){return b.m.length-a.m.length}).slice(0,6);
  var br=Object.keys(btw).filter(function(k){return byk[k]&&ent(byk[k])&&k!==G.qk&&btw[k]>0}).sort(function(a,b){return btw[b]-btw[a]}).slice(0,5);
  var top=Object.keys(deg).filter(function(k){return byk[k]&&ent(byk[k])&&k!==G.qk}).sort(function(a,b){return deg[b]-deg[a]}).slice(0,5);
  var h='<div class="sx-why"><b>Network analysis</b> <span class="sx-m">Computed here from the '+g.order+' items and '+g.size+' links now shown, weighting each link by its confidence. Hidden kinds and filtered-out links are not counted.</span>';
  h+='<div style="margin-top:8px"><b>Communities</b> <span class="sx-m">(groups that are linked more tightly to each other than to the rest)</span><ol style="margin:4px 0 0 18px">'+(cl.length?cl.map(function(c){return"<li>"+c.m.slice(0,6).map(function(k){return lab(k)+' <span class="sx-m">('+kind(k)+")</span>"}).join(", ")+(c.m.length>6?" and "+(c.m.length-6)+" more":"")+"</li>"}).join(""):'<li class="sx-m">No clear communities: the links form one tightly mixed group.</li>')+"</ol></div>";
  h+='<div style="margin-top:8px"><b>Bridges</b> <span class="sx-m">(items that sit on the most shortest routes between others; losing one would cut the network apart)</span><ol style="margin:4px 0 0 18px">'+(br.length?br.map(function(k){return"<li>"+lab(k)+' <span class="sx-m">('+kind(k)+", bridge score "+btw[k].toFixed(3)+")</span></li>"}).join(""):'<li class="sx-m">No item stands out as a bridge.</li>')+"</ol></div>";
  h+='<div style="margin-top:8px"><b>Strongest connections</b> <span class="sx-m">(total confidence of the links around an item)</span><ol style="margin:4px 0 0 18px">'+top.map(function(k){return"<li>"+lab(k)+' <span class="sx-m">('+kind(k)+", "+deg[k].toFixed(1)+")</span></li>"}).join("")+"</ol></div>";
  h+='<p class="sx-m" style="margin:8px 0 0">These describe the shape of the links shown. They do not show that anything is connected in the real world.</p></div>';
  host.innerHTML=h;
 }).catch(function(e){host.innerHTML='<p class="sx-m">Could not run the analysis here ('+H(e&&e.message||"error")+"). The diagram is unaffected.</p>"});
};
})();
