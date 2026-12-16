import re
def sub(s,old,new,cnt=1):
    assert s.count(old)==cnt,(old[:90],s.count(old))
    return s.replace(old,new)
s=open("datalab_search.js",encoding="utf-8").read()
# 1 defaults
s=sub(s,'function defUI(){return{hide:{},minw:1,','function defUI(){return{hide:{st:1},noSrc:1,msel:{},focus:0,minw:1,')
# 2 helpers + viewOf
s=sub(s,'function viewOf(G,depth,nar,ui){ui=ui||{};var hide=ui.hide||{},days=ui.days||0,minw=ui.minw||1;',
r'''function blockSet(){var o={};(LS("argos.dl.block")||[]).forEach(function(k){o[k]=1});return o}
function cleanSrc(G){var typ={};G.nodes.forEach(function(n){typ[n.k]=n.t});var drop=function(k){return typ[k]==="hub"||typ[k]==="it"},der={},keep=[];
 G.edges.forEach(function(e){var da=drop(e.a),db=drop(e.b);if(!da&&!db){keep.push(e);return}if(da&&db)return;var x=da?e.b:e.a;if(x===G.qk)return;var d=der[x]||(der[x]={});e.rec.forEach(function(i){d[i]=1})});
 Object.keys(der).forEach(function(x){var ex=false;keep.forEach(function(e){if((e.a===G.qk&&e.b===x)||(e.b===G.qk&&e.a===x))ex=true});if(!ex){var rec=Object.keys(der[x]).map(Number);keep.push({a:G.qk,b:x,w:rec.length,rec:rec})}});
 var C={};for(var p in G)C[p]=G[p];C.nodes=G.nodes.filter(function(n){return!drop(n.k)});C.edges=keep;return C}
function viewOf(G,depth,nar,ui){ui=ui||{};if(ui.noSrc)G=cleanSrc(G);var hide=ui.hide||{},days=ui.days||0,minw=ui.minw||1;''')
s=sub(s,'var ns=G.nodes.filter(function(n){return(n.hop||1)<=depth&&(n.k===G.qk||n.t==="hub"||n.t==="it"||!hide[n.t])}),nm={};',
 'var blk=blockSet(),fk=ui.focus&&ui.msel&&Object.keys(ui.msel).length?ui.msel:null;var ns=G.nodes.filter(function(n){return(n.hop||1)<=depth&&(n.k===G.qk||n.t==="hub"||n.t==="it"||!hide[n.t])&&(n.k===G.qk||!blk[n.k])&&(!fk||n.k===G.qk||fk[n.k])}),nm={};')
# 4 hash
s=sub(s,'if(h.length)p.push("hide="+h.join(","));','p.push("hide="+h.join(","));if(!ui.noSrc)p.push("src=1");')
s=sub(s,'if(P.hide)P.hide.split(",").forEach(function(k){if(k)u.hide[k]=1});','if(P.hide!==undefined){u.hide={};P.hide.split(",").forEach(function(k){if(k)u.hide[k]=1})}if(P.src)u.noSrc=0;')
# 5 node class
s=sub(s,'(ui.pins[n.k]?" pin":"")+(ui.hlnew','(ui.pins[n.k]?" pin":"")+(ui.msel&&ui.msel[n.k]?" sel":"")+(ui.hlnew')
# 6 toolbar chips
s=sub(s,'data-pre="all">All kinds</button></div>\'',
 '''data-pre="all">All kinds</button><button type="button" class="sx-chip" id="sx-src" aria-pressed="'+(!ui.noSrc)+'" title="Show or hide the data-source circles and individual records">Data sources</button><button type="button" class="sx-chip" id="sx-multib" aria-pressed="'+(ui.mode==="multi")+'" title="Click circles to select any number. On a computer you can also hold Shift and click.">Select several</button>'+((LS("argos.dl.block")||[]).length?'<button type="button" class="sx-chip" id="sx-unblk">Restore '+(LS("argos.dl.block")||[]).length+' hidden tag(s)</button>':"")+'</div>\'''')
s=sub(s,'if(b.getAttribute("data-pre")==="cyber")["co","sc","st","lm","ip"].forEach(function(t){ui.hide[t]=1});re()',
 'if(b.getAttribute("data-pre")==="cyber"){["co","sc","st","lm","ip"].forEach(function(t){ui.hide[t]=1});ui.noSrc=1}else ui.noSrc=0;re()')
s=sub(s,' [].forEach.call(host.querySelectorAll("[data-days]")',
 ''' $("sx-src").onclick=function(){ui.noSrc=ui.noSrc?0:1;re()};$("sx-multib").onclick=function(){ui.mode=ui.mode==="multi"?"":"multi";re()};var ub=$("sx-unblk");if(ub)ub.onclick=function(){LS("argos.dl.block",[]);re()};
 [].forEach.call(host.querySelectorAll("[data-days]")''')
# 7 tray container
s=sub(s,'<div id="sx-pins"></div>','<div id="sx-pins"></div><div id="sx-sel"></div>')
# 8-10 functions + handlers
s=sub(s,''' renderPins();
 [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){var go=function(){''',
r''' function hideTag(k){var b=LS("argos.dl.block")||[];if(b.indexOf(k)<0)b.push(k);LS("argos.dl.block",b);if(ui.msel)delete ui.msel[k];hashW();re()}
 function selNodes(){return Object.keys(ui.msel||{}).filter(function(k){return byk[k]}).map(function(k){return byk[k]})}
 function hl(nodeSet,edgeSet){clear();[].forEach.call(svgel.querySelectorAll(".sx-n"),function(m){if(!nodeSet[m.getAttribute("data-k")])m.classList.add("dim")});[].forEach.call(svgel.querySelectorAll(".sx-e"),function(l){l.classList.add(edgeSet[+l.getAttribute("data-i")]?"on":"dim")})}
 function toggleSel(k){ui.msel=ui.msel||{};if(ui.msel[k])delete ui.msel[k];else ui.msel[k]=1;var g1=gOf(k);if(g1)g1.classList.toggle("sel",!!ui.msel[k]);renderSel()}
 function selStats(S){var ic={};S.forEach(function(n){var seen={};n.rec.forEach(function(i){if(!seen[i]){seen[i]=1;ic[i]=(ic[i]||0)+1}})});var multi=Object.keys(ic).filter(function(i){return ic[i]>=2}).map(Number).sort(function(a,b){return ic[b]-ic[a]});return{ic:ic,multi:multi,all:multi.filter(function(i){return ic[i]===S.length})}}
 function renderSel(){var o=$("sx-sel"),S=selNodes();if(!S.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Selected ('+S.length+')</summary><div class="sx-tools">'+S.map(function(n){return'<button type="button" class="sx-chip" data-rm="'+H(n.k)+'" title="Remove from selection">'+H(n.l)+' ×</button>'}).join("")+'</div><div class="sx-tools"><button type="button" class="sx-chip" id="sx-s-con">What connects them</button><button type="button" class="sx-chip" id="sx-s-among">Links among them</button><button type="button" class="sx-chip" id="sx-s-focus" aria-pressed="'+(!!ui.focus)+'">Show only these</button><button type="button" class="sx-chip" id="sx-s-pin">Pin all</button><button type="button" class="sx-chip" id="sx-s-search">Search them together</button><button type="button" class="sx-chip" id="sx-s-chart">Chart together</button><button type="button" class="sx-chip" id="sx-s-exp">Export</button><button type="button" class="sx-chip" id="sx-s-clear">Clear</button></div><div id="sx-s-out" class="sx-m" aria-live="polite"></div></details>';
  var out=$("sx-s-out");
  [].forEach.call(o.querySelectorAll("[data-rm]"),function(b){b.onclick=function(){toggleSel(b.getAttribute("data-rm"))}});
  $("sx-s-clear").onclick=function(){ui.msel={};ui.focus=0;re()};
  $("sx-s-focus").onclick=function(){ui.focus=ui.focus?0:1;re()};
  $("sx-s-con").onclick=function(){var ks={};S.forEach(function(n){ks[n.k]=1});var cnt={},eset={};G.edges.forEach(function(e,i){var o2=ks[e.a]&&!ks[e.b]?e.b:ks[e.b]&&!ks[e.a]?e.a:null;if(o2&&byk[o2]&&byk[o2].t!=="it"&&byk[o2].t!=="hub"&&o2!==G.qk){(cnt[o2]=cnt[o2]||{})[ks[e.a]?e.a:e.b]=1}});
   var com=Object.keys(cnt).map(function(k){return[byk[k],Object.keys(cnt[k]).length,k]}).filter(function(x){return x[1]>=2}).sort(function(a,b){return b[1]-a[1]||b[0].n-a[0].n}).slice(0,12),cs={};com.forEach(function(x){cs[x[2]]=1});
   G.edges.forEach(function(e,i){if((ks[e.a]&&(cs[e.b]||ks[e.b]))||(ks[e.b]&&cs[e.a]))eset[i]=1});var ns2={};S.forEach(function(n){ns2[n.k]=1});com.forEach(function(x){ns2[x[2]]=1});hl(ns2,eset);
   var st=selStats(S);out.innerHTML='<p>'+(st.all.length?st.all.length+' item'+(st.all.length>1?"s":"")+' name all '+S.length+' of them. ':'No single item names all '+S.length+' of them. ')+st.multi.length+' item'+(st.multi.length===1?"":"s")+' name at least two.</p>'+(com.length?'<p>Also linked to at least two of them: '+com.map(function(x){return H(x[0].l)+" ("+x[1]+" of "+S.length+")"}).join(" · ")+'.</p>':'<p>No other circle is linked to two or more of them at this depth. Try 2 · Secondary.</p>');
   showRecs("Items naming at least two of the selected",st.multi.slice(0,60),'<span class="sx-m"> most selected names first</span>')};
  $("sx-s-among").onclick=function(){var ks={};S.forEach(function(n){ks[n.k]=1});var eset={},ids=[],li=[];G.edges.forEach(function(e,i){if(ks[e.a]&&ks[e.b]){eset[i]=1;ids=ids.concat(e.rec);li.push(H(byk[e.a].l)+" — "+H(byk[e.b].l)+": "+(e.s?H(e.ty)+" (documented)":"named together in "+e.w+" item"+(e.w>1?"s":"")))}});hl(ks,eset);
   out.innerHTML=li.length?'<ul style="margin:4px 0 4px 18px;padding:0"><li>'+li.join("</li><li>")+'</li></ul>':'<p>None of the selected items are linked to each other at this depth, minimum and time window.</p>';if(ids.length)showRecs("Items linking the selected",ids)};
  $("sx-s-pin").onclick=function(){S.forEach(function(n){if(n.t!=="st"&&n.t!=="it"&&n.t!=="hub"&&n.k!==G.qk){ui.pins[n.k]={l:n.l,note:""};var g1=gOf(n.k);if(g1)g1.classList.add("pin")}});renderPins();hashW();out.textContent="Pinned. Add notes under Pinned items."};
  $("sx-s-search").onclick=function(){var q=S.map(function(n){return'"'+String(n.q||n.l).replace(/"/g,"")+'"'}).join(" ");viaNode=1;$("sx-q").value=q;run(q);$("sx-q").scrollIntoView({block:"center"})};
  $("sx-s-chart").onclick=function(){if(!window.dlPickMany){out.textContent="The chart is not available on this page.";return}var c=window.dlPickMany(S.map(function(n){return n.l}));out.textContent=c?"Added "+c+" matching series to the chart in Explore and overlay.":"No chart series has a matching name. Series exist for countries, ransomware and some feeds."};
  $("sx-s-exp").onclick=function(){var st=selStats(S),ks={};S.forEach(function(n){ks[n.k]=1});var lk=G.edges.filter(function(e){return ks[e.a]&&ks[e.b]}).map(function(e){return{from:byk[e.a].l,to:byk[e.b].l,type:e.ty||"named together",items:e.w}});
   var it=st.multi.map(function(i){var r=G.evid[i]||{};return{names_in_selection:st.ic[i],title:r.t,url:r.u||"",date:r.d||"",source:r.g}});
   dl(fname(CURQ+" selection","json"),"application/json",JSON.stringify({query:CURQ,generated:new Date().toISOString(),note:"Links are items that name both things. They are not proof that two things are related.",selected:S.map(function(n){return{label:n.l,kind:n.t,items:n.n}}),links_among_selected:lk,items_naming_two_or_more:it},null,1))}}
 renderPins();renderSel();
 [].forEach.call(svgel.querySelectorAll(".sx-n"),function(g){var go=function(){''')
s=sub(s,'''pb=plain?"":' <button type="button" class="sx-ex" data-p="1">'+(ui.pins[k]?"Unpin":"Pin with a note")+'</button>';
   showRecs(n.l,n.rec,btn+xb+pb);''','''pb=plain?"":' <button type="button" class="sx-ex" data-p="1">'+(ui.pins[k]?"Unpin":"Pin with a note")+'</button>';
   var hb=plain?"":' <button type="button" class="sx-ex" data-sel="1">'+(ui.msel&&ui.msel[k]?"Remove from selection":"Add to selection")+'</button> <button type="button" class="sx-ex" data-hide="1">Hide this tag</button>';
   showRecs(n.l,n.rec,btn+xb+pb+hb);''')
s=sub(s,'var b=ev.querySelector("[data-s]");if(b)b.onclick=','var bh=ev.querySelector("[data-hide]");if(bh)bh.onclick=function(){hideTag(k)};var bsl=ev.querySelector("[data-sel]");if(bsl)bsl.onclick=function(){toggleSel(k);bsl.textContent=ui.msel[k]?"Remove from selection":"Add to selection"};var b=ev.querySelector("[data-s]");if(b)b.onclick=')
s=sub(s,'g.onclick=go;g.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();go()}};',
r'''var okSel=function(k){var n=byk[k];return n&&n.k!==G.qk&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"};
  g.onclick=function(e){var k=g.getAttribute("data-k");if(okSel(k)&&(ui.mode==="multi"||e.shiftKey||e.ctrlKey||e.metaKey)){e.preventDefault();toggleSel(k);return}go()};
  g.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();var k=g.getAttribute("data-k");if(e.shiftKey&&okSel(k))toggleSel(k);else go()}};
  g.oncontextmenu=function(e){var k=g.getAttribute("data-k");if(!okSel(k))return;e.preventDefault();hideTag(k)};''')
open("datalab_search.js","w",encoding="utf-8").write(s)
# ---- datalab_plus.js : fewer source chips
p=open("datalab_plus.js",encoding="utf-8").read()
p=sub(p,'["Threat stories",/stor/i],','["Argos stories and alerts",/stor|alert/i],')
p=sub(p,',["Alerts",/alert/i]]',']')
open("datalab_plus.js","w",encoding="utf-8").write(p)
# ---- datalab.html : chart cap, colours, grid, dlPickMany, css
h=open("datalab.html",encoding="utf-8").read()
h=sub(h,'var COL=["#0a84ff","#ff453a","#30d158","#ff9f0a"];','var COL=["#0a84ff","#ff453a","#30d158","#ff9f0a","#bf5af2","#64d2ff","#ffd60a","#ff6482"];')
h=sub(h,'if(sel.length>=4)sel.shift()','if(sel.length>=8)sel.shift()')
h=sub(h,'function unpick(id){','''window.dlPickMany=function(labels){if(!D)return 0;var c=0;labels.forEach(function(l){var q=String(l).toLowerCase(),best=null;Object.keys(D.series).forEach(function(i){if(!best&&D.series[i].l.toLowerCase().indexOf(q)>=0)best=i});if(best&&sel.indexOf(best)<0){pick(best);c++}});return c};
function unpick(id){''')
h=sub(h,'function cross(g){','''function grid(g,diff){var ds=sel.map(function(id){return diff(series(id,g))}),n=ds[0].length,band=1.96/Math.sqrt(n);function pr(a,b){var xs=[],ys=[];for(var i=0;i<a.length;i++)if(a[i]!=null&&b[i]!=null){xs.push(a[i]);ys.push(b[i])}if(xs.length<14)return null;var mx=xs.reduce(function(p,c){return p+c},0)/xs.length,my=ys.reduce(function(p,c){return p+c},0)/ys.length,sxy=0,sxx=0,syy=0;for(var k=0;k<xs.length;k++){sxy+=(xs[k]-mx)*(ys[k]-my);sxx+=(xs[k]-mx)*(xs[k]-mx);syy+=(ys[k]-my)*(ys[k]-my)}return sxx&&syy?sxy/Math.sqrt(sxx*syy):0}
var o='<h3 style="font:600 16px var(--font);margin:18px 0 4px">All pairs: same-day correlation</h3><div style="overflow:auto"><table class="cgrid"><thead><tr><th></th>'+sel.map(function(id,k){return'<th><span style="color:'+COL[k]+'">●</span> '+esc(D.series[id].l)+'</th>'}).join("")+'</tr></thead><tbody>';
sel.forEach(function(ida,i){o+='<tr><th><span style="color:'+COL[i]+'">●</span> '+esc(D.series[ida].l)+'</th>';sel.forEach(function(idb,j){if(j<=i){o+='<td></td>';return}var r=pr(ds[i],ds[j]);if(r==null){o+='<td class="m">n/a</td>';return}var sg=Math.abs(r)>band,a=Math.min(.55,Math.abs(r)*.9);o+='<td style="background:'+(r>=0?'rgba(48,209,88,':'rgba(255,69,58,')+(sg?a:a*.35)+')"'+(sg?' title="clears the noise band"':'')+'>'+(sg?'<b>':'')+r.toFixed(2)+(sg?'</b>':'')+'</td>'});o+='</tr>'});
return o+'</tbody></table></div><p class="m" style="margin:4px 0 0">Correlation of day-to-day changes on the same day. Bold cells clear the ±'+band.toFixed(2)+' noise band (n='+n+'). With '+(sel.length*(sel.length-1)/2)+' pairs tested, a few will cross it by luck. The lead and lag chart above covers the first two series only.</p>'}
function cross(g){''')
h=sub(h,"not a finding.</p>'}",'not a finding.</p>\'+(sel.length>=3?grid(g,diff):"")}')
h=sub(h,'</style>\n</head>' if '</style>\n</head>' in h else '</head>', ('.sx-n.sel circle{stroke:#FFD60A!important;stroke-width:4!important}.cgrid{border-collapse:collapse;font-size:13px}.cgrid th,.cgrid td{padding:6px 10px;text-align:center;border:.5px solid var(--sep,rgba(120,120,128,.3))}.cgrid th{font-weight:600;white-space:nowrap}</style>\n</head>' if '</style>\n</head>' in h else '<style>.sx-n.sel circle{stroke:#FFD60A!important;stroke-width:4!important}.cgrid{border-collapse:collapse;font-size:13px}.cgrid th,.cgrid td{padding:6px 10px;text-align:center;border:.5px solid var(--sep,rgba(120,120,128,.3))}.cgrid th{font-weight:600;white-space:nowrap}</style></head>'))
open("datalab.html","w",encoding="utf-8").write(h)
print("patched ok")
