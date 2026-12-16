def sub(s,old,new,cnt=1):
    assert s.count(old)==cnt,(old[:100],s.count(old))
    return s.replace(old,new)
s=open("datalab_search.js",encoding="utf-8").read()
# 1 canonical actor names for APT-style ids
s=sub(s,'while((m=are.exec(x))){var an=m[1].replace(/\\s/g,"");set["ac:"+an.toLowerCase()]={k:"ac:"+an.toLowerCase(),l:an}}',
 'while((m=are.exec(x))){var an=m[1].replace(/\\s/g,""),ao=ex.ac&&ex.ac.map?ex.ac.map(an):null;if(ao)set[ao.k]=ao;else set["ac:"+an.toLowerCase()]={k:"ac:"+an.toLowerCase(),l:an}}')
# 2 emerging: recent vs prior window, copies counted once
s=sub(s,'e.lift=e.w*NR/(Math.max(1,ent[p.a].rec.length)*Math.max(1,ent[p.b].rec.length))});',
 'e.lift=e.w*NR/(Math.max(1,ent[p.a].rec.length)*Math.max(1,ent[p.b].rec.length));var s7={},s30={};p.idx.forEach(function(i){var t=Date.parse(recs[i].d);if(!t)return;var ag=(Date.now()-t)/864e5,k2=dupKey(recs[i]);if(ag<=7)s7[k2]=1;else if(ag<=37)s30[k2]=1});e.r7=Object.keys(s7).length;e.p30=Object.keys(s30).length});')
s=sub(s,'src:e.src,lift:e.lift};','src:e.src,lift:e.lift,r7:e.r7,p30:e.p30};')
s=sub(s,'<div id="sx-sug"></div>','<div id="sx-sug"></div><div id="sx-emg"></div>')
s=sub(s,' renderPins();renderSel();renderSug();\n',r''' function renderEmg(){var o=$("sx-emg");if(!o)return;var ok=function(n){return n&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"&&n.k!==G.qk};
  var L=G.edges.map(function(e,i){return[e,i]}).filter(function(x){var e=x[0];return !e.s&&ok(byk[e.a])&&ok(byk[e.b])&&e.r7>=2&&e.r7/7>=2*((e.p30||0)/30)}).sort(function(a,b){return b[0].r7-a[0].r7}).slice(0,4);
  if(!L.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Emerging this week</summary><ul style="margin:6px 0 6px 18px;padding:0">'+L.map(function(x,j){var e=x[0];return'<li>'+H(byk[e.a].l)+' + '+H(byk[e.b].l)+': '+e.r7+' separate item'+(e.r7>1?"s":"")+' in the last 7 days, against '+(e.p30||0)+' in the 30 days before <button type="button" class="sx-ex" data-eg="'+j+'">Select both and show evidence</button></li>'}).join("")+'</ul><p class="sx-m">Pairs that are being named together at least twice as often as before. Copies of the same article count once.</p></details>';
  [].forEach.call(o.querySelectorAll("[data-eg]"),function(b){b.onclick=function(){var x=L[+b.getAttribute("data-eg")],e=x[0];ui.msel=ui.msel||{};ui.msel[e.a]=1;ui.msel[e.b]=1;[e.a,e.b].forEach(function(k){var g1=gOf(k);if(g1)g1.classList.add("sel")});renderSel();var nk={},ek={};nk[e.a]=1;nk[e.b]=1;ek[x[1]]=1;hl(nk,ek);showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec)}})}
 renderPins();renderSel();renderSug();renderEmg();
''')
# 3 confidence-weighted paths
s=sub(s,'var c=e.s?.5:1+1/Math.max(1,e.w);','var c=e.cf!=null?.25+(1-e.cf)*1.5:(e.s?.5:1+1/Math.max(1,e.w));')
# 4 send to research
s=sub(s,'<button type="button" class="sx-chip" id="sx-s-exp">Export</button>','<button type="button" class="sx-chip" id="sx-s-res">Send to research</button><button type="button" class="sx-chip" id="sx-s-exp">Export</button>')
s=sub(s,'  $("sx-s-clear").onclick=',r'''  $("sx-s-res").onclick=function(){var st=selStats(S);out.innerHTML='<p>Open a dossier for one of them, or download a story-candidate file listing the items that name two or more of the selection.</p><div class="sx-tools">'+S.filter(function(n){return n.t!=="st"}).slice(0,8).map(function(n){return'<a class="sx-chip" style="text-decoration:none" target="_top" href="research.html#v=dossier&h='+encodeURIComponent("q="+encodeURIComponent(String(n.q||n.l)))+'">Dossier: '+H(n.l)+'</a>'}).join("")+'<button type="button" class="sx-chip" id="sx-s-cand">Download story candidate</button></div>';
   $("sx-s-cand").onclick=function(){var pubs={},it=st.multi.slice(0,40).map(function(i){var r=G.evid[i]||{};try{if(r.u)pubs[new URL(r.u).hostname]=1}catch(e){}return{title:r.t,url:r.u||"",date:r.d||"",group:r.g,names_in_selection:st.ic[i]}});
    dl(fname(CURQ+" story candidate","json"),"application/json",JSON.stringify({kind:"story-candidate",note:"A to-do, not a story. Open every URL yourself before citing it. Argos rules: at least two opened sources from different publishers, no unsourced claims, copy indicators exactly as a source lists them.",query:CURQ,saved:new Date().toISOString(),selected:S.map(function(n){return n.l}),distinct_publishers:Object.keys(pubs).length,meets_two_publisher_rule:Object.keys(pubs).length>=2,items:it},null,1))}};
  $("sx-s-clear").onclick=''')
open("datalab_search.js","w",encoding="utf-8").write(s)
# typeahead + did-you-mean
p=open("datalab_plus.js",encoding="utf-8").read()
p=sub(p,'function setup(){var f=$("sx-f");','''var NAMES=null,NSET={};
function names(){if(NAMES)return NAMES;NAMES=Promise.all([j("actor_links.json"),j("country_risk.json")]).then(function(r){var a=r[0]||{},out={};(a.groups||[]).forEach(function(g){[g.n].concat(g.a||[]).forEach(function(x){x=String(x||"").trim();if(x.length>=4&&x.length<=40)out[x]=1})});(a.soft||[]).forEach(function(g){var x=String(g.n||"").trim();if(x.length>=4)out[x]=1});((r[1]||{}).countries||[]).forEach(function(c){if(c.name)out[c.name]=1});var l=Object.keys(out).sort();l.forEach(function(x){NSET[x.toLowerCase()]=x});return l});return NAMES}
function lev(a,b){var m=a.length,n=b.length,d=[],i,k;for(i=0;i<=m;i++){d[i]=[i]}for(k=1;k<=n;k++)d[0][k]=k;for(i=1;i<=m;i++)for(k=1;k<=n;k++)d[i][k]=Math.min(d[i-1][k]+1,d[i][k-1]+1,d[i-1][k-1]+(a.charAt(i-1)===b.charAt(k-1)?0:1));return d[m][n]}
function typeahead(){var q=$("sx-q");if(!q||!q.form||q.getAttribute("list"))return;var dl=document.createElement("datalist");dl.id="sx-names";document.body.appendChild(dl);q.setAttribute("list","sx-names");
 q.addEventListener("focus",function(){names().then(function(l){if(dl.childNodes.length)return;dl.innerHTML=l.slice(0,6000).map(function(x){return'<option value="'+H(x)+'">'}).join("")})},{once:true});
 var hint=document.createElement("div");hint.id="dlp-dym";hint.className="sx-m";hint.style.margin="6px 0";q.form.parentNode.insertBefore(hint,q.form.nextSibling);
 q.form.addEventListener("submit",function(){hint.innerHTML="";var v=q.value.trim();if(v.length<4||/\\s/.test(v)||/^[\\d.:]+$/.test(v)||/^CVE-/i.test(v))return;names().then(function(l){var lv=v.toLowerCase();if(NSET[lv])return;var best=null,bd=3;l.forEach(function(x){var y=x.toLowerCase();if(Math.abs(y.length-lv.length)>2)return;var dd=lev(lv,y);if(dd<bd){bd=dd;best=x}});if(best)hint.innerHTML='Did you mean <button type="button" class="sx-ex" data-dym="'+H(best)+'">'+H(best)+'</button>?'})});
 hint.onclick=function(e){var b=e.target.closest("[data-dym]");if(!b)return;q.value=b.getAttribute("data-dym");if(q.form.requestSubmit)q.form.requestSubmit();else q.form.dispatchEvent(new Event("submit",{cancelable:true}))}}
function setup(){typeahead();var f=$("sx-f");''')
open("datalab_plus.js","w",encoding="utf-8").write(p)
print("ok")
