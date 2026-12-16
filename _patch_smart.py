def sub(s,old,new,cnt=1):
    assert s.count(old)==cnt,(old[:100],s.count(old))
    return s.replace(old,new)
s=open("datalab_search.js",encoding="utf-8").read()
# 1 build direct entity-entity edges, deduped and lift-scored
s=sub(s,' var order={q:0,hub:1,it:3},list=',r''' var dupKey=function(r){var t=String(r.t||"").toLowerCase().replace(/[^a-z0-9]+/g," ").trim().slice(0,70);return t||String(r.u||"")};
 var pc={};recs.forEach(function(r,i){var es=(r._e||[]).filter(function(k){return keep[k]}).filter(function(k,j,a){return a.indexOf(k)===j}).slice(0,8),dk=dupKey(r);for(var x=0;x<es.length;x++)for(var y=x+1;y<es.length;y++){var a=es[x]<es[y]?es[x]:es[y],b=es[x]<es[y]?es[y]:es[x],id=a+"|"+b,p=pc[id]||(pc[id]={a:a,b:b,idx:[],dk:{}});p.idx.push(i);p.dk[dk]=1}});
 var NR=Math.max(1,recs.length);
 Object.keys(pc).map(function(k){return pc[k]}).filter(function(p){return Object.keys(p.dk).length>=2}).sort(function(p,q){return Object.keys(q.dk).length-Object.keys(p.dk).length}).slice(0,90).forEach(function(p){edge(p.a,p.b,p.idx);var e=edges[(p.a<p.b?p.a:p.b)+"|"+(p.a<p.b?p.b:p.a)];e.w=Object.keys(p.dk).length;e.lift=e.w*NR/(Math.max(1,ent[p.a].rec.length)*Math.max(1,ent[p.b].rec.length))});
 ks.forEach(function(k){edge(qk,k,ent[k].rec)});
 var order={q:0,hub:1,it:3},list=''')
# 2 lift in confidence
s=sub(s,'return Math.min(.95,base*rf)}','var lf=e.lift==null?1:e.lift>=3?1:e.lift>=1.5?.9:e.lift>=1?.78:.55;return Math.min(.95,base*rf*lf)}')
# 3 carry lift into the filtered view
s=sub(s,'var ne={a:e.a,b:e.b,w:w,rec:rec,s:e.s,lab:e.lab,ty:e.ty,src:e.src};','var ne={a:e.a,b:e.b,w:w,rec:rec,s:e.s,lab:e.lab,ty:e.ty,src:e.src,lift:e.lift};')
# 4 tooltip
s=sub(s,'" · confidence "+band(e.cf))+\'</title>','" · confidence "+band(e.cf)+(e.lift!=null?" · together "+(e.lift>=1.2?e.lift.toFixed(1)+"× more often than chance":"about as often as chance"):""))+\'</title>')
# 5 suggestions container + renderer
s=sub(s,'<div id="sx-pins"></div><div id="sx-sel"></div>','<div id="sx-sug"></div><div id="sx-pins"></div><div id="sx-sel"></div>')
s=sub(s,' renderPins();renderSel();\n',r''' function edgeSrc(e){var q={};e.rec.forEach(function(i){var r=G.evid[i];if(r)q[r.g]=1});return Object.keys(q).length}
 function renderSug(){var o=$("sx-sug");if(!o)return;var ok=function(n){return n&&n.t!=="it"&&n.t!=="hub"&&n.t!=="q"&&n.k!==G.qk};
  var L=G.edges.map(function(e,i){return[e,i]}).filter(function(x){var e=x[0];return ok(byk[e.a])&&ok(byk[e.b])&&(e.s||(e.w>=2&&edgeSrc(e)>=2))}).map(function(x){var e=x[0];return[e,x[1],(e.lift==null?1:Math.min(e.lift,8))*e.cf*(e.s?1.2:1)]}).sort(function(a,b){return b[2]-a[2]}).slice(0,6);
  if(!L.length){o.innerHTML="";return}
  o.innerHTML='<details class="sx-lst" open><summary>Worth a look: strongest links between the things found</summary><ul style="margin:6px 0 6px 18px;padding:0">'+L.map(function(x,j){var e=x[0];return'<li>'+H(byk[e.a].l)+' + '+H(byk[e.b].l)+': '+(e.s?H(e.ty)+' (documented)':'together in '+e.w+' separate item'+(e.w>1?"s":"")+' from '+edgeSrc(e)+' feed'+(edgeSrc(e)>1?"s":""))+(e.lift!=null&&e.lift>=1.2?', '+e.lift.toFixed(1)+'× more often than chance':'')+', confidence '+band(e.cf)+' <button type="button" class="sx-ex" data-sg="'+j+'">Select both and show evidence</button></li>'}).join("")+'</ul><p class="sx-m">Ranked by how much more often two things appear together than chance, how many separate feeds agree, and how recent. Copies of the same article count once. A link is not proof of a relationship.</p></details>';
  [].forEach.call(o.querySelectorAll("[data-sg]"),function(b){b.onclick=function(){var x=L[+b.getAttribute("data-sg")],e=x[0];ui.msel=ui.msel||{};ui.msel[e.a]=1;ui.msel[e.b]=1;[e.a,e.b].forEach(function(k){var g1=gOf(k);if(g1)g1.classList.add("sel")});renderSel();var nk={},ek={};nk[e.a]=1;nk[e.b]=1;ek[x[1]]=1;hl(nk,ek);showRecs(byk[e.a].l+" and "+byk[e.b].l,e.rec)}})}
 renderPins();renderSel();renderSug();
''')
open("datalab_search.js","w",encoding="utf-8").write(s)
print("ok")
