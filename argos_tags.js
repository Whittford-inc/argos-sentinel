/* Argos tags: one shared reader for data/tags.json (built by build_tags.py).
   Typed tags (actor, malware, CVE, vendor, country, sector, technique, subject) with canonical names and the reason for each,
   your own added or removed tags (kept in this browser), AND/OR/NOT filters, trending and related tags. No network but tags.json. */
(function(){
var UK="argos.tags.user",DB=null,P=null;
function ls(k,d){try{var v=JSON.parse(localStorage.getItem(k));return v==null?d:v}catch(e){return d}}
function ss(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
var COL={actor:"#B8FF4D",malware:"#FF5FA2",cve:"#FF7A66",org:"#FFD60A",country:"#5CE1FF",sector:"#FFB86B",tech:"#64D2FF",subject:"#AEAEB2",mine:"#BF5AF2"};
var AT={
 colors:COL,
 load:function(){return P||(P=fetch("data/tags.json").then(function(r){return r.ok?r.json():null}).then(function(j){DB=j&&j.items?j:null;return DB}).catch(function(){return null}))},
 ready:function(){return!!DB},
 meta:function(){return DB?DB._meta:null},
 rec:function(key){return DB&&DB.items[key]||null},
 user:function(){return ls(UK,{})},
 setUser:function(o){ss(UK,o||{})},
 /* tags of one item with your removals applied and your additions added: [{t,n,why,mine}] */
 tags:function(key){var r=AT.rec(key),u=AT.user()[key]||{add:[],rm:[]},o=[];if(r)r.t.forEach(function(x){if((u.rm||[]).indexOf(x[0]+"|"+x[1].toLowerCase())<0)o.push({t:x[0],n:x[1],why:x[2]})});(u.add||[]).forEach(function(x){o.push({t:x.t||"mine",n:x.n,why:"added by you",mine:1})});return o},
 cat:function(key){var r=AT.rec(key);return r?r.c:""},
 cats2:function(key){var r=AT.rec(key);return r?(r.c2||[]):[]},
 q:function(key){var r=AT.rec(key);return r?r.q:0},
 weak:function(key){var r=AT.rec(key);return!r||r.q<.5||AT.tags(key).length<2},
 addTag:function(key,name,type){name=String(name||"").trim();if(!name)return;var U=AT.user(),u=U[key]||(U[key]={add:[],rm:[]});u.add=u.add||[];if(!u.add.some(function(x){return x.n.toLowerCase()===name.toLowerCase()}))u.add.push({n:name.slice(0,40),t:type||"mine"});AT.setUser(U)},
 rmTag:function(key,type,name){var U=AT.user(),u=U[key]||(U[key]={add:[],rm:[]});u.add=u.add||[];u.rm=u.rm||[];var i=-1;u.add.forEach(function(x,j){if(x.n.toLowerCase()===String(name).toLowerCase())i=j});if(i>=0)u.add.splice(i,1);else{var k=type+"|"+String(name).toLowerCase();if(u.rm.indexOf(k)<0)u.rm.push(k)}AT.setUser(U)},
 resetItem:function(key){var U=AT.user();delete U[key];AT.setUser(U)},
 exportUser:function(){return AT.user()},
 importUser:function(o){if(!o||typeof o!=="object")return;var U=AT.user();Object.keys(o).forEach(function(k){var a=o[k]||{},u=U[k]||(U[k]={add:[],rm:[]});(a.add||[]).forEach(function(x){if(!(u.add||[]).some(function(y){return y.n.toLowerCase()===x.n.toLowerCase()}))(u.add=u.add||[]).push(x)});(a.rm||[]).forEach(function(x){if((u.rm=u.rm||[]).indexOf(x)<0)u.rm.push(x)})});AT.setUser(U)},
 /* names an item answers to in a filter: topics, tag names, and type:name */
 names:function(key){var s={},r=AT.rec(key);if(r){s[r.c.toLowerCase()]=1;(r.c2||[]).forEach(function(c){s[c.toLowerCase()]=1})}AT.tags(key).forEach(function(x){s[x.n.toLowerCase()]=1;s[x.t+":"+x.n.toLowerCase()]=1});return s},
 /* Filter text: "Ransomware AND Healthcare NOT AI OR Phishing". AND binds tighter than OR; a term matches a tag name exactly, or by its start when it has 3+ letters. */
 parse:function(s){s=String(s||"").trim();if(!s)return null;var G=s.split(/\s+OR\s+/i).map(function(g){g=g.replace(/\s+AND\s+/gi,"\u0001").replace(/(^|\s)NOT\s+/gi,"\u0001!");return g.split("\u0001").map(function(x){return x.trim()}).filter(Boolean).map(function(x){var neg=x.charAt(0)==="!";if(neg)x=x.slice(1).trim();return{neg:neg,v:x.toLowerCase()}}).filter(function(x){return x.v})}).filter(function(g){return g.length});
  if(!G.length)return null;
  return function(names){function has(v){if(names[v])return true;if(v.length<3)return false;for(var k in names){if(k.indexOf(v)===0)return true}return false}
   return G.some(function(g){return g.every(function(t){return t.neg?!has(t.v):has(t.v)})})}},
 itemsWith:function(name,kind){var o=[];if(!DB)return o;var n=String(name).toLowerCase();Object.keys(DB.items).forEach(function(k){if(kind&&k.indexOf(kind+":")!==0)return;if(AT.names(k)[n])o.push(k)});return o},
 /* tags that most often appear together with a tag */
 related:function(name,kind,n){var c={},tot=0;AT.itemsWith(name,kind).forEach(function(k){tot++;var s=AT.names(k);AT.tags(k).forEach(function(x){if(x.n.toLowerCase()===String(name).toLowerCase())return;c[x.t+"|"+x.n]=(c[x.t+"|"+x.n]||0)+1});var r=AT.rec(k);if(r&&r.c.toLowerCase()!==String(name).toLowerCase())c["cat|"+r.c]=(c["cat|"+r.c]||0)+1});
  return Object.keys(c).map(function(k){var p=k.split("|");return{t:p[0],n:p.slice(1).join("|"),c:c[k],of:tot}}).filter(function(x){return x.c>=2}).sort(function(a,b){return b.c-a.c}).slice(0,n||8)},
 /* tags that are rising: this week against the week before, counted from item dates. Ends on the newest date in the data. */
 trending:function(n,skip){if(!DB)return[];var max="",OK=/^\d{4}-\d\d-\d\d$/;Object.keys(DB.items).forEach(function(k){var d=DB.items[k].d;if(d&&OK.test(d)&&d>max)max=d});if(!max)return[];var end=Date.parse(max+"T00:00:00Z"),day=864e5,C={},tc=0,tp=0;
  Object.keys(DB.items).forEach(function(k){var r=DB.items[k];if(!r.d||!OK.test(r.d))return;var a=Math.floor((end-Date.parse(r.d+"T00:00:00Z"))/day);if(a<0||a>13)return;if(a<7)tc++;else tp++;var seen={};AT.tags(k).forEach(function(x){if(x.t==="subject"||x.t==="mine"||(skip&&skip.indexOf(x.t)>=0))return;seen[x.t+"|"+x.n]=1});seen["cat|"+r.c]=1;Object.keys(seen).forEach(function(s){var o=C[s]||(C[s]={s:[0,0,0,0,0,0,0,0,0,0,0,0,0,0],cur:0,prev:0});o.s[13-a]++;if(a<7)o.cur++;else o.prev++})});
  /* the data is thinner in the older week, so a tag counts as rising when it beats what its older-week share would predict */
  return Object.keys(C).map(function(s){var p=s.split("|"),o=C[s],exp=tp?o.prev*tc/tp:0;return{t:p[0],n:p.slice(1).join("|"),cur:o.cur,prev:o.prev,s:o.s,up:Math.round(o.cur-exp),asof:max}}).filter(function(x){return x.cur>=3&&x.up>=2}).sort(function(a,b){return b.up-a.up||b.cur-a.cur}).slice(0,n||8)},
 spark:function(a,w,h){w=w||60;h=h||16;var m=Math.max.apply(null,a.concat([1])),p=a.map(function(v,i){return(i*(w-2)/(a.length-1)+1).toFixed(1)+","+(h-1-v*(h-3)/m).toFixed(1)}).join(" ");return'<svg class="at-sp" width="'+w+'" height="'+h+'" viewBox="0 0 '+w+" "+h+'" aria-hidden="true"><polyline points="'+p+'" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>'},
 chip:function(x,o){o=o||{};var c=COL[x.t]||"#0A84FF";return'<span class="tg tt tt-'+esc(x.t)+(o.on?" on":"")+'" role="button" tabindex="0" data-tg="'+esc(x.n)+'" data-tt="'+esc(x.t)+'" title="'+esc((AT.meta()&&AT.meta().types[x.t]||x.t)+(x.why?" · "+x.why:""))+'" style="--tc:'+c+'">'+esc(x.n)+(x.mine&&o.edit?'':'')+'</span>'}
};
var st=document.createElement("style");st.textContent=".tg.tt{background:none!important;color:var(--tc)!important;box-shadow:inset 0 0 0 1.5px var(--tc)}.tg.tt.on{background:var(--tc)!important;color:#000!important}.tgx{display:inline-flex;align-items:center;gap:2px;margin:6px 6px 0 0}.tgx .tg{margin:0}.tgx .x{font:700 11px var(--font);cursor:pointer;opacity:.6;padding:2px 4px;background:none;border:0;color:inherit}.tgx .x:hover{opacity:1}.tgw{font:600 11px var(--font);opacity:.7;margin-left:6px;border:1px dashed currentColor;border-radius:999px;padding:2px 8px}.at-sp{vertical-align:middle;margin:0 4px}.tgf{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}.tgf input{flex:1;min-width:200px;font:14px var(--font);padding:8px 12px;border-radius:10px;border:1px solid var(--line,#444);background:var(--fill,#222);color:inherit}.tgi{font:12px var(--font);opacity:.85;margin:6px 0}";
document.head.appendChild(st);
window.ArgosTags=AT;AT.load();
})();
