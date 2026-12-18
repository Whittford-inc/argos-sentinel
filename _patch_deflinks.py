p='datalab_search.js';s=open(p,encoding='utf-8').read()
def rep(a,b):
    global s
    assert s.count(a)==1,a[:70]
    s=s.replace(a,b)
code=r'''/* Definition links: objects are related when a sourced definition (data/definitions.json: MITRE ATT&CK, CISA KEV, NVD) names another object in the graph,
   for example a group's definition naming a malware family, a tool, another group or a country. Read from the definition text, so it is documented
   by the source, but it is a mention, not proof of a campaign. */
var DEFS=null;
function loadDefs(){if(DEFS)return DEFS;DEFS=fetch("data/definitions.json").then(function(r){return r.ok?r.json():null}).then(function(j){if(!j||!j.entries)return null;var al={};Object.keys(j.alias||{}).forEach(function(k){if(k.indexOf("a:")!==0)return;var id=j.alias[k];(al[id]=al[id]||[]).push(k.slice(2))});var tx={};return{E:j.entries,A:j.alias,al:al,tx:tx}}).catch(function(){return null});return DEFS}
var DGEN={software:1,tools:1,group:1,threat:1,windows:1,linux:1,network:1,system:1,research:1,security:1,average:1,control:1,remote:1,access:1,cloak:1,hunters:1,lynx:1,mind:1,play:1,safe:1,pass:1,boot:1,lock:1,ace:1,net:1,cmd:1,tor:1,port:1,data:1,file:1,time:1,sample:1,agent:1,shell:1,proxy:1,bot:1,trojan:1,worm:1,spyware:1,ransom:1,china:1,
 "net-tools":1,"cobalt":1};
async function defLinks(G){var DB=await loadDefs();if(!DB)return;var byk={},ent={};G.nodes.forEach(function(n){byk[n.k]=n});
 G.nodes.forEach(function(n){if(n.t==="ac"||n.t==="mw"||n.t==="rg"){var id=DB.A["a:"+norm(n.l)];var e=id&&DB.E[id];if(e)ent[n.k]={e:e,id:id}}});
 var keys=Object.keys(ent),added=0;if(!keys.length)return;
 function txt(id){return DB.tx[id]||(DB.tx[id]="-"+norm(DB.E[id].definition)+"-")}
 function has(t,a){return a.length>=4&&!DGEN[a]&&t.indexOf("-"+a+"-")>=0}
 keys.forEach(function(k1){var A=ent[k1],t=txt(A.id);
  keys.forEach(function(k2){if(k1===k2||A.id===ent[k2].id||added>=80)return;var B=ent[k2],names=(DB.al[B.id]||[]).concat([norm(byk[k2].l)]),hit=names.filter(function(a){return has(t,a)})[0];
   if(hit){sedge(G,k1,k2,"defined as related","The "+A.e.source_name+" definition of "+byk[k1].l+" names "+byk[k2].l,A.e.source_url);added++}});
  G.nodes.forEach(function(n){if(n.t!=="co"||added>=80)return;var a=norm(n.l);if(has(t,a)){sedge(G,k1,n.k,"defined as related","The "+A.e.source_name+" definition of "+byk[k1].l+" names "+n.l,A.e.source_url);added++}})})}
'''
rep('async function structLinks(G,D){try{await structLinks0(G,D)}catch(e){}try{originLinks(G,D)}catch(e){}',code+'async function structLinks(G,D){try{await structLinks0(G,D)}catch(e){}try{originLinks(G,D)}catch(e){}try{await defLinks(G)}catch(e){}')
rep('if(e.s)return e.ty==="claims"?.62:','if(e.s&&e.ty==="defined as related")return .7;if(e.s)return e.ty==="claims"?.62:')
open(p,'w',encoding='utf-8').write(s)
