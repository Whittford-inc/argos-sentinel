p='stories.html';s=open(p,encoding='utf-8').read()
def rep(a,b):
    global s
    assert s.count(a)==1,a[:60]
    s=s.replace(a,b)
rep('''(t.frameworks||[]).map(f=>f.label)].map(strip).join(" ").toLowerCase();''',
'''(t.frameworks||[]).flatMap(f=>[f.name,f.id,f.label]),...(t.sources||[]).flatMap(x=>[x.title,x.pub]),...(t.iocs||[]).map(i=>i&&i.value),...(t.families||[]),t.assets,...(t.actions||[]).map(a=>a&&a.a),...(t.gaps||[])].map(strip).join(" ").toLowerCase();
const HC=new Map(),hayC=t=>{let h=HC.get(t);if(!h){const x=hay(t);h={s:x,c:x.replace(/[^a-z0-9]+/g,""),t:strip([t.title,t.topic,t.id].join(" ")).toLowerCase()};HC.set(t,h)}return h};
const norm=w=>w.replace(/[^a-z0-9]+/g,""),hit=(h,w)=>h.s.includes(w)||(norm(w).length>2&&h.c.includes(norm(w))),score=(h,q)=>q.reduce((n,w)=>n+(h.t.includes(w)?3:0)+(h.s.includes(w)?1:0),0);''')
rep('''L=S.stories.filter(t=>(!QV||t.severity===QV)&&q.every(w=>hay(t).includes(w))).sort(SORTS[QK][1])''',
'''L=S.stories.filter(t=>(!QV||t.severity===QV)&&q.every(w=>hit(hayC(t),w))).sort((a,b)=>(q.length?score(hayC(b),q)-score(hayC(a),q):0)||SORTS[QK][1](a,b))''')
rep('''document.getElementById("qs").oninput=e=>{QS=e.target.value;paint()};''','''let qt=0;document.getElementById("qs").oninput=e=>{QS=e.target.value;clearTimeout(qt);qt=setTimeout(paint,120)};''')
rep('placeholder="Search titles, topics, timelines and text"','placeholder="Search all stories: titles, text, CVEs, actors, sources, indicators"')
open(p,'w',encoding='utf-8').write(s)
