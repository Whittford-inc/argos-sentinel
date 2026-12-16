import re
for f in ['globe.html','country-news.html','argos_nav.js']:
    s=open(f,encoding='utf-8').read();L=s.split('\n');out=[]
    drop=('["shipping.html"','["grid.html"','["cameras.html"','["traffic-cams.html"')
    for l in L:
        if l.strip().startswith(drop):continue
        out.append(l)
    # fix a dangling comma before closing bracket
    s2='\n'.join(out);s2=re.sub(r',(\s*\n\s*\])',r'\1',s2) if f!='argos_nav.js' else s2
    open(f,'w',encoding='utf-8').write(s2)
# redirects
f='argos_nav.js';s=open(f,encoding='utf-8').read()
s=re.sub(r'"(shipping|grid|cameras|traffic-cams)": "maplayers\.html#v=\w+"',r'"\1": "globe.html"',s)
open(f,'w',encoding='utf-8').write(s)
f='build_search_index.py';s=open(f,encoding='utf-8').read();s=s.replace('"traffic-cams.html"','"globe.html"');open(f,'w',encoding='utf-8').write(s)
f='smoke_hubs.py';s=open(f,encoding='utf-8').read();s=s.replace('"maplayers",','');open(f,'w',encoding='utf-8').write(s)
f='build_hubs.py';s=open(f,encoding='utf-8').read()
s=re.sub(r' "maplayers": \(.*?\]\),\n','',s,flags=re.S)
open(f,'w',encoding='utf-8').write(s)
