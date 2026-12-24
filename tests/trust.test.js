// trust.html smoke test: the page must reference real data files and use only keys that exist in them.
const fs=require('fs'),path=require('path');const root=path.join(__dirname,'..');let fail=0;
function ck(c,m){if(!c){fail++;console.log('FAIL',m)}}
const h=fs.readFileSync(path.join(root,'trust.html'),'utf8');
['ontology.json','convergence.json','actor_reporting.json'].forEach(f=>{ck(h.includes('"'+f+'"'),'page loads '+f);ck(fs.existsSync(path.join(root,f)),f+' exists')});
const O=JSON.parse(fs.readFileSync(path.join(root,'ontology.json'),'utf8'));
ck(Array.isArray(O.links)&&O.links.every(l=>Array.isArray(l.src)&&l.kind&&l.type),'every ontology link has src[], kind, type');
ck(O.links.every(l=>l.src.length>=1),'no link without a source');
const C=JSON.parse(fs.readFileSync(path.join(root,'convergence.json'),'utf8'));
ck(C.gaps&&Object.values(C.gaps).every(g=>'what' in g&&'fill' in g),'every gap says what is missing and what would fill it');
ck(/Not proof|not a verdict/i.test(h),'page carries the lead-for-review label');
ck(!/innerHTML/.test(h),'page builds DOM with textContent only');
ck(fs.readFileSync(path.join(root,'argos_nav.js'),'utf8').includes('trust.html'),'trust.html is in the quick-jump list');
console.log(fail?fail+' failed':'trust tests: all checks pass');process.exit(fail?1:0);
