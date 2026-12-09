/* Argos Sentinel shared client: escaping, item rendering, ATT&CK chips. No accounts. */
const A={
esc:s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])),
item(r){const l=/^https?:/.test(r[6])?`<a href="${A.esc(r[6])}" target="_blank" rel="noopener">${A.esc(r[4])}</a>`:`<a href="${A.esc(r[6])}">${A.esc(r[4])}</a>`;
const L=r[10]||"G";return `<div class="it"><div class="m"><i class="lvdot l${L}" title="${({R:"Red",A:"Amber",Y:"Yellow",G:"Green",P:"Purple (law)"})[L]}, score ${r[9]==null?10:r[9]}"></i><span class="sc">${r[9]==null?10:r[9]}</span> <span class="tag">${A.esc(r[1])}</span> ${A.esc(r[0])}${r[3]?" · "+A.esc(r[3]):""} · ${A.esc(r[2])}</div><h3>${l}</h3><p>${A.esc(r[5])}</p>${A.atk(r)}</div>`},
atk(r){const a=r[8]||[];if(!a.length)return"";const u=i=>i[0]==="G"?"groups/"+i:"techniques/"+i.replace(".","/");return`<div class="atk" aria-label="MITRE ATT&CK">${a.slice(0,8).map(i=>`<a href="https://attack.mitre.org/${u(i)}/" target="_blank" rel="noopener" title="${A.esc((window.ATK&&ATK[i])||i)}">${i}</a>`).join("")}${a.length>8?`<span class="m"> +${a.length-8} more</span>`:""}</div>`}};
