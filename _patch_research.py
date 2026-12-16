import re,os
# ---- build_hubs.py
b=open("build_hubs.py",encoding="utf-8").read()
old=b[b.index(' "reports": ('):b.index(' "analysis": (')]
new=''' "research": ("Research", "Threat stories, unwritten story candidates, topic dossiers and long-form posts.",
   [("stories","Stories","stories.html"),("candidates","Candidates","candidates.html"),("dossier","Dossier","dossier.html"),("blog","Blog","blog.html"),("artex","December 2026 post","blog-artex-december-2026.html")]),
'''
b=b.replace(old,new)
if "CANDIDATES_PAGE" not in b:
    b+='''
# ---- candidates page (unwritten story candidates from detect_stories.py)
CANDIDATES_PAGE = True
cand = head_prefix.replace("<title>News","<title>Candidates") 
cand = re.sub(r"<title>.*?</title>", "<title>Argos Sentinel · Story candidates</title>", head_prefix, flags=re.S)
cand = re.sub(r'<meta name="claude:search" content=".*?">', '<meta name="claude:search" content="Story candidates: things the hourly detector flagged that no written story covers yet. Facts and links only; build a dossier from any item.">', cand)
cand += """<style>.chips{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.cd{padding:14px 16px;margin:10px 0}.cd h3{font:600 17px var(--font);margin:4px 0}.cd p{margin:4px 0;color:var(--label2);font-size:15px}.cd ul{margin:6px 0 6px 18px;padding:0;color:var(--label2);font-size:14px}.sev{font:700 12px var(--font);padding:2px 8px;border-radius:99px;background:var(--fill)}.acts{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:14px}</style></head><body>
""" + hdr + """
<main><h1 style="margin:8px 0">Story candidates</h1><p class="m" id="sub">Loading…</p>
<div class="chips" id="flt"></div><div id="list"></div></main>
<script>
const $=id=>document.getElementById(id),esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
let D=null,showAll=false,kind="All";
const top_=self!==top?' target="_top"':'';
function draw(){const c=D.candidates||[],kinds=["All",...new Set(c.map(x=>x.kind))];
 $("flt").innerHTML=kinds.map(k=>`<button class="chip" aria-pressed="${k===kind}" data-k="${esc(k)}">${esc(k)}</button>`).join("")+`<button class="chip" aria-pressed="${showAll}" data-all="1">Include already covered</button>`;
 const L=c.filter(x=>(showAll||!x.covered)&&(kind==="All"||x.kind===kind));
 $("sub").textContent=`${L.length} shown, ${(D.uncovered!=null?D.uncovered:c.filter(x=>!x.covered).length)} not yet covered by a written story. Updated ${D.updated||"?"}. Facts and links only; nothing here is a conclusion.`;
 $("list").innerHTML=L.map(x=>`<div class="card cd"><span class="sev">${esc(x.severity)}</span> <span class="m">${esc(x.kind)} · first seen ${esc(x.first_seen||"")}${x.covered?" · covered":""}</span><h3>${esc(x.title)}</h3><p>${esc(x.summary)}</p>${(x.facts||[]).length?"<ul>"+x.facts.map(f=>"<li>"+esc(f)+"</li>").join("")+"</ul>":""}<div class="acts"><a href="${esc(x.link||"datalab.html")}"${top_}>Open the data</a><a href="research.html#v=dossier&h=${encodeURIComponent("q="+encodeURIComponent(x.title))}"${top_}>Build dossier</a></div></div>`).join("")||'<p class="m">Nothing to show.</p>'}
document.addEventListener("click",e=>{const b=e.target.closest("#flt button");if(!b)return;if(b.dataset.all)showAll=!showAll;else kind=b.dataset.k;draw()});
fetch("story_candidates.json").then(r=>r.json()).then(d=>{D=d;draw()}).catch(()=>{$("sub").textContent="story_candidates.json could not be loaded."});
</script></body></html>
"""
open("candidates.html","w",encoding="utf-8").write(cand)
print("wrote candidates.html")
'''
open("build_hubs.py","w",encoding="utf-8").write(b)
# ---- nav
s=open("argos_nav.js",encoding="utf-8").read()
for a,c in [('"stories": "reports.html#v=stories"','"stories": "research.html#v=stories"'),
 ('"blog": "reports.html#v=blog"','"blog": "research.html#v=blog"'),
 ('"blog-artex-december-2026": "reports.html#v=artex"','"blog-artex-december-2026": "research.html#v=artex", "dossier": "research.html#v=dossier", "candidates": "research.html#v=candidates"'),
 ('["reports.html#v=stories", "Threat stories", "In-depth, sourced write-ups"','["research.html#v=stories", "Threat stories", "In-depth, sourced write-ups"'),
 ('["reports.html#v=blog", "Blog"','["research.html#v=blog", "Blog"'),
 ('{ label: "Dossier", href: "dossier.html"','{ label: "Research", items: [\n      ["research.html#v=stories", "Stories", "Sourced write-ups", "reports analysis"],\n      ["research.html#v=candidates", "Story candidates", "Flagged by the hourly detector, not yet written up", "detector unwritten new"],\n      ["research.html#v=dossier", "Dossier", "Everything Argos holds on any threat, actor, CVE or topic", "profile rundown context lookup"]\n    ], kw: "dossier threat topic actor profile rundown context" ')]:
    assert s.count(a)==1,a
    s=s.replace(a,c)
open("argos_nav.js","w",encoding="utf-8").write(s)
