"""Builds the hub pages (system, today, countries, cyber, maplayers, reports, analysis).
Each hub is a thin page with tabs; every tab shows an existing page in an iframe (?embed=1, header hidden by argos_nav.js).
Old pages stay in place (they are the tab content) and redirect to their hub when opened directly (see _map in argos_nav.js).
Safe to run repeatedly. Run from the site folder."""
import re, os, json

HUBS = {
 "system": ("System and data health", "Source health, freshness, feed scores, ingested datasets, how to report an issue and credits.",
   [("status","Status","status.html"),("coverage","Source coverage","coverage.html"),("feeds","Feed scorecard","feeds.html"),
    ("datasets","Datasets","datasets.html"),("report","Report an issue","report.html"),("about","About","about.html")]),
 "today": ("Today", "What changed: the daily brief, changes since your last visit, and alerts.",
   [("brief","Daily brief","brief.html"),("whatsnew","What's new","whatsnew.html"),("alerts","Alerts","alerts.html")]),
 "world": ("World", "Country and region views: hot sheets, conflicts, risk index, relations and markets.",
   [("hotsheet","Hot sheets","hotsheet.html"),("conflicts","Conflicts","conflicts.html"),("risk","Country risk","country-risk.html"),("relations","Relations","relations.html"),("markets","Markets","markets.html")]),
 "cyber": ("Cyber", "Exploited vulnerabilities, ransomware claims, indicator lookup and threat actors.",
   [("vulns","Vulnerabilities","vulns.html"),("ransomware","Ransomware","ransomware.html"),("lookup","Indicator lookup","lookup.html"),("actors","Threat actors","actors.html")]),
 "maplayers": ("Map layers", "Detail views of map layers: shipping, power grid and cameras.",
   [("shipping","Shipping","shipping.html"),("grid","Power grid","grid.html"),("cameras","Cameras","cameras.html"),("trafficcams","Traffic cameras","traffic-cams.html")]),
 "research": ("Research", "Threat stories, unwritten story candidates, topic dossiers and long-form posts.",
   [("stories","Stories","stories.html"),("candidates","Candidates","candidates.html"),("dossier","Dossier","dossier.html"),("blog","Blog","blog.html"),("artex","December 2026 post","blog-artex-december-2026.html")]),
 "analysis": ("Analysis", "Data Lab and the entity link graph.",
   [("datalab","Data Lab","datalab.html"),("graph","Link graph","graph.html")]),
}

news = open("news_tpl.html", encoding="utf-8").read()
head_prefix = news[:news.index("<style>")]
hdr = re.search(r"<header>.*?</header><script src=\"argos_nav.js\"></script>", news, re.S).group(0)

def page(key, title, blurb, views):
    views = [v for v in views if os.path.exists(v[2])]
    hp = re.sub(r"<title>.*?</title>", f"<title>Argos Sentinel · {title}</title>", head_prefix, flags=re.S)
    hp = re.sub(r'<meta name="claude:search" content=".*?">', f'<meta name="claude:search" content="{title}: {blurb}">', hp)
    vj = json.dumps([[a, b, c] for a, b, c in views])
    return f"""{hp}<style>.chips{{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}}.chips button{{min-height:36px}}.hubtools{{display:flex;gap:8px;margin:0 0 8px;justify-content:flex-end}}.hubtools a,.hubtools button{{font-size:13px}}html.hubfs,html.hubfs body{{height:100%;overflow:hidden}}html.hubfs body{{display:flex;flex-direction:column}}html.hubfs main{{width:100%;box-sizing:border-box;flex:1;min-height:0;display:flex;flex-direction:column;padding-bottom:12px}}html.hubfs #pnl{{flex:1;height:auto!important;min-height:0!important}}html.hubfs .foot{{display:none}}</style></head><body>
{hdr}
<main><h1 style="margin:8px 0">{title}</h1><p class="m">{blurb}</p>
<div class="chips" id="vtabs" role="tablist" aria-label="{title} view"></div>
<div class="hubtools"><a id="alone" href="#" target="_blank" rel="noopener">Open this view on its own page</a><button id="prn" type="button">Print</button></div>
<iframe id="pnl" title="{title} view" style="width:100%;flex:1;min-height:0;border:0;border-radius:14px;background:var(--card)"></iframe></main>
<script>
const VIEWS={vj};
function vp(){{const p=new URLSearchParams(location.hash.replace(/^#/,""));return{{v:p.get("v")||VIEWS[0][0],h:p.get("h")||""}}}}
function show(){{document.documentElement.classList.add("hubfs");const o=vp(),cur=VIEWS.find(x=>x[0]===o.v)||VIEWS[0];
 document.getElementById("vtabs").innerHTML=VIEWS.map(x=>`<button role="tab" aria-selected="${{x[0]===cur[0]}}" aria-pressed="${{x[0]===cur[0]}}" data-v="${{x[0]}}">${{x[1]}}</button>`).join("");
 const f=document.getElementById("pnl");
 if(f.dataset.k!==cur[0]){{f.dataset.k=cur[0];f.src=cur[2]+"?embed=1"+(o.h?"#"+o.h:"")}}
 document.getElementById("alone").href=cur[2]+"?embed=1"}}
document.addEventListener("click",e=>{{const b=e.target.closest("#vtabs button");if(b){{location.hash="v="+b.dataset.v;return}}
 if(e.target.id==="prn"){{try{{const f=document.getElementById("pnl");f.contentWindow.focus();f.contentWindow.print()}}catch(x){{window.print()}}}}}});
window.addEventListener("hashchange",show);show();
</script></body></html>
"""

for k, (t, b, v) in HUBS.items():
    open(k + ".html", "w", encoding="utf-8").write(page(k, t, b, v))
    print("wrote", k + ".html", [x[0] for x in v if os.path.exists(x[2])])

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
