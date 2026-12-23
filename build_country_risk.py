#!/usr/bin/env python3
"""Build country-risk.html and country_risk.json from layers/map_scores.json (the map's country risk model).
Offline. Run: python3 build_country_risk.py   (update_all.py does this)"""
import json,os,re,html,datetime
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
e=html.escape
m=json.load(open("layers/map_scores.json",encoding="utf-8"));B=m["byIso"]
_md=m.get("model",{}) or {}
SHOW_P7=int(_md.get("graded") or 0)>=30 and _md.get("brier") is not None  # 7-day probability stays hidden until 30 forecasts are graded
TODAY=os.environ.get("ARGOS_DATE") or datetime.date.today().isoformat()
rows=[]
for iso,v in B.items():
    rows.append({"iso":iso,"name":v.get("n",iso),"total":v.get("t"),"cyber":v.get("c"),"physical":v.get("p"),"d_total":v.get("dt"),"d_cyber":v.get("dc"),"d_physical":v.get("dp"),
      "p7":v.get("pred"),"signals":[{"name":b[1],"count":b[2],"norm":b[3],"weight":b[4],"kind":b[5]} for b in v.get("br",[])]})
ORIGIN={"Botnet C2 hosting (abuse.ch)","Tracked actor attributed origin"}
def lens(r):
    # Same weights as the model. Origin = infrastructure or actors based in the country; Targeted = victims and disruption affecting it.
    sg=[x for x in r["signals"] if x["kind"]=="cyber"]
    allw={"Ransomware claims (30d, unverified)":1.0,"Named in cyber news (7d)":.7,"Internet outages (IODA)":.6,"NetBlocks disruption reports":.5,"OONI blocking anomalies":.5,"Botnet C2 hosting (abuse.ch)":.6,"Tracked actor attributed origin":.5}
    wt=sum(w for n,w in allw.items() if n not in ORIGIN);wo=sum(w for n,w in allw.items() if n in ORIGIN)
    r["cyber_target"]=round(sum(x["norm"]*x["weight"] for x in sg if x["name"] not in ORIGIN)/wt,1)
    r["cyber_origin"]=round(sum(x["norm"]*x["weight"] for x in sg if x["name"] in ORIGIN)/wo,1)
for r in rows:lens(r)
rows.sort(key=lambda r:-(r["total"] or 0))
json.dump({"built":TODAY,"model":m.get("model",{}),"formula":m.get("formula",""),"countries":rows},open("country_risk.json","w",encoding="utf-8"),separators=(",",":"))
def band(t):return "R" if t>=40 else "A" if t>=30 else "Y" if t>=20 else "G"
def dl(x):
    if x is None:return "-"
    return ("+" if x>0 else "")+f"{x:.1f}"
def sig(r):
    return '; '.join('%s (%g)'%(x['name'],x['count']) for x in r['signals'][:4])
tr="".join(f"<tr data-n='{e(r['name'])}' data-ph='{(r['physical'] or 0):.1f}' data-cb='{(r['cyber'] or 0):.1f}' data-ct='{r['cyber_target']}' data-co='{r['cyber_origin']}' data-dt='{dl(r['d_total'])}'><td>{i+1}</td><td><b>{e(r['name'])}</b> <span class='cvn'>{r['iso']}</span></td><td><span class='cv {'bad' if band(r['total'] or 0)=='R' else 'mid' if band(r['total'] or 0) in 'AY' else 'ok'}'>{(r['total'] or 0):.1f}</span></td><td>{(r['cyber'] or 0):.1f}</td><td>{(r['physical'] or 0):.1f}</td><td>{dl(r['d_total'])}</td><td>{'-' if r['p7'] is None or not SHOW_P7 else str(r['p7'])+'%'}</td><td class='cvn'>{e(sig(r))}</td></tr>" for i,r in enumerate(rows))
page=open("news_tpl.html",encoding="utf-8").read();head=page[:page.index("<main>")]
head=re.sub(r"<title>.*?</title>","<title>Argos Sentinel · Country risk</title>",head,flags=re.S)
head=re.sub(r'<meta name="claude:search" content=".*?">','<meta name="claude:search" content="Country risk index: cyber, physical and combined scores per country with daily change and a 7-day forecast probability, and the signals behind each score.">',head,flags=re.S)
head=head.replace('aria-current="page">Cameras</a>','>Cameras</a>')
out=head+f"""<main><style>.cv{{display:inline-block;padding:2px 9px;border-radius:99px;font:600 12px var(--font)}}.cv.ok{{background:rgba(52,199,89,.18);color:#1f8a3b}}.cv.mid{{background:rgba(255,204,0,.22);color:#8a6d00}}.cv.bad{{background:rgba(255,59,48,.16);color:#c4281c}}.cvn{{font-size:12px;color:var(--label2);font-weight:400}}.cvs{{overflow-x:auto}}.cvs table{{min-width:820px}}.cvs td.cvn{{min-width:280px;line-height:1.4}}.cvs td,.cvs th{{vertical-align:top}}details.cvd summary{{cursor:pointer;color:var(--tint);font-weight:600;min-height:32px}}</style>
<h1 style="margin:8px 0">Country risk</h1><p style="color:var(--label2);margin:0 0 14px">The same index the map uses. Built {TODAY}. It is a triage aid from open signals, not a verified risk rating. Change is versus the previous day.</p>
<div class="card" style="margin-bottom:14px"><details class="cvd"><summary>How this score is built</summary><p style="margin:8px 0 0">{e(m.get('formula',''))}</p><p style="color:var(--label2);font-size:13px;margin:8px 0 0">{e(m.get('model',{}).get('formula',''))}</p></details></div>
<div class="card" style="margin-bottom:14px"><div class="f" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap"><label for="lens"><b>Cyber view</b></label><select id="lens" aria-label="Cyber view"><option value="cb">Combined (targeted + origin)</option><option value="ct">Targeted: victims and disruption affecting the country</option><option value="co">Origin: infrastructure and actors based in the country</option></select><label style="display:flex;gap:6px;align-items:center"><input id="nz" type="checkbox" style="flex:none;min-width:0;width:18px;height:18px"> Hide countries scoring 0</label><span id="lensn" style="color:var(--label2);font-size:13px"></span></div><p style="color:var(--label2);font-size:13px;margin:8px 0 0"><b>Targeted</b> uses ransomware claims (victim country), cyber news naming the country, internet outages, NetBlocks and OONI blocking. <b>Origin</b> uses botnet command servers hosted there and tracked threat actors attributed to it. Being the origin is not the same as the government being responsible: hosting and attribution are weak signals. Combined and Physical are unchanged; in the Targeted and Origin views, the Combined column is the average of that cyber score and Physical.</p></div>
<div class="card cvs"><table><tr><th>#</th><th>Country</th><th>Combined</th><th id="cyh">Cyber</th><th>Physical</th><th>Change</th><th>7-day forecast{'' if SHOW_P7 else ' <small style="font-weight:400;color:var(--label2)">(hidden until 30 forecasts are graded)</small>'}</th><th>Top signals (count)</th></tr>{tr}</table></div><script>(function(){{var T=document.querySelector(".cvs table"),rows=[].slice.call(T.querySelectorAll("tr[data-n]")),L=document.getElementById("lens"),NZ=document.getElementById("nz"),B=T.tBodies[0],N={{cb:"Cyber (combined)",ct:"Cyber (targeted)",co:"Cyber (origin)"}};
function band(t){{return t>=40?"bad":t>=20?"mid":"ok"}}
function go(){{var k=L.value,list=rows.map(function(r){{var cy=parseFloat(r.dataset[k]),ph=parseFloat(r.dataset.ph);return {{r:r,cy:cy,t:k==="cb"?null:(cy+ph)/2}}}});
 list.forEach(function(o){{if(o.t==null){{var c=o.r.cells[2].textContent;o.t=parseFloat(c)}}}});
 list.sort(function(a,b){{return b.t-a.t}});var i=0;
 list.forEach(function(o){{var hide=NZ.checked&&o.cy<=0;o.r.hidden=hide;if(!hide){{i++;o.r.cells[0].textContent=i}}o.r.cells[2].innerHTML='<span class="cv '+band(o.t)+'">'+o.t.toFixed(1)+'</span>';o.r.cells[3].textContent=o.cy.toFixed(1);B.appendChild(o.r)}});
 document.getElementById("cyh").textContent=N[k];document.getElementById("lensn").textContent=i+" countries shown";
 try{{history.replaceState(null,"",k==="cb"?location.pathname:"#"+k)}}catch(e){{}}}}
L.onchange=NZ.onchange=go;var h=location.hash.slice(1);if(h==="ct"||h==="co")L.value=h;go()}})()</script>
</main></body></html>"""
open("country-risk.html","w",encoding="utf-8").write(out);print("country risk:",len(rows),"countries")
