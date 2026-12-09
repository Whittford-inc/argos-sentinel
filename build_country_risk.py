#!/usr/bin/env python3
"""Build country-risk.html and country_risk.json from layers/map_scores.json (the map's country risk model).
Offline. Run: python3 build_country_risk.py   (update_all.py does this)"""
import json,os,re,html,datetime
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
e=html.escape
m=json.load(open("layers/map_scores.json",encoding="utf-8"));B=m["byIso"]
TODAY=os.environ.get("ARGOS_DATE") or datetime.date.today().isoformat()
rows=[]
for iso,v in B.items():
    rows.append({"iso":iso,"name":v.get("n",iso),"total":v.get("t"),"cyber":v.get("c"),"physical":v.get("p"),"d_total":v.get("dt"),"d_cyber":v.get("dc"),"d_physical":v.get("dp"),
      "p7":v.get("pred"),"signals":[{"name":b[1],"count":b[2],"norm":b[3],"weight":b[4],"kind":b[5]} for b in v.get("br",[])]})
rows.sort(key=lambda r:-(r["total"] or 0))
json.dump({"built":TODAY,"model":m.get("model",{}),"formula":m.get("formula",""),"countries":rows},open("country_risk.json","w",encoding="utf-8"),separators=(",",":"))
def band(t):return "R" if t>=40 else "A" if t>=30 else "Y" if t>=20 else "G"
def dl(x):
    if x is None:return "-"
    return ("+" if x>0 else "")+f"{x:.1f}"
def sig(r):
    return '; '.join('%s (%g)'%(x['name'],x['count']) for x in r['signals'][:4])
tr="".join(f"<tr><td>{i+1}</td><td><b>{e(r['name'])}</b> <span class='cvn'>{r['iso']}</span></td><td><span class='cv {'bad' if band(r['total'] or 0)=='R' else 'mid' if band(r['total'] or 0) in 'AY' else 'ok'}'>{(r['total'] or 0):.1f}</span></td><td>{(r['cyber'] or 0):.1f}</td><td>{(r['physical'] or 0):.1f}</td><td>{dl(r['d_total'])}</td><td>{'-' if r['p7'] is None else str(r['p7'])+'%'}</td><td class='cvn'>{e(sig(r))}</td></tr>" for i,r in enumerate(rows))
page=open("cameras.html",encoding="utf-8").read();head=page[:page.index("<main>")]
head=re.sub(r"<title>.*?</title>","<title>Argos Sentinel · Country risk</title>",head,flags=re.S)
head=re.sub(r'<meta name="claude:search" content=".*?">','<meta name="claude:search" content="Country risk index: cyber, physical and combined scores per country with daily change and a 7-day forecast probability, and the signals behind each score.">',head,flags=re.S)
head=head.replace('aria-current="page">Cameras</a>','>Cameras</a>')
out=head+f"""<main><style>.cv{{display:inline-block;padding:2px 9px;border-radius:99px;font:600 12px var(--font)}}.cv.ok{{background:rgba(52,199,89,.18);color:#1f8a3b}}.cv.mid{{background:rgba(255,204,0,.22);color:#8a6d00}}.cv.bad{{background:rgba(255,59,48,.16);color:#c4281c}}.cvn{{font-size:12px;color:var(--label2);font-weight:400}}.cvs{{overflow-x:auto}}.cvs table{{min-width:820px}}.cvs td.cvn{{min-width:280px;line-height:1.4}}.cvs td,.cvs th{{vertical-align:top}}details.cvd summary{{cursor:pointer;color:var(--tint);font-weight:600;min-height:32px}}</style>
<h1 style="margin:8px 0">Country risk</h1><p style="color:var(--label2);margin:0 0 14px">The same index the map uses. Built {TODAY}. It is a triage aid from open signals, not a verified risk rating. Change is versus the previous day.</p>
<div class="card" style="margin-bottom:14px"><details class="cvd"><summary>How this score is built</summary><p style="margin:8px 0 0">{e(m.get('formula',''))}</p><p style="color:var(--label2);font-size:13px;margin:8px 0 0">{e(m.get('model',{}).get('formula',''))}</p></details></div>
<div class="card cvs"><table><tr><th>#</th><th>Country</th><th>Combined</th><th>Cyber</th><th>Physical</th><th>Change</th><th>7-day forecast</th><th>Top signals (count)</th></tr>{tr}</table></div></main></body></html>"""
open("country-risk.html","w",encoding="utf-8").write(out);print("country risk:",len(rows),"countries")
