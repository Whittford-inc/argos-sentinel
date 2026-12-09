#!/usr/bin/env python3
"""Build coverage.html: the Source Coverage Ledger and a coverage badge (FULL / PARTIAL / MINIMAL).
It records what was queried, what was skipped and why, how old each dataset is, and which regions
have nothing new in the last 72 hours, so a gap is visible instead of silently missing.
Reads coverage_run.json (written by update_all.py), the data files, and news_data.json. Offline.
Run:  python3 build_coverage.py   (update_all.py does this for you)"""
import json,os,re,datetime,ast,html
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
TODAY=datetime.date.fromisoformat(os.environ["ARGOS_DATE"]) if os.environ.get("ARGOS_DATE") else datetime.date.today()
e=html.escape
def jl(f,d=None):
    try:return json.load(open(f,encoding="utf-8"))
    except Exception:return d
def age(s):
    try:return (TODAY-datetime.date.fromisoformat(str(s)[:10])).days
    except Exception:return None
def mt(f):return datetime.date.fromtimestamp(os.path.getmtime(f)).isoformat() if os.path.exists(f) else None
run=jl("coverage_run.json",{"at":None,"steps":{}}) ;steps=run.get("steps",{})
k=jl("kev.json",{});lg=jl("legal_items.json",[]);wn=jl("world_news.json",[]);st=jl("stories.json",{});cm=jl("cams.json",{});ifd=jl("intel_feeds.json",{"feeds":{}});tr=jl("trade.json",{});mk=jl("markets.json",{});sy=jl("symbols.json",{"srcs":{}})
# (id, source, used for, type, run-step id, latest data date, freshness limit in days, note)
SRC=[
 ("kev","CISA Known Exploited Vulnerabilities","Cyber, News, Map","AUTO","kev",k.get("dateReleased"),3,""),
 ("epss","FIRST EPSS exploit-likelihood scores","Cyber (score)","AUTO","kev",k.get("dateReleased"),3,"Fetched in the same step as KEV"),
 ("conf","War-Tracker free API (conflict alerts)","Conflicts, News, Map","AUTO","conflicts",mt("conflicts.json"),3,"Free tier only. Alerts are auto-classified and unverified. HTTP 402 means a paid plan is asked for: the script stops and nothing is changed"),
 ("attack","MITRE ATT&CK technique table","ATT&CK tags","AUTO","attack",None,None,"Optional. A built-in table is used when the download fails"),
 ("world","Curated world and tech news (sources linked per item)","News, Map","AI","world",max([x.get("d","") for x in wn],default=None),1,"Researched by a person or an AI assistant. Every item needs a summary, a country and a link"),
 ("stories","Threat stories (sources numbered per story)","Threat stories","AI","stories",st.get("updated"),7,"Researched write-ups with opened, cited sources"),
 ("legal","Legal and regulatory items (SEC, NYDFS, DOJ, FINRA, law-firm notes)","Legal, News","AI","legal",max([x.get("d","") for x in lg],default=None),14,"Summarised from the linked source"),
 ("trade","World Bank WITS (goods exports)","Trade","AI","trade",(str(tr.get("y",""))+"-12-31") if tr.get("y") else None,1500,"Annual data; the year is the data year, not an event date"),
 ("markets","FRED (St. Louis Fed): volatility, credit, rates, FX, commodities, indices","Markets","AUTO","markets",str(mk.get("asof",""))[:10] or None,3,"Public CSV, no key. Cboe and ICE series are republished with about a one-day lag. A series that fails keeps its last good copy"),
 ("cams","LiveTrafficCam API (US traffic cameras)","Live cams","SEMI","cams",str(cm.get("asof",""))[:10] or mt("cams.json"),30,"One polite request per state"),
]
SRC+=[("sym_"+k,v.get("label",k),"Markets: listed stocks and ETFs","AUTO","markets",str(sy.get("asof",""))[:10] or None,10,("Last fetch failed; showing the previous copy. " if not v.get("ok") else "")+"Official exchange list, no key") for k,v in sy.get("srcs",{}).items()]
SRC+=[("intel_"+i,f["name"],"IOC context, story indicators","AUTO","intel",(f.get("fetched") or "")[:10] or None,3,("Last fetch failed; showing the previous copy. " if not f.get("ok") else "")+"Open feed, no key. Untrusted data") for i,f in ifd.get("feeds",{}).items()] or [("intel","Open threat feeds (abuse.ch, IPsum, OpenPhish)","IOC context, story indicators","AUTO","intel",None,3,"Not fetched yet. Run update_all.py on a computer with internet access")]
def row(s):
    i,name,used,typ,sid,d,lim,note=s
    a=age(d) if d else None
    fresh="n/a" if lim is None else ("unknown" if a is None else ("OK" if a<=lim else "STALE"))
    r=steps.get(sid) if typ in("AUTO","SEMI") else None
    if typ in("AUTO","SEMI"):
        q=("no run recorded" if not r else r["status"]+" "+r["at"][:16].replace("T"," "))
    else:q="by research"
    return dict(id=i,name=name,used=used,typ=typ,q=q,qs=(r or {}).get("status"),d=d,a=a,fresh=fresh,note=note)
rows=[row(s) for s in SRC]
# a source that failed on its own must not hide behind a successful step (e.g. one stock exchange list failing while others worked)
_bad={"sym_"+k for k,v in sy.get("srcs",{}).items() if not v.get("ok")}|{"intel_"+i for i,f in ifd.get("feeds",{}).items() if not f.get("ok")}
for r in rows:
    if r["id"] in _bad:r["qs"]="failed";r["q"]="failed (earlier copy kept)"
# regions with news in the last 72 h
src=open("build_news.py",encoding="utf-8").read();REG={}
for n in ast.parse(src).body:
    if isinstance(n,ast.Assign) and getattr(n.targets[0],"id","")=="REG":REG=ast.literal_eval(n.value)
regions=sorted(set(REG.values()));cnt={r:0 for r in regions};cut=TODAY-datetime.timedelta(days=3)
for x in jl("news_data.json",{}).get("rows",[]) if isinstance(jl("news_data.json",{}),dict) else jl("news_data.json",[]):
    try:d=datetime.date.fromisoformat(str(x[0])[:10])
    except Exception:continue
    if d>=cut and x[2] in cnt and x[1] not in("Trade","Actor"):cnt[x[2]]+=1
empty=[r for r in regions if cnt[r]==0]
auto=[r for r in rows if r["typ"]=="AUTO" and r["id"]!="epss"]
failed=[r for r in auto if r["qs"]=="failed"];notrun=[r for r in auto if r["qs"] is None]
stale=[r for r in rows if r["fresh"]=="STALE"]
if (len(failed)+len(notrun)>=len(auto)/2 and (stale or len(failed)>=len(auto)/2)) or len(stale)>=4:badge="MINIMAL"
elif failed or notrun or stale or empty:badge="PARTIAL"
else:badge="FULL"
why=[]
if failed:why.append("failed: "+", ".join(r["name"] for r in failed))
if notrun:why.append("no run recorded: "+", ".join(r["name"] for r in notrun))
if stale:why.append("stale: "+", ".join(r["name"] for r in stale))
if empty:why.append("no news in 72 h for: "+", ".join(empty))
SKIP=[
 ("Paid or key-gated feeds (for example VirusTotal, Shodan, Censys, AbuseIPDB, Intel 471)","Not used. Argos uses free, open sources only."),
 ("War-Tracker paid endpoints","Skipped by rule. No workaround for HTTP 402."),
 ("Employer-specific or inferred-tech-stack collection","Excluded by rule. Only general threat pages."),
 ("IOC lists, detection rules, SIEM exports","Out of scope. Argos is a situational-awareness site, not an IOC platform."),
 ("User accounts, saved items, personal data","Not collected. There are no accounts."),
 ("Map layers, country dossiers","Compiled snapshots inside globe.html and country-news.html. Live layers (flights, satellites, radar) stay current."),
]
cls={"OK":"ok","STALE":"bad","unknown":"mid","n/a":"mid"}
def pill(t,c):return f'<span class="cv {c}">{e(t)}</span>'
tr_rows="".join(f"<tr><td><b>{e(r['name'])}</b><div class='cvn'>{e(r['note'])}</div></td><td>{e(r['used'])}</td><td>{r['typ']}</td><td>{e(r['q'])}</td><td>{e(str(r['d'] or '-')[:10])}</td><td>{'-' if r['a'] is None else r['a']}</td><td>{pill(r['fresh'],cls[r['fresh']])}</td></tr>" for r in rows)
rg_rows="".join(f"<tr><td>{e(r)}</td><td>{cnt[r]}</td><td>{pill('covered','ok') if cnt[r] else pill('nothing new','bad')}</td></tr>" for r in regions)
sk_rows="".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td></tr>" for a,b in SKIP)
bc={"FULL":"ok","PARTIAL":"mid","MINIMAL":"bad"}[badge]
meaning="FULL: every automatic source ran, nothing is stale, and every region has news in the last 72 hours. PARTIAL: at least one source failed, was not run, is stale, or a region has nothing new. MINIMAL: most automatic sources failed or did not run, or four or more datasets are stale. Treat a PARTIAL or MINIMAL picture as incomplete, not as an all-clear."
cat=jl("sources_catalog.json",{"sources":[],"excluded":[]})
grp={}
for x in cat["sources"]:grp.setdefault(x["group"],[]).append(x)
ct_rows="".join(f"<tr><td colspan=4><b>{e(g)}</b> ({len(v)})</td></tr>"+"".join(f"<tr><td><a href='{e(x['url'])}' rel='noopener' target='_blank'>{e(x['name'])}</a></td><td>{e(x['what'])}</td><td>{e(x['access'])}</td><td>{e(x['use'])}</td></tr>" for x in v) for g,v in grp.items())
cx_rows="".join(f"<tr><td>{e(x['name'])}</td><td>{e(x['why'])}</td></tr>" for x in cat["excluded"])
cat_card=f"""<div class="card cvs" style="margin-top:14px"><h2>Source catalog ({len(cat['sources'])} free or open sources)</h2><p style="color:var(--label2);font-size:13px;margin:0 0 8px">Drawn from {e(cat.get('source',''))}. {e(cat.get('note',''))} These are candidates to ingest or use for enrichment; none is queried by Argos today.</p><table><tr><th>Source</th><th>What it offers</th><th>Access</th><th>Useful for</th></tr>{ct_rows}</table><h3 style="margin:16px 0 6px">Left out of the catalog</h3><table><tr><th>Source</th><th>Why</th></tr>{cx_rows}</table></div>"""
page=open("cameras.html",encoding="utf-8").read();head=page[:page.index("<main>")]
head=re.sub(r"<title>.*?</title>","<title>Argos Sentinel · Coverage</title>",head,flags=re.S)
head=re.sub(r'<meta name="claude:search" content=".*?">','<meta name="claude:search" content="Source coverage ledger: which sources Argos queried, which were skipped and why, how fresh each dataset is, and which regions have no news in the last 72 hours.">',head,flags=re.S)
head=head.replace('aria-current="page">Cameras</a>','>Cameras</a>')
out=head+f"""<main><style>.cv{{display:inline-block;padding:2px 9px;border-radius:99px;font:600 12px var(--font)}}.cv.ok{{background:rgba(52,199,89,.18);color:#1f8a3b}}.cv.mid{{background:rgba(255,204,0,.22);color:#8a6d00}}.cv.bad{{background:rgba(255,59,48,.16);color:#c4281c}}.cvn{{font-size:12px;color:var(--label2);margin-top:2px;font-weight:400}}.cvb{{font:700 28px var(--font);display:flex;align-items:center;gap:12px;flex-wrap:wrap}}.cvs{{overflow-x:auto}}@media(prefers-color-scheme:dark){{.cv.ok{{color:#30d158}}.cv.mid{{color:#ffd60a}}.cv.bad{{color:#ff6961}}}}</style>
<h1 style="margin:8px 0">Source coverage</h1><p style="color:var(--label2);margin:0 0 14px">What Argos queried, what it skipped and why, and where the picture has gaps. Built {TODAY.isoformat()}; last update run: {e((run.get('at') or 'never recorded')[:16].replace('T',' '))}.</p>
<div class="card" style="margin-bottom:14px"><div class="cvb">Coverage {pill(badge,bc)}</div><p style="margin:8px 0 0">{e('; '.join(why)) if why else 'All sources ran, nothing is stale and every region has news in the last 72 hours.'}</p><p style="color:var(--label2);font-size:13px;margin:8px 0 0">{e(meaning)}</p></div>
<div class="card cvs" style="margin-bottom:14px"><h2>Source ledger</h2><table><tr><th>Source</th><th>Used for</th><th>Type</th><th>Last queried</th><th>Latest data</th><th>Age (days)</th><th>Freshness</th></tr>{tr_rows}</table></div>
<div class="card cvs" style="margin-bottom:14px"><h2>Regions, last 72 hours</h2><table><tr><th>Region</th><th>Items</th><th></th></tr>{rg_rows}</table><p style="color:var(--label2);font-size:13px;margin:8px 0 0">An empty region can mean nothing happened or nothing was found. Argos does not guess which. Conflict alerts, vulnerabilities, legal items and curated news are counted; trade and actor reference rows are not.</p></div>
<div class="card cvs"><h2>Not queried, on purpose</h2><table><tr><th>Source or data</th><th>Why</th></tr>{sk_rows}</table></div>
{cat_card}
</main></body></html>"""
open("coverage.html","w",encoding="utf-8").write(out)
open("coverage.json","w",encoding="utf-8").write(json.dumps({"badge":badge,"why":why,"built":TODAY.isoformat(),"regions":cnt,"sources":rows},indent=1))
print("coverage:",badge,"|","; ".join(why) or "all clear")
