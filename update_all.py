#!/usr/bin/env python3
"""One command to update everything Argos can update on its own, then report what is stale.

  python3 update_all.py            run every automatic step, rebuild the site, print the freshness report
  python3 update_all.py --check    only print the freshness report (no network, changes nothing)
  python3 update_all.py --cams     also refresh US traffic cameras (about 50 polite requests, slow)

Automatic (needs internet): CISA KEV + EPSS, conflict alerts (free tier only), MITRE ATT&CK table.
Rebuild (offline): news_data.json, home page, navigation, map country news, layers/ export.
Needs a person or an AI assistant (research + sources): world_news.json, legal_items.json, stories.json,
trade.json. The report lists them with their age and the prompt to use; run prompts/run-in-claude.md
in Claude to do them all in one go. Each step that fails is reported and skipped, never faked."""
import subprocess,sys,os,json,datetime,glob
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
TODAY=datetime.date.today()
def step(label,args,optional=True):
    print(f"\n== {label}",flush=True)
    r=subprocess.run([sys.executable]+args)
    if r.returncode:
        print(f"   FAILED ({label}); "+("skipped, continuing" if optional else "stopping"))
        if not optional:sys.exit(1)
    return r.returncode==0
def age(s):
    try:return (TODAY-datetime.date.fromisoformat(str(s)[:10])).days
    except Exception:return None
def mt(f):
    return datetime.date.fromtimestamp(os.path.getmtime(f)).isoformat() if os.path.exists(f) else None
def jl(f):
    try:return json.load(open(f,encoding="utf-8"))
    except Exception:return None
def report():
    k=jl("kev.json") or {};lg=jl("legal_items.json") or [];wn=jl("world_news.json") or [];st=jl("stories.json") or {}
    cm=jl("cams.json") or {};ly=jl("layers/meta.json") or {}
    rows=[
     ("CISA KEV + EPSS",k.get("dateReleased"),3,"AUTO","python3 update_all.py"),
     ("Conflict alerts (file date)",mt("conflicts.json"),3,"AUTO","python3 update_all.py (free tier; stops on HTTP 402)"),
     ("World news (72 h)",max([x.get("d","") for x in wn],default=None),1,"AI","prompts/run-in-claude.md (step 3)"),
     ("Threat stories",st.get("updated"),7,"AI","prompts/run-in-claude.md (step 4) / prompts/write-threat-story.md"),
     ("Legal and regulatory",max([x.get("d","") for x in lg],default=None),14,"AI","prompts/update-legal-items.md"),
     ("Live traffic cams",str(cm.get("asof",""))[:10] or mt("cams.json"),30,"SEMI","python3 update_all.py --cams"),
     ("Trade (World Bank WITS)",(str((jl("trade.json") or {}).get("y",""))+"-12-31") if (jl("trade.json") or {}).get("y") else None,1500,"AI","prompts/update-trade.md"),
     ("Map layers snapshot",str(ly.get("asofZ",""))[:10],7,"EXPORT","compiled into globe.html; re-export with export_layers.py after a rebuild"),
     ("Bases and camera lists",None,365,"MANUAL","replace bases.json / cams.json from your own source"),
    ]
    print("\nFRESHNESS REPORT  (today %s)"%TODAY)
    print(f"{'Dataset':26} {'Last data':11} {'Age':>5}  {'Status':6} {'Type':7} How to update")
    stale=[]
    for n,d,lim,t,how in rows:
        a=age(d) if d else None
        s="?" if a is None else ("OK" if a<=lim else "STALE")
        if s!="OK":stale.append((n,how))
        print(f"{n:26} {str(d or '-')[:10]:11} {('-' if a is None else a):>5}  {s:6} {t:7} {how}")
    if stale:
        print("\nNeeds attention: "+", ".join(n for n,_ in stale))
        print("Easiest: paste prompts/run-in-claude.md into Claude. With Claude Code installed you can also run:")
        print('   claude -p "$(cat prompts/run-in-claude.md)"')
    else:print("\nEverything is within its freshness window.")
if "--check" in sys.argv:
    report();sys.exit(0)
step("CISA KEV + EPSS (build_brief --fetch)",["build_brief.py","--fetch"],optional=False)
step("Conflict alerts (free tier)",["update_conflicts.py"])
step("MITRE ATT&CK technique table",["update_attack.py"])
if "--cams" in sys.argv:step("US traffic cameras",["update_traffic_cams.py"])
step("Build news hub and home page",["build_news.py"],optional=False)
step("Navigation bar on every page",["nav.py"])
step("Map country news and rewind",["update_map_news.py"])
step("Export map layers",["export_layers.py"])
report()
print("\nDone. Reload the site in your browser.")
