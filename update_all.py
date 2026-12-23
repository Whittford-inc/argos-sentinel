#!/usr/bin/env python3
"""One command to update everything Argos can update on its own, then report what is stale.

  python3 update_all.py            run every automatic step, rebuild the site, print the freshness report
  python3 update_all.py --check    only print the freshness report (no network, changes nothing)
  python3 update_all.py --cams     also refresh US traffic cameras (about 50 polite requests, slow)

Automatic (needs internet): CISA KEV + EPSS, conflict alerts (free tier only), MITRE ATT&CK table.
Rebuild (offline): news_data.json, home page, coverage ledger (coverage.html), navigation, map country news, layers/ export.
Every run is logged to coverage_run.json, which feeds the Source coverage page and its FULL / PARTIAL / MINIMAL badge.
Needs a person or an AI assistant (research + sources): world_news.json, legal_items.json, stories.json,
trade.json. The report lists them with their age and the prompt to use; run prompts/run-in-claude.md
in Claude to do them all in one go. Each step that fails is reported and skipped, never faked."""
import subprocess,sys,os,json,datetime,glob
_TLS_D=os.path.join(os.path.dirname(os.path.abspath(__file__)),'tls_site')
_TLS_ENV=dict(os.environ,PYTHONPATH=_TLS_D+os.pathsep+os.environ.get('PYTHONPATH','')) if os.path.isdir(_TLS_D) else None
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D);os.environ["PYTHONUTF8"]="1"
TODAY=datetime.date.today()
RUN={"at":datetime.datetime.now().isoformat(timespec="seconds"),"steps":{}}
try:
    RUN["steps"]=json.load(open("coverage_run.json",encoding="utf-8")).get("steps",{})  # keep earlier results for steps not run this time
except Exception:pass
def save_run():
    json.dump(RUN,open("coverage_run.json","w",encoding="utf-8"),indent=1)
def step(label,args,optional=True,sid=None,timeout=900):
    """Runs one update script. A crash, a hang or a missing file in ONE step is logged and skipped; it never stops the run
    (unless optional=False), and it never raises."""
    print(f"\n== {label}",flush=True)
    try:r=subprocess.run([sys.executable]+args,timeout=timeout,env=_TLS_ENV);code=r.returncode
    except subprocess.TimeoutExpired:print(f"   TIMED OUT after {timeout}s ({label})",flush=True);code=124
    except KeyboardInterrupt:print(f"   interrupted ({label}); skipping this step",flush=True);code=130
    except Exception as e:print(f"   could not start ({label}): {e}",flush=True);code=127
    if sid:
        try:RUN["steps"][sid]={"status":"ok" if code==0 else "failed","at":datetime.datetime.now().isoformat(timespec="seconds")};save_run()
        except Exception:pass
    if code:
        print(f"   FAILED ({label}); "+("skipped, continuing" if optional else "stopping"),flush=True)
        if not optional:sys.exit(1)
    return code==0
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
     ("Markets (FRED series)",str((jl("markets.json") or {}).get("asof",""))[:10] or None,3,"AUTO","python3 update_markets.py (needs fred.stlouisfed.org and exchange sites)"),
     ("Stock listings (worldwide)",str((jl("symbols.json") or {}).get("asof",""))[:10] or None,10,"AUTO","python3 update_markets.py"),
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
    subprocess.run([sys.executable,'build_coverage.py']);subprocess.run([sys.executable,'nav.py'],stdout=subprocess.DEVNULL);report();sys.exit(0)
step("CISA KEV + EPSS (build_brief --fetch)",["build_brief.py","--fetch"],optional=True,sid="kev")  # optional so a blocked CISA download no longer stops flights, news wire and the rest; the failure is still logged and shown in coverage
step("Markets: volatility, rates, listings (FRED, exchange lists)",["update_markets.py"],sid="markets")
step("Relations index",["build_relations.py"],sid="relidx")
step("All-country relations from GDELT daily events (resumable)",["update_events.py","--budget","300"],optional=True,sid="events",timeout=480)
step("Country-pair tone (GDELT, slow, resumable)",["update_relations.py","--budget","240"],sid="relations",timeout=420)
step("Conflict alerts (free tier)",["update_conflicts.py"],sid="conflicts")
step("Conflict history (rolling 60 days)",["conflict_history.py"],optional=True,sid="conflict_history")
step("Natural hazards (USGS earthquakes, GDACS)",["update_hazards.py"],optional=True,sid="hazards",timeout=150)
step("Alerts (surges, regional bursts, pair tone drops)",["build_alerts.py"],optional=True,sid="alerts",timeout=120)
step("MITRE ATT&CK technique table",["update_attack.py"],sid="attack")
step("Definitions (CISA KEV, MITRE ATT&CK, NVD at its limit, glossary)",["build_definitions.py"],optional=True,sid="definitions",timeout=420)
step("Tags (typed, canonical names, every feed)",["build_tags.py"],optional=True,sid="tags",timeout=240)
step("Tagged IOCs from ARGOS-Data (skips if unchanged)",["build_ioc_tags.py"],optional=True,sid="ioctags",timeout=600)
if "--cams" in sys.argv:step("US traffic cameras",["update_traffic_cams.py"],sid="cams")
step("Open threat feeds (abuse.ch, IPsum, OpenPhish)",["update_intel.py"],sid="intel")
step("Open security datasets (cached, summaries only)",["update_datasets.py"],optional=True,sid="datasets",timeout=600)
step("More threat, hazard and disclosure feeds",["update_threat.py"],optional=True,sid="threat",timeout=240)
step("Flights hourly snapshot",["update_flights.py"],sid="flights")
step("News wire log (hourly Rewind)",["update_wire.py"],sid="wire")
step("EPSS exploit probability scores",["update_epss.py"],optional=True,sid="epss",timeout=90)
step("Ingest machine-labeled news (headlines, feed slice, local archive)",["ingest_labeled.py"],optional=True,sid="labelingest",timeout=900)
step("Build news hub and home page",["build_news.py"])
step("Machine-labeled articles into the All news feed",["merge_labeled_into_news.py"],optional=True,sid="labelnews",timeout=60)
step("Country risk page",["build_country_risk.py"])
step("Argos forecasts (issue, settle, score)",["build_predictions.py"],optional=True,sid="predictions",timeout=60)
step("Feed scorecard and requirements",["build_feed_scores.py"],optional=True,sid="feedscores",timeout=60)
step("Source coverage ledger",["build_coverage.py"])
step("Data Lab: trends, shifts and forecasts",["build_datalab.py"],optional=True,sid="datalab",timeout=180)
step("Space weather (NOAA Kp and storm scales)",["update_spaceweather.py"],optional=True,sid="spaceweather",timeout=60)
step("Moon phase (US Naval Observatory)",["update_moon.py"],optional=True,sid="moon",timeout=60)
step("Astronomy headlines (NASA, EarthSky)",["update_astro_news.py"],optional=True,sid="astronews",timeout=90)
step("Science headlines (NASA, Nature, Science and others)",["update_science_news.py"],optional=True,sid="scinews",timeout=150)
step("Security news and advisory headlines (public RSS)",["update_cyber_rss.py"],optional=True,sid="cyberrss",timeout=150)
step("Extra feeds: Feodo botnet C2, NASA EONET, NOAA NHC",["update_extra_feeds.py"],optional=True,sid="extrafeeds",timeout=150)
step("CISA Vulnrichment: exploitation and automatable ratings for KEV/top-EPSS CVEs (CC0)",["update_vulnrichment.py"],optional=True,sid="vulnrichment",timeout=200)
step("Honeypot sensors: own-sensor summary over SSH (runs on GitHub, skips on the PC)",["update_honeypot.py"],optional=True,sid="honeypot",timeout=240)
step("Story detector: what needs a story",["detect_stories.py"],optional=True,sid="stories",timeout=60)
step("Navigation bar on every page",["nav.py"])
step("Local Llama tagging of country news (skips if Ollama is not running)",["update_llm_tags.py","--budget","300"],sid="llm")
step("City-tagged news (nearest city, name match inside the story's own country)",["build_city_news.py"],optional=True,sid="cities")
step("Map and Pulse live layers: conflict, weather, precipitation, cyclones, FAA, CDC, advisories, sanctions, satellites, newswire (mapgen)",["update_map_live.py"],optional=True,sid="maplive",timeout=960)
step("Map infrastructure layers",["build_infra_layers.py"])
step("Map country news and rewind",["update_map_news.py"])
step("Machine-labeled articles into the country news page archive",["merge_labeled_into_country_page.py"],optional=True,sid="labelpage",timeout=60)
step("Country news in the dossier",["build_country_news_full.py"])
step("Machine-labeled articles into the country news archive",["merge_labeled_into_feed.py"],optional=True,sid="labelimport",timeout=60)
step("Country hot sheets",["build_hotsheets.py"],optional=True,sid="hotsheets",timeout=90)
step("Map ransomware layer",["update_map_rw.py"],optional=True,sid="maprw",timeout=60)
step("Map country cyber scores (all countries: actor origin, news mentions, ransomware)",["update_map_scores.py"],optional=True,sid="mapscores",timeout=90)
step("Export map layers",["export_layers.py"])
step("Country risk page (after map scores)",["build_country_risk.py"],optional=True,sid="countryrisk2",timeout=60)
step("Conflict news feed file",["build_conflict_news.py"],optional=True,sid="conflictnews",timeout=60)
step("War precursors file",["build_precursors.py"],optional=True,sid="precursors",timeout=60)
step("Translate regional headlines (local Llama)",["update_regional_translate.py"],optional=True,sid="regtr",timeout=1000)
step("arXiv cs.CR research papers",["update_arxiv.py"],optional=True,sid="arxiv",timeout=120)
step("Search index (satellites, news, map layers)",["build_search_index.py"],optional=True,sid="searchindex",timeout=120)
step("Header search catalog (stories, blog, IOCs, actors, CVEs)",["build_site_search.py"],optional=True,sid="sitesearch",timeout=120)
step("Daily brief: rebuild with fresh threat feeds, stories and ransomware claims",["build_brief.py"],optional=True,sid="brief2",timeout=120)
step("Country facts for the Map comparison (World Bank, wanted, sanctions)",["build_country_facts.py"],optional=True,sid="countryfacts",timeout=300)
step("MITRE ATT&CK links (actor aliases, group-software-technique)",["build_attack_links.py"],optional=True,sid="attacklinks",timeout=300)
step("Pulse summary file (the one small file Pulse loads)",["build_pulse_summary.py"],optional=True,sid="pulsesummary",timeout=60)
step("Actor reporting index (items already held that name each actor; fail-soft)",["build_actor_reporting.py"],optional=True,sid="actorreporting",timeout=120)
step("Derived actor correlations (shared techniques, tools, articles; inferred, fail-soft)",["build_correlations.py"],optional=True,sid="correlations",timeout=120)
step("Typed ontology graph (objects and links with sources; fail-soft)",["build_ontology.py"],optional=True,sid="ontology",timeout=120)
step("Hunt page: story list",["build_hunt.py"],optional=True,sid="hunt",timeout=60)
step("Self-test: data files and rules",["selftest.py"],sid="selftest")
try:report()
except Exception as e:print("report skipped:",e)
print("\nDone. Reload the site in your browser.")

# live country news (slow, rate limited): start in the background at most every 6 hours so the run is not held up
try:
    import subprocess,time as _t
    _p=os.path.join(HERE if "HERE" in globals() else os.path.dirname(os.path.abspath(__file__)),"country_news","index.json")
    if not os.path.exists(_p) or _t.time()-os.path.getmtime(_p)>6*3600:
        subprocess.Popen([sys.executable,"country_news_job.py"],cwd=os.path.dirname(os.path.abspath(__file__)),env=dict(os.environ,PYTHONUTF8="1"),stdout=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"country_news_run.txt"),"w"),stderr=subprocess.STDOUT)
        print("country news collector started in the background")
except Exception as e:print("country news collector not started:",e)
