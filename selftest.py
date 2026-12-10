#!/usr/bin/env python3
"""Self-test after an update: are the data files sound, do news items follow the project rules, do pages link to files that exist.
Writes selftest.json (shown on status.html). Informational: always exits 0 so it never stops an update. Stdlib only."""
import json,os,re,glob,datetime as dt
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
C=[]
def add(i,label,status,detail=""):C.append({"id":i,"label":label,"status":status,"detail":detail[:300]})
def load(f):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception as e:return None
# 1 every top-level data file parses
bad=[]
for f in sorted(glob.glob(P("*.json"))):
    try:json.load(open(f,encoding="utf-8"))
    except Exception as e:bad.append(os.path.basename(f)+": "+type(e).__name__)
add("json","Data files parse","fail" if bad else "ok",", ".join(bad) or "all top-level .json files are valid")
# 2 news rules
N=load("news_data.json");rows=(N or {}).get("rows",[])
if not rows:add("news","News rows present","fail","news_data.json missing or empty")
else:
    short=[r[4][:50] for r in rows if r[1] in("World","Tech","Legal") and (len((r[5] or "").strip())<30 or len(r[5])>400 or not (r[3] or r[2]))]
    add("news_rule","Every curated news item has a 30 to 400 character summary and a country","fail" if short else "ok",("%d break the rule, e.g. %s"%(len(short),"; ".join(short[:3]))) if short else "%d curated items checked"%sum(1 for r in rows if r[1] in("World","Tech","Legal")))
    ids=[r[7] for r in rows];add("news_ids","News row ids are unique","fail" if len(ids)!=len(set(ids)) else "ok","%d rows"%len(ids))
    wrong=[r[4][:40] for r in rows if len(r)<11];add("news_shape","News rows have all 11 fields","fail" if wrong else "ok",", ".join(wrong[:3]))
    age=(dt.date.today()-dt.date.fromisoformat(N["built"])).days if N.get("built") else None
    add("news_age","News hub rebuilt recently","warn" if age is None or age>1 else "ok","built "+str(N.get("built")))
# 3 markets
M=load("markets.json")
if not M:add("markets","Markets series downloaded","warn","markets.json missing: run the updater on a network that reaches FRED")
else:
    try:a=dt.datetime.fromisoformat(M["asof"]);h=(dt.datetime.now(dt.timezone.utc)-a).total_seconds()/3600
    except Exception:h=None
    add("markets","Markets series fresh","fail" if not M.get("series") else "warn" if h is None or h>36 else "ok","%d series, %s hours old"%(len(M.get("series",{})),"?" if h is None else int(h)))
S=load("symbols.json")
if S:
    badrow=sum(1 for r in S.get("rows",[]) if not isinstance(r,list) or len(r)<8)
    fails=[k for k,v in (S.get("srcs") or {}).items() if not v.get("ok")]
    add("symbols","Stock listings well formed","fail" if badrow else "ok","%d rows, %d malformed"%(len(S.get("rows",[])),badrow))
    add("symbols_src","All stock-list sources refreshed","warn" if fails else "ok",("failed, showing earlier copy: "+", ".join(fails)) if fails else "all sources ok")
# 3b Pulse summary: present, small, fresh
PS=load("pulse_summary.json")
if not PS:add("pulse","Pulse summary file present","fail","pulse_summary.json missing: run build_pulse_summary.py")
else:
    kb=os.path.getsize(P("pulse_summary.json"))/1024
    try:hh=(dt.datetime.now(dt.timezone.utc)-dt.datetime.strptime(PS["built"],"%Y-%m-%dT%H:%MZ").replace(tzinfo=dt.timezone.utc)).total_seconds()/3600
    except Exception:hh=None
    nolink=[h["t"][:40] for h in PS.get("headlines",[]) if not str(h.get("u","")).startswith("http")]
    add("pulse","Pulse summary small, fresh, every headline linked","fail" if kb>300 or nolink else "warn" if hh is None or hh>6 else "ok","%.0f KB, %s hours old, %d headlines, %d without a link, stale: %s"%(kb,"?" if hh is None else int(hh),len(PS.get("headlines",[])),len(nolink),"; ".join(PS.get("stale",[])[:4]) or "none"))
# 4 pages referenced from the home page exist
try:
    ix=open(P("pulse.html"),encoding="utf-8").read();miss=sorted({x for x in re.findall(r'href="([\w.\-]+\.html)',ix) if not os.path.exists(P(x))})
    add("links","Home page links point to existing pages","fail" if miss else "ok",", ".join(miss) or "no dead links")
except Exception as e:add("links","Home page links point to existing pages","warn","pulse.html unreadable")
# 5 update steps and local model
R=load("coverage_run.json")
if R:
    f=[k for k,v in R.get("steps",{}).items() if v.get("status")=="failed"]
    add("steps","Last update: every step succeeded","warn" if f else "ok",("failed: "+", ".join(f)) if f else "all steps ok",)
L=load("llm_tags.json")
add("llm","Local Llama tagging has run","warn" if not L or not L.get("items") else "ok","%d headlines tagged by %s"%(len((L or {}).get("items",{})),(L or {}).get("model") or "no model"))
rev=(load("llm_news.json") or {}).get("review",[])
if rev:add("llm_review","Llama and curated country tags agree","warn","%d items to review: %s"%(len(rev),"; ".join(x["h"][:40]+" (%s vs %s)"%(x["tag"],",".join(x["llm"])) for x in rev[:3])))
MX=load("relations_matrix.json")
if MX and MX.get("rows"):
    age=(dt.date.today()-dt.date.fromisoformat(MX["asof"])).days
    bad=[r for r in MX["rows"] if r[0]==r[1] or not (-12<=r[3]<=12)]
    add("events","All-country relations data is fresh and sane","warn" if age>3 or bad else "ok","%d pairs, newest day %s (%d days old)%s"%(len(MX["rows"]),MX["asof"],age,", %d odd rows"%len(bad) if bad else ""))
else:
    add("events","All-country relations data has been downloaded","warn","not yet; update_events.py needs a network that reaches data.gdeltproject.org")
CT=load("city_news.json")
if CT and CT.get("c"):
    nn=sum(r[5] for v in CT["c"].values() for r in v)
    add("cities","City-tagged news exists","ok" if nn else "warn","%d stories placed in cities across %d countries (as of %s)"%(nn,sum(1 for v in CT["c"].values() if any(r[5] for r in v)),CT.get("asof")))
else:
    add("cities","City-tagged news exists","warn","city_news.json missing; run build_city_news.py")
out={"at":dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),"checks":C,"summary":{s:sum(1 for c in C if c["status"]==s) for s in("ok","warn","fail")}}
t=P("selftest.json.tmp");json.dump(out,open(t,"w",encoding="utf-8"),ensure_ascii=False,indent=1);os.replace(t,P("selftest.json"))
for c in C:print("%-4s %s%s"%(c["status"].upper(),c["label"]," - "+c["detail"] if c["detail"] else ""))
print("selftest:",out["summary"])
