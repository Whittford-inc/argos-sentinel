#!/usr/bin/env python3
"""Builds alerts.json from data Argos already holds. Offline, stdlib only, nothing is sent anywhere.
Alert kinds:
  surge   a country's conflict events in the last 24 h versus its daily average over the earlier days of conflicts_history.json
  region  a 1-degree map cell (about 100 km, crossing borders) with a burst of events in the last 6 h versus its earlier rate
  pair    a country pair whose event tone fell sharply versus the 30 days before (relations_matrix.json)
Surge and region alerts need at least 3 earlier days of history; until then the file says the baseline is still building and raises none.
Every alert states the numbers it rests on and carries the confidence mix of the underlying events."""
import json,os,re,datetime as dt,collections
H=os.path.dirname(os.path.abspath(__file__));P=lambda f:os.path.join(H,f)
def load(f,d):
    try:return json.load(open(P(f),encoding="utf-8"))
    except Exception:return d
HI=load("conflicts_history.json",None);MX=load("relations_matrix.json",None);IX=load("relations_index.json",{})
out={"asof":dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),"alerts":[],"notes":[]}
A=out["alerts"]
def lvl(x,a,b):return "high" if x>=b else "medium" if x>=a else "low"
def mix(rows):
    c=collections.Counter((r[6] or "?") for r in rows);n=max(1,len(rows))
    rep=sum(1 for r in rows if (r[7] or 1)>1)
    return "confidence H/M/L: %d/%d/%d; %d of %d reported more than once"%(c["H"],c["M"],c["L"],rep,len(rows))
if HI and HI.get("r"):
    R=HI["r"];now=max(r[2] for r in R);days=(now-min(r[2] for r in R))/1440
    out["history_days"]=round(days,1)
    if days<3:out["notes"].append("Conflict history covers %.1f days; surge and region alerts start once it covers 3 or more. It grows with every update."%days)
    else:
        d0=now-1440;base_days=max(1,(d0-min(r[2] for r in R))/1440)
        cur=collections.defaultdict(list);old=collections.Counter()
        for r in R:
            cn=HI["c"][r[4]] or "Unknown"
            if r[2]>d0:cur[cn].append(r)
            else:old[cn]+=1
        for cn,rows in cur.items():
            if cn=="Unknown" or len(rows)<10:continue
            avg=old[cn]/base_days;ratio=len(rows)/max(avg,1)
            if ratio>=2:A.append({"id":"surge-%s-%s"%(cn,HI["asof"][:10]),"kind":"surge","level":lvl(ratio,2,4),"title":"%s: conflict events up %.1fx"%(cn,ratio),"detail":"%d events in the last 24 h versus about %.0f a day before (%.0f days of history). %s."%(len(rows),avg,base_days,mix(rows)),"countries":[cn],"t":HI["asof"]})
        d6=now-360;cell_c=collections.defaultdict(list);cell_o=collections.Counter()
        for r in R:
            k=(int(r[0]//100),int(r[1]//100))
            if r[2]>d6:cell_c[k].append(r)
            else:cell_o[k]+=1
        span6=max(1,(d6-min(r[2] for r in R))/360)
        hot=[k for k,rows in cell_c.items() if len(rows)>=8 and len(rows)/max(cell_o[k]/span6,1)>=3]
        seen=set()
        for k in hot:   # merge touching hot cells into one burst
            if k in seen:continue
            comp=[];stack=[k];seen.add(k)
            while stack:
                x=stack.pop();comp.append(x)
                for dx in(-1,0,1):
                    for dy in(-1,0,1):
                        y=(x[0]+dx,x[1]+dy)
                        if y in hot and y not in seen:seen.add(y);stack.append(y)
            rows=[r for c in comp for r in cell_c[c]];exp=sum(cell_o[c] for c in comp)/span6;ratio=len(rows)/max(exp,1)
            cs=collections.Counter((HI["c"][r[4]] or "Unknown") for r in rows)
            la=sum(r[0] for r in rows)/len(rows)/100;lo=sum(r[1] for r in rows)/len(rows)/100
            A.append({"id":"region-%d_%d-%s"%(min(c[0] for c in comp),min(c[1] for c in comp),HI["asof"][:10]),"kind":"region","level":lvl(ratio,3,6),"title":"Burst near %.1f, %.1f (%s)"%(la,lo,", ".join(c for c,_ in cs.most_common(3))),"detail":"%d events in the last 6 h across %d touching 100 km cells versus about %.1f expected per 6 h. %s."%(len(rows),len(comp),exp,mix(rows)),"countries":[c for c in cs if c!="Unknown"],"lat":round(la,2),"lon":round(lo,2),"t":HI["asof"]})
else:out["notes"].append("No conflicts_history.json yet; run update_all.py.")

def pair_evidence(a,b,asof,n=5):
    """Source articles behind a country-pair tone alert: from update_events.py's evidence files (ARGOS_BULK/relations_evidence), the
    events from a toward b in the last 30 days that scored most negative and were reported most widely, at most two per site."""
    import gzip,math,datetime as _d
    ev=os.path.join(os.environ.get("ARGOS_BULK",r"C:\Argos\bulk"),"relations_evidence")
    try:end=_d.date.fromisoformat(asof);names=sorted(os.listdir(ev))
    except Exception:return []
    cut=end-_d.timedelta(days=29);rows={}
    for f in names:
        try:d=_d.datetime.strptime(f[:8],"%Y%m%d").date()
        except Exception:continue
        if not(cut<=d<=end):continue
        try:j=json.load(gzip.open(os.path.join(ev,f),"rt",encoding="utf-8"))
        except Exception:continue
        for u,t,m in (j.get("p") or {}).get(a+">"+b,[]):rows.setdefault(u,(d.isoformat(),u,t,m))
    ranked=sorted(rows.values(),key=lambda r:r[2]*-1*math.log(1+r[3]),reverse=True)
    out=[];per={}
    for d,u,t,m in ranked:
        dom=re.sub(r"^https?://(www\.)?","",u).split("/")[0]
        if per.get(dom,0)>=2:continue
        per[dom]=per.get(dom,0)+1;out.append({"u":u,"dom":dom,"d":d,"tone":t,"m":m})
        if len(out)>=n:break
    return out
if MX and MX.get("rows"):
    for r in MX["rows"]:
        a,b,n,t,g,c,pt,pn=(list(r)+[None]*8)[:8]  # rows without a previous-period tone have fewer columns
        if a==b or pt is None or n<300 or t-pt>-1.5:continue  # 300+ events and a 1.5-point tone drop keeps this to a few dozen real shifts
        na=IX.get(a,{}).get("n",a);nb=IX.get(b,{}).get("n",b);pev=pair_evidence(a,b,MX["asof"])
        A.append({"evidence":pev,"evidence_note":"Source articles for events reported as "+na+" acting toward "+nb+" in the 30 days to "+MX["asof"]+": the most negative and most widely reported. Tone is GDELT's automatic score for the event, not a judgement by Argos; read the article before relying on it.","id":"pair-%s-%s-%s"%(a,b,MX["asof"]),"kind":"pair","level":lvl(pt-t,1.5,3),"title":"%s toward %s: tone fell %.1f"%(na,nb,pt-t),"detail":"Average event tone %.1f over the last 30 days versus %.1f in the 30 days before, on %d events. Tone describes how news reports events, not government intent."%(t,pt,n),"countries":[na,nb],"t":MX["asof"]})
else:out["notes"].append("No relations_matrix.json yet; run update_events.py to enable country-pair alerts.")
HZ=load("hazards.json",None)
if HZ:
    cut=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=48)).strftime("%Y-%m-%d %H:%M")
    for q in HZ.get("quakes",[]):
        if q[2]>=6.0 and q[4]>=cut:A.append({"id":"quake-%s-%s"%(q[4],q[3][:20]),"kind":"hazard","level":"high" if q[2]>=7 else "medium","title":"Earthquake M%.1f: %s"%(q[2],q[3]),"detail":"Magnitude %.1f at %s UTC%s. Source: USGS. Automatic feed; check the USGS page for updates."%(q[2],q[4]," (tsunami flag set)" if q[7] else ""),"countries":[],"lat":q[0],"lon":q[1],"t":q[4]})
    for g in HZ.get("gdacs",[]):
        if g[1] in("orange","red") and (g[4] or "")[:16].replace("T"," ")>=cut:A.append({"id":"gdacs-%s-%s"%(g[4],g[2][:20]),"kind":"hazard","level":"high" if g[1]=="red" else "medium","title":"%s alert (%s): %s"%(g[1].title(),g[0],g[2]),"detail":"GDACS %s-level %s event in %s, from %s. Source: GDACS."%(g[1],g[0],g[3] or "unknown area",g[4]),"countries":[g[3]] if g[3] else [],"t":g[4]})
else:out["notes"].append("No hazards.json yet (earthquakes and disasters); run update_hazards.py.")
# ---- cyber: new KEV entries and feeds that stopped working ----
KV=load("kev.json",None)
if KV:
    today=dt.datetime.now(dt.timezone.utc).date()
    new=[v for v in KV.get("vulnerabilities",[]) if v.get("dateAdded") and (today-dt.date.fromisoformat(v["dateAdded"])).days<=2]
    if new:
        rw=[v for v in new if v.get("knownRansomwareCampaignUse")=="Known"]
        vend=collections.Counter(v.get("vendorProject","?") for v in new).most_common(4)
        A.append({"id":"kev-%s-%d"%(today.isoformat(),len(new)),"kind":"cyber","level":"high" if rw else "medium","title":"CISA added %d known-exploited vulnerabilit%s to KEV"%(len(new),"y" if len(new)==1 else "ies"),
                  "detail":"Added in the last 3 days: "+", ".join("%s (%d)"%(a,b) for a,b in vend)+(". %d used in ransomware campaigns."%len(rw) if rw else ".")+" Federal agencies must patch by the due date; treat as exploited now.","countries":[],"t":"cyber"})
for fn_,key in (("intel_feeds.json","feeds"),("threat_feeds.json","feeds")):
    d=load(fn_,{})
    bad=[f.get("name",k) for k,f in (d.get(key) or {}).items() if not f.get("ok") and not f.get("needs_key")]
    if bad:A.append({"id":"feedfail-%s-%s"%(fn_[:5],dt.date.today().isoformat()),"kind":"feed","level":"medium" if len(bad)<4 else "high","title":"%d threat feed%s not updating"%(len(bad),"" if len(bad)==1 else "s"),
                     "detail":"Last fetch failed for: "+"; ".join(bad[:8])+". Earlier copies are kept and marked on the Feed scorecard.","countries":[],"t":"feed"})
def sowhat(a):
    k=a["kind"];c=a.get("countries") or [];lv=a["level"]
    if k=="pair":
        na,nb=(c+["?","?"])[:2]
        return "News coverage of %s toward %s has turned more hostile than last month. That tells you the narrative has shifted, not that anything changed on the ground. Check the News and Map pages for %s before treating it as escalation; it matters mainly if you have people, shipping or suppliers in either country."%(na,nb,nb)
    if k=="surge":
        return "Conflict reporting in %s is well above its recent norm. If you have staff, travel or suppliers there, check government travel advisories today; otherwise watch whether the level holds for another day before reading anything into it."%(c[0] if c else "this country")
    if k=="region":
        return "Many events are clustering in one small area within hours, which usually means a single incident or offensive rather than background noise. Open the conflict map to see what is there; relevant to anyone with sites or routes nearby."
    if k=="hazard":
        return "A %s-level natural hazard. If you have offices, data centres or suppliers in the affected area, confirm staff safety and check for power, network and shipping disruption; the source page has the latest."%("serious" if lv=="high" else "moderate")
    if k=="cyber":
        return "These flaws are being exploited in real attacks now, not just theoretical. Check whether you run the named products, and patch or mitigate before the CISA due date%s."%(" (ransomware crews are using at least one, so move first on that)" if lv=="high" else "")
    if k=="feed":
        return "Argos is showing older data for these sources, so a quiet panel may mean 'not checked' rather than 'safe'. No action on your side; the feed scorecard shows when each last worked."
    return "Review the detail and decide whether it touches anything you depend on."
for _a in A:_a["sowhat"]=sowhat(_a)
order={"high":0,"medium":1,"low":2};A.sort(key=lambda a:(order[a["level"]],a["title"]))
tmp=P("alerts.json.tmp");json.dump(out,open(tmp,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"));os.replace(tmp,P("alerts.json"))
print("alerts:",len(A),"| notes:",len(out["notes"]))
