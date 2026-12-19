"""Argos Sentinel: write brief.xml, an RSS feed with one item per day of the Daily brief.
Called by build_brief.py. Readers can paste the feed into an RSS-to-email service to get the brief by email.
Emailed text never carries indicators of compromise (IPs, domains, hashes, ports): scrub() removes them."""
import json,os,re,datetime as dt
from email.utils import format_datetime
from xml.sax.saxutils import escape
SITE="https://whittford-inc.github.io/argos-sentinel/"
B=os.path.dirname(os.path.abspath(__file__));P=lambda n:os.path.join(B,n)
_IOC=[re.compile(x) for x in (
 r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b",                 # IPv4 and ip:port
 r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b",            # IPv6
 r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b",# MD5/SHA1/SHA256
 r"\b(?:hxxps?|https?)://\S+",                                 # URLs (own links are added after scrubbing)
 r"\b(?:[a-z0-9-]+\[?\.\]?)+(?:com|net|org|ru|cn|io|xyz|top|info|biz|cc|su|onion|tk|pw|ws|me)\b(?::\d{1,5})?", # lowercase domains, defanged too
 r"\bports?\s+\d{1,5}(?:\s*(?:,|and|/)\s*\d{1,5})*\b")]
def scrub(t):
    for r in _IOC:t=r.sub("[removed]",t)
    return t
def summary(d):
    tempo="above" if d["n7"]>d["avg"]*1.2 else "below" if d["n7"]<d["avg"]*.8 else "in line with"
    L=[f"Cyber: {d['n7']} vulnerabilities were added to CISA's exploited list in the last 7 days, {tempo} the 90-day weekly average of {d['avg']}. {d['due3']} have federal fix deadlines within 3 days.",
       f"Ransomware: {d['rans']} of the {d['n30']} flaws added in the last 30 days {'is' if d['rans']==1 else 'are'} confirmed in ransomware campaigns."]
    if d.get("rg"):
        tp=d["rg"][0];L.append(f"Conflict: {d['n']} geolocated events in the latest snapshot; {round(tp[1]/max(d['n'],1)*100)}% are in {tp[0]}.")
    if d.get("fl"):
        f=d["fl"][0];L.append(f"Trade: the largest goods flow in the dataset is {f[0]} to {f[1]}, about US${round(f[2])} billion in 2022.")
    W=[f"{v[0]} {v[1]} {v[2]}{' (ransomware-linked)' if v[5] else ''}, due {v[4]}" for v in d.get("watch",[])[:8]]
    return [scrub(x) for x in L],[scrub(x) for x in W]
def write(d):
    L,W=summary(d)
    if d.get("para"):L=[scrub("".join(t for t,_ in d["para"]).strip())]
    X=d.get("ex") or {}
    if X.get("level") and X["level"][0]:L=[scrub("Threat level: "+X["level"][0]+(" \u2014 "+"; ".join(X["level"][2]) if X["level"][2] else "")+".")]+L
    if X.get("patch"):W=[scrub(f"Patch first: {p[1]} ({p[0]}), fix by {p[2]} \u2014 {', '.join(p[3])}") for p in X["patch"][:5]]+[scrub("Ask: "+q[0]) for q in (X.get("ask") or [])[:3]]
    html="<p>"+"</p><p>".join(escape(x) for x in L)+"</p>"
    if W:html+="<p><b>Patch first, and questions for your team</b></p><ul>"+"".join(f"<li>{escape(x)}</li>" for x in W)+"</ul>"
    html+=f'<p><a href="{SITE}today.html#v=brief">Read the full brief</a></p><p>Open data: CISA KEV, FIRST EPSS, War-Tracker, World Bank WITS.</p>'
    hp=P("brief_feed_history.json")
    try:H=json.load(open(hp,encoding="utf-8"))
    except Exception:H=[]
    now=format_datetime(dt.datetime.now(dt.timezone.utc))
    old=next((x for x in H if x["date"]==d["date"]),None)
    item={"date":d["date"],"pub":old["pub"] if old else now,"html":html}
    H=[item]+[x for x in H if x["date"]!=d["date"]];H=sorted(H,key=lambda x:x["date"],reverse=True)[:30]
    json.dump(H,open(hp,"w",encoding="utf-8"),ensure_ascii=False)
    day=lambda s:dt.date.fromisoformat(s).strftime("%A, %B %d, %Y").replace(" 0"," ")
    items="".join(f"<item><title>Argos Sentinel daily brief: {escape(day(x['date']))}</title><link>{SITE}today.html#v=brief</link>"
      f"<guid isPermaLink=\"false\">argos-brief-{x['date']}</guid><pubDate>{x['pub']}</pubDate><description>{escape(x['html'])}</description></item>" for x in H)
    xml=('<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>'
      f'<title>Argos Sentinel daily brief</title><link>{SITE}today.html#v=brief</link>'
      f'<atom:link href="{SITE}brief.xml" rel="self" type="application/rss+xml"/>'
      '<description>One short briefing a day on exploited vulnerabilities, ransomware, conflict and trade, built from open data.</description>'
      f'<language>en</language><lastBuildDate>{now}</lastBuildDate><ttl>60</ttl>{items}</channel></rss>\n')
    open(P("brief.xml"),"w",encoding="utf-8").write(xml)
    return len(H)
