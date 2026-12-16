import re
s=open("argos_nav.js",encoding="utf-8").read()
def rep(old,new,cnt=1):
    global s
    assert s.count(old)==cnt,(old,s.count(old))
    s=s.replace(old,new)
# 1. redirects
old='"legal": "news.html?cat=Legal" };'
new=('"legal": "news.html?cat=Legal", '
 '"status": "system.html#v=status", "coverage": "system.html#v=coverage", "feeds": "system.html#v=feeds", "datasets": "system.html#v=datasets", "report": "system.html#v=report", "about": "system.html#v=about", '
 '"brief": "today.html#v=brief", "whatsnew": "today.html#v=whatsnew", "alerts": "today.html#v=alerts", '
 '"hotsheet": "countries.html#v=hotsheet", "country-risk": "countries.html#v=risk", "relations": "countries.html#v=relations", '
 '"vulns": "cyber.html#v=vulns", "ransomware": "cyber.html#v=ransomware", "lookup": "cyber.html#v=lookup", "actors": "cyber.html#v=actors", '
 '"shipping": "maplayers.html#v=shipping", "grid": "maplayers.html#v=grid", "cameras": "maplayers.html#v=cameras", "traffic-cams": "maplayers.html#v=trafficcams", '
 '"stories": "reports.html#v=stories", "blog": "reports.html#v=blog", "blog-artex-december-2026": "reports.html#v=artex", '
 '"datalab": "analysis.html#v=datalab", "graph": "analysis.html#v=graph" };')
rep(old,new)
# 2. menu hrefs
for a,b in [
 ('["brief.html", "Daily brief"','["today.html#v=brief", "Daily brief"'),
 ('["stories.html", "Threat stories"','["reports.html#v=stories", "Threat stories"'),
 ('["blog.html", "Blog"','["reports.html#v=blog", "Blog"'),
 ('["whatsnew.html", "What\'s new"','["today.html#v=whatsnew", "What\'s new"'),
 ('["vulns.html", "Exploited','["cyber.html#v=vulns", "Exploited'),
 ('["ransomware.html", "Ransomware"','["cyber.html#v=ransomware", "Ransomware"'),
 ('["lookup.html", "Indicator lookup"','["cyber.html#v=lookup", "Indicator lookup"'),
 ('["actors.html", "Threat actors"','["cyber.html#v=actors", "Threat actors"'),
 ('["hotsheet.html", "Country hot sheets"','["countries.html#v=hotsheet", "Country hot sheets"'),
 ('["relations.html", "Country relations"','["countries.html#v=relations", "Country relations"'),
 ('["country-risk.html", "Country risk"','["countries.html#v=risk", "Country risk"'),
 ('["status.html", "Status"','["system.html#v=status", "Status"'),
 ('["coverage.html", "Source coverage"','["system.html#v=coverage", "Source coverage"'),
 ('["datasets.html", "Datasets"','["system.html#v=datasets", "Datasets"'),
 ('["feeds.html", "Feed scorecard"','["system.html#v=feeds", "Feed scorecard"'),
 ('["report.html", "Report an issue"','["system.html#v=report", "Report an issue"'),
 ('["about.html", "About and sources"','["system.html#v=about", "About and sources"'),
 ('{ label: "Link graph", href: "graph.html"','{ label: "Link graph", href: "analysis.html#v=graph"'),
 ('{ label: "Data Lab", href: "datalab.html"','{ label: "Data Lab", href: "analysis.html#v=datalab"'),
 ('{ label: "Alerts", href: "alerts.html"','{ label: "Alerts", href: "today.html#v=alerts"'),
]: rep(a,b)
# 3. Map group with layer pages
m=re.search(r'\{ label: "Map", href: "globe.html", kw: "([^"]*)" \},',s); assert m
s=s.replace(m.group(0),'{ label: "Map", items: [\n'
 '      ["globe.html", "Globe", "Satellites, flights, infrastructure, ships and more on one map", "%s"],\n'
 '      ["maplayers.html#v=shipping", "Shipping", "Ports, routes and vessel traffic", "ships ports vessels"],\n'
 '      ["maplayers.html#v=grid", "Power grid", "Plants, lines and substations", "power electricity plants"],\n'
 '      ["maplayers.html#v=cameras", "Cameras", "Public camera feeds", "webcams"],\n'
 '      ["maplayers.html#v=trafficcams", "Traffic cameras", "Public traffic camera feeds", "roads traffic"]\n'
 '    ] },'%m.group(1))
open("argos_nav.js","w",encoding="utf-8").write(s)
print("patched")
