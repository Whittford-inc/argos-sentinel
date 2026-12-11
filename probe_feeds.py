import urllib.request, urllib.robotparser, urllib.parse, ssl, sys
UA="ArgosSentinel/1.0 (personal, open-source; +https://github.com/Whittford-inc/argos-sentinel)"
C=[("Sophos NEW1","https://www.sophos.com/en-us/blog/feed"),("Sophos threat-research","https://news.sophos.com/en-us/category/threat-research/feed/"),
("Trend DNS","https://feeds.trendmicro.com/TrendMicroResearch"),("Trend feedburner","https://feeds.feedburner.com/TrendMicroResearch"),("Trend newsroom cyberthreat","https://newsroom.trendmicro.com/cyberthreat?pagetemplate=rss"),
("GitHub atom","https://github.com/advisories.atom"),
("ACSC adv","https://www.cyber.gov.au/rss/advisories"),("ACSC alerts","https://www.cyber.gov.au/rss/alerts"),("ACSC news","https://www.cyber.gov.au/acsc/view-all-content/news/rss"),
("CERT-EU","https://cert.europa.eu/publications/security-advisories-rss"),("Cisco","https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"),
("BSI news","https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_Presse_Veranstaltungen.xml?nn=910128"),("CERT-Bund","https://wid.cert-bund.de/content/public/securityAdvisory/rss"),("CERT-Bund citizen","https://wid.cert-bund.de/content/public/buergercert/rss")]
for n,u in C:
    p=urllib.parse.urlparse(u); rp=urllib.robotparser.RobotFileParser(); rob="?"
    try:
        rq=urllib.request.Request(p.scheme+"://"+p.netloc+"/robots.txt",headers={"User-Agent":UA}); rp.parse(urllib.request.urlopen(rq,timeout=15).read().decode("utf-8","replace").splitlines()); rob="allowed" if rp.can_fetch(UA,u) else "DISALLOWED"
    except Exception as e: rob="robots:"+str(e)[:40]
    try:
        r=urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":UA,"Accept":"application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.5"}),timeout=45)
        b=r.read(); print("%-28s OK %s %dB %s | %s"%(n,r.status,len(b),r.headers.get("content-type","")[:30],rob),flush=True)
    except Exception as e:
        x=str(e)
        if "CERTIFICATE" in x:
            try: x+=" | "+str(getattr(e,"reason",e))[:150]
            except Exception: pass
        print("%-28s FAIL %s | %s"%(n,x[:170],rob),flush=True)
