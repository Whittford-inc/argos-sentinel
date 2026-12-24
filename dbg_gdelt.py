import urllib.request, urllib.parse
q='("Russia" OR russian OR kremlin) sourcelang:english'
u="https://api.gdeltproject.org/api/v2/doc/doc?"+urllib.parse.urlencode({"query":q,"mode":"ArtList","maxrecords":5,"format":"json","sort":"DateDesc","timespan":"7d"})
try:
    with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"Mozilla/5.0 (Argos Sentinel personal dashboard)"}),timeout=60) as r:
        b=r.read().decode("utf-8","ignore")
    print(r.status, repr(b[:400]))
except Exception as e:
    print("ERR",repr(e))
