#!/usr/bin/env python3
"""Refresh conflicts.json from War-Tracker's free public API (free tier only, no key, ~60 requests/min).
Needs internet. If the API answers HTTP 402 it is asking for a paid plan; this script does not work around that.
Country is taken from the end of the place name ("Chernovtsy, Ukraine"), which is approximate.
Run:  python3 update_conflicts.py   then   python3 build_news.py"""
import json,time,urllib.request,urllib.error,datetime,os,sys
D=os.path.dirname(os.path.abspath(__file__));UA={"User-Agent":"Mozilla/5.0 (Argos Sentinel)","Accept":"application/json"}
EPOCH_OFFSET=29946000  # conflicts.json stores minutes since 2026-... ; the site adds this offset back
T,C,rows,seen,cur=[],[],[],set(),None
ix=lambda a,v:(a.append(v) if v not in a else None,a.index(v))[1]
def get(url):
    for n in range(3):
        try:return json.loads(urllib.request.urlopen(urllib.request.Request(url,headers=UA),timeout=90).read())
        except urllib.error.HTTPError as e:
            if e.code==402:sys.exit("War-Tracker returned 402 (paid plan required). Stopping; nothing was changed.")
            print("retry",e);time.sleep(15)
        except Exception as e:print("retry",e);time.sleep(15)
    sys.exit("Could not reach War-Tracker. Nothing was changed.")
for page in range(25):
    d=get("https://war-tracker.com/api/v1/events?"+(f"cursor={cur}" if cur else "limit=200"))
    for e in d["events"]:
        if e.get("lat") is None or e["id"] in seen:continue
        seen.add(e["id"]);t=datetime.datetime.fromisoformat(e["date"].replace("Z","+00:00")).timestamp()/60
        place=(e.get("location") or "")[:28];country=(e.get("country_name") or (place.rsplit(",",1)[-1].strip() if "," in place else ""))
        rows.append([round(e["lat"]*100),round(e["lng"]*100),int(t)-EPOCH_OFFSET,ix(T,e["event_type"]),ix(C,country),place,(e.get("confidence") or "?")[0],1,country])
    print("page",page+1,len(rows),flush=True)
    cur=d.get("next_cursor")
    if not d.get("has_more"):break
    time.sleep(2)
if not rows:sys.exit("No events returned. Nothing was changed.")
json.dump({"t":T,"c":C,"r":rows},open(os.path.join(D,"conflicts.json"),"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
print("Wrote",len(rows),"events. Now run: python3 build_news.py")
