#!/usr/bin/env python3
"""Download US traffic camera listings with verified live status from the free LiveTrafficCam
public API (no key) and save them to traffic_cams.json. Needs internet.
Docs: https://bzsasson.github.io/traffic-camera-sources/api.html
Usage: python3 update_traffic_cams.py [WA CA ...]   (no arguments = all states)
Be polite: one request per state with a pause; the API caps each state at 200 cameras."""
import json,os,sys,time,urllib.request,urllib.error
d=os.path.dirname(os.path.abspath(__file__));out=os.path.join(d,"traffic_cams.json")
STATES="AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split()
want=[s.upper() for s in sys.argv[1:]] or STATES
try:old=json.load(open(out,encoding="utf-8"))
except Exception:old={"cams":{}}
cams=old.get("cams",{})
for s in want:
    url=f"https://livetrafficcam.com/api/cams.json?state={s}"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"ArgosSentinel/1.0 (personal project)"})
        with urllib.request.urlopen(req,timeout=30) as r:rows=json.load(r).get("cams",[])
    except urllib.error.HTTPError as e:
        print(s,"HTTP",e.code,"- skipped");
        if e.code in(402,403,429):sys.exit("Stopping: the service refused the request. Nothing further was fetched.")
        continue
    except Exception as e:
        print(s,"failed:",e);continue
    cams[s]=rows;print(s,len(rows),"cameras");time.sleep(2)
json.dump({"fetched":time.strftime("%Y-%m-%d"),"source":"livetrafficcam.com public API","cams":cams},open(out,"w"),separators=(",",":"))
print("Saved",out,"- reload the Live cams page.")
