"""Cloudflare Radar fetcher for Argos Sentinel. Stdlib only.
Data: Cloudflare Radar API, CC BY-NC 4.0 (non-commercial, attribution required).
Token: env CLOUDFLARE_API_TOKEN, or file cloudflare.token in ARGOS_BULK (default C:\\Argos\\bulk).
The token is never printed or written to any output file."""
import json, os, sys, time, urllib.request, urllib.error
BULK = os.environ.get("ARGOS_BULK", r"C:\Argos\bulk")
def rd(n):
    try:
        return open(os.path.join(BULK, n), encoding="utf-8").read().strip()
    except OSError:
        return ""
TOK = os.environ.get("CLOUDFLARE_API_TOKEN") or rd("cloudflare.token")
ACC = os.environ.get("CLOUDFLARE_ACCOUNT_ID") or rd("cloudflare.account")
API = "https://api.cloudflare.com/client/v4"
def get(path):
    rq = urllib.request.Request(API + path, headers={"Authorization": "Bearer " + TOK, "User-Agent": "ArgosSentinel/1.0 (open-source, non-commercial)"})
    try:
        with urllib.request.urlopen(rq, timeout=40) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            b = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            b = {}
        return e.code, b
    except Exception as e:
        return 0, {"errors": [{"message": type(e).__name__}]}
def main():
    out = {"built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "license": "Cloudflare Radar data, CC BY-NC 4.0, attribution: Cloudflare Radar", "series": {}, "errors": {}}
    if not TOK:
        out["errors"]["token"] = "no token found"
        json.dump(out, open("radar.json", "w"), indent=1); print("no token"); return
    path = "/accounts/%s/tokens/verify" % ACC if ACC else "/user/tokens/verify"
    st, b = get(path)
    out["token_status"] = {"http": st, "ok": bool(b.get("success")), "state": (b.get("result") or {}).get("status")}
    print("token verify:", out["token_status"])
    EP = {
        "l7_attacks_28d": "/radar/attacks/layer7/timeseries?dateRange=28d&aggInterval=1d&format=json",
        "l3_attacks_28d": "/radar/attacks/layer3/timeseries?dateRange=28d&aggInterval=1d&format=json",
        "http_traffic_28d": "/radar/http/timeseries?dateRange=28d&aggInterval=1d&format=json",
        "outages_28d": "/radar/annotations/outages?dateRange=28d&limit=100&format=json",
        "l7_top_targets_28d": "/radar/attacks/layer7/top/locations/target?dateRange=28d&limit=20&format=json",
        "l7_top_origins_28d": "/radar/attacks/layer7/top/locations/origin?dateRange=28d&limit=20&format=json",
    }
    for k, p in EP.items():
        st, b = get(p)
        if st == 200 and b.get("success"):
            out["series"][k] = b.get("result")
        else:
            out["errors"][k] = {"http": st, "msg": [e.get("message") for e in (b.get("errors") or [])][:2]}
        time.sleep(0.5)
    json.dump(out, open("radar.json", "w"), indent=1)
    print("series ok:", list(out["series"]), "errors:", out["errors"])
if __name__ == "__main__":
    main()
