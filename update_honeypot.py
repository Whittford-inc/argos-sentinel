#!/usr/bin/env python3
"""Pull each honeypot sensor's summary over SSH and write honeypot.json for the site.

Runs on GitHub's runners (refresh-data.yml), so the sensors only ever see GitHub's
addresses, never the owner's home network. Sensor addresses and the key come from
encrypted repository secrets, written to the runner's temp folder, never the repo.

Where no sensor is configured (the owner's PC) it does nothing and leaves any
existing honeypot.json alone. Standard library only. No source or sensor address is
ever written to honeypot.json: SSH error text is scrubbed before it is recorded."""
import json, os, re, subprocess, datetime as dt
H = os.path.dirname(os.path.abspath(__file__)); P = lambda f: os.path.join(H, f)
CFG = os.environ.get("HONEYPOT_SENSORS", P("honeypot_sensors.json"))
KNOWN = os.environ.get("HONEYPOT_KNOWN_HOSTS", "")      # pinned host keys, when provided
OUT = P("honeypot.json")
# CFG format: [{"name":"s1","host":"x.x.x.x","user":"ubuntu","port":22222,"key":"/path/key"}]
try:
    sensors = json.load(open(CFG))
except Exception:
    print("honeypot: no sensors configured, skipped"); raise SystemExit(0)

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
MIN_DELAY_H = 24
# Anything matching these must never reach the public file: addresses, cloud ids, keys, mail, links.
FORBID = [("ip address", IPV4), ("ipv6 address", re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I)),
          ("cloud id", re.compile(r"ocid1\.|tenancy|\.oraclecloud\.com", re.I)),
          ("private key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
          ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
          ("link", re.compile(r"\b(?:https?|ftp)://", re.I))]
def strings(o):
    if isinstance(o, str): yield o
    elif isinstance(o, dict):
        for k, v in o.items(): yield str(k); yield from strings(v)
    elif isinstance(o, (list, tuple)):
        for v in o: yield from strings(v)
def scrub(text, s):
    t = (text or "").replace(s.get("host", "\0"), "<sensor>")
    return IPV4.sub("<addr>", t)[:160]

def pull(s):
    hk = (["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={KNOWN}"]
          if KNOWN and os.path.exists(KNOWN) else
          ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/dev/null"])
    cmd = ["ssh", "-i", s["key"], "-p", str(s.get("port", 22222)),
           "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR", *hk,
           f'{s.get("user", "ubuntu")}@{s["host"]}',
           f'TRAP_SENSOR={s["name"]} python3 /opt/argos-honeypot/trap_summarize.py /opt/argos-honeypot/logs']
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        last = (r.stderr or "ssh failed").strip().splitlines() or ["ssh failed"]
        raise RuntimeError(scrub(last[-1], s))
    return clean(json.loads(r.stdout), s)

def clean(o, s):
    """Replace the sensor's own address with <sensor> in every key and value. The sensor sees traffic aimed at itself, so its own address can
    show up in the summary; scrubbing it here keeps the public file free of it, and the gates below still refuse anything else that looks like an address."""
    h = s.get("host")
    if not h: return o
    if isinstance(o, str): return o.replace(h, "<sensor>")
    if isinstance(o, dict): return {(k.replace(h, "<sensor>") if isinstance(k, str) else k): clean(v, s) for k, v in o.items()}
    if isinstance(o, list): return [clean(v, s) for v in o]
    return o

out, errs = [], []
for s in sensors:
    try:
        d = pull(s)
        if float(d.get("delay_hours", 0)) < MIN_DELAY_H:   # an undelayed sensor script never publishes
            raise RuntimeError(f"sensor summary not delayed {MIN_DELAY_H:g}h, refused")
        d.pop("top_credentials", None)          # credential pairs stay off the public site
        d.get("novel", {}).pop("credentials", None)
        out.append(d)
        print("honeypot:", s["name"], d.get("totals", {}).get("trap_connections", 0), "connections")
    except Exception as e:
        msg = scrub(str(e), s)
        errs.append({"sensor": s.get("name", "?"), "error": msg})
        print("honeypot:", s.get("name"), "failed:", msg)

if not out and os.path.exists(OUT):
    print("honeypot: no sensor answered, keeping the previous file"); raise SystemExit(0)

t = {"connections": 0, "sources": 0, "shell_sessions": 0, "artifacts": 0,
     "agent_like_sources": 0, "agent_like_sessions": 0}
for d in out:
    tt = d.get("totals", {}); a = d.get("agent_signals", {})
    t["connections"] += tt.get("trap_connections", 0)
    t["sources"] += tt.get("unique_sources", 0)
    t["shell_sessions"] += tt.get("shell_sessions", 0)
    t["artifacts"] += tt.get("artifacts_captured", 0)
    t["agent_like_sources"] += a.get("network", {}).get("agent_like_sources", 0)
    t["agent_like_sessions"] += a.get("shell", {}).get("agent_like_sessions", 0)
agg = {"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"),
       "sensors": out, "errors": errs, "totals": t,
       "note": ("Own-sensor data from Argos honeypots on disposable cloud VMs. "
                "Counts only, published at least 24 hours late: no source addresses, credentials, payloads or sensor details. Agent scores are advisory.")}
blob = json.dumps(agg, separators=(",", ":"))
for s in sensors:                                # last line of defence: never publish a sensor address
    if s.get("host") and s["host"] in blob:
        raise SystemExit("honeypot: sensor address found in output, refusing to write")
for txt in strings(agg):                         # second gate, independent of the sensor-side scrub
    for why, rx in FORBID:
        if rx.search(txt):
            raise SystemExit(f"honeypot: {why} found in output, refusing to write")
open(OUT, "w").write(blob)
print("honeypot.json:", t)
