#!/usr/bin/env python3
"""One-command setup for Argos Sentinel. Standard library only. Safe to re-run.

  python setup.py                 check Python, create the local secrets file, download the latest data, self-test
  python setup.py --keys          also ask for the two optional free API keys (typed input is hidden)
  python setup.py --schedule      also schedule an hourly local refresh (Windows Task Scheduler; prints a cron line elsewhere)
  python setup.py --with-llm      also install Ollama + the llama3.1:8b model (optional country tagging, about 5 GB)
  python setup.py --no-data       skip the data download (use if you will run update_all.py yourself)
  python setup.py --start         start the server and open the browser when done

Nothing here changes system settings except what you opt into above. Keys are saved only to secrets.local.json,
which is git-ignored and never published."""
import argparse, getpass, json, os, platform, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SECRETS = os.path.join(HERE, "secrets.local.json")
KEYS = [
    ("ransomware_live", "ransomware.live PRO API key (free, https://my.ransomware.live/): victim counts, 8-K filings"),
    ("abusech", "abuse.ch Auth-Key (free, https://auth.abuse.ch/): ThreatFox, URLhaus, MalwareBazaar"),
]

def say(m): print(m, flush=True)
def run(cmd, **kw): return subprocess.call(cmd, cwd=HERE, **kw)

def check_python():
    if sys.version_info < (3, 8):
        sys.exit("Python 3.8 or newer is needed (you have %s). Install it from https://www.python.org/downloads/ and re-run." % platform.python_version())
    say("[ok] Python %s" % platform.python_version())

def secrets_file(ask):
    d = {}
    if os.path.exists(SECRETS):
        try: d = json.load(open(SECRETS, encoding="utf-8"))
        except Exception: say("[!] secrets.local.json is not valid JSON; leaving it alone."); return
    changed = not os.path.exists(SECRETS)
    for k, label in KEYS:
        if k not in d: d[k] = ""; changed = True
        if ask and not d[k]:
            v = getpass.getpass("%s\n  paste key (or press Enter to skip): " % label).strip()
            if v: d[k] = v; changed = True
    if changed:
        json.dump(d, open(SECRETS, "w", encoding="utf-8"), indent=1)
        try: os.chmod(SECRETS, 0o600)
        except Exception: pass
    have = [k for k, _ in KEYS if d.get(k)]
    say("[ok] secrets.local.json (git-ignored). Keys set: %s" % (", ".join(have) or "none; the app still works, those feeds just show 'needs key'"))

def get_data():
    say("Downloading the latest hourly data built by GitHub (no keys needed)...")
    rc = run([sys.executable, "fetch_data.py"])
    say("[ok] data downloaded" if rc == 0 else "[!] data download failed (network?). The bundled snapshot still works; or run: python update_all.py")

def schedule():
    if platform.system() == "Windows":
        cmd = 'cmd /c "cd /d "%s" && set PYTHONUTF8=1 && "%s" update_all.py >> refresh.log 2>&1"' % (HERE, sys.executable)
        rc = run(["schtasks", "/create", "/tn", "Argos local refresh", "/tr", cmd, "/sc", "hourly", "/st", "00:10", "/f"])
        say("[ok] scheduled 'Argos local refresh' hourly (log: refresh.log)" if rc == 0 else "[!] could not create the task; run this window as your normal user and retry.")
    else:
        say("Add this line with `crontab -e` for an hourly refresh:\n  10 * * * * cd %s && %s update_all.py >> refresh.log 2>&1" % (HERE, sys.executable))

def llm():
    if shutil.which("ollama") is None:
        if platform.system() == "Windows" and shutil.which("winget"):
            run(["winget", "install", "-e", "--id", "Ollama.Ollama", "--accept-package-agreements", "--accept-source-agreements", "--silent"])
        elif platform.system() == "Darwin" and shutil.which("brew"):
            run(["brew", "install", "ollama"])
        else:
            say("[!] Install Ollama yourself from https://ollama.com/download, then run: ollama pull llama3.1:8b"); return
    exe = shutil.which("ollama") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Ollama", "ollama.exe")
    run([exe, "pull", "llama3.1:8b"])

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("--keys", "--schedule", "--with-llm", "--no-data", "--start"): ap.add_argument(f, action="store_true")
    a = ap.parse_args()
    check_python()
    secrets_file(a.keys)
    if not a.no_data: get_data()
    run([sys.executable, "selftest.py"], stdout=subprocess.DEVNULL)
    say("[ok] self-test written (open the Status page to read it)")
    if a.schedule: schedule()
    if a.with_llm: llm()
    say("\nDone. Start it with:  start.bat (Windows)  |  ./start.sh (macOS/Linux)  |  python server.py --open")
    say("Full guide: docs/HOW-TO-RUN.md")
    if a.start: os.execv(sys.executable, [sys.executable, os.path.join(HERE, "server.py"), "--open"])

if __name__ == "__main__": main()
