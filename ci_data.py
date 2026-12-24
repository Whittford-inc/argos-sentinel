#!/usr/bin/env python3
"""CI helper for the hourly data flow (standard library only).

  python3 ci_data.py restore   bring back the last published data (the 'data' branch), before a refresh
  python3 ci_data.py overlay   same, before a plain deploy of main, so a code push never rolls the data back
  python3 ci_data.py publish   publish everything the refresh changed to the 'data' branch

The 'data' branch holds only generated data and rebuilt pages, as ONE commit that is replaced
each hour, so the repository does not grow by tens of megabytes a day. The code stays on main.
Env: GITHUB_TOKEN and GITHUB_REPOSITORY (set by GitHub Actions), or ARGOS_PUSH_URL to push elsewhere."""
import datetime, json, os, re, shutil, subprocess, sys, tempfile, time

BRANCH = "data"
# Ignored by git but needed from one run to the next (history that accumulates).
PERSIST = ["history.json", "flights_hist", "relations_events", "conflicts_history.json", "predictions_log.json", "datalab_log.json", "story_candidates.json", "feed_scores_history.json", "brief_feed_history.json", "data/ioc_tags", "mapgen/map/cache", "mapgen/map/history"]
SKIP_PREFIX = (".github/", "__pycache__/", ".git/")
SKIP_SUFFIX = (".pyc", ".log", ".tmp")
MAX_BYTES = 90 * 1024 * 1024


def run(*a, check=True, cwd=None):
    r = subprocess.run(a, text=True, capture_output=True, cwd=cwd)
    if check and r.returncode:
        sys.exit("command failed: %s\n%s" % (" ".join(a[:3]), (r.stderr or r.stdout)[-400:]))
    return r


STAMPS = ("fetched", "asof", "built", "updated", "at")   # when a data file was made, by its own account
ANCHOR = "threat_feeds.json"                              # refreshed on every run: tells which side ran last


def when(v):
    """ISO time or date to epoch seconds (UTC), None if it is not one."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d))?", v) if isinstance(v, str) else None
    if not m:
        return None
    try:
        return datetime.datetime(*[int(x or 0) for x in m.groups()], tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


def stamp(raw):
    """(time, has a clock time) from a JSON file's own stamp, (None, False) without one."""
    try:
        d = json.loads(raw)
    except ValueError:
        return None, False
    for k in STAMPS if isinstance(d, dict) else ():
        t = when(d.get(k))
        if t:
            return t, len(d[k]) > 10
    return None, False


def show(rev, f):
    r = subprocess.run(["git", "show", "%s:%s" % (rev, f)], capture_output=True)
    return r.stdout if r.returncode == 0 else None


def changed_on_main(base):
    """Files main has changed since the commit the last refresh ran on. None: cannot tell."""
    if not base or run("git", "cat-file", "-e", base + "^{commit}", check=False).returncode:
        return None
    return set(run("git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD").stdout.split("\0"))


def pick():
    """Data branch files to use. The newer copy wins by its own time stamp. Without a stamp, a file main has not
    touched since the last refresh is simply older on main; pages main did change stay main's (they hold code)."""
    note = (show("FETCH_HEAD", "DATA_ASOF.txt") or b"").decode("utf-8", "replace")
    m = re.search(r"code: main@([0-9a-f]+)", note)
    touched = changed_on_main(m.group(1) if m else "")
    have = set(run("git", "ls-files", "-z").stdout.split("\0"))
    ran = [stamp(show(v, ANCHOR) or b"")[0] or 0 for v in ("FETCH_HEAD", "HEAD")]
    pushed = int(run("git", "log", "-1", "--format=%ct", "FETCH_HEAD").stdout)
    use, kept = [], []
    for f in run("git", "ls-tree", "-r", "--name-only", "-z", "FETCH_HEAD").stdout.split("\0"):
        if not f or f == "DATA_ASOF.txt":
            continue
        if f not in have:
            use.append(f); continue
        ok = None
        if f.endswith(".json"):
            (a, ac), (b, bc) = stamp(show("FETCH_HEAD", f)), stamp(show("HEAD", f))
            if a and b and ac and bc:
                ok = a >= b
            elif a and b and a // 86400 != b // 86400:
                ok = a > b
        if ok is None:   # no usable stamp
            if touched is not None and f not in touched:
                ok = True
            elif f.endswith((".html", ".js", ".css")):
                ok = False
            elif f.endswith(".json") and a and b:   # same day, no clock time: the later commit
                ok = pushed >= int(run("git", "log", "-1", "--format=%ct", "--", f).stdout or 0)
            else:
                ok = ran[0] >= ran[1]
        (use if ok else kept).append(f)
    return use, kept


def set_times():
    """A checkout makes every file look brand new, so updaters that skip 'fresh' files would never run.
    Give each data file the time it was really made."""
    now = time.time()
    for f in os.listdir("."):
        if f.endswith(".json") and os.path.isfile(f):
            with open(f, "rb") as fh:
                t = stamp(fh.read())[0]
            if t:
                os.utime(f, (min(t, now), min(t, now)))


def restore():
    r = run("git", "fetch", "--refetch", "--filter=blob:limit=1g", "--depth=1", "origin", BRANCH, check=False)   # all contents in one go, even in a partial clone
    if r.returncode:
        print("ci_data: no '%s' branch yet; starting from the repository snapshot" % BRANCH)
        set_times(); return
    use, kept = pick()
    for i in range(0, len(use), 200):
        run("git", "checkout", "FETCH_HEAD", "--", *use[i:i + 200])
    run("git", "reset", "-q")
    made = int(run("git", "log", "-1", "--format=%ct", "FETCH_HEAD").stdout)
    for f in use:   # files without a stamp of their own: no newer than the refresh that wrote them
        os.utime(f, (made, made))
    set_times()
    print("ci_data: %d files from origin/%s, %d kept from main because main's are newer: %s"
          % (len(use), BRANCH, len(kept), ", ".join(kept[:12]) + (" ..." if len(kept) > 12 else "")))


def changed_files():
    out = run("git", "status", "--porcelain", "-uall", "-z").stdout.split("\0")
    files = set()
    for e in out:
        if len(e) > 3 and "D" not in e[:2]:
            files.add(e[3:])
    for p in PERSIST:
        if os.path.isdir(p):
            for d, _, fs in os.walk(p):
                for f in fs:
                    files.add(os.path.join(d, f).replace(os.sep, "/"))
        elif os.path.isfile(p):
            files.add(p)
    keep = []
    for f in sorted(files):
        if f.startswith(SKIP_PREFIX) or f.endswith(SKIP_SUFFIX) or not os.path.isfile(f):
            continue
        if os.path.getsize(f) > MAX_BYTES:
            print("ci_data: skipping %s (over 90 MB)" % f)
            continue
        keep.append(f)
    return keep


def publish():
    files = changed_files()
    if not files:
        print("ci_data: nothing to publish"); return
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sha = run("git", "rev-parse", "--short", "HEAD", check=False).stdout.strip()
    tmp = tempfile.mkdtemp(prefix="argos-data-")
    for f in files:
        dst = os.path.join(tmp, f)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(f, dst)
    with open(os.path.join(tmp, "DATA_ASOF.txt"), "w") as fh:
        fh.write("Argos Sentinel data refresh\nbuilt: %s\ncode: main@%s\nfiles: %d\n" % (now, sha, len(files)))
    url = os.environ.get("ARGOS_PUSH_URL")
    if not url:
        tok, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPOSITORY")
        if not (tok and repo):
            sys.exit("ci_data: set GITHUB_TOKEN and GITHUB_REPOSITORY (or ARGOS_PUSH_URL)")
        url = "https://x-access-token:%s@github.com/%s.git" % (tok, repo)
    run("git", "init", "-q", "-b", BRANCH, cwd=tmp)
    run("git", "add", "-A", cwd=tmp)
    run("git", "-c", "user.name=argos-ci", "-c", "user.email=argos-ci@users.noreply.github.com",
        "commit", "-q", "-m", "Data refresh " + now, cwd=tmp)
    r = run("git", "push", "--force", url, "%s:%s" % (BRANCH, BRANCH), cwd=tmp, check=False)
    shutil.rmtree(tmp, ignore_errors=True)
    if r.returncode:
        sys.exit("ci_data: push failed (%s)" % (r.stderr or "").replace(url, "<url>")[-300:])
    print("ci_data: published %d files to %s" % (len(files), BRANCH))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd in ("restore", "overlay"): restore()
    elif cmd == "publish": publish()
    else: sys.exit(__doc__)
