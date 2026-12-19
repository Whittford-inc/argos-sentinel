#!/usr/bin/env python3
"""CI helper for the hourly data flow (standard library only).

  python3 ci_data.py restore   bring back the last published data (the 'data' branch)
  python3 ci_data.py publish   publish everything the refresh changed to the 'data' branch

The 'data' branch holds only generated data and rebuilt pages, as ONE commit that is replaced
each hour, so the repository does not grow by tens of megabytes a day. The code stays on main.
Env: GITHUB_TOKEN and GITHUB_REPOSITORY (set by GitHub Actions), or ARGOS_PUSH_URL to push elsewhere."""
import os, shutil, subprocess, sys, tempfile, time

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


def restore():
    r = run("git", "fetch", "--depth=1", "origin", BRANCH, check=False)
    if r.returncode:
        print("ci_data: no '%s' branch yet; starting from the repository snapshot" % BRANCH)
        return
    run("git", "--work-tree=.", "checkout", "FETCH_HEAD", "--", ".")
    run("git", "reset", "-q")
    print("ci_data: restored previous data from origin/%s" % BRANCH)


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
    if cmd == "restore": restore()
    elif cmd == "publish": publish()
    else: sys.exit(__doc__)
