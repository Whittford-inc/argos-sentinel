"""Bring newer GitHub changes into this folder before the hourly jobs publish.

The hourly jobs run `git fetch`, `git reset --soft origin/main`, `git add -A`. On its own that
stages this folder over GitHub, so a post or fix published from anywhere else is undone.
Run this after the fetch and before the reset.

For every file that changed on GitHub since this folder last matched it:
  - untouched here  -> take GitHub's version (including new and deleted files)
  - changed here    -> keep this folder's version and log it (normal for refreshed data)
The batch files are never replaced here, because Windows reads them while they run.
Exit code 0 = safe to publish. Anything else = do not publish.
"""
import os
import subprocess
import sys

REMOTE = "origin/main"
SKIP = {"hourly.bat", "pulse_hourly.bat", "push-to-github.bat"}


def git(*args, ok=(0,)):
    r = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode not in ok:
        raise RuntimeError("git %s: %s" % (" ".join(args[:3]), r.stderr.decode("utf-8", "replace").strip()))
    return r.stdout


def changed(base):
    """[(path, blob at base or None, blob on GitHub or None)]"""
    out = git("diff", "--raw", "-z", "--no-abbrev", "--no-renames", base, REMOTE).decode("utf-8", "surrogateescape").split("\0")
    rows = []
    for meta, path in zip(out[0::2], out[1::2]):
        _, _, old, new, _ = meta.lstrip(":").split(" ")
        rows.append((path, None if set(old) == {"0"} else old, None if set(new) == {"0"} else new))
    return rows


def local_blob(path):
    if not os.path.isfile(path):
        return None
    return git("hash-object", "--path=" + path, "--", path).decode().strip()


def main():
    os.chdir(git("rev-parse", "--show-toplevel").decode().strip())
    base = git("merge-base", "HEAD", REMOTE).decode().strip()
    take, drop, kept, skipped = [], [], [], []
    for path, old, new in changed(base):
        here = local_blob(path)
        if here == new:
            continue
        if path.lower() in SKIP:
            skipped.append(path)
        elif here != old:
            kept.append(path)
        elif new is None:
            drop.append(path)
        else:
            take.append(path)
    for i in range(0, len(take), 50):
        git("checkout", REMOTE, "--", *take[i:i + 50])
    for path in drop:
        os.remove(path)
    print("sync: %d taken from GitHub, %d removed, %d kept from this folder" % (len(take), len(drop), len(kept)))
    for label, paths in (("taken", take), ("removed", drop), ("kept", kept), ("batch file differs, update by hand", skipped)):
        for p in paths[:40]:
            print("  %s: %s" % (label, p.encode("ascii", "replace").decode()))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("sync FAILED, not publishing: %s" % str(e).encode("ascii", "replace").decode())
        sys.exit(3)
