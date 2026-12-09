#!/usr/bin/env python3
"""Get the latest hourly data built by GitHub Actions, without running any refresh yourself.

  python3 fetch_data.py                 download the 'data' branch and copy it over this folder
  python3 fetch_data.py --dry-run       show what would change
  python3 fetch_data.py --repo OWNER/NAME --branch data
  python3 fetch_data.py --zip FILE      use a zip you already downloaded

Your own hand-edited files are never touched (legal_items.json, stories.json, world_news.json,
trade.json, relations_watch.json), and nothing that is code (.py, .bat, .sh) is ever copied.
Standard library only."""
import argparse, io, os, sys, urllib.request, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROTECT = {"legal_items.json", "stories.json", "world_news.json", "trade.json", "relations_watch.json"}
CODE = (".py", ".bat", ".sh", ".ps1", ".vbs", ".cmd", ".lnk", ".exe", ".dll")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default="Whittford-inc/argos-sentinel")
    ap.add_argument("--branch", default="data")
    ap.add_argument("--zip")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.zip:
        blob = open(a.zip, "rb").read()
    else:
        url = "https://codeload.github.com/%s/zip/refs/heads/%s" % (a.repo, a.branch)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "argos-sentinel"}), timeout=120) as r:
                blob = r.read()
        except Exception as e:
            sys.exit("Could not download %s (%s: %s). Check your network, or that the data branch exists; "
                     "you can still refresh locally with update.bat." % (url, type(e).__name__, e))
    z = zipfile.ZipFile(io.BytesIO(blob))
    n = skipped = 0
    asof = ""
    for info in z.infolist():
        if info.is_dir():
            continue
        rel = info.filename.split("/", 1)[1] if "/" in info.filename else info.filename
        if not rel or rel.startswith("/") or ".." in rel.replace("\\", "/").split("/") or ":" in rel:
            skipped += 1; continue
        if rel == "DATA_ASOF.txt":
            asof = z.read(info).decode("utf-8", "replace")
        if os.path.basename(rel) in PROTECT or rel.lower().endswith(CODE):
            skipped += 1; continue
        dst = os.path.join(HERE, *rel.split("/"))
        if os.path.commonpath([HERE, os.path.abspath(dst)]) != HERE:
            skipped += 1; continue
        if a.dry_run:
            print("would update", rel); n += 1; continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(z.read(info))
        n += 1
    print(("Would update %d files" if a.dry_run else "Updated %d files") % n + (" (%d skipped)" % skipped if skipped else ""))
    if asof:
        print(asof.strip())


if __name__ == "__main__":
    main()
