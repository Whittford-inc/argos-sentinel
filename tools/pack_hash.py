#!/usr/bin/env python3
"""Print the SHA-256 of a rule pack, the way the Argos analyzer computes it (UTF-8 bytes of the text).
Publish this hash through a different route than the pack itself (a release note, a signed message, a chat with the author).
Usage:  python3 tools/pack_hash.py pack.yar [more.yar ...] [--write]
--write also saves "HASH  name" next to each pack as name.sha256 (a sha256sum-style line the page accepts when pasted)."""
import hashlib, os, sys


def main(argv):
    write = "--write" in argv
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        print(__doc__); return 2
    rc = 0
    for f in files:
        try:
            data = open(f, "rb").read()
        except OSError as e:
            print("cannot read %s: %s" % (f, e), file=sys.stderr); rc = 1; continue
        text = data.decode("utf-8", "replace")
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if text.encode("utf-8") != data:
            print("note: %s is not valid UTF-8; the page hashes the decoded text, so this hash is of the text as decoded" % f, file=sys.stderr)
        print("%s  %s" % (h, os.path.basename(f)))
        if write:
            with open(f + ".sha256", "w", encoding="utf-8", newline="\n") as o:
                o.write("%s  %s\n" % (h, os.path.basename(f)))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
