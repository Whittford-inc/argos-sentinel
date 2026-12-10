#!/bin/sh
# One-command setup for macOS / Linux. Options pass through (--keys, --schedule, --with-llm, --start).
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then brew install python
  else echo "Python 3 is missing. Install it (Debian/Ubuntu: sudo apt install python3; Fedora: sudo dnf install python3) and re-run."; exit 1; fi
fi
exec python3 setup.py "$@"
