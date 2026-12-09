#!/bin/sh
# Get the newest Argos Sentinel code from GitHub, keep your own data, then refresh the dashboard.
cd "$(dirname "$0")"
command -v git >/dev/null || { echo "This needs Git. If you downloaded a ZIP, download the new ZIP and copy it over this folder."; exit 1; }
before=$(git stash list | wc -l)
git stash push -m "argos-local-before-update"
after=$(git stash list | wc -l)
git pull --no-edit || { echo "Could not pull. Your local changes are safe."; exit 1; }
if [ "$before" != "$after" ]; then
  git stash pop || { echo "Your local changes are saved in 'git stash'. See docs/UPDATING.md, section 'Getting new versions'."; exit 1; }
fi
exec python3 update_all.py
