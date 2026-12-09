#!/usr/bin/env python3
"""Refresh Argos data (needs internet): downloads the latest CISA KEV list and FIRST EPSS scores,
then rebuilds news_data.json and the home page. Run it daily if you like (see README)."""
import subprocess,sys,os
d=os.path.dirname(os.path.abspath(__file__))
subprocess.run([sys.executable,"update_conflicts.py"],cwd=d)  # optional, free tier; ignores failures
for step in (["build_brief.py","--fetch"],["build_news.py"]):
    r=subprocess.run([sys.executable]+step,cwd=d)
    if r.returncode:sys.exit(f"Step failed: {' '.join(step)}")
print("Done. Reload the site in your browser.")
