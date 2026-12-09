#!/usr/bin/env python3
"""Kept for the old refresh.bat / refresh.sh buttons: runs update_all.py (the one-command updater)."""
import subprocess,sys,os
d=os.path.dirname(os.path.abspath(__file__))
sys.exit(subprocess.run([sys.executable,"update_all.py"]+sys.argv[1:],cwd=d).returncode)
