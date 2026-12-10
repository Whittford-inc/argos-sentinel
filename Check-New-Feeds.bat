@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
rem Check the new data feeds now (no commit, no push). Result: check_feeds.log
(
 echo === %date% %time%
 python -c "import os;os.utime('extra_feeds.json',(0,0))"
 python update_extra_feeds.py
 python build_conflict_news.py
 python build_precursors.py
 python build_pulse_summary.py
 echo === done
) > check_feeds.log 2>&1
