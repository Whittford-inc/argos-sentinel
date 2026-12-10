@echo off
cd /d "%~dp0"
(
 echo == datasets
 python update_datasets.py
 echo == intel
 python update_intel.py
 echo == threat
 python update_threat.py
 echo == forecasts
 python build_predictions.py
 echo == hot sheets
 python build_hotsheets.py
 echo == alerts
 python build_alerts.py
 echo == scorecard
 python build_feed_scores.py
 echo == coverage, nav
 python build_coverage.py
 python nav.py
 echo == done
) > run_new.log 2>&1
echo Done, see run_new.log
timeout /t 2 >nul
