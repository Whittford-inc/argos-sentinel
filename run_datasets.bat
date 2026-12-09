@echo off
cd /d "%~dp0"
(
 echo == Open cybersecurity datasets
 python update_datasets.py
 echo == Open threat feeds
 python update_intel.py
 echo == Coverage and nav
 python build_coverage.py
 python nav.py
) > run_datasets.log 2>&1
echo Done, see run_datasets.log
timeout /t 3 >nul
