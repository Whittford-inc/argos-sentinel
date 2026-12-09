@echo off
rem Download the newest hourly data built by GitHub (no refresh needed on your side).
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul && (python fetch_data.py) || (py -3 fetch_data.py)
pause
