@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul && (python update_all.py) || (py -3 update_all.py)
pause
