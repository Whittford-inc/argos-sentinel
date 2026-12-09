@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul && (python refresh.py) || (py -3 refresh.py)
pause
