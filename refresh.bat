@echo off
cd /d "%~dp0"
where python >nul 2>nul && (python refresh.py) || (py -3 refresh.py)
pause
