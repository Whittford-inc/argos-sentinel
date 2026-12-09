@echo off
cd /d "%~dp0"
where python >nul 2>nul && (python update_all.py) || (py -3 update_all.py)
pause
