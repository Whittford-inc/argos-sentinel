@echo off
cd /d "%~dp0"
where python >nul 2>nul && (python server.py --open) || (py -3 server.py --open)
pause
