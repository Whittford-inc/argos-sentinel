@echo off
rem One-click setup. Installs Python 3 with winget if it is missing, then runs setup.py. Extra options pass through (--keys, --schedule, --with-llm, --start).
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul || where py >nul 2>nul || (
  echo Python was not found. Installing Python 3.12 with winget...
  winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements --silent
  echo Python installed. Close this window and run setup.bat again so the new PATH is picked up.
  pause
  exit /b
)
where python >nul 2>nul && (python setup.py %*) || (py -3 setup.py %*)
pause
