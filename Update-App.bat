@echo off
rem Get the newest Argos Sentinel code from GitHub, keep your own data, then refresh the dashboard.
cd /d "%~dp0"
set PYTHONUTF8=1
git --version >nul 2>&1 || (echo This needs Git. If you downloaded a ZIP, download the new ZIP and copy it over this folder. & pause & exit /b 1)
for /f %%i in ('git stash list ^| find /c /v ""') do set BEFORE=%%i
git stash push -m "argos-local-before-update"
for /f %%i in ('git stash list ^| find /c /v ""') do set AFTER=%%i
git pull --no-edit
if errorlevel 1 (echo Could not pull. Your local changes are safe. & pause & exit /b 1)
if not "%AFTER%"=="%BEFORE%" (
  git stash pop
  if errorlevel 1 (echo. & echo Your local changes are saved in "git stash". See docs\UPDATING.md, section "Getting new versions". & pause & exit /b 1)
)
where python >nul 2>nul && (python update_all.py) || (py -3 update_all.py)
pause
