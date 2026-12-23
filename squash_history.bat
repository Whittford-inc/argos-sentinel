@echo off
rem Squash the site repo history into one commit (keeps the repo small). Full old history is saved first as a git bundle in C:\Argos\backups.
rem Safe to run any time. Data is not lost: live records are archived in argos-sentinel-data, bulk data lives in ARGOS-Data.
cd /d "%~dp0"
set L=%~dp0squash.log
echo === %date% %time% squash > "%L%"
if not exist "C:\Argos\backups" mkdir "C:\Argos\backups"
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmm"') do set T=%%i
git fetch origin main >> "%L%" 2>&1
git bundle create "C:\Argos\backups\argos-sentinel-before-squash-%T%.bundle" --all >> "%L%" 2>&1
if errorlevel 1 (echo bundle failed, not squashing >> "%L%" & exit /b 1)
git checkout -q --orphan squashed >> "%L%" 2>&1
git add -A >> "%L%" 2>&1
git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -q -m "Argos Sentinel (history squashed %T%; older history in a local bundle)" >> "%L%" 2>&1
if errorlevel 1 (echo commit failed >> "%L%" & git checkout -q main & exit /b 1)
git branch -M main >> "%L%" 2>&1
git push --force origin main >> "%L%" 2>&1
git reflog expire --expire=now --all >> "%L%" 2>&1
git gc --prune=now --quiet >> "%L%" 2>&1
git log --oneline -2 >> "%L%" 2>&1
git count-objects -vH >> "%L%" 2>&1
echo === done >> "%L%"
