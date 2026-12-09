@echo off
REM One-time: create an EMPTY private repo on github.com named argos-sentinel, then run this file.
set /p USER=GitHub username: 
git init -b main
git add -A
git commit -m "Argos Sentinel: news scoring, 72h global news, map and news rewind"
git remote remove origin 2>nul
git remote add origin https://github.com/%USER%/argos-sentinel.git
git push -u origin main
pause
