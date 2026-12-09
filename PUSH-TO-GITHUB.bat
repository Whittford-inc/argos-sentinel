@echo off
cd /d "%~dp0"
git --version >nul 2>&1 || (echo Git for Windows is not installed. Get it at https://git-scm.com/download/win and run this again. & pause & exit /b 1)
if not exist .git git init -b main
git add -A
git commit -m "Argos Sentinel: news scoring, 72h global news, map and news rewind" 2>nul
git branch -M main
git remote remove origin 2>nul
git remote add origin https://github.com/Whittford-inc/argos-sentinel.git
git push -u origin main
pause
