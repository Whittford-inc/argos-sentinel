@echo off
cd /d "%~dp0"
git --version >nul 2>&1 || (echo Git for Windows is not installed. Get it at https://git-scm.com/download/win and run this again. & pause & exit /b 1)
git remote remove origin 2>nul
git remote add origin https://github.com/Whittford-inc/argos-sentinel.git
git fetch origin main
git reset --soft origin/main
git add -A
git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Add update_all.py one-command updater, freshness report and docs"
git push -u origin main
pause
