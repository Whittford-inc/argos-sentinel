@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
rem Pulse refresh: rebuild pulse_summary.json from the latest stories and news, then publish. Runs 30 min after the hourly job starts. Log: pulse_hourly.log
(
 echo === %date% %time% pulse refresh
 if exist ".git\index.lock" (echo git busy, skipping & exit /b 0)
 python build_pulse_summary.py
 findstr /s /i /r /m "ghp_[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9] github_pat_ BEGIN.RSA.PRIVATE BEGIN.EC.PRIVATE" *.json *.py *.html *.js *.md > secrets_hits.txt
 for %%A in (secrets_hits.txt) do if %%~zA GTR 0 (echo SECRET PATTERN FOUND, not pushing & exit /b 2)
 git remote remove origin 2>nul
 git remote add origin https://github.com/Whittford-inc/argos-sentinel.git
 git fetch origin main
 python sync_from_github.py || (echo sync failed, not pushing & exit /b 3)
 git reset --soft origin/main
 git add -A
 git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Pulse refresh (%date% %time%)"
 git push -u origin main
 echo === done %date% %time%
) >> pulse_hourly.log 2>&1
