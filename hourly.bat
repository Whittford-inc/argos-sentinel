@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
rem Hourly job: refresh every feed and page, scan for secrets, then publish to GitHub. Log: hourly.log
(
 echo === %date% %time% refresh
 python update_all.py
 echo === backup
rem Backup runs in a job with a 120 s limit and no stdin, so a hung copy can never block the hourly run
 powershell -NoProfile -NonInteractive -Command "$d=Join-Path (Resolve-Path '%~dp0..\..\..').Path 'backups'; New-Item -ItemType Directory -Force $d | Out-Null; $t=Get-Date -Format 'yyyy-MM-dd'; $j=Start-Job -ArgumentList $d,$t,(Get-Location).Path -ScriptBlock { param($d,$t,$p); Set-Location $p; foreach($f in 'stories.json','alerts.json','kev.json','epss.json','arxiv_cs_cr.json'){ if(Test-Path $f){ Copy-Item $f (Join-Path $d ($f -replace '\.json$',('_'+$t+'.json'))) -Force } } }; if(-not (Wait-Job $j -Timeout 120)){ Write-Output 'backup timed out, skipped'; Stop-Job $j }; Remove-Job $j -Force" < nul
 echo === fold Llama tags into the site
 python build_llm_tags.py
python build_labels_feed.py
python build_radar.py
python build_otx.py
python build_poc.py
 echo === archive new records to the data repo
 python archive_data.py
 if exist "%~dp0..\argos-sentinel-data\.git" (
  pushd "%~dp0..\argos-sentinel-data"
  git add -A
  git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Archive %date% %time%"
  git remote get-url origin >nul 2>&1 && git push -u origin main
  popd
 )
 echo === rebuild Pulse after stories, news and tags
 python build_pulse_summary.py
 echo === secrets scan
 findstr /s /i /r /m "ghp_[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9] github_pat_ BEGIN.RSA.PRIVATE BEGIN.EC.PRIVATE" *.json *.py *.html *.js *.md > secrets_hits.txt
 for %%A in (secrets_hits.txt) do if %%~zA GTR 0 (echo SECRET PATTERN FOUND, not pushing & type secrets_hits.txt & exit /b 2)
 echo === push
 git remote remove origin 2>nul
 git remote add origin https://github.com/Whittford-inc/argos-sentinel.git
 git fetch origin main
 python sync_from_github.py || (echo sync failed, not pushing & exit /b 3)
 git reset --soft origin/main
 git add -A
 git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Hourly refresh (%date% %time%)"
 git push -u origin main
 echo === done %date% %time%
) >> hourly.log 2>&1
