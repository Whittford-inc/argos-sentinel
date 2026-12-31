@echo off
cd /d "%~dp0"
git --version >nul 2>&1 || (echo Git for Windows is not installed. Get it at https://git-scm.com/download/win and run this again. & rem Data archive repo (separate, append-only)
if exist "%~dp0..\argos-sentinel-data\.git" (
 python "%~dp0archive_data.py"
 git -C "%~dp0..\argos-sentinel-data" add -A
 git -C "%~dp0..\argos-sentinel-data" -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Archive %date% %time%"
 git -C "%~dp0..\argos-sentinel-data" push -u origin main
)
pause & exit /b 1)
git remote remove origin 2>nul
git remote add origin https://github.com/Whittford-inc/argos-sentinel.git
git fetch origin main
python sync_from_github.py || (echo sync failed, not pushing & pause & exit /b 3)
git reset --soft origin/main
rem Install the hourly data workflow (GitHub only reads it from .github\workflows)
if exist ci\refresh-data.yml (if not exist .github\workflows mkdir .github\workflows & copy /y ci\refresh-data.yml .github\workflows\refresh-data.yml >nul)
git add -A
git -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Update Argos Sentinel (%date% %time%)"
git push -u origin main
rem Data archive repo (separate, append-only)
if exist "%~dp0..\argos-sentinel-data\.git" (
 python "%~dp0archive_data.py"
 git -C "%~dp0..\argos-sentinel-data" add -A
 git -C "%~dp0..\argos-sentinel-data" -c user.name="Micah Langford" -c user.email="micah@users.noreply.github.com" commit -m "Archive %date% %time%"
 git -C "%~dp0..\argos-sentinel-data" push -u origin main
)
pause
