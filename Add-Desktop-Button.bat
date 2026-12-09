@echo off
rem Puts an "Argos Sentinel" button (the eye) on your Desktop, then starts Argos.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$d=(Get-Location).Path; $s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'Argos Sentinel.lnk')); $s.TargetPath=Join-Path $d 'Argos.bat'; $s.WorkingDirectory=$d; $s.IconLocation=(Join-Path $d 'argos.ico')+',0'; $s.WindowStyle=7; $s.Description='Argos Sentinel'; $s.Save()"
if errorlevel 1 (
  echo Could not create the shortcut. You can still start Argos with Argos.bat.
  pause
  exit /b 1
)
echo Done. The eye button is on your Desktop. Starting Argos now...
call "%~dp0Argos.bat"
