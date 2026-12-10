@echo off
cd /d "%~dp0"
schtasks /create /tn "Argos hourly refresh" /tr "\"%~dp0hourly.bat\"" /sc hourly /st 00:10 /f
schtasks /query /tn "Argos hourly refresh"
pause
