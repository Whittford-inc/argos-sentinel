@echo off
rem Argos Sentinel launcher (used by the desktop button).
rem If the server is already running it just opens the browser.
cd /d "%~dp0"
set PYTHONUTF8=1
set "PORT=%ARGOS_PORT%"
if "%PORT%"=="" set "PORT=8765"
echo %date% %time% launcher started >> argos_launch.log
powershell -NoProfile -Command "try{$c=New-Object Net.Sockets.TcpClient('127.0.0.1',%PORT%);$c.Close();exit 0}catch{exit 1}"
if %errorlevel%==0 goto open
echo %date% %time% server not running, starting it >> argos_launch.log
where python >nul 2>nul
if %errorlevel%==0 (python server.py --open) else (py -3 server.py --open)
if errorlevel 1 (echo %date% %time% server exited with an error >> argos_launch.log & pause)
exit /b
:open
echo %date% %time% server already running, opening browser >> argos_launch.log
start "" "http://127.0.0.1:%PORT%"
