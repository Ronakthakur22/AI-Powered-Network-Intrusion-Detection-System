@echo off
rem Starts AI-NIDS using the private environment created by setup_windows.bat.
rem Examples:   run_windows.bat            run_windows.bat doctor            run_windows.bat replay data\demo.pcap
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto nosetup
set PYTHONUTF8=1
".venv\Scripts\python.exe" main.py %*
exit /b %errorlevel%

:nosetup
echo Please run setup_windows.bat first.
pause
exit /b 1
