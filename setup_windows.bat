@echo off
rem One-time setup on Windows: creates a private Python environment and installs the libraries.
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY goto nopython

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 goto oldpython

if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv
if errorlevel 1 goto failed

".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed

echo.
echo Setup finished. Next steps:
echo    run_windows.bat doctor
echo    run_windows.bat train --source sim
echo    run_windows.bat replay data\demo.pcap
echo    run_windows.bat            (interactive menu)
pause
exit /b 0

:nopython
echo Python 3 was not found. Install it from https://www.python.org/downloads/
echo and TICK "Add python.exe to PATH" in the installer, then run this file again.
pause
exit /b 1

:oldpython
echo Python 3.10 or newer is required. Please install a newer Python from https://www.python.org/downloads/
pause
exit /b 1

:failed
echo Setup failed. Copy the error message above and ask for help.
pause
exit /b 1
