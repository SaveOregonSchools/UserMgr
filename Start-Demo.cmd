@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Set up the project environment first. See README.md.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m usermgr demo
if errorlevel 1 pause
