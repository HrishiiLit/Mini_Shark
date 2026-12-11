@echo off
title Mini-Shark 3-VM Lab Launcher
cd /d "%~dp0"

python -u scripts\launch_3vm_lab.py %*
if errorlevel 1 (
    echo.
    echo [Failed] Check errors above.
    pause
    exit /b 1
)

echo.
echo Press any key to close this window (VMs and Mini-Shark keep running in background)...
pause >nul
