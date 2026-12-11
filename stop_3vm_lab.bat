@echo off
title Stop Mini-Shark 3-VM Lab
cd /d "%~dp0"

python -u scripts\launch_3vm_lab.py --stop %*
echo.
pause
