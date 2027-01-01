@echo off
title NetPulse - Real-Time Packet & TLS Dashboard
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python was not found in PATH. Please install Python 3.10+ first.
    pause
    exit /b 1
)

python app.py --open
if errorlevel 1 (
    echo.
    echo [NetPulse] Server exited with an error.
    pause
)
