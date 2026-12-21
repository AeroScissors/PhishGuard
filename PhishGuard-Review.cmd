@echo off
title PhishGuard Review
set "action=review"
if /I "%~1"=="stop" set "action=review-stop"
if not "%~1"=="" if /I not "%~1"=="stop" (
    echo Usage: PhishGuard-Review.cmd [stop]
    exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\phishguard.ps1" -Action %action%
set "result=%errorlevel%"
echo.
pause
exit /b %result%
