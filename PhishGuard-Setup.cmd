@echo off
rem PhishGuard Setup: double-click to install, update or start PhishGuard on this computer.
rem "PhishGuard-Setup.cmd check my-links.txt" checks a file of links, one per line.
rem "PhishGuard-Setup.cmd uninstall" removes it again (your data is kept).
title PhishGuard Setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\phishguard.ps1" %*
echo.
pause
