@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0wlt_auto_login.ps1" -UninstallAutostart
echo.
pause
