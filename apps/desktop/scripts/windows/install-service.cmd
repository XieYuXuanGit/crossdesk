@echo off
setlocal
echo Installing or repairing the cross service for UAC and secure desktop support...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0manage-service.ps1" -Action Install
set "result=%errorlevel%"
if not "%result%"=="0" echo Service setup failed or administrator approval was cancelled.
pause
exit /b %result%
