@echo off
setlocal
echo Removing the cross service. UAC remote viewing will no longer be available.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0manage-service.ps1" -Action Uninstall
set "result=%errorlevel%"
if not "%result%"=="0" echo Service removal failed or administrator approval was cancelled.
pause
exit /b %result%
