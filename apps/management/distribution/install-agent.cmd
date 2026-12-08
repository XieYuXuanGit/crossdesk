@echo off
set "CROSS_AGENT_SETUP_DIR=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath powershell.exe -Verb RunAs -Wait -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + (Join-Path $env:CROSS_AGENT_SETUP_DIR 'start-agent-install.ps1') + [char]34)"
