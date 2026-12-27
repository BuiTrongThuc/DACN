@echo off
REM Mo Firewall TCP 8765 cho Red Team + bat audit 4624/4625/4688 tren may Blue (tu xin quyen Admin).
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_host_vmware_bridge.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\enable_attack_telemetry.ps1" -IncludeNetwork
pause
