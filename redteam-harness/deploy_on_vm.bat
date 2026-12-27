@echo off
REM ============================================================================
REM deploy_on_vm.bat - Cài đặt tự động C:\redteam-harness trên máy ảo VMware
REM Cách dùng: deploy_on_vm.bat [IP_MAY_CHUA_ZIP] [IP_BLUE_TEAM]
REM ============================================================================

set "RED_PKG_IP=%~1"
if "%RED_PKG_IP%"=="" set "RED_PKG_IP=192.168.17.134"

set "BLUE_IP=%~2"
if "%BLUE_IP%"=="" set "BLUE_IP=192.168.17.1"

echo [*] Dang tao thu muc C:\redteam-harness...
if not exist "C:\redteam-harness" mkdir "C:\redteam-harness"
cd /d "C:\redteam-harness"

echo [*] Dang tai goi redteam-harness-vm.zip tu http://%RED_PKG_IP%:8000 ...
powershell -NoProfile -Command "Invoke-WebRequest -Uri http://%RED_PKG_IP%:8000/redteam-harness-vm.zip -OutFile harness.zip; Expand-Archive -Path harness.zip -DestinationPath C:\redteam-harness -Force; Remove-Item harness.zip -Force"

if exist "C:\redteam-harness\run_campaign.py" (
    echo [OK] Cai dat thanh cong! Thu muc lam viec hien tai: %CD%
    echo [*] Ban co the chay ngay:
    echo     1. Bat forwarder realtime: python red_forwarder.py --server http://%BLUE_IP%:8765 --token globalban-lab-2026
    echo     2. Phat dong 24 ky thuat : python run_campaign.py --target-ip %BLUE_IP% --approved
) else (
    echo [ERROR] Khong the tai goi harness. Kiem tra ket noi den http://%RED_PKG_IP%:8000 !
)
