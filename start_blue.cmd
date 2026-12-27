@echo off
REM ============================================================================
REM  GlobalBan Blue Team - khoi dong 1 cham (khong can Activate.ps1 / ExecutionPolicy)
REM  Cach dung:  start_blue.cmd                 -> giao dien SOC moi (WebView2)
REM              start_blue.cmd --legacy-tk     -> giao dien Tk cu
REM ============================================================================
setlocal
cd /d "%~dp0"
set "PY=%~dp0.venv\Scripts\python.exe"

if not exist "%PY%" (
    echo [GlobalBan] Chua co moi truong .venv - dang tao lan dau...
    where py >nul 2>&1
    if not errorlevel 1 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if not exist "%PY%" (
        echo [LOI] Khong tao duoc .venv. Cai Python 3.10+ tu https://www.python.org roi chay lai.
        pause
        exit /b 1
    )
    "%PY%" -m pip install --upgrade pip
    "%PY%" -m pip install -e ".[dev]"
    if errorlevel 1 (
        echo [LOI] Cai thu vien that bai. Kiem tra mang Internet roi chay lai.
        pause
        exit /b 1
    )
)

"%PY%" -c "import fastapi, uvicorn, webview, yaml" >nul 2>&1
if errorlevel 1 (
    echo [GlobalBan] Thieu thu vien - dang cai lai...
    "%PY%" -m pip install -e ".[dev]"
)

echo.
echo ==================================================================
echo  GLOBALBAN BLUE TEAM - Red Team phai gui log toi cac dia chi sau:
for /f "usebackq delims=" %%I in (`powershell -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress }"`) do (
    echo    http://%%I:8765/api/v1/ingest/xml
)
echo  (Neu Red Team bao Timeout: chay setup_blue_admin.cmd de mo Firewall cong 8765)
echo ==================================================================
echo.

"%PY%" -m globalban.app %*
if errorlevel 1 pause
endlocal
