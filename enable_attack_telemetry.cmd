@echo off
REM Bat Windows telemetry (4688 CommandLine, 4104, 4103, audit policy) - tu dong xin quyen Admin.
REM Chay tren may thuc thi tan cong (Red Team) de Blue Team thay duoc ky thuat ATT&CK.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\enable_attack_telemetry.ps1" %*
