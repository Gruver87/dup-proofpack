@echo off
chcp 65001 >nul
title ProofPack — install
cd /d "%~dp0"
echo.
echo  ProofPack — простая установка / simple install
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install_windows.ps1"
set ERR=%ERRORLEVEL%
echo.
if %ERR% neq 0 (
  echo Install failed.
  pause
  exit /b %ERR%
)
echo Готово. Ярлык ProofPack на рабочем столе.
echo Done. Desktop shortcut ProofPack.
pause
exit /b 0
