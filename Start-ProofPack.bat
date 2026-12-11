@echo off
chcp 65001 >nul
cd /d "%~dp0"
where proofpack-ui >nul 2>&1
if %ERRORLEVEL%==0 (
  proofpack-ui
  goto :eof
)
where proofpack >nul 2>&1
if %ERRORLEVEL%==0 (
  proofpack dashboard
  goto :eof
)
python -m proofpack.launcher 2>nul
if %ERRORLEVEL%==0 goto :eof
py -3 -m proofpack.launcher 2>nul
if %ERRORLEVEL%==0 goto :eof
echo ProofPack not installed. Run install.bat
pause
exit /b 1
