@echo off
title Bee Send v2.0 - Secure EXE Builder
echo ============================================
echo   Building Bee Send v2.0.0 (Windows .exe)
echo ============================================

where python >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Install Python 3.11+ and check "Add Python to PATH",
    echo OR push a tag to GitHub to build Bee Send.exe automatically!
    pause
    exit /b 1
)

python -m pip install --upgrade pip
pip install -r requirements.txt

pyinstaller --noconsole --onefile ^
  --name "Bee Send" ^
  --icon="bee_logo.ico" ^
  --add-data "bee_logo.png;." ^
  bee_send.py

if not exist "dist\Bee Send.exe" (
    echo [ERROR] Build failed! Bee Send.exe was not created.
    pause
    exit /b 1
)

echo.
echo Generating SHA-256 Checksum...
powershell -NoProfile -Command "$h = (Get-FileHash 'dist\Bee Send.exe' -Algorithm SHA256).Hash; \"$h  Bee Send.exe\" | Out-File -Encoding ascii 'dist\SHA256SUMS.txt'"

echo ============================================
echo   DONE! Open "dist" for Bee Send.exe
echo   and SHA256SUMS.txt
echo ============================================
pause
