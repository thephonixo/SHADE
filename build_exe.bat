@echo off
REM ============================================================
REM  S.H.A.D.E  ->  Windows EXE, one command.
REM
REM  Needs: Python 3.10+ 64-bit from python.org
REM         (installer: tick "Add python.exe to PATH")
REM
REM  Output:  dist\SHADE.exe        <- ONE file, like normal software.
REM           (want the old folder layout instead? set SHADE_ONEDIR=1)
REM ============================================================
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python was not found on PATH. Install Python 3.10+ 64-bit from python.org first.
    pause
    exit /b 1
)

echo [1/2] Installing build requirements ^(pyinstaller, cryptography^)...
python -m pip install --upgrade "pip" "pyinstaller>=6.10" "cryptography>=44"
if errorlevel 1 goto :err

echo [2/2] Building dist\SHADE.exe ...
python -m PyInstaller --clean --noconfirm shade.spec
if errorlevel 1 goto :err

echo.
echo ============================================================
echo   DONE.  Your app:  dist\SHADE.exe   ^(one single file^)
echo.
echo   - Put SHADE.exe anywhere; data lives in  shade_data\  next to it.
echo   - default_tracker.txt next to the exe still works: edit it freely.
echo   - First launch takes a few extra seconds ^(self-extraction^).
echo   - First run: allow it in Windows Firewall.
echo   - If SmartScreen/antivirus complains ^(unsigned exe^), choose
echo     "More info" -^> "Run anyway". It is normal for unsigned builds.
echo   - Folder layout instead?  set SHADE_ONEDIR=1  then re-run this.
echo ============================================================
pause
exit /b 0

:err
echo.
echo BUILD FAILED - read the lines above.
echo (usual causes: no internet for pip, or a 32-bit Python - install the 64-bit one)
pause
exit /b 1
