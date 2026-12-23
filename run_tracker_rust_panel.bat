@echo off
setlocal
cd /d "%~dp0"

set "BIN=rust-tracker\target\release\shade-tracker.exe"

if not exist "%BIN%" (
    echo [S.H.A.D.E] Building rust-tracker (release)...
    pushd rust-tracker
    cargo build --release
    if errorlevel 1 (
        echo [ERROR] cargo build failed.
        popd
        pause
        exit /b 1
    )
    popd
)

set "PUBLIC_HOST=127.0.0.1"
set /p "INPUT_HOST=Public IP or domain [default: 127.0.0.1]: "
if not "%INPUT_HOST%"=="" set "PUBLIC_HOST=%INPUT_HOST%"

echo.
echo Starting S.H.A.D.E pure-Rust tracker WITH opt-in admin panel (127.0.0.1:7788)...
"%BIN%" --host 0.0.0.0 --port 9000 --public-host "%PUBLIC_HOST%" --data-dir .shade_tracker --panel

echo.
pause
