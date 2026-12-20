@echo off
cd /d "%~dp0"
if exist "rust-client\target\release\shade-desktop.exe" (
    start "" "rust-client\target\release\shade-desktop.exe"
    exit /b 0
)
cd /d "%~dp0\rust-client"
cargo run --release
if errorlevel 1 pause
