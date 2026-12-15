@echo off
:: Build the unsigned Rust firewall-log scanner helper.
title PhantomEye native helper build
where cargo >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Rust and cargo not found. Install from https://rustup.rs/
    pause & exit /b 1
)
cargo build --release --manifest-path "%~dp0native\logscan\Cargo.toml"
if %errorlevel% neq 0 (
    echo [ERROR] Rust build failed.
    pause & exit /b 1
)
copy /Y "%~dp0native\logscan\target\release\phantom_logscan.exe" "%~dp0phantom_logscan.exe" >nul
echo Built phantom_logscan.exe (unsigned).
echo Run Install_PhantomEye.bat to include it in the install.
pause
