@echo off
:: Build the unsigned Inno Setup installer.
title PhantomEye installer build
setlocal
set "ISCC="
where iscc >nul 2>&1
if %errorlevel% equ 0 set "ISCC=iscc"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    echo [ERROR] Inno Setup 6 not found. Install from https://jrsoftware.org/isdl.php
    pause & exit /b 1
)
"%ISCC%" "%~dp0installer\PhantomEye.iss" %*
if %errorlevel% neq 0 (
    echo [ERROR] Installer build failed.
    pause & exit /b 1
)
for %%f in ("%~dp0installer\Output\PhantomEye-Setup-*.exe") do (
    powershell -NoProfile -Command "$h = (Get-FileHash -Algorithm SHA256 -LiteralPath '%%~ff').Hash.ToLower(); Set-Content -Encoding ascii -LiteralPath '%%~ff.sha256' -Value ($h + '  ' + '%%~nxf')"
)
echo Installer built in installer\Output (unsigned).
echo Run build_native.bat first to include phantom_logscan.exe.
pause
