@echo off
:: =============================================================================
::  PhantomEye v2.2.0 — Installer
::
::  What this does:
::    1. Checks Python is installed
::    2. Creates log and feeds directories
::    3. Copies all modules and the web UI to permanent location
::    4. Creates a launcher plus desktop and Start Menu shortcuts
::    5. Creates scheduled tasks (runs as current user, NOT SYSTEM)
::    6. Downloads threat feeds and launches the dashboard
:: =============================================================================

title PhantomEye v2.2.0 — Installer

echo.
echo  ============================================================
echo   PhantomEye v2.2.0 — Threat Intelligence Platform
echo  ============================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Please right-click and "Run as administrator"
    pause & exit /b 1
)

echo  [1/6] Checking Python...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Python not found. Download from https://www.python.org/downloads/
    echo  Tick "Add Python to PATH" during install.
    pause & exit /b 1
)
python --version
echo  Python OK.
echo.

echo  [2/6] PhantomEye uses only Python built-in libraries. No pip required.
echo.

echo  [3/6] Creating directories...
if not exist "C:\SecurityLogs\PhantomEye\feeds"  mkdir "C:\SecurityLogs\PhantomEye\feeds"
echo  Directories ready.
echo.

echo  [4/6] Copying PhantomEye modules...
for %%f in (main.py webapp.py config.py logger.py database.py utils.py feeds.py lookup.py alerts.py scanner.py geolocation.py reports.py monitor.py custom_feeds.py) do (
    copy /Y "%~dp0%%f" "C:\SecurityLogs\PhantomEye\%%f" >nul
    if %errorlevel% neq 0 (
        echo  [ERROR] Could not copy %%f
        pause & exit /b 1
    )
)
:: Copy web UI (HTML, CSS, JS, fonts, favicon)
if exist "%~dp0web" (
    xcopy /E /I /Y "%~dp0web" "C:\SecurityLogs\PhantomEye\web" >nul
    if %errorlevel% neq 0 (
        echo  [ERROR] Could not copy web UI files
        pause & exit /b 1
    )
) else (
    echo  [ERROR] web folder not found next to this installer
    pause & exit /b 1
)
if exist "%~dp0phantom_logscan.exe" (
    copy /Y "%~dp0phantom_logscan.exe" "C:\SecurityLogs\PhantomEye\phantom_logscan.exe" >nul
    echo  Native Rust scanner copied.
) else (
    echo  [INFO] phantom_logscan.exe not found ^(optional^). Python scanner fallback will be used.
)
echo  All modules copied.
echo.

:: Create the launcher in the install folder (not shipped in the repo)
> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo @echo off
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo title PhantomEye - Local threat watch
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo cd /d "%%~dp0"
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo echo Starting PhantomEye...
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo echo The dashboard will open in your browser.
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo echo Close this window to stop PhantomEye.
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo python main.py --gui
>> "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat" echo pause

echo  [5/6] Creating shortcuts and scheduled tasks (running as %USERNAME%, not SYSTEM)...

:: Desktop and Start Menu shortcuts to the launcher
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('%USERPROFILE%\Desktop\PhantomEye.lnk'); $s.TargetPath = 'C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat'; $s.WorkingDirectory = 'C:\SecurityLogs\PhantomEye'; $s.IconLocation = '%SystemRoot%\System32\imageres.dll,109'; $s.Description = 'Open the PhantomEye threat dashboard'; $s.Save(); $m = $ws.CreateShortcut('%APPDATA%\Microsoft\Windows\Start Menu\Programs\PhantomEye.lnk'); $m.TargetPath = 'C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat'; $m.WorkingDirectory = 'C:\SecurityLogs\PhantomEye'; $m.IconLocation = '%SystemRoot%\System32\imageres.dll,109'; $m.Description = 'Open the PhantomEye threat dashboard'; $m.Save()" >nul 2>&1
if %errorlevel% equ 0 (
    echo  Shortcuts created: Desktop and Start Menu
) else (
    echo  [WARNING] Could not create shortcuts. Use Start_PhantomEye.bat to open PhantomEye.
)

echo  Creating scheduled tasks...
schtasks /delete /tn "PhantomEye Feed Update"  /f >nul 2>&1
schtasks /delete /tn "PhantomEye Morning Scan" /f >nul 2>&1

:: Feed update every 6 hours — runs as current user
schtasks /create ^
    /tn "PhantomEye Feed Update" ^
    /tr "python C:\SecurityLogs\PhantomEye\main.py --update-feeds" ^
    /sc HOURLY /mo 6 ^
    /ru "%USERNAME%" /f >nul
if %errorlevel% equ 0 (
    echo  Task created: Feed update every 6 hours
) else (
    echo  [WARNING] Could not create feed update task. Run --update-feeds manually.
)

:: Morning scan at 6 AM daily — runs as current user
schtasks /create ^
    /tn "PhantomEye Morning Scan" ^
    /tr "python C:\SecurityLogs\PhantomEye\main.py --scan" ^
    /sc DAILY /st 06:00 ^
    /ru "%USERNAME%" /f >nul
if %errorlevel% equ 0 (
    echo  Task created: Network scan daily at 6:00 AM
) else (
    echo  [WARNING] Could not create morning scan task. Run --scan manually.
)
echo.

echo  ============================================================
echo   [6/6] Downloading threat feeds (requires internet, 1-2 minutes)...
echo  ============================================================
echo.
python "C:\SecurityLogs\PhantomEye\main.py" --update-feeds
echo.

echo  ============================================================
echo   INSTALLATION COMPLETE
echo  ============================================================
echo.
echo   Launching PhantomEye web dashboard...
echo.
start "" "C:\SecurityLogs\PhantomEye\Start_PhantomEye.bat"
echo.
echo   To open PhantomEye at any time:
echo     Double-click the PhantomEye shortcut on your Desktop
echo     or run Start_PhantomEye.bat in C:\SecurityLogs\PhantomEye
echo.
echo   IMPORTANT — Email alerts (optional):
echo   If you enable EMAIL_ENABLED = True in config.py, set your password
echo   as an environment variable (never put it in the script):
echo     PowerShell (run as admin):
echo     [System.Environment]::SetEnvironmentVariable(
echo       'PHANTOMEYE_EMAIL_PASSWORD','your_password','Machine')
echo.
echo   Log: C:\SecurityLogs\PhantomEye\phantom_eye.log
echo.
pause
