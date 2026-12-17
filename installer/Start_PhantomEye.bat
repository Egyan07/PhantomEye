@echo off
title PhantomEye - Local threat watch
cd /d "%~dp0"
echo Starting PhantomEye...
echo The dashboard will open in your browser.
echo Close this window to stop PhantomEye.
python main.py --gui
pause
