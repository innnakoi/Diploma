@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto localpython
where python >nul 2>nul
if not errorlevel 1 goto systempython
where py >nul 2>nul
if not errorlevel 1 goto launcher
echo Python not found. Install Python 3.11+ or use the full path from README_RU.md.
pause
exit /b 1
:localpython
".venv\Scripts\python.exe" -m wfi.web
goto finished
:systempython
python -m wfi.web
goto finished
:launcher
py -3 -m wfi.web
:finished
pause
