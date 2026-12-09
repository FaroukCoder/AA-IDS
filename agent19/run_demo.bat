@echo off
REM ============================================================
REM  AISOC Agent #19 - Threat-Hunting Hypothesis - DEMO LAUNCHER
REM  Double-click this file to start the demo (Windows).
REM ============================================================
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo [!] Python 3 was not found on PATH.
  echo     Install it from https://www.python.org/downloads/ then re-run.
  pause
  exit /b 1
)
echo [*] Installing the one dependency (pyyaml)...
python -m pip install --quiet pyyaml
echo.
python "%~dp0demo.py"
echo.
pause
