@echo off
REM ===== AISOC Agent #19 - LIVE demo (real model call) - Windows =====
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 ( echo [!] Python 3 not found. Install from python.org. & pause & exit /b 1 )
echo [*] Installing live deps (pyyaml, openai, httpx[socks])...
python -m pip install --quiet pyyaml openai "httpx[socks]" socksio
echo.
python "%~dp0live_demo.py" %*
echo.
pause
