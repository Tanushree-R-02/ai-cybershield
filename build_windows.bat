@echo off
cd /d "%~dp0"
py -m venv .venv || goto :fail
call .venv\Scripts\activate.bat || goto :fail
python -m pip install -r requirements.txt || goto :fail
python -m pytest -q || goto :fail
python -m PyInstaller --noconfirm --clean --windowed --name CyberShield --add-data "web;web" --collect-all sklearn --collect-all webview main.py || goto :fail
echo.
echo Done. Run dist\CyberShield\CyberShield.exe
pause
exit /b 0
:fail
echo.
echo Build failed. Copy the error above.
pause
exit /b 1
