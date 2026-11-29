@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Installing packages...
python -m pip install -r requirements.txt
echo Starting ApexSec WebScan on http://localhost:5000
start "" http://localhost:5000
python app.py
pause
