@echo off
chcp 65001 >nul
echo ===================================================
echo   AI Anti-Scam Shield - Dang khoi dong server...
echo ===================================================

if not exist ".venv\Scripts\activate.bat" (
    echo [LOI] Khong tim thay moi truong ao .venv!
    echo Vui long tao .venv va cai thu vien truoc.
    pause
    exit /b 1
)

call .venv\Scripts\activate.bat
echo Dang mo ung dung tai: http://localhost:8000
echo Nhan Ctrl + C de dung server.
echo.
uvicorn app:app --reload --host 127.0.0.1 --port 8000
pause
