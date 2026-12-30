@echo off
chcp 65001 >nul
cd /d "%~dp0"
set NODE_OPTIONS=--openssl-legacy-provider
if "%PORT%"=="" set PORT=8788
echo 올라운드런을 시작합니다: http://127.0.0.1:%PORT%
start "" /min cmd /c "timeout /t 2 >nul & start http://127.0.0.1:%PORT%"
node server.mjs
echo.
echo 서버가 종료됐습니다. 위 메시지를 확인하세요.
pause
