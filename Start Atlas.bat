@echo off
rem Double-click this file on Windows to run the Sector Journey Atlas on this computer.
cd /d "%~dp0"
where node >nul 2>nul || (echo Node.js is not installed. Install version 20 or later from https://nodejs.org and run this file again. & pause & exit /b 1)
if not exist node_modules\embedded-postgres (echo First run: installing, a few minutes, needs internet. & call npm install || (pause & exit /b 1))
start "" /b cmd /c "timeout /t 20 >nul & start http://localhost:8080"
call npm run local
pause
