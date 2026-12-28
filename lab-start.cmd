@echo off
rem Double-click to start AgentScope Lab. Same as: lab start
setlocal
call "%~dp0lab.cmd" start
set "code=%errorlevel%"
echo.
pause
exit /b %code%
