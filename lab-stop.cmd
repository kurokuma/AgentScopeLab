@echo off
rem Double-click to stop AgentScope Lab. Same as: lab stop
setlocal
call "%~dp0lab.cmd" stop
set "code=%errorlevel%"
echo.
pause
exit /b %code%
