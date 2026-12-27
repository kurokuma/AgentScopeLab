@echo off
setlocal
where py >nul 2>nul && (py -3 "%~dp0lab.py" %* & goto end)
python -c "" >nul 2>nul && (python "%~dp0lab.py" %* & goto end)
echo Python 3.11 or later is required: https://www.python.org/downloads/
exit /b 1
:end
exit /b %errorlevel%
