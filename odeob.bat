@echo off
setlocal
if not defined ODEOB_PYTHON set "ODEOB_PYTHON=%~dp0venv\Scripts\python.exe"
"%ODEOB_PYTHON%" "%~dp0tool\cli.py" %*
exit /b %ERRORLEVEL%
