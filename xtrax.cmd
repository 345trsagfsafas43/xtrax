@echo off
setlocal
set "PY=C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" "%~dp0xtrax\xtrax.py" %*
exit /b %ERRORLEVEL%
