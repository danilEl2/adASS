@echo off
rem ASCII-only launcher (cmd breaks on UTF-8 Cyrillic). GUI title is "SVU".
setlocal
cd /d "%~dp0"

title SVU - launch
echo.
echo ========================================
echo   SVU - VU-TT-TH matching module
echo ========================================
echo.
echo Folder: %CD%
echo.
echo Opening application window...
echo First run may take a few minutes.
echo Do not close this window until the app appears.
echo.

where py >nul 2>&1
if %ERRORLEVEL%==0 (
  set "PY_CMD=py -3"
  goto :run
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
  set "PY_CMD=python"
  goto :run
)

echo [ERROR] Python not found.
echo.
echo 1. Install Python 3.10+ from python.org
echo 2. Enable "Add python.exe to PATH"
echo 3. Reboot and open this file again
echo.
echo See: INSTRUKTSIYA_OPERATORA.md
echo.
pause
exit /b 1

:run
echo Using: %PY_CMD%
echo.
%PY_CMD% -m gui.main
set "EXITCODE=%ERRORLEVEL%"

if not "%EXITCODE%"=="0" (
  echo.
  echo [ERROR] Exit code %EXITCODE%.
  echo See message above or INSTRUKTSIYA_OPERATORA.md
  echo.
  pause
  exit /b %EXITCODE%
)

endlocal
exit /b 0
