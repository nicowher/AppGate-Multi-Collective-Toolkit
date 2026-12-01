@echo off
setlocal
cd /d "%~dp0"
rem AppGate Multi-Collective Toolkit — thin OS wrapper.
rem Menu/dispatch live in app\main.py (cli). Tools are app\tools\*.py.
rem   MultiCollectiveToolkit-Windows.bat
rem   MultiCollectiveToolkit-Windows.bat 1
rem   MultiCollectiveToolkit-Windows.bat walk
set "PY=python"
where py >nul 2>&1 && set "PY=py -3"
rem Tells main.py a launcher will restart it on exit code 75 (menu S saved settings).
set "AGTK_LAUNCHER=1"
:run
%PY% "app\main.py" %*
set "RC=%ERRORLEVEL%"
rem Restart only for the interactive menu: with arguments, main.py never asks for it.
if "%~1"=="" if "%RC%"=="75" (
  set "AGTK_RESTARTED=1"
  goto run
)
rem Pause for double-click UX; skip when args passed (scheduled tasks/CI).
if "%~1"=="" (
  echo.
  pause
)
endlocal & exit /b %RC%
