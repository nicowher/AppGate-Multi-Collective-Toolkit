@echo off
setlocal
cd /d "%~dp0"
rem AppGate Multi-Collective Toolkit — thin OS wrapper.
rem Menu/dispatch live in app\main.py (cli). Tools are app\tools\*.py.
rem   MultiCollectiveToolkit-Windows.bat
rem   MultiCollectiveToolkit-Windows.bat 1
rem   MultiCollectiveToolkit-Windows.bat walk
rem Newest supported Python first (3.15, then 3.14 ... 3.11): py -3 alone would take
rem any newer or older 3.x. Keep this list in step with PYTHON_SUPPORTED_MIN/MAX
rem in app\config.py. main.py checks the version again and names the problem.
set "PY="
where py >nul 2>&1 && for %%V in (3.15 3.14 3.13 3.12 3.11) do if not defined PY (py -%%V -c "" >nul 2>&1 && set "PY=py -%%V")
rem None of those: py -3 still runs, so main.py can name the problem (E15).
rem "python" only when there is no py launcher at all.
if not defined PY where py >nul 2>&1 && set "PY=py -3"
if not defined PY set "PY=python"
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
