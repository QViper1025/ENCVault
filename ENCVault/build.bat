@echo off
setlocal DisableDelayedExpansion
REM Builds dist\ENCVaultSetup.exe (installer) and/or dist\ENCVault (portable folder). A window asks which.
cd /d "%~dp0"

set "PY="
py -3 -c "import sys, tkinter; sys.exit(sys.version_info < (3, 10))" >nul 2>nul
if not errorlevel 1 set "PY=py -3"
if defined PY goto have_python
python -c "import sys, tkinter; sys.exit(sys.version_info < (3, 10))" >nul 2>nul
if not errorlevel 1 set "PY=python"
if defined PY goto have_python
echo Python 3.10 or newer with Tk was not found.
echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
goto fail

:have_python
if not exist ".venv\Scripts\python.exe" goto make_venv
".venv\Scripts\python.exe" -c "import sys, tkinter" >nul 2>nul
if not errorlevel 1 goto have_venv
echo The old build environment no longer works and is created again.
rmdir /s /q ".venv"

:make_venv
%PY% -m venv ".venv"
if errorlevel 1 goto fail

:have_venv
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" encvault_build.py
if errorlevel 1 goto fail
echo.
pause
exit /b 0

:fail
echo.
echo BUILD FAILED - the reason is in the messages above.
pause
exit /b 1
