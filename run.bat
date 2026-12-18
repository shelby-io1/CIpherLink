@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating project virtual environment...
    py -3 -m venv .venv
    if errorlevel 1 (
        echo Could not create the virtual environment. Install Python 3 and try again.
        pause
        exit /b 1
    )
)

echo Installing or checking project dependencies...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed. Check your internet connection and try again.
    pause
    exit /b 1
)

echo Starting CipherLink web app...
".venv\Scripts\python.exe" web_app.py
if errorlevel 1 (
    echo The application exited with an error.
    pause
    exit /b 1
)

endlocal
