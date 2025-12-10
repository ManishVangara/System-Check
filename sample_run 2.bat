@echo off
REM ============================================
REM System Check Launcher Script (Windows)
REM Sample Interview ID: sample_candidate_001
REM ============================================

set SERVER_URL=http://localhost:8000
set BINARY_NAME=system_check.exe

REM Check if binary exists in current directory
if not exist "%BINARY_NAME%" (
    echo Error: %BINARY_NAME% not found in current directory.
    echo Please download the executable first from: %SERVER_URL%/download/binary/windows
    pause
    exit /b 1
)

REM Run the system check with interview ID
"%BINARY_NAME%" --interview-id "sample_candidate_001" --server "%SERVER_URL%/submit"
pause
