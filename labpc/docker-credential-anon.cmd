@echo off
rem Public-image pulls in non-interactive Windows SSH sessions. No credentials
rem are read, stored, or returned. Keep this helper out of any login workflow.
if /I "%~1"=="get" (
  echo {"Username":"","Secret":""}
  exit /b 0
)
if /I "%~1"=="list" (
  echo {}
  exit /b 0
)
if /I "%~1"=="erase" exit /b 0
exit /b 1
