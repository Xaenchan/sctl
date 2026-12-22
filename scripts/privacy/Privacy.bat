@echo off
rem Privacy.bat v1.3.0 - Open the local sctl MCP privacy menu.
"%~dp0sctl.exe" privacy %*
if errorlevel 1 pause
