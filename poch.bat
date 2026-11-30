@echo off
rem poch launcher for Windows — run `.\poch <command>` from the repo with no PATH setup.
rem %~dp0 is this file's folder, so it works from any directory.
python "%~dp0poch.py" %*
