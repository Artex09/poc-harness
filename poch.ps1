#!/usr/bin/env pwsh
# poch launcher for PowerShell — run `.\poch.ps1 <command>` from the repo, no PATH setup.
# $PSScriptRoot is this script's folder, so it works from any directory.
python "$PSScriptRoot\poch.py" @args
