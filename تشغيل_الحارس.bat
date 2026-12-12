@echo off
chcp 65001 >nul
title منظومة الحارس | Al-Haris Cyber Suite
cd /d "%~dp0"
if exist "dist\Al-Haris\Al-Haris.exe" (
    start "" "dist\Al-Haris\Al-Haris.exe" --classic
) else (
    start "" python -m al_haris.ui_main --classic
)
exit
