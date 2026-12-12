@echo off
chcp 65001 >nul
title حِصن | Al-Hisn Classic Suite
cd /d "%~dp0"
start "" python -m al_haris.ui_main --classic
exit
