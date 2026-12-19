@echo off
chcp 65001 >nul
setlocal
set "SCRIPT_DIR=%~dp0"
set "SCRIPT_PATH=%~dp0uninstall.ps1"

if not exist "%SCRIPT_PATH%" (
    echo [ОШИБКА] Не найден файл "%SCRIPT_PATH%".
    echo Распакуйте все файлы архива в одну папку перед запуском.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath $env:SCRIPT_DIR -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1

net session >nul 2>&1
if %errorlevel% equ 0 (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_PATH%"
    exit /b %errorlevel%
)

echo Запрос прав администратора (UAC)...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('\"' + $env:SCRIPT_PATH + '\"'))"
exit /b %errorlevel%
