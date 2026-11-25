@echo off
setlocal enabledelayedexpansion

echo =======================================================
echo   TEMPERA - Compilacion de Instalador para Windows x64
echo =======================================================
echo.

:: 1. Verificar Node.js
where node >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js no esta instalado o no se encuentra en el PATH.
    echo Por favor instale Node.js LTS desde https://nodejs.org/
    pause
    exit /b 1
)

:: 2. Verificar Cargo y Rust
where cargo >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Rust (Cargo) no esta instalado o no se encuentra en el PATH.
    echo Por favor instale Rustup desde https://rustup.rs/
    pause
    exit /b 1
)

echo [1/4] Instalando dependencias del frontend...
call npm install
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo al instalar dependencias de npm.
    pause
    exit /b 1
)

echo.
echo [2/4] Verificando calidad y tipos TypeScript...
call npm run typecheck
if %ERRORLEVEL% neq 0 (
    echo [ERROR] La verificacion de tipos fallo.
    pause
    exit /b 1
)

echo.
echo [3/4] Ejecutando pruebas unitarias...
call npm run test
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Las pruebas unitarias fallaron.
    pause
    exit /b 1
)

echo.
echo [4/4] Compilando ejecutable e instalador NSIS (.exe)...
call npm run tauri:build
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo en la compilacion de Tauri para Windows.
    pause
    exit /b 1
)

echo.
echo =======================================================
echo   COMPILACION COMPLETADA CON EXITO
echo =======================================================
echo El instalador generado se encuentra en:
echo src-tauri\target\release\bundle\nsis\TEMPERA_0.1.0_x64-setup.exe
echo.
pause
