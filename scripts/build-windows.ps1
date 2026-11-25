# TEMPERA - Script Automatizado de Compilación para Windows
# Requiere: Windows 10/11 x64, Visual Studio C++ Build Tools, Rust (MSVC), Node.js

Write-Host "=======================================================" -ForegroundColor Cyan
Write-Host "  TEMPERA - Generador de Instalador Windows NSIS (.exe)" -ForegroundColor Cyan
Write-Host "=======================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Comprobación de requisitos
$nodeVersion = node --version 2>$null
if (-not $nodeVersion) {
    Write-Error "Node.js no está instalado. Descargue e instale Node.js LTS (>=20) de https://nodejs.org/"
    exit 1
}
Write-Host "✔ Node.js detectado: $nodeVersion" -ForegroundColor Green

$rustVersion = rustc --version 2>$null
if (-not $rustVersion) {
    Write-Error "Rust no está instalado. Descargue e instale Rustup de https://rustup.rs/ seleccionando el target MSVC."
    exit 1
}
Write-Host "✔ Rust detectado: $rustVersion" -ForegroundColor Green

# 2. Instalación de dependencias
Write-Host "`n[Paso 1/4] Instalando paquetes y librerías frontend..." -ForegroundColor Yellow
npm install
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error en npm install."
    exit $LASTEXITCODE
}

# 3. Verificación de tipos y linting
Write-Host "`n[Paso 2/4] Verificando contratos de tipos y código..." -ForegroundColor Yellow
npm run typecheck
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo en la verificación de tipos de TypeScript."
    exit $LASTEXITCODE
}

# 4. Pruebas
Write-Host "`n[Paso 3/4] Ejecutando batería de pruebas unitarias..." -ForegroundColor Yellow
npm run test
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo en las pruebas unitarias."
    exit $LASTEXITCODE
}

# 5. Compilación del Instalador NSIS
Write-Host "`n[Paso 4/4] Compilando frontend y empaquetando con Tauri 2 (NSIS)..." -ForegroundColor Yellow
npm run tauri:build
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo al generar el paquete de distribución de Windows."
    exit $LASTEXITCODE
}

$installerPath = "src-tauri\target\release\bundle\nsis\TEMPERA_0.1.0_x64-setup.exe"
if (Test-Path $installerPath) {
    $fileItem = Get-Item $installerPath
    $fileSizeMB = [math]::Round($fileItem.Length / 1MB, 2)
    Write-Host "`n=======================================================" -ForegroundColor Green
    Write-Host "  INSTALADOR GENERADO EXITOSAMENTE" -ForegroundColor Green
    Write-Host "=======================================================" -ForegroundColor Green
    Write-Host "Ruta: $installerPath" -ForegroundColor White
    Write-Host "Tamaño: $fileSizeMB MB" -ForegroundColor White
} else {
    Write-Host "`nCompilación finalizada. Verifique la carpeta src-tauri\target\release\bundle\nsis\" -ForegroundColor Yellow
}
