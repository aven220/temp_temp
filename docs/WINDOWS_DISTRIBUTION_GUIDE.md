# Guía de Distribución, Compilación y Auditoría para Windows
## TEMPERA — Sistema de Control de Temperaturas

Esta guía documenta técnicamente la arquitectura de empaquetado, persistencia, ciclo de vida y distribución del instalador `.exe` de **TEMPERA** para sistemas operativos **Microsoft Windows 10 y Windows 11 (64 bits)**.

---

### 1. Auditoría de Configuración NSIS y Modo de Instalación

El instalador de TEMPERA es generado mediante **NSIS (Nullsoft Scriptable Install System)** integrado en Tauri 2:

- **Modo de Instalación Seleccionado:** `"installMode": "currentUser"`
  - *Justificación Técnica:* El modo previo (`"both"`) requería obligatoriamente elevación de privilegios de Administrador UAC al iniciar el instalador, impidiendo la instalación a operadores o técnicos en computadores corporativos bloqueados. El modo `"currentUser"` permite que TEMPERA se instale directamente en el perfil del usuario (`%LOCALAPPDATA%\Programs\TEMPERA`) **sin solicitar contraseña de Administrador**, creando accesos directos en el Escritorio y Menú Inicio del usuario.
- **Idioma del Instalador:** Español (`"languages": ["Spanish"]`), con selector de idioma desactivado (`"displayLanguageSelector": false`) para una experiencia de instalación fluida y directa.
- **Accesos Directos:** Acceso directo en el Escritorio y en el Menú Inicio vinculados al icono corporativo `icons/icon.ico`.

---

### 2. Análisis Técnico de WebView2 y Funcionamiento Offline

TEMPERA utiliza el control nativo **Microsoft Edge WebView2** para renderizar su interfaz de usuario sin embeber un navegador web completo ni dependencias externas de NodeJS en tiempo de ejecución.

| Modalidad de WebView2 | Tamaño del Instalador | Requiere Internet al Instalar | Comportamiento en Windows 10 / 11 |
| :--- | :--- | :--- | :--- |
| **A. `downloadBootstrapper`** | ~8 MB a 10 MB | **Sí**, si WebView2 no existe | Si la máquina no tiene WebView2 y está sin internet, **la instalación falla**. |
| **B. `embedBootstrapper` (Configurado)** | ~10 MB a 12 MB | **Sí**, si WebView2 no existe | Embebe el ejecutable del bootstrapper de Microsoft. Si WebView2 ya existe, no descarga nada. Si no existe, descarga el runtime en caliente. |
| **C. `fixedVersion` (Runtime Embebido)** | ~160 MB a 200 MB | **No** (100% Offline Garantizado) | Incluye todos los binarios de Chromium/Edge dentro del instalador. Funciona en máquinas totalmente aisladas (air-gapped). |

#### Diagnóstico del Parque Informático Real:
- En **Windows 11** y en **Windows 10 (versión 21H1 o superior con actualizaciones de Edge posteriores a 2021)**, el **WebView2 Evergreen Runtime ya viene preinstalado de fábrica a nivel de sistema operativo** (`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\...`). Por lo tanto, en prácticamente cualquier PC moderno, TEMPERA se instala y ejecuta de forma 100% offline sin descargar componentes adicionales.
- Para estaciones de trabajo legacy con Windows 10 desactualizadas y sin conexión a Internet, se debe suministrar en un medio extraíble (USB) el instalador independiente oficial de Microsoft: `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` (Evergreen Standalone Installer).

---

### 3. Realidad de Windows Defender SmartScreen y Firma Digital

> [!CAUTION]
> Es un error técnico asumir que una firma digital elimina instantáneamente las advertencias de SmartScreen.

1. **Estado Actual (Sin Firma Digital):**
   - El ejecutable no cuenta con un certificado de firma de código digital de pago.
   - En Windows 10 y 11, **Microsoft Defender SmartScreen desplegará la advertencia azul:** *"Windows protegió su PC — Editor desconocido"*.
   - **Procedimiento de ejecución:** El usuario debe pulsar en *"Más información"* y luego en *"Ejecutar de todas formas"*.
2. **Impacto Real de Adquirir un Certificado (OV / EV):**
   - La adquisición de un certificado de firma de código comercial (OV o EV de DigiCert, Sectigo o GlobalSign) **NO garantiza que SmartScreen deje de mostrar la advertencia de inmediato**.
   - SmartScreen funciona con un **algoritmo de reputación acumulativa**: un ejecutable nuevo firmado con un certificado nuevo seguirá mostrando advertencias preventivas hasta que acumule suficiente volumen de descargas y ejecuciones en el ecosistema Windows sin reportes de malware.
3. **Procedimiento para Incorporar Firma Digital en el Futuro:**
   - Una vez adquirido el certificado, se configura en `src-tauri/tauri.conf.json`:
     ```json
     "windows": {
       "certificateThumbprint": "<HUELLA_DIGITAL_SHA1>",
       "digestAlgorithm": "sha256",
       "timestampUrl": "http://timestamp.digicert.com"
     }
     ```
   - O bien, mediante la herramienta estándar del Windows SDK:
     ```cmd
     signtool sign /tr http://timestamp.digicert.com /td sha256 /fd sha256 /a /sha1 <HUELLA> TEMPERA_0.1.0_x64-setup.exe
     ```

---

### 4. Persistencia de Datos, Actualizaciones y Desinstalación

- **Directorio de Datos del Usuario (SQLite):**
  ```text
  %APPDATA%\com.tempera.control\tempera\tempera_data.db
  (C:\Users\<Usuario>\AppData\Roaming\com.tempera.control\tempera\tempera_data.db)
  ```
- **Directorio de Copias de Seguridad:**
  ```text
  %APPDATA%\com.tempera.control\tempera\backups\
  ```
- **Directorio de Instalación de Binarios:**
  ```text
  %LOCALAPPDATA%\Programs\TEMPERA\
  ```

#### Comportamiento Garantizado:
- **Actualizaciones:** Al ejecutar un instalador de una versión más reciente, NSIS reemplaza los archivos de `%LOCALAPPDATA%\Programs\TEMPERA\`. Al arrancar, el ejecutor de migraciones (`migrations.rs`) lee la tabla `schema_migrations` en la base de datos persistente y aplica solo los cambios pendientes de forma transaccional, **sin sobrescribir ningún registro previo**.
- **Desinstalación:** La rutina de desinstalación de NSIS remueve exclusivamente la carpeta del programa y sus accesos directos, dejando intacta la carpeta de datos `%APPDATA%\com.tempera.control`. De esta manera, una desinstalación accidental o de mantenimiento no destruye los registros históricos de temperatura.

---

### 5. Ciclo de Vida en el Escritorio y Bandeja del Sistema

- **Minimización a la Bandeja (System Tray):**
  Al pulsar la `X` de la ventana principal, el evento `CloseRequested` oculta la ventana (`window.hide()`) para no interrumpir la sesión del usuario.
- **Cierre Limpio y Checkpoint de SQLite:**
  Al hacer clic derecho sobre el icono de la bandeja y seleccionar *"Cerrar aplicación"*, TEMPERA ejecuta un checkpoint del WAL de SQLite (`PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;`) antes de invocar `app.exit(0)`, garantizando que no queden transacciones pendientes en disco.
- **Aclaración sobre Supervisión:**
  > [!NOTE]
  > En esta fase de preparación de la distribución, la bandeja mantiene la aplicación en memoria y permite su restauración rápida. La lógica de supervisión automática periódica y captura desatendida se implementará en la fase funcional correspondiente.
- **Limitación Física:** Si la computadora está apagada, hibernando o en suspensión profunda (ACPI S3/S4), no es posible emitir alertas sonoras ni registrar datos en tiempo real.

---

### 6. Pipeline de Compilación Automatizada (GitHub Actions)

El archivo [.github/workflows/build-windows.yml](file:///Users/anderson/Projects/TEMPERA/.github/workflows/build-windows.yml) define la integración continua para compilar en Windows real:

1. **Runner:** `windows-latest` (Windows Server 2022 con C++ Build Tools y Windows SDK preinstalados).
2. **Node.js:** Versión 24 LTS (idéntica a la línea base local).
3. **Rust:** Toolchain estable `x86_64-pc-windows-msvc`.
4. **Validaciones previas:** `npm ci`, `npm run typecheck`, `npm run lint`, `npm run test` y `cargo test`.
5. **Generación del Artefacto:** Ejecuta `npm run tauri:build` y publica el instalador `TEMPERA_0.1.0_x64-setup.exe` para descarga directa en GitHub Actions.

#### Pasos para Conectar el Repositorio a GitHub:
Dado que el repositorio es actualmente 100% local, para ejecutar el workflow en GitHub Actions:
```bash
# 1. Crear un repositorio privado o público en GitHub (ej. github.com/<usuario>/tempera)
# 2. Vincular el repositorio remoto:
git remote add origin https://github.com/<TU_USUARIO>/tempera.git

# 3. Subir la rama principal:
git branch -M main
git push -u origin main

# 4. El workflow 'Compilación del Instalador de Windows (TEMPERA)' se ejecutará automáticamente
# y el instalador .exe estará disponible en la pestaña 'Actions' > Artefactos.
```
