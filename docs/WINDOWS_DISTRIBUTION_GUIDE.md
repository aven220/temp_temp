# Guía de Distribución, Compilación y Verificación para Windows
## TEMPERA — Sistema de Control de Temperaturas

Esta guía documenta la arquitectura de empaquetado, persistencia y despliegue del instalador `.exe` de **TEMPERA** para sistemas operativos **Microsoft Windows 10 y Windows 11 (64 bits)**.

---

### 1. Requisitos para Compilar en Windows

Para compilar el instalador nativo de Windows directamente en una estación de trabajo o máquina virtual con Windows:

1. **Sistema Operativo:** Windows 10 o Windows 11 (x64).
2. **Microsoft C++ Build Tools (MSVC):**
   - Instalar mediante *Visual Studio Installer* seleccionando la carga de trabajo: **"Desarrollo para el escritorio con C++"** (incluye Windows 10/11 SDK y el compilador MSVC `cl.exe`).
3. **Rust:**
   - Descargar e instalar Rustup desde `https://rustup.rs/`.
   - Seleccionar el toolchain por defecto: `stable-x86_64-pc-windows-msvc`.
4. **Node.js:**
   - Versión LTS (v20 o v22 de 64 bits) desde `https://nodejs.org/`.
5. **WebView2 Runtime:**
   - Viene preinstalado en Windows 11 y versiones recientes de Windows 10. Si la máquina de destino carece de él, el instalador NSIS lo descarga e instala de forma desatendida.

---

### 2. Estructura y Funcionamiento del Instalador NSIS

Tauri 2 genera un instalador compilado mediante **NSIS (Nullsoft Scriptable Install System)**:

- **Archivo de salida:** `TEMPERA_0.1.0_x64-setup.exe` (en `src-tauri/target/release/bundle/nsis/`).
- **Modo de instalación:** Configurado como `"installMode": "both"` (permite al usuario elegir si instala solo para el usuario actual sin requerir permisos de administrador `%LOCALAPPDATA%\Programs\TEMPERA`, o para todos los usuarios en `C:\Program Files\TEMPERA`).
- **Accesos directos:** Crea automáticamente accesos directos en el **Menú Inicio** y en el **Escritorio de Windows**, asociados al icono corporativo de TEMPERA.

---

### 3. Persistencia de Datos e Integridad en Actualizaciones

> [!IMPORTANT]
> La base de datos SQLite y los respaldos nunca se almacenan en la carpeta de instalación de la aplicación.

- **Ubicación de la base de datos:**
  ```text
  %APPDATA%\com.tempera.control\tempera\tempera_data.db
  (Equivalente a: C:\Users\<NombreUsuario>\AppData\Roaming\com.tempera.control\tempera\tempera_data.db)
  ```
- **Ubicación de copias de seguridad:**
  ```text
  %APPDATA%\com.tempera.control\tempera\backups\
  ```
- **Comportamiento en Actualizaciones:**
  Al ejecutar una nueva versión del instalador sobre una versión existente, el instalador reemplaza exclusivamente los ejecutables y librerías en la carpeta de instalación. Al iniciar la nueva versión, el módulo `migrations.rs` inspecciona la tabla `schema_migrations` en la base de datos persistente del usuario y aplica únicamente las migraciones incrementales pendientes, garantizando que **no se sobrescriba ni se pierda ningún registro histórico**.
- **Comportamiento en Desinstalación:**
  La rutina de desinstalación de Windows remueve los binarios y accesos directos de la aplicación, pero preserva deliberadamente el directorio `%APPDATA%\com.tempera.control`, asegurando que el historial sanitario y de auditoría no se destruya de forma accidental.

---

### 4. Firma Digital y Windows SmartScreen

- **Estado de firma actual:** La compilación actual no cuenta con un certificado de firma de código digital comercial (Code Signing Certificate EV/OV de una Entidad Certificadora reconocida como DigiCert o Sectigo).
- **Implicación en Windows SmartScreen:**
  Al ejecutar el instalador por primera vez en Windows 10/11, Windows Defender SmartScreen desplegará la advertencia preventiva azul:
  > *"Windows protegió su PC — Microsoft Defender SmartScreen impidió el inicio de una aplicación no reconocida. Si ejecuta esta aplicación, podría poner en riesgo su PC."*
- **Procedimiento de ejecución:**
  El usuario final debe hacer clic en el enlace **"Más información"** y luego en el botón **"Ejecutar de todas formas"**.
- **Recomendación para producción comercial:** Adquirir un certificado de firma de código EV (Extended Validation) para firmar digitalmente el `.exe` mediante `signtool.exe` o la configuración `windows.certificateThumbprint` de Tauri.

---

### 5. Funcionamiento de Escritorio, Bandeja del Sistema y Limitaciones Físicas

- **Minimización a la Bandeja (System Tray):**
  La aplicación cuenta con un icono en el área de notificación de Windows (junto al reloj). Al cerrar la ventana principal (`X`), la aplicación no finaliza sus procesos, sino que se oculta a la bandeja para mantener la supervisión local continua.
- **Cierre controlado:**
  Para terminar la aplicación completamente, el usuario debe hacer clic derecho sobre el icono de la bandeja y seleccionar *"Cerrar aplicación"*.
- **Limitación Física de Alertas:**
  > [!WARNING]
  > Las alertas visuales, sonoras y los recordatorios dependen de la ejecución del hardware y del sistema operativo anfitrión. Si el computador donde está instalado TEMPERA está **apagado, hibernando o en modo de suspensión profunda (estados de energía ACPI S3/S4)**, el sistema operativo suspende la CPU y no es posible disparar alarmas acústicas ni registrar mediciones en tiempo real hasta que el equipo sea reactivado. Para monitoreo desatendido ininterrumpido 24/7 sin dependencia del estado de la PC, se requerirá en fases futuras la integración con dataloggers autónomos con batería de respaldo.
