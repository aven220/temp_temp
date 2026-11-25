# Guía Definitiva de Distribución, Instalación y Persistencia en Windows
## TEMPERA — Sistema de Control de Temperaturas

---

### 1. Requisitos Mínimos del Sistema (Windows)

- **Sistema Operativo:** Microsoft Windows 10 (versión 1809 o superior, 64 bits) o Microsoft Windows 11 (todas las versiones de 64 bits).
- **Arquitectura de Procesador:** x86_64 (Intel o AMD de 64 bits).
- **Memoria RAM:** Mínimo 2 GB (Recomendado: 4 GB o superior).
- **Espacio en Disco:**
  - Archivos de aplicación: ~30 MB en disco tras instalación.
  - Base de datos y respaldos locales: 50 MB a 500 MB (dependiendo del volumen histórico de registros y respaldos).
- **Privilegios de Usuario:** **Usuario Estándar** (No requiere elevación ni contraseña de Administrador para su instalación gracias al modo `currentUser`).
- **Componente WebView2:** Microsoft Edge WebView2 Runtime (Preinstalado de fábrica en Windows 11 y Windows 10 actualizado).

---

### 2. Configuración NSIS y Modo de Instalación

El instalador ejecutable `.exe` utiliza **NSIS (Nullsoft Scriptable Install System)** configurado de la siguiente manera:

- **Modo de Instalación (`installMode: "currentUser"`):**
  - Instala la aplicación en el espacio del usuario actual:
    ```text
    %LOCALAPPDATA%\Programs\TEMPERA\
    (C:\Users\<Usuario>\AppData\Local\Programs\TEMPERA\)
    ```
  - **Cero solicitudes de UAC:** Al no requerir permisos de máquina global (`perMachine`), no salta la ventana de control de cuentas de usuario pidiendo contraseña de administrador. Cualquier operador o técnico puede instalar TEMPERA en su estación de trabajo.
- **Accesos Directos Generados Automáticamente:**
  - **Menú Inicio:** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\TEMPERA\TEMPERA.lnk`
  - **Escritorio:** `%USERPROFILE%\Desktop\TEMPERA.lnk`
- **Desinstalador Registrado:**
  - Registrado en la ruta oficial de Windows: `Configuración > Aplicaciones > Aplicaciones instaladas` o `Panel de control > Programas y características`.
  - Archivo desinstalador: `%LOCALAPPDATA%\Programs\TEMPERA\Uninstall TEMPERA.exe`.

---

### 3. Estrategia de WebView2: Instalación Con y Sin Internet

> [!IMPORTANT]
> Aclaración técnica rigurosa: `embedBootstrapper` NO es una instalación 100% autónoma si el equipo carece de WebView2 y está sin Internet.

El asistente de instalación de Microsoft (Bootstrapper), incluso si se embebe dentro del instalador, es únicamente un cargador que intenta conectarse a los servidores de Microsoft para descargar los archivos de WebView2.

Por esta razón, se establecen dos escenarios operativos:

#### Escenario 1: Equipos con Windows 10/11 Estándar (Instalación Habitual)
- En Windows 11 y en Windows 10 con actualizaciones regulares (versión 21H1 en adelante), el **WebView2 Evergreen Runtime ya viene instalado como componente nativo del sistema operativo** en `C:\Program Files (x86)\Microsoft\EdgeWebView\Application`.
- En este escenario, TEMPERA se instala y ejecuta **completamente offline sin necesidad de descargar nada**, utilizando el runtime preexistente de Windows.

#### Escenario 2: Equipos Sin Internet y Sin WebView2 Preinstalado (Entornos Air-Gapped / Aislados)
- Si una computadora antigua con Windows 10 no tiene WebView2 y está completamente desconectada de Internet, el bootstrapper no podrá descargar los componentes.
- **Procedimiento de Despliegue Autónomo:**
  1. En un equipo con conexión a red, descargar el instalador oficial independiente de Microsoft:
     **Microsoft Edge WebView2 Evergreen Standalone Installer (x64)** (~140 MB).
     URL oficial de Microsoft: `https://developer.microsoft.com/en-us/microsoft-edge/webview2/` (sección *Standalone Installer x64*).
  2. Copiar el instalador `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` y el instalador `TEMPERA_0.1.0_x64-setup.exe` en una memoria USB.
  3. En la máquina sin conexión, ejecutar primero `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` (se instala en modo silencioso o asistido).
  4. Ejecutar seguidamente `TEMPERA_0.1.0_x64-setup.exe`.
  5. TEMPERA detectará el WebView2 recién aprovisionado y arrancará de forma inmediata sin solicitar conexión a Internet.

---

### 4. Persistencia Real de Datos, Respaldos y Migraciones

La aplicación separa tajantemente el código ejecutable de los datos persistentes del usuario mediante las APIs nativas de directorios de Tauri (`app.path().app_data_dir()`), evitando cualquier ruta fija o dependiente de la máquina de desarrollo.

- **Ruta Real de la Base de Datos SQLite:**
  ```text
  %APPDATA%\com.tempera.control\tempera\tempera_data.db
  (C:\Users\<Usuario>\AppData\Roaming\com.tempera.control\tempera\tempera_data.db)
  ```
- **Ruta Real de las Copias de Seguridad:**
  ```text
  %APPDATA%\com.tempera.control\tempera\backups\
  (C:\Users\<Usuario>\AppData\Roaming\com.tempera.control\tempera\backups\)
  ```

#### Comportamiento Auditado ante Operaciones del Ciclo de Vida:
1. **Actualización de Software:**
   Al instalar una versión superior (ej. `0.1.1` sobre `0.1.0`), el instalador NSIS sobreescribe los archivos ejecutables en `%LOCALAPPDATA%\Programs\TEMPERA\`. El directorio de datos en `%APPDATA%\com.tempera.control` **permanece intocado**. Al abrir la nueva versión, el módulo `migrations.rs` ejecuta las migraciones incrementales pendientes de forma atómica dentro de una transacción SQLite (`tx.commit()`), preservando todos los registros históricos.
2. **Desinstalación del Software:**
   El desinstalador de NSIS remueve exclusivamente los archivos creados durante la instalación en `%LOCALAPPDATA%\Programs\TEMPERA` y los accesos directos. **El desinstalador NO elimina el directorio `%APPDATA%\com.tempera.control`**. La base de datos histórica y sus respaldos se conservan para auditorías sanitarias o reinstalaciones futuras.
3. **Cierre Controlado y Protección contra Corrupción (WAL Checkpoint):**
   Al seleccionar *"Cerrar aplicación"* desde la bandeja del sistema, la aplicación:
   - Activa el flag atómico `is_closing = true`, rechazando de inmediato cualquier nueva operación de escritura.
   - Adquiere el mutex de la conexión, esperando que finalice cualquier transacción activa.
   - Ejecuta `PRAGMA wal_checkpoint(TRUNCATE)` y verifica que `busy == 0`.
   - Vuelca todas las páginas de memoria y trunca el archivo `-wal` a cero bytes antes de invocar `app.exit(0)`.
   - Esto evita archivos WAL huérfanos o bases de datos corruptas por apagado repentino.

---

### 5. Advertencias de Microsoft Defender SmartScreen

> [!WARNING]
> La adquisición de un certificado de firma digital comercial (OV o EV) NO garantiza que SmartScreen deje de mostrar advertencias de forma automática.

1. **Estado Actual (Sin Firma Digital):**
   - Al ejecutar el instalador en Windows 10/11 por primera vez, SmartScreen mostrará la ventana azul preventiva: *"Windows protegió su PC — Microsoft Defender SmartScreen impidió el inicio de una aplicación no reconocida"*.
   - **Flujo de Ejecución:** El usuario debe pulsar en el enlace **"Más información"** y luego en el botón **"Ejecutar de todas formas"**.
2. **Realidad de los Certificados de Firma de Código:**
   - SmartScreen se basa en un **sistema de reputación algorítmica** basado en la telemetría de Windows Defender.
   - Un certificado nuevo (sea OV o EV) comienza con reputación cero; la advertencia solo desaparece gradualmente a medida que múltiples computadores en el mundo descargan y ejecutan la aplicación sin reportar comportamiento malicioso.
3. **Procedimiento para Firmar en Producción:**
   - Adquirir un certificado de firma de código con soporte SHA-256.
   - Firmar el instalador `.exe` resultante con la herramienta oficial `signtool.exe`:
     ```cmd
     signtool sign /tr http://timestamp.digicert.com /td sha256 /fd sha256 /a /sha1 <HUELLA_DEL_CERTIFICADO> TEMPERA_0.1.0_x64-setup.exe
     ```

---

### 6. Verificación Posterior a la Instalación

Para comprobar que TEMPERA quedó correctamente instalada en Windows:

1. **Verificación de Accesos Directos:**
   - Comprobar que existe el acceso directo **TEMPERA** en el Escritorio con su icono corporativo.
   - Abrir el Menú Inicio, escribir `TEMPERA` y presionar Enter.
2. **Verificación de Ejecución Limpia:**
   - Constatar que la ventana gráfica de TEMPERA se abre de forma inmediata y que **no aparece ninguna consola negra de comandos (CMD)** gracias a `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`.
3. **Verificación de la Bandeja del Sistema:**
   - Al presionar el botón `X` de la ventana superior derecha, la ventana se oculta y el icono de TEMPERA continúa visible en la bandeja del sistema junto al reloj.
   - Al hacer clic en el icono de la bandeja, la ventana se restaura al frente.
4. **Verificación de Persistencia Física:**
   - Abrir el Explorador de Windows y navegar a `%APPDATA%\com.tempera.control\tempera`.
   - Verificar la existencia del archivo de base de datos `tempera_data.db`.
