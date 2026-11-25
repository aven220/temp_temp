# Guía Definitiva de Distribución, Persistencia y Apagado Seguro en Windows
## TEMPERA — Sistema de Control de Temperaturas

---

### 1. Requisitos Mínimos del Sistema (Windows)

- **Sistema Operativo:** Microsoft Windows 10 (versión 1809 o superior, 64 bits) o Microsoft Windows 11 (todas las versiones de 64 bits).
- **Arquitectura de Procesador:** x86_64 (Intel o AMD de 64 bits).
- **Memoria RAM:** Mínimo 2 GB (Recomendado: 4 GB o superior).
- **Espacio en Disco:**
  - Binarios de la aplicación: ~30 MB tras instalación.
  - Base de datos y respaldos locales: 50 MB a 500 MB (dependiendo del volumen histórico).
- **Privilegios:** **Usuario Estándar** (No requiere elevación ni contraseña de Administrador).
- **Componente WebView2:** Microsoft Edge WebView2 Runtime (preinstalado de fábrica en Windows 11 y Windows 10 actualizado).

---

### 2. Decisión Arquitectónica sobre Ubicación de Persistencia (%LOCALAPPDATA%)

> [!IMPORTANT]
> Se trasladó formalmente la base de datos SQLite activa a **Local AppData (`%LOCALAPPDATA%`)**, abandonando el uso de Roaming AppData (`%APPDATA%`).

#### Fundamentación Técnica:
1. **Peligro de Corrupción por Perfiles Móviles (Roaming Profiles):**
   En redes corporativas, clínicas y hospitalarias con Active Directory o sincronización de carpetas de usuario, Windows copia el contenido de Roaming AppData a través de la red durante el inicio y cierre de sesión.
2. **Archivos de Memoria Compartida SQLite (WAL / SHM):**
   SQLite en modo WAL utiliza archivos de memoria compartida (`.db-shm`) y logs de transacciones (`.db-wal`). Sincronizar estos archivos en red produce bloqueos de archivo (`file locked`), desincronización de índices y **corrupción irreversible de la base de datos**.
3. **Alineación con Estándares de Microsoft y SQLite:**
   Por directiva técnica de Microsoft, las bases de datos transaccionales locales deben residir en `%LOCALAPPDATA%`, que es un directorio estrictamente local a la máquina física y **nunca se sincroniza por red**.

#### Rutas Efectivas en Windows:
- **Base de Datos Activa:**
  ```text
  %LOCALAPPDATA%\com.tempera.control\tempera\tempera_data.db
  (C:\Users\<Usuario>\AppData\Local\com.tempera.control\tempera\tempera_data.db)
  ```
- **Copias de Seguridad Automáticas:**
  ```text
  %LOCALAPPDATA%\com.tempera.control\tempera\backups\
  ```
- **Binarios del Programa (Instalación):**
  ```text
  %LOCALAPPDATA%\Programs\TEMPERA\
  ```

#### Protocolo de Migración Idempotente y Seguro:
Si una versión previa utilizaba Roaming AppData, la función `migrate_storage_if_needed`:
1. Comprueba si la base en Local AppData ya existe. Si existe, no hace nada (idempotente).
2. Si no existe en Local y se detecta una base previa en Roaming:
   - Ejecuta `PRAGMA integrity_check` sobre la base de Roaming. Si no es `"ok"`, aborta la migración sin tocar datos.
   - Copia el archivo a Local AppData.
   - Ejecuta `PRAGMA integrity_check` sobre la copia en Local.
   - Si la copia es íntegra, renombra la original en Roaming a `.migrated_to_local.bak` como respaldo histórico de seguridad.
   - Si la copia falla, revierte la operación y conserva la original intacta.

---

### 3. Eliminación de la Condición de Carrera en SQLite (TOCTOU)

Para evitar que una operación intente escribir en SQLite después de que el usuario haya solicitado el cierre de la aplicación:

1. **Guardián `with_write_conn`:**
   Toda operación de escritura (`record_temperature`, `trigger_backup`, etc.) debe pasar obligatoriamente por el guardián:
   ```rust
   pub fn with_write_conn<F, R>(&self, f: F) -> Result<R, TemperaError>
   ```
   Dentro de este método, se adquiere primero el candado del mutex de la conexión y, **ya dentro de la sección crítica**, se comprueba si `is_closing == true`.
   Si el cierre ya comenzó, la escritura se rechaza de inmediato con un error descriptivo.
2. **Sincronización Atómica en `safe_shutdown`:**
   El método de apagado activa `is_closing.store(true)` y seguidamente adquiere el mismo candado de la conexión. De este modo:
   - Cualquier transacción que ya estaba en curso finaliza de forma segura antes de que el apagado continúe.
   - Ninguna nueva transacción puede iniciar porque `with_write_conn` comprueba el flag dentro del mismo cerrojo.
   - Es imposible que ocurran escrituras concurrentes no sincronizadas durante el checkpoint.

---

### 4. Política de Fallos ante el Apagado (`safe_shutdown`)

El método `safe_shutdown()` evalúa rigurosamente el resultado de `PRAGMA wal_checkpoint(TRUNCATE)` que retorna `(busy, log_frames, checkpointed_frames)`:

```rust
pub enum ShutdownReport {
    Success { busy: i32, log_frames: i32, checkpointed_frames: i32 },
    BusyTimeout { busy: i32, log_frames: i32, checkpointed_frames: i32, attempts: u32 },
    DatabaseError(String),
}
```

- **Caso 1: `Success` (busy == 0):**
  Todas las páginas del WAL fueron trasladadas al archivo principal `.db` y el WAL se truncó a 0 bytes. La aplicación registra el éxito y finaliza con `app.exit(0)`.
- **Caso 2: `BusyTimeout` (busy == 1 tras 5 intentos con backoff):**
  Indica que persistieron lectores activos impidiendo el truncado completo. La aplicación registra una advertencia técnica detallada con el número de frames pendientes. Debido a que el WAL de SQLite es tolerante a fallos (*crash-safe*), los datos no se pierden y SQLite los recuperará automáticamente en la próxima apertura. La aplicación procede al cierre con `app.exit(0)`.
- **Caso 3: `DatabaseError`:**
  Fallo crítico en el motor SQLite (ej. fallo de I/O de disco). Se registra el error técnico y se finaliza con `app.exit(1)`.
- **Eliminación de `PRAGMA optimize` en el shutdown:** No se ejecuta optimize durante el apagado para evitar retrasos innecesarios o bloqueos adicionales.

---

### 5. Análisis de Modalidades de WebView2

| Modalidad | Tamaño Instalador | Requiere Red en Instalación | Escenario de Uso Recomendado |
| :--- | :--- | :--- | :--- |
| **`embedBootstrapper` (Predeterminada)** | ~10 MB - 12 MB | Solo si la PC no tiene WebView2 | **Equipos estándar con Windows 10/11**, donde WebView2 ya viene preinstalado de fábrica en el sistema operativo. |
| **`offlineInstaller` (Monolítica)** | ~160 MB - 180 MB | **No** (100% desconectado) | **Equipos clínicos totalmente aislados de la red (air-gapped)** que corran versiones antiguas de Windows 10 sin actualizar. |

> [!WARNING]
> Recordatorio: `embedBootstrapper` NO es autónomo en un equipo que carezca de WebView2 y no tenga conexión a Internet. Para ese caso, se debe usar la modalidad `offlineInstaller` o preinstalar el archivo oficial `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` (140 MB) desde una memoria USB.

---

### 6. Configuración NSIS Auditada

- **`installMode: "currentUser"`:**
  - Instala en `%LOCALAPPDATA%\Programs\TEMPERA`.
  - No requiere permisos de administrador ni salta ventana de UAC.
  - Desinstalador registrado en el Panel de Control del usuario.
- **Persistencia en Desinstalación:**
  - La desinstalación remueve `%LOCALAPPDATA%\Programs\TEMPERA` y accesos directos.
  - **No toca** `%LOCALAPPDATA%\com.tempera.control`, preservando intactos la base de datos histórica y los respaldos.

---

### 7. Realidad de Windows SmartScreen y Firma Digital

- La falta de certificado de firma de código digital dispara la advertencia azul preventiva de SmartScreen ("Editor no reconocido").
- **Un certificado nuevo (OV o EV) NO elimina mágicamente la advertencia:** SmartScreen utiliza un modelo de reputación acumulativa basado en telemetría de descargas de Microsoft Defender.
- Para ejecutar la aplicación: hacer clic en *"Más información"* -> *"Ejecutar de todas formas"*.
