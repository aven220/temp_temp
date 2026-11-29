# TEMPERA — MATRIZ DE SEGURIDAD Y ANÁLISIS TÉCNICO DE RESPALDOS MULTIPLATAFORMA (FASE 03B.4F)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** RBAC_IPC_SECURITY_MATRIX_03B4F.md  
**Fecha:** 2026-11-29  
**Fase:** 03B.4F  
**Estado:** VIGENTE / AUDITADO  

---

## 1. SEMÁNTICA DE BLOQUEOS Y CONCURRENCIA EN WINDOWS (`FILE_SHARE_READ`)

### 1.1. Fundamentos de `CreateFileW` y Modos de Compartición
En el subsistema de E/S de Windows NT, la exclusión mutua de archivos se gestiona en el kernel mediante una matriz de compatibilidad entre:
1. `dwDesiredAccess`: Permisos solicitados por el handle actual (`GENERIC_READ`, `GENERIC_WRITE`, `DELETE`).
2. `dwShareMode`: Permisos que el handle actual permite conceder a otros handles (`FILE_SHARE_READ`, `FILE_SHARE_WRITE`, `FILE_SHARE_DELETE`).

Cuando TEMPERA ejecuta la verificación de un archivo de respaldo, invoca `CreateFileW` con:
- `dwDesiredAccess = GENERIC_READ` (`0x80000000`)
- `dwShareMode = FILE_SHARE_READ` (`0x00000001`) (Omitiendo explícitamente `FILE_SHARE_WRITE` y `FILE_SHARE_DELETE`).

### 1.2. Análisis de los Escenarios Evaluados

#### Escenario A — Escritor Preexistente
*Situación:* Un proceso externo mantiene abierto un handle con `GENERIC_WRITE` sobre el archivo de respaldo antes de que TEMPERA inicie la verificación.
*Mecanismo del Kernel de Windows:*
- El proceso externo solicitó `GENERIC_WRITE`.
- TEMPERA solicita abrir con `dwShareMode = FILE_SHARE_READ` (sin `FILE_SHARE_WRITE`).
- El kernel de Windows evalúa si el acceso ya concedido al proceso externo (`GENERIC_WRITE`) es compatible con el modo de compartición solicitado por TEMPERA.
- Dado que TEMPERA deniega compartir con escritores, el kernel rechaza la llamada de TEMPERA inmediatamente con el código de error `ERROR_SHARING_VIOLATION` (código win32 `32`).
*Resultado:* TEMPERA aborta de forma segura (`Fail-Closed`) retornando `TemperaError::Unauthorized` o `TemperaError::Conflict`. No se procesa un archivo que esté siendo escrito activamente por un handle preexistente.

#### Escenario B — Escritor Concurrente Posterior
*Situación:* TEMPERA ha abierto exitosamente el archivo con `dwShareMode = FILE_SHARE_READ`. Posteriormente, otro proceso intenta abrirlo con `GENERIC_WRITE`.
*Mecanismo del Kernel de Windows:*
- El handle de TEMPERA solo concedió `FILE_SHARE_READ`.
- El nuevo proceso solicita `GENERIC_WRITE`.
- El kernel comprueba si el handle existente (TEMPERA) permite escritura concurrente. Al no tener `FILE_SHARE_WRITE`, el kernel deniega la apertura del atacante con `ERROR_SHARING_VIOLATION`.
*Resultado:* Ningún proceso no administrativo en modo usuario puede abrir un handle de escritura mientras TEMPERA mantenga abierto el descriptor de verificación.

#### Escenario C — Modificación Mediante Memoria Mapeada (Memory-Mapped Files)
*Situación:* Un proceso abrió el archivo previamente, creó una sección de mapeo (`CreateFileMappingW` con `PAGE_READWRITE`), mapeó la vista (`MapViewOfFile`) y luego cerró su handle de archivo `CloseHandle(hFile)`.
*Comportamiento Real del Sistema Operativo:*
- El objeto de sección del kernel retiene una referencia al objeto de archivo interno, pero no existe un handle abierto en la tabla de descriptores de usuario.
- Por tanto, la llamada de TEMPERA con `FILE_SHARE_READ` no encuentra un handle conflictivo en la tabla de procesos y la apertura tiene éxito.
- Sin embargo, las escrituras a través del puntero de memoria mapeada modifican directamente las páginas del archivo en la caché del sistema de archivos.
*Defensa en Profundidad de TEMPERA:*
- `FILE_SHARE_READ` **no** puede bloquear escrituras que eluden la tabla de descriptores mediante vistas mapeadas huérfanas preexistentes.
- **Detección Determinista:** TEMPERA implementa la verificación criptográfica de dos pasadas (**Two-Pass SHA-256**). Durante la copia (Pasada 1) se calcula `hasher_pass1`. En la Pasada 2, el descriptor se rebobina a offset 0 y se re-lee íntegramente calculando `hasher_pass2`. Adicionalmente se comparan `len` y `modified`.
- Cualquier modificación de bytes generada a través de la memoria mapeada entre o durante las lecturas altera el hash SHA-256, provocando una discrepancia `hash_pass1 != hash_pass2` y abortando la verificación con `TemperaError::Conflict`.

---

## 2. IDENTIDAD REAL DEL ARCHIVO ASOCIADO A LA RUTA ORIGINAL

### 2.1. Problema de la Consulta sobre el Mismo Descriptor vs. Ruta en Disco
Una consulta de metadatos repetida sobre el descriptor ya abierto (`src_file.metadata()`) únicamente demuestra que el descriptor abierto conserva sus propiedades, pero no demuestra que la ruta original en disco (`backup_file_path`) no haya sido reemplazada por otro archivo o un enlace simbólico después de abrir dicho descriptor.

### 2.2. Implementación de Re-Verificación Independiente (Paso 9)
Para garantizar que la ruta en disco sigue vinculada al objeto que fue copiado y validado, TEMPERA ejecuta la siguiente secuencia atómica:

1. **Inspección sin seguimiento:** Se invoca `std::fs::symlink_metadata(backup_file_path)`. Si el tipo de archivo es un enlace simbólico (`is_symlink()`) o (en Windows) un punto de reanálisis (`FILE_ATTRIBUTE_REPARSE_POINT`), se rechaza de inmediato con `TemperaError::Conflict`.
2. **Apertura independiente y segura:** Se abre un nuevo descriptor independiente sobre `backup_file_path` utilizando `open_backup_source_file()`:
   - En Unix: Aplica `libc::O_NOFOLLOW`.
   - En Windows: Aplica `FILE_FLAG_OPEN_REPARSE_POINT` y `FILE_SHARE_READ`.
3. **Validación del descriptor re-abierto:** Se valida que el nuevo descriptor corresponda a un archivo regular.
4. **Comparación de identificadores nativos:**
   - **Unix:** Se compara `(st_dev, st_ino)` del descriptor re-abierto contra `(st_dev, st_ino)` del descriptor original `src_file`.
   - **Windows:** Se compara `(dwVolumeSerialNumber, nFileIndexLow/High)` del descriptor re-abierto contra los del descriptor original.
5. Si cualquiera de los identificadores difiere, el archivo en la ruta original fue reemplazado en disco (por otro archivo, por un directorio, o por desenlace y recreación). La operación aborta con `TemperaError::Conflict`.

---

## 3. CREACIÓN ATÓMICA DE DIRECTORIOS Y VALIDACIÓN DE ACL EN WINDOWS

### 3.1. Eliminación de Ventanas de Exposición
En la entrega 03B.4E, la carpeta temporal se creaba con `fs::create_dir_all` y posteriormente se aplicaba `SetNamedSecurityInfoW`. Esto dejaba una ventana de microsegundos donde el directorio existía con permisos heredados de `%TEMP%`.

En la fase 03B.4F:
- Se utiliza la API nativa de Win32 `CreateDirectoryW` pasando un puntero a `SECURITY_ATTRIBUTES` cuyo `lpSecurityDescriptor` fue pre-generado mediante `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
- La carpeta nace atómicamente con la DACL protegida desde su primer instante de existencia en el sistema de archivos NTFS.

### 3.2. Definición y Significado de la Cadena SDDL
La cadena SDDL aplicada es:
```text
D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
```
Desglose técnico de componentes:
- `D:P`: **Protected DACL**. Deshabilita incondicionalmente la herencia de permisos desde el directorio padre (`%TEMP%`). Los permisos de otros usuarios o grupos locales presentes en `%TEMP%` no se heredan.
- `(A;OICI;FA;;;OW)`:
  - `A`: Access Allowed (Permitir).
  - `OI`: Object Inherit (Los archivos creados dentro heredan este permiso).
  - `CI`: Container Inherit (Los subdirectorios creados dentro heredan este permiso).
  - `FA`: File All / Full Access (`FILE_ALL_ACCESS`).
  - `OW`: **Owner Rights SID (`S-1-3-4`)**.
    *Significado preciso:* En SDDL, `OW` no es un SID numérico estático asignado a un usuario específico, sino el SID bien conocido de derechos del propietario introducido en Windows Vista (`SECURITY_OWNER_RIGHTS_RID`). Otorga Full Access al usuario que crea el objeto (el cual se convierte en su propietario). Esto garantiza portabilidad total sin requerir consultar el SID explícito de la cuenta en cada ejecución.
- `(A;OICI;FA;;;SY)`: Full Access para la cuenta **Local SYSTEM (`S-1-5-18`)**.
- `(A;OICI;FA;;;BA)`: Full Access para el grupo **Builtin Administrators (`S-1-5-32-544`)**.

Cualquier otro usuario (incluyendo usuarios estándar locales o miembros del grupo `Users` o `Everyone`) carece de permisos de lectura, escritura, ejecución o listado sobre la estructura temporal.

---

## 4. PROPIEDAD Y EXCLUSIÓN MUTUA DE TEMPORALES (`verify.lock`)

### 4.1. Limitación del Criterio de Antigüedad
Depender únicamente de que un directorio tenga más de 15 minutos para eliminarlo es defectuoso: una verificación de un respaldo de varios gigabytes o ejecutándose en un hardware con disco lento puede legítimamente exceder los 15 minutos de procesamiento.

### 4.2. Protocolo de Bloqueo Exclusivo por Ejecución
1. Cada verificación crea un subdirectorio temporal único `tempera_backup_verify_<uuid>`.
2. Inmediatamente crea un archivo testigo de bloqueo: `verify.lock`.
3. **Mecanismo por plataforma:**
   - **Unix:** Se abre con modo `0o600` y se adquiere un bloqueo exclusivo consultivo `libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB)`.
   - **Windows:** Se abre con `share_mode = 0` (exclusividad total a nivel kernel: deniega lectura, escritura y eliminación concurrentes).
4. El descriptor de `verify.lock` permanece abierto en la estructura `TempVerificationGuard` durante todo el ciclo de vida de la verificación.
5. **Comportamiento ante caídas:** Si el proceso es terminado de forma forzada (`kill -9`, pánico, caída de energía), el kernel del sistema operativo cierra automáticamente los descriptores abiertos y libera el bloqueo.

### 4.3. Algoritmo de Limpieza Segura (`cleanup_stale_verification_temps`)
Al escanear el directorio temporal del sistema:
1. Se descartan de forma estricta los enlaces simbólicos y puntos de reanálisis (`symlink_metadata`).
2. Si el directorio posee `verify.lock`:
   - Se intenta adquirir el bloqueo exclusivo de forma no bloqueante (`try_acquire_cleanup_lock`).
   - **Si el bloqueo NO puede adquirirse:** El directorio está siendo utilizado por una verificación activa. **Se preserva incondicionalmente, incluso si su antigüedad supera los 15 minutos (o varias horas).**
   - **Si el bloqueo SÍ puede adquirirse:** Significa que ninguna verificación activa lo tiene abierto (el proceso terminó o murió). Se comprueba que la identidad del directorio no haya cambiado y se procede a su eliminación segura.
3. Si el directorio no posee `verify.lock` (ej. residuo heredado): solo se elimina si su antigüedad supera los 15 minutos.

---

## 5. SEPARACIÓN TRANSPARENTE DE GARANTÍAS Y LIMITACIONES

### 5.1. Garantías Demostradas
- Apertura atómica sin seguimiento de enlaces simbólicos (`O_NOFOLLOW` en Unix, `FILE_FLAG_OPEN_REPARSE_POINT` en Windows).
- Creación atómica de directorios temporales con DACL protegida en Windows mediante `CreateDirectoryW` y `SECURITY_ATTRIBUTES`.
- Exclusión obligatoria a nivel de kernel en Windows contra procesos concurrentes que intenten abrir handles de escritura (`FILE_SHARE_READ`).
- Detección determinista de cualquier modificación out-of-band mediante Two-Pass SHA-256 y metadatos de descriptor.
- Detección determinista de reemplazo de la ruta original en disco mediante apertura independiente y validación de inodo / file_index.
- Exclusión mutua de temporales activos: una verificación activa nunca es eliminada por la rutina de limpieza pasiva.
- Recuperación y eliminación segura de temporales huérfanos dejados por procesos caídos.
- Rechazo absoluto de traversals mediante enlaces simbólicos durante la limpieza de temporales.

### 5.2. Garantías Condicionadas
- **Sistemas de archivos compatibles:** Se asume que el sistema de archivos subyacente soporta identificadores de inodo estables en Unix (POSIX) o números de serie de volumen e índices de archivo de 64 bits en Windows (NTFS / ReFS).
- **Entorno cooperativo en Unix:** En macOS y Linux, el bloqueo a nivel de archivo es consultivo (`flock`). La exclusión obligatoria de apertura depende de la política de permisos del archivo en el sistema de archivos. Sin embargo, la detección de cualquier mutación no cooperativa está plenamente garantizada por la verificación criptográfica Two-Pass SHA-256.

### 5.3. Limitaciones Conocidas
- **Administradores Locales:** Cuentas con privilegios administrativos (`root` en Unix, `SYSTEM` o administradores con `SeBackupPrivilege` / `SeDebugPrivilege` en Windows) pueden suspender procesos, alterar descriptores o leer memoria física.
- **Sistemas de archivos de red no conformes (NFS v2/v3, SMB con monturas anómalas):** Pueden presentar inconsistencias en los índices de archivo o no propagar bloqueos consultivos.

### 5.4. Escenarios No Probados en Esta Fase
- Manipulación de archivos a través de DMA físico o controladores de disco maliciosos.
- Fallos de memoria ECC o corrupción de hardware durante la ejecución en memoria RAM.
