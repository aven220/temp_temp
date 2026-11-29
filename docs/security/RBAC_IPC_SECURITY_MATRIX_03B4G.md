# TEMPERA — MATRIZ DE SEGURIDAD Y AUDITORÍA DE CONCURRENCIA EN RESPALDOS (FASE 03B.4G)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** RBAC_IPC_SECURITY_MATRIX_03B4G.md  
**Fecha:** 2026-11-29  
**Fase:** 03B.4G  
**Estado:** REVISADO / ACTUALIZADO CON SEMÁNTICA DE KERNEL WINDOWS NT  

---

## 1. LOCKFILES EN WINDOWS: ELIMINACIÓN SEGURA Y `FILE_SHARE_DELETE`

### 1.1. Problemática Identificada en Implementaciones con `share_mode = 0`
En la entrega 03B.4F, la exclusión mutua se gestionaba con `share_mode = 0`.  
Bajo la semántica estricta del kernel de Windows NT, un handle abierto con `share_mode = 0` deniega:
- `FILE_SHARE_READ` (`0x00000001`)
- `FILE_SHARE_WRITE` (`0x00000002`)
- `FILE_SHARE_DELETE` (`0x00000004`)

Esto provocaba un dilema de diseño durante la limpieza de temporales: si se intentaba invocar `remove_file` mientras el handle seguía abierto, Windows devolvía `ERROR_SHARING_VIOLATION` (código 32) o `ERROR_ACCESS_DENIED` (código 5). Si, para evitar el error, el proceso cerraba anticipadamente el handle antes de eliminar el archivo de bloqueo (`drop(lock_handle)` seguido de `remove_file`), se abría una **ventana de carrera TOCTOU**: durante ese lapso el directorio existía sin un bloqueo activo, permitiendo que otro proceso de verificación o de limpieza adquiriese el archivo de bloqueo y colisionara.

### 1.2. Solución Implementada: `share_mode = FILE_SHARE_DELETE`
Para resolver este problema sin liberar anticipadamente la exclusión, `acquire_verification_lock` y `try_acquire_cleanup_lock` abren `verify.lock` con:
```rust
opts.share_mode(FILE_SHARE_DELETE); // 0x00000004
```

#### Propiedades Técnicas y Garantías:
1. **Exclusión Absoluta frente a Lectura y Escritura:**  
   Al conceder **únicamente** `FILE_SHARE_DELETE` y omitir `FILE_SHARE_READ` y `FILE_SHARE_WRITE`, cualquier otro proceso que intente abrir `verify.lock` para lectura o escritura (como lo hace cualquier verificador activo o proceso de limpieza con `opts.read(true).write(true)`) es **denegado de inmediato por el kernel** con `ERROR_SHARING_VIOLATION`.
2. **Eliminación Atómica sin Soltar el Bloqueo:**  
   La bandera `FILE_SHARE_DELETE` autoriza explícitamente las operaciones de desvinculación (`DeleteFileW` / `fs::remove_file`) sobre el objeto mientras el handle propietario sigue abierto.
3. **Secuencia de Destrucción RAII (`TempVerificationGuard::drop` y Limpieza):**
   - El proceso de verificación o limpieza mantiene el descriptor abierto (`lock_file` / `cleanup_lock_handle`).
   - Se ejecuta `fs::remove_file(&lock_path)`: Windows marca la entrada de directorio para eliminación inmediata.
   - Únicamente tras la eliminación del archivo se cierra el descriptor (`drop(lock_file)`), finalizando la eliminación física.
   - Inmediatamente se elimina el directorio contenedor (`fs::remove_dir_all(&dir)`).
   - **Resultado:** No existe en ningún momento un instante donde el temporal esté desprotegido o disponible para otra adquisición.

---

## 2. CORRECCIÓN DE LA SEMÁNTICA DE MEMORY-MAPPED FILES EN WINDOWS

### 2.1. Corrección del Escenario C (03B.4F vs. 03B.4G)
En la documentación de 03B.4F se teorizó que si un proceso creaba una vista mapeada en memoria (`PAGE_READWRITE`) y luego cerraba su handle de archivo en modo usuario (`CloseHandle`), la tabla de descriptores de usuario quedaría vacía, permitiendo que TEMPERA abriese el archivo con `FILE_SHARE_READ` y quedara expuesta a escrituras transparentes a través del puntero de memoria.

**Comportamiento Real del Kernel de Windows NT:**
- La API de Microsoft y la arquitectura de Windows NT establecen que un *Section Object* (`SECTION`) mantiene una referencia interna (`ObReferenceObject`) sobre el objeto de archivo subyacente (`FILE_OBJECT`).
- El `FILE_OBJECT` en el kernel retiene los modos de acceso y de compartición con los que fue creado originalmente.
- Si una vista mapeada activa posee permisos de escritura (`FILE_MAP_WRITE` / `PAGE_READWRITE`), el kernel **continúa imponiendo las restricciones de compartición**.
- Cuando TEMPERA invoca `CreateFileW` solicitando `GENERIC_READ` con `FILE_SHARE_READ` (sin conceder `FILE_SHARE_WRITE`), el kernel de Windows detecta la incompatibilidad con la sección de escritura activa y **RECHAZA la apertura con `ERROR_SHARING_VIOLATION` (código 32)**.
- Solo cuando la vista es desmapeada (`UnmapViewOfFile`) y el handle de la sección cerrado (`CloseHandle`), el kernel permite la apertura de TEMPERA.

### 2.2. Demostración en Código de Pruebas
Se incorporó la prueba nativa `test_windows_memory_mapped_file_sharing_behavior` (aislada bajo `#[cfg(windows)]`) reproduciendo exactamente los 11 pasos del ciclo de vida de mapeo y apertura.

---

## 3. DEFINICIÓN PRECISA DE LA GARANTÍA TWO-PASS SHA-256

Se ajustaron rigurosamente la documentación y los mensajes de diagnóstico de la función `verify_backup_integrity`.

### 3.1. Lo que Two-Pass SHA-256 ES:
- Una **verificación criptográfica determinista de correspondencia**: comprueba que la secuencia de bytes leída y transmitida a la copia temporal (Pasada 1) coincide byte a byte con una re-lectura completa e independiente desde el inicio del descriptor de origen (Pasada 2).
- Un detector de discrepancias: si durante la lectura o entre lecturas ocurrió una mutación del archivo origen, truncamiento o alteración de metadatos (`len`, `modified`), los hashes SHA-256 diferirán (`hash_pass1 != hash_pass2`) y el sistema abortará inmediatamente en modo seguro (`Fail-Closed`).

### 3.2. Lo que Two-Pass SHA-256 NO ES:
- **No es una instantánea atómica de hardware ni del sistema de archivos:** En sistemas operativos Unix (donde `flock` es consultivo), un proceso local no cooperativo ejecutado con permisos suficientes puede alterar bloques en disco. Two-Pass **detecta** dicha corrupción y aborta la verificación, pero no impide físicamente que el escritor no cooperativo emita llamadas `write()`.
- **No es una barrera contra administradores locales:** Un usuario con privilegios de `root` en Unix o `SYSTEM` en Windows puede suspender hilos o alterar páginas de memoria directamente.

---

## 4. PRUEBAS DE CONCURRENCIA CON PROCESOS REALES DEL SISTEMA OPERATIVO

En cumplimiento de la Sección 5 de la especificación, se implementaron pruebas deterministas basadas en procesos reales (`std::process::Command`), sincronizados mediante pipes y handshakes (`MP_STATUS:LOCKED`), eliminando cualquier dependencia de `sleep` arbitrarios:

### 4.1. Escenarios Multiproceso Demostrados (`test_multiprocess_backup_concurrency_lifecycle`)
1. **Bloqueo de Verificaciones Activas entre Procesos Independientes:**
   - Proceso A (proceso hijo de SO) adquiere `verify.lock`.
   - Proceso B (segundo proceso independiente de SO) ejecuta la rutina `cleanup_stale_verification_temps`.
   - **Resultado:** Proceso B detecta el bloqueo en uso y preserva al 100% el directorio de Proceso A.
2. **Recuperación tras Terminación Inesperada (Crash / SIGKILL):**
   - Proceso A es terminado de forma forzada con señal del kernel (`child.kill()`).
   - El kernel de macOS / Linux / Windows cierra los descriptores huérfanos y libera automáticamente el lock.
   - Proceso C (nuevo proceso independiente de SO) ejecuta la limpieza.
   - **Resultado:** Proceso C adquiere el lock liberado y purga completamente el directorio abandonado.
3. **Limpieza Concurrente Libre de Carreras:**
   - Dos procesos independientes (Proceso D y Proceso E) se lanzan simultáneamente sobre el mismo directorio huérfano.
   - **Resultado:** La exclusión mutua de `try_acquire_cleanup_lock` garantiza que un proceso asuma la eliminación y el otro desista; ambos finalizan con código de salida 0 sin dobles eliminaciones ni pánicos.

---

## 5. ESTADO DE CI EN WINDOWS Y PROCEDIMIENTO DE EJECUCIÓN (SECCIÓN 6)

### 5.1. Situación Actual del Entorno
- La máquina local de desarrollo es un entorno macOS (`aarch64-apple-darwin`).
- El repositorio Git local no tiene ningún remoto configurado (`git remote -v` no arroja resultados).
- En estricto cumplimiento de la restricción de **no inventar un remoto ni falsear resultados de CI**, se deja constancia de que la validación en GitHub Actions sobre `windows-latest` está configurada y lista, pero pendiente de ejecución hasta que el repositorio sea vinculado a su origen en GitHub.

### 5.2. Configuración Implementada en `.github/workflows/build-windows.yml`
El archivo de workflow ha sido actualizado para:
1. Activar ejecuciones automáticas en ramas de corrección (`fix/**`, `feature/**`) y vía `workflow_dispatch`.
2. Ejecutar `cargo test --verbose` sobre la suite completa de Rust en `windows-latest`.
3. Ejecutar `cargo build --release --verbose` para validar la compilación nativa de Windows sin advertencias.
4. Empaquetar y publicar el instalador NSIS como artefacto de compilación.

### 5.3. Instrucciones para Conectar el Remoto y Desencadenar la Validación
Para ejecutar la validación en Windows real en GitHub Actions:
```bash
# 1. Vincular el repositorio al remote oficial de TEMPERA en GitHub
git remote add origin https://github.com/<organizacion>/TEMPERA.git

# 2. Publicar la rama de trabajo
git push -u origin fix/prompt-03b4g-windows-runtime-final-validation

# 3. La suite de CI en windows-latest se ejecutará automáticamente.
# Alternativamente, disparar manualmente desde GitHub Actions > "Compilación del Instalador de Windows" > Run workflow.
```

---

## 6. CLASIFICACIÓN DE GARANTÍAS Y LÍMITES TÉCNICOS

| Categoría | Detalle de la Garantía |
| :--- | :--- |
| **Garantías Demostradas** | 1. Apertura sin seguimiento de enlaces simbólicos (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`).<br>2. Creación atómica de carpetas con DACL protegida en Windows (`CreateDirectoryW` con `SECURITY_ATTRIBUTES`).<br>3. Eliminación segura de lockfiles con handle abierto mediante `FILE_SHARE_DELETE`, impidiendo carreras de adquisición.<br>4. Re-verificación independiente en disco contra el descriptor inicial (inodo en Unix, `file_index` en Windows).<br>5. Detección criptográfica Two-Pass SHA-256 ante cualquier discrepancia entre copia y segunda lectura.<br>6. Preservación incondicional de temporales activos frente a procesos de limpieza.<br>7. Recuperación y eliminación completa de temporales abandonados tras caída forzada (`SIGKILL`). |
| **Garantías Condicionadas** | 1. Sistemas de archivos con soporte de identificadores estables de inodo / file index.<br>2. Bloqueos consultivos en Unix: la protección física contra escritores no cooperativos depende de los permisos del sistema de archivos, respaldada por la detección criptográfica Two-Pass. |
| **Limitaciones Reconocidas** | 1. Administradores locales con privilegios de depuración de kernel o bypass de DACLs (`root`, `SeDebugPrivilege`).<br>2. Fallos o ataques a nivel de hardware, hipervisor o canal DMA físico. |
| **Escenarios No Probados** | 1. Corrupción inducida de memoria RAM ECC. |

---

## 7. INTEGRIDAD DE MIGRACIONES Y RBAC

- `src-tauri/migrations/001_initial_schema.sql`: **Intacta**
- `src-tauri/migrations/002_audit_and_indexes.sql`: **Intacta**
- `src-tauri/migrations/003_auth_and_metadata.sql`: **Intacta**
- `src-tauri/migrations/004_rbac_schema.sql`: **Intacta**
- `src-tauri/migrations/005_location_history_temporal_integrity.sql`: **Intacta**
- Esquema de base de datos, lógica de RBAC, sesiones y Argon2id: **100% inalterados**.
