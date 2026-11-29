# MATRIZ INTEGRAL DE SEGURIDAD Y CONTROL DE ACCESO IPC (PROMPT 03B.4E)
**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Fase:** 03B.4E — Verificación real de concurrencia, protección del archivo fuente y seguridad de temporales multiplataforma  
**Fecha:** 2026-11-29  
**Principios Rectores:** Denegación por defecto (*fail closed*), mínimo privilegio estricto, aislamiento territorial jerárquico, apertura segura inmune a TOCTOU por plataforma, verificación de inmutabilidad de dos pasadas, control estricto de ACLs en Windows y Unix, y trazabilidad inmutable.

---

## 1. RESUMEN EJECUTIVO Y AUDITORÍA DE CONCURRENCIA MULTIPLATAFORMA

La entrega 03B.4E audita y cierra de forma definitiva los riesgos de concurrencia, manipulación de enlaces y privacidad de temporales en la verificación de respaldos (`verify_backup_integrity`):

### 1.1. Diagnóstico y Eliminación de la Carrera entre `symlink_metadata` y `File::open`
- **Diagnóstico del Riesgo:** La comprobación previa con `symlink_metadata` antes de `File::open` presentaba una ventana de carrera clásica (TOCTOU): un atacante local o proceso concurrente podía sustituir un archivo regular legítimo por un enlace simbólico (o punto de reanálisis en Windows) en el lapso exacto entre ambas llamadas. Como `File::open` estándar de Rust sigue enlaces simbólicos de forma predeterminada, esto hubiese permitido inducir al proceso a abrir un archivo arbitrario del sistema operativo.
- **Solución Implementada:** Se eliminó la dependencia exclusiva en la ruta textual y en la comprobación previa. La apertura del descriptor fuente se realiza con flags de bajo nivel a nivel de kernel por plataforma:
  - **En Unix (macOS / Linux):** Se pasa la bandera `libc::O_NOFOLLOW` a través de `OpenOptionsExt::custom_flags`. Si el archivo objetivo es un enlace simbólico, la llamada al sistema `open()` falla inmediatamente en el kernel con error `ELOOP` sin desreferenciar ni abrir el destino.
  - **En Windows:** Se pasa `FILE_FLAG_OPEN_REPARSE_POINT` (`0x00200000`) a través de `OpenOptionsExt::custom_flags`. Si la ruta es un enlace simbólico o un junction (reparse point), `CreateFileW` abre el reparse point en sí mismo en lugar de seguirlo; la posterior inspección de metadatos en el handle detecta `is_symlink()` y aborta de inmediato con `Unauthorized`.
  - **Validación del Descriptor:** Una vez obtenido el descriptor, se consulta `fstat` (Unix) o `GetFileInformationByHandle` (Windows) sobre el objeto de kernel abierto, verificando `file_type().is_file()` para rechazar terminantemente directorios, FIFOs, sockets o dispositivos.

### 1.2. Protección frente a Modificaciones Concurrentes durante la Copia
- **Diagnóstico:** La simple comparación de `len` y `modified` antes y después de la copia no es suficiente frente a modificaciones que conservan el tamaño del archivo o escrituras que ocurren dentro de la misma resolución temporal del sistema de archivos (o restablecimiento malicioso de mtime).
- **Mecanismos Implementados:**
  1. **En Windows:** Apertura obligatoria con `share_mode = FILE_SHARE_READ` (`1`) a través de `OpenOptionsExt::share_mode`. Esto instruye al controlador del sistema de archivos (NTFS/ReFS) a rechazar con `ERROR_SHARING_VIOLATION` (`32`) cualquier intento de otro proceso de abrir el archivo con permisos de escritura (`GENERIC_WRITE`) o eliminación/renombrado (`DELETE`) mientras nuestro handle permanezca abierto.
  2. **En Unix:** Bloqueo consultivo compartido `flock(LOCK_SH)` para coordinar con escritores cooperativos.
  3. **Verificación de Dos Pasadas (Two-Pass Verification):** Durante la Pasada 1, se copian los bloques hacia el archivo temporal y se calcula en vuelo el hash SHA-256 (`hasher_pass1`). Inmediatamente después, se rebobina el descriptor de origen (`src_file.seek(SeekFrom::Start(0))`) y en la Pasada 2 se re-lee completamente el descriptor calculando `hasher_pass2`. Si `hash_pass1 != hash_pass2`, se detecta de forma determinista que el contenido cambió durante la copia y se aborta con `TemperaError::Conflict`.
  4. **Verificación de Identidad de Ruta en Disco:** Tras la copia, se vuelve a consultar `symlink_metadata` en la ruta de origen y se comparan los identificadores únicos de bajo nivel (`dev` e `ino` en Unix vía `MetadataExt::dev()`/`ino()`; `volume_serial_number` y `file_index` en Windows vía `MetadataExt::file_index()`). Si el archivo en disco fue desenlazado o reemplazado mientras el descriptor leía el inodo original, la discrepancia se detecta y la función aborta con `TemperaError::Conflict`.
  5. **Verificación Estructural SQLite:** La copia privada se somete a `PRAGMA integrity_check`, verificando la integridad de b-trees, punteros de página y registros de catálogo.

### 1.3. Privacidad del Directorio Temporal en Windows y Unix
- **En Windows:**
  - `std::fs::create_dir_all` hereda las ACLs del directorio superior (`%TEMP%`). Si las políticas locales o directorios compartidos conceden lectura a otros usuarios locales, la copia temporal podría ser accesible.
  - Para erradicar esta vulnerabilidad, se implementó `windows_security::set_restrictive_acl_windows(&temp_dir)`. Utilizando las APIs nativas de `advapi32.dll` (`ConvertStringSecurityDescriptorToSecurityDescriptorW` y `SetNamedSecurityInfoW`), se aplica una DACL protegida sin herencia (`D:P`) que concede Full Access (`FA`) exclusivamente a:
    - `OW` (Owner / Usuario que ejecuta el proceso TEMPERA).
    - `SY` (SYSTEM local).
    - `BA` (Builtin Administrators).
  - Ningún otro usuario local o cuenta estándar tiene permisos para listar, leer, escribir o atravesar el directorio.
  - Los archivos temporales se crean con `create_new(true)`, nombre UUIDv4 aleatorio y `share_mode = FILE_SHARE_READ | FILE_SHARE_DELETE`.
- **En Unix:**
  - El directorio temporal se restringe con modo `0o700` (`rwx------`).
  - El archivo temporal se crea con modo `0o600` (`rw-------`).

### 1.4. Ciclo de Vida y Orden de Destrucción RAII
- **Gestión de Handles:** En Windows, un archivo no puede ser eliminado si algún handle permanece abierto en el proceso sin `FILE_SHARE_DELETE`.
- La estructura `TempVerificationGuard` toma posesión directa del handle del archivo temporal (`file_handle: Option<File>`).
- En el flujo normal, antes de que SQLite abra la copia privada, `guard.close_file_handle()` cierra el handle de escritura.
- En cualquier ruta de error o pánico anticipado, `TempVerificationGuard::drop()` cierra explícitamente `file_handle` antes de llamar a `remove_file` y `remove_dir_all`, garantizando que la eliminación sea siempre exitosa en Windows y Unix.
- Tras la verificación SQLite, `drop(conn)` cierra la conexión antes de que `_guard` sea destruido.
- **Poda de Temporales Huérfanos:** Para mitigar acumulaciones por caídas abruptas del sistema (SIGKILL, fallo de energía), se implementó `cleanup_stale_verification_temps()`, que limpia pasivamente directorios de verificación creados hace más de 15 minutos, sin interferir con verificaciones activas en curso.

---

## 2. MODELO DE AMENAZAS Y GARANTÍAS EXPLÍCITAS

### 2.1. Garantías Ofrecidas por la Implementación
1. **Resistencia a TOCTOU de Symlinks/Reparse Points:** La apertura a bajo nivel con `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` garantiza que nunca se sigue un enlace simbólico, incluso si la sustitución ocurre microsegundos antes de abrir el descriptor.
2. **Exclusividad contra Escritores Concurrentes en Windows:** `FILE_SHARE_READ` bloquea a nivel de kernel cualquier escritura o eliminación concurrente por otros procesos de usuario.
3. **Detección Determinista de Mutación en Unix:** La combinación de verificación de doble pasada SHA-256 + comparación de mtime/len en el descriptor + verificación de inodo en el path detecta modificaciones concurrentes por escritores no cooperativos.
4. **Privacidad de Temporales Multiplataforma:** Solo el usuario ejecutor y el sistema tienen acceso a la copia temporal en disco (`0o700`/`0o600` en Unix; DACL protegida en Windows).
5. **Limpieza Atómica RAII:** Todos los caminos de ejecución (éxito, error de I/O, error de integridad SQLite, retorno temprano) eliminan el archivo y el directorio temporal sin dejar residuos.

### 2.2. Limitaciones Explícitas y Riesgos Residuales (No Garantías)
1. **Administradores Locales y Cuentas Privilegiadas:** Ningún mecanismo de espacio de usuario puede defenderse de administradores locales (`root` en Unix o `SYSTEM`/`Administrators` en Windows) que tengan privilegios para cerrar handles arbitrarios, inyectar código en memoria o forzar lecturas/escrituras directas en bloques de disco.
2. **Escritores No Cooperativos en Unix:** Dado que los sistemas Unix POSIX no implementan bloqueos obligatorios universales para procesos no cooperativos, no es posible "congelar" físicamente a otro proceso con permisos de escritura sobre el archivo. La garantía en Unix es de **detección y fallo seguro (fail closed con `TemperaError::Conflict`)**, no de prevención preventiva de la escritura externa.
3. **Terminación Forzada (SIGKILL / Corte de Energía):** Si el proceso es terminado mediante `kill -9` o pérdida de alimentación eléctrica, el kernel libera handles pero no ejecuta destructores de espacio de usuario (`Drop`). Para esta limitación física residual, el sistema provee la rutina de poda `cleanup_stale_verification_temps()` en el siguiente inicio.

---

## 3. MATRIZ DE SEGURIDAD DE LOS 23 COMANDOS IPC

| # | Comando IPC (`generate_handler!`) | Permiso Canónico | Recurso Protegido | Alcance Aplicable | Política `LOCATION_UNKNOWN` | Roles Predeterminados Autorizados | Pruebas Verificadas |
|---|---|---|---|---|---|---|---|
| 1 | `commands::temperature::record_temperature` | `measurements:create` | `MeasurementPoint(thermometer_id)` | Jerárquico (Punto cubierto por alcance del actor) | N/A (Evento actual con jerarquía activa) | Superadmin, Administrator, OperatorInCharge | `test_04`, `test_19`, `test_24` |
| 2 | `commands::temperature::get_recent_records` | `measurements:read` | Lecturas históricas de temperatura | Jerárquico (`GLOBAL`, `FACILITY`, `AREA`, `EQUIPMENT`, `POINT`) | **Solo GLOBAL.** Denegado a `FACILITY`, `AREA`, `EQUIPMENT` y `POINT`. | Superadmin, Administrator, OperatorInCharge, Auditor | `test_13`, `test_20`, `test_24`, `test_25` |
| 3 | `commands::equipment::get_areas` | `areas:read` | Áreas organizacionales | Jerárquico territorial (`facility_id` o `GLOBAL`) | N/A (Entidad organizacional activa) | Superadmin, Administrator, OperatorInCharge, Auditor | `test_10`, `test_24` |
| 4 | `commands::equipment::get_equipment_by_area` | `equipment:read` | `Area(area_id)` | Jerárquico (Área cubierta por alcance del actor) | N/A (Entidad organizacional activa) | Superadmin, Administrator, OperatorInCharge, Auditor | `test_11`, `test_24` |
| 5 | `commands::equipment::get_thermometers` | `measurement_points:read` | `Equipment(equipment_id)` opcional o lista | Jerárquico (Equipo cubierto o filtro por jurisdicción) | N/A (Entidad organizacional activa) | Superadmin, Administrator, OperatorInCharge, Auditor | `test_12`, `test_24` |
| 6 | `commands::system::get_system_stats` | `reports:read` | Estadísticas globales/jurisdiccionales | Filtrado por alcances activos; `db_size_bytes` = 0 si no es global | **Conteos `records_today` y `active_incidents` excluyen ubicación desconocida salvo para GLOBAL.** | Superadmin, Administrator, OperatorInCharge, Auditor | `test_14`, `test_24`, `test_25` |
| 7 | `commands::system::get_recent_incidents` | `incidents:read` | Incidentes de cadena de frío | Jerárquico (`GLOBAL`, `FACILITY`, `AREA`, `EQUIPMENT`, `POINT`) | **Solo GLOBAL.** Denegado a `FACILITY`, `AREA`, `EQUIPMENT` y `POINT`. | Superadmin, Administrator, OperatorInCharge, Auditor | `test_14`, `test_24`, `test_25` |
| 8 | `commands::system::get_recent_audits` | `audit:read` | Pista de auditoría forense | `GLOBAL` (Superadmin) o filtrado territorial estricto | N/A (Eventos de auditoría de entidades de jurisdicción) | Superadmin, Administrator, Auditor | `test_09`, `test_14`, `test_24` |
| 9 | `commands::system::trigger_backup` | `backups:create` | Base de datos SQLite física | Restringido exclusivamente a `GLOBAL` / `SUPERADMIN` | N/A (Operación administrativa centralizada) | Superadmin | `test_15`, `test_23`, `test_24` |
| 10 | `commands::system::check_backup_integrity` | `backups:read` | Archivo de respaldo en disco | Restringido exclusivamente a `GLOBAL` / `SUPERADMIN` | N/A (Apertura segura en copia privada temporal aislada) | Superadmin | `test_15`, `test_23`, `test_24`, `test_26`, `test_29`, `concurrency_1..9` |
| 11 | `commands::auth::verify_credentials` | *Público (Pre-auth)* | Verificación de credenciales | N/A (Mitigación temporal con hash dummy en cuentas inexistentes) | N/A | Público | `test_01` a `test_30` (suite auth) |
| 12 | `commands::auth::login` | *Público (Pre-auth)* | Autenticación y creación de sesión | N/A (Argon2id, CSPRNG, hash SHA-256 en DB, rate-limiting) | N/A | Público | `test_a` a `test_i` (suite session) |
| 13 | `commands::auth::validate_session` | *Autenticado* | Sesión activa del usuario | Identidad del token autenticado; valida expiración y cuarentena | N/A | Autenticado (Cualquier rol válido) | `test_d`, `test_e`, `test_g` |
| 14 | `commands::auth::logout` | *Autenticado* | Cierre voluntario de sesión | Revocación inmediata del token en DB; idempotente | N/A | Autenticado (Cualquier rol válido) | `test_f` |
| 15 | `commands::rbac::get_roles` | `roles:read` | Catálogo de roles canónicos | N/A (Catálogo institucional público para autorizados) | N/A | Superadmin, Administrator, Auditor | `test_02`, `test_24` |
| 16 | `commands::rbac::get_permissions_catalog` | `permissions:read` | Catálogo de permisos tipados | N/A (Catálogo de permisos canónicos del sistema) | N/A | Superadmin, Administrator, Auditor | `test_01`, `test_24` |
| 17 | `commands::rbac::get_user_authorization` | `users:read` *(o auto-inspección)* | Perfil y autorizaciones de usuario | Subordinados en jurisdicción (`validate_actor_can_inspect_user`) o auto-inspección | N/A | Superadmin, Administrator (jurisdicción), Operador (propio) | `test_06`, `test_21`, `test_27`, `test_30` |
| 18 | `commands::rbac::assign_user_role` | `roles:assign` | Rol de usuario objetivo | Jerarquía estricta contra escalamiento; anti-auto-modificación | N/A | Superadmin, Administrator | `test_05`, `test_16` |
| 19 | `commands::rbac::assign_user_scope` | `roles:assign` | Alcances del usuario objetivo | Alcance asignado debe estar estrictamente dentro del alcance del actor | N/A | Superadmin, Administrator | `test_05`, `test_06`, `test_22` |
| 20 | `commands::rbac::revoke_user_scope` | `roles:assign` | Alcance existente de usuario | Alcance a revocar debe estar dentro de la jurisdicción del actor | N/A | Superadmin, Administrator | `test_06`, `test_22`, `test_27` |
| 21 | `commands::rbac::get_authorization_history` | `audit:read` | Historial forense de privilegios | Subordinados en jurisdicción (`validate_actor_can_inspect_user`) o propio | N/A | Superadmin, Administrator, Auditor | `test_07`, `test_21`, `test_27` |
| 22 | `commands::rbac::revoke_user_role` | `roles:assign` | Rol de usuario objetivo | Rango inferior estricto; protección obligatoria del último Superadmin | N/A | Superadmin, Administrator | `test_05`, `test_16` |
| 23 | `commands::rbac::update_role_permissions` | `permissions:assign` | Matriz de permisos de roles | Restringido exclusivamente a `SUPERADMIN` | N/A | Superadmin | `test_17`, `test_24` |

---

## 4. TRAZABILIDAD DE PRUEBAS DE CONCURRENCIA Y RESPALDOS (03B.4E)

| Prueba | Objetivo Verificado | Mecanismo Comprobado | Resultado |
|---|---|---|---|
| `test_concurrency_1` | Sustitución por enlace simbólico antes de `open` | Rechazo inmediato vía `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` sin abrir el archivo objetivo | **Aprobado** |
| `test_concurrency_2` | Sustitución del archivo en disco tras abrir descriptor | Detección de cambio de `dev`/`ino` o `volume_serial`/`file_index` en la ruta de origen | **Aprobado** |
| `test_concurrency_3` | Modificación de contenido durante la copia | Detección mediante verificación de dos pasadas SHA-256 (`hash_pass1 != hash_pass2`) | **Aprobado** |
| `test_concurrency_4` | Truncamiento del archivo fuente durante la copia | Detección inmediata por discrepancia en conteo de bytes copiados (`copied_bytes != expected_len`) | **Aprobado** |
| `test_concurrency_5` | Modificación conservando el mismo tamaño | Detección determinista por verificación de dos pasadas criptográficas y mtime | **Aprobado** |
| `test_concurrency_6` | Fallo intencional de I/O durante la copia | Aborto seguro y limpieza atómica de archivos y directorio temporal vía RAII | **Aprobado** |
| `test_concurrency_7` | Apertura de archivo que no es SQLite válido | Error de integridad SQLite capturado y limpieza garantizada de la copia temporal | **Aprobado** |
| `test_concurrency_8` | Retornos tempranos controlados | Verificación de que ningún handle queda abierto y el archivo fuente se puede eliminar/editar libremente | **Aprobado** |
| `test_concurrency_9` | Poda de temporales huérfanos | Eliminación segura de carpetas temporales obsoletas (>15 min) preservando temporales activos | **Aprobado** |
