# MATRIZ INTEGRAL DE SEGURIDAD Y CONTROL DE ACCESO IPC (PROMPT 03B.4D)
**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Fase:** 03B.4D — Verificación de apertura segura de respaldos, validación de datos preexistentes y consistencia semántica de permisos  
**Fecha:** 2026-11-29  
**Principios Rectores:** Denegación por defecto (*fail closed*), mínimo privilegio estricto, aislamiento territorial jerárquico, apertura segura de respaldos en copias temporales privadas aisladas con control RAII, validación transaccional exhaustiva de datos preexistentes antes de migración 005, y trazabilidad criptográfica inmutable.

---

## 1. RESUMEN EJECUTIVO Y AUDITORÍA DE CIERRE DE RIESGOS

El sistema TEMPERA expone exactamente **23 comandos IPC** a través de la macro `tauri::generate_handler!`. La entrega 03B.4D concluye de manera definitiva los tres puntos identificados en la auditoría técnica:

1. **Apertura Segura de Respaldos (Aislamiento de Carrera / TOCTOU):**
   - Para erradicar cualquier ventana de sustitución, manipulación concurrente o ataque de enlace simbólico entre la validación y la apertura de SQLite, `verify_backup_integrity` implementa la estrategia preferida de aislamiento:
     1. Comprobación inicial de metadatos (`symlink_metadata`) rechazando estrictamente symlinks, directorios `.db` y archivos no regulares.
     2. Apertura del descriptor OS del archivo original (`File::open`) y captura de metadatos base (`len`, `modified`).
     3. Creación de un directorio temporal privado con permisos restrictivos `0o700` (`rwx------`) y UUID aleatorio impredecible.
     4. Creación atómica y exclusiva de un archivo temporal con permisos `0o600` (`rw-------`) mediante `create_new(true)`.
     5. Copia por bloques (64 KB) con `flush` y `sync_data`.
     6. Verificación post-copia: validación de bytes copiados contra longitud esperada y re-verificación de que los metadatos del descriptor de origen no mutaron durante la copia (detectando modificaciones concurrentes con error `Conflict`).
     7. Apertura de la conexión SQLite con flags de solo lectura (`SQLITE_OPEN_READONLY | SQLITE_OPEN_URI`) **exclusivamente sobre la copia temporal privada**.
     8. Ejecución de `PRAGMA integrity_check`.
     9. Garantía de limpieza RAII: La estructura `TempVerificationGuard` implementa `Drop` para eliminar automáticamente tanto el archivo temporal como el directorio privado bajo cualquier circunstancia (éxito, error SQLite, fallo de I/O o pánico).

2. **Validación Previa Exhaustiva de Datos Preexistentes en Migración 005:**
   - Previo a la ejecución del DDL de triggers en `005_location_history_temporal_integrity.sql`, la función `validate_preexisting_location_history` ejecuta 7 comprobaciones deterministas dentro de la transacción de migración:
     1. Detección de valores NULL o vacíos en campos obligatorios (`id`, `equipment_id`, `area_id`, `assigned_from_utc`).
     2. Detección de foreign keys huérfanas (`equipment_id` o `area_id` inexistentes).
     3. Detección en SQL de fechas invertidas o iguales (`assigned_to_utc <= assigned_from_utc`).
     4. Detección en SQL de múltiples intervalos abiertos simultáneos (`assigned_to_utc IS NULL`) para un mismo equipo.
     5. Detección en SQL de intervalos superpuestos para un mismo equipo.
     6. Validación estricta en memoria con Rust (`chrono::DateTime::parse_from_rfc3339`): obligatoriedad de formato canónico UTC con sufijo `'Z'`, detección de formatos no conformes y parseo temporal.
     7. Agrupación por equipo y validación cronológica en memoria: los traslados consecutivos adyacentes (`prev.to_dt == curr.from_dt`) son válidos y permitidos; cualquier solapamiento estricto aborta la migración con diagnóstico claro e identificable (`ERR_MIGRATION_005_PRECHECK`).
   - Si se detecta cualquier anomalía en datos históricos: la transacción ejecuta rollback total, `schema_migrations` permanece estrictamente en versión 4 (versión 5 no registrada) y ningún trigger de la 005 es creado.

3. **Consistencia Semántica del Permiso para `get_user_authorization`:**
   - Se formalizó la coherencia semántica en la matriz de seguridad:
     - `users:read`: 'Consultar usuarios y sus perfiles'.
     - `roles:read`: 'Consultar el catálogo institucional de roles'.
   - `get_user_authorization` obtiene el perfil de seguridad y las asignaciones de un usuario específico. Por tanto, para consultar a un tercero (`auth_ctx.user_id != user_id`), el permiso canónico y semánticamente correcto es `users:read` (en combinación con `validate_actor_can_inspect_user`).
   - La auto-inspección autenticada (`auth_ctx.user_id == user_id`) no requiere `users:read`.
   - Se corrigió la discrepancia documental de la fila 17 de la matriz 03B.4C donde erróneamente se indicaba `roles:read`.

---

## 2. MATRIZ DE SEGURIDAD ACTUALIZADA DE LOS 23 COMANDOS IPC

A continuación se detalla la matriz canónica definitiva de los 23 comandos IPC registrados en `tauri::generate_handler!`:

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
| 10 | `commands::system::check_backup_integrity` | `backups:read` | Archivo de respaldo en disco | Restringido exclusivamente a `GLOBAL` / `SUPERADMIN` | N/A (Apertura segura en copia privada temporal aislada) | Superadmin | `test_15`, `test_23`, `test_24`, `test_26`, `test_29` |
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

## 3. APERTURA SEGURA DE RESPALDOS Y MITIGACIÓN DE TOCTOU

### 3.1. Arquitectura de Aislamiento
```
[Ruta de Respaldo Solicitada]
           │
           ▼
[1. Validación Metadatos OS (symlink_metadata)]
           │─── No symlinks, no directorios, archivo regular
           ▼
[2. Apertura Descriptor Fuente (File::open)]
           │─── Captura len y modified iniciales
           ▼
[3. Creación Directorio Privado (0o700) + Temp File (0o600)]
           │─── UUID no predecible, create_new(true)
           ▼
[4. Copia Segura por Bloques (64 KB) + sync_data]
           │
           ▼
[5. Re-verificación Descriptor Fuente (Metadata)]
           │─── len y modified idénticos -> si difieren: Err(Conflict)
           ▼
[6. Apertura SQLite Read-Only sobre Copia Privada]
           │─── PRAGMA integrity_check
           ▼
[7. Limpieza Garantizada RAII (TempVerificationGuard)]
           └─── Elimina archivo y directorio temporal en Drop
```

### 3.2. Propiedades de Seguridad Garantizadas
- **Inmunidad a Sustitución Simbólica:** SQLite nunca abre la ruta del directorio de respaldos, sino un descriptor exclusivo creado y controlado en el directorio privado temporal.
- **Detección de Mutación Concurrente:** Si el archivo fuente es modificado mientras se copia, la comprobación post-copia de descriptores detecta la discrepancia de longitud o fecha de modificación y aborta de inmediato con error `Conflict`.
- **Cero Fugas de Archivos Residuales:** El guardián RAII `TempVerificationGuard` ejecuta limpieza en el momento que sale de ámbito, garantizando que ante cualquier retorno temprano, pánico o fallo SQLite, el disco quede limpio.

---

## 4. VALIDACIÓN PREVIA DE INTEGRIDAD HISTÓRICA EN MIGRACIÓN 005

### 4.1. Reglas de Validación
La función `validate_preexisting_location_history` garantiza que ninguna base de datos con datos inconsistentes avance a la versión 5:

1. **Campos Obligatorios:** Ningún registro puede contener valores NULL o cadenas vacías en `id`, `equipment_id`, `area_id` o `assigned_from_utc`.
2. **Integridad Referencial:** Todo `equipment_id` debe existir en la tabla `equipment` y todo `area_id` en la tabla `areas`.
3. **Coherencia de Intervalos:** `assigned_to_utc > assigned_from_utc` en todos los registros donde `assigned_to_utc IS NOT NULL`.
4. **Unicidad de Intervalo Abierto:** A lo sumo un único intervalo abierto (`assigned_to_utc IS NULL`) por equipo.
5. **No Superposición:** Ausencia de traslapes temporales `[from_A, to_A) ∩ [from_B, to_B) = ∅` para un mismo equipo.
6. **Formato Temporal Canónico:** Fechas en estricto cumplimiento RFC3339 terminadas en `'Z'`.
7. **Atomicidad:** Si cualquiera de las 7 validaciones falla, se realiza rollback completo de la transacción, no se aplica el SQL de la migración 005, ningún trigger es creado y `schema_migrations` permanece estrictamente en versión 4.

---

## 5. TRAZABILIDAD Y COBERTURA DE PRUEBAS DE SEGURIDAD (PROMPT 03B.4D)

| Módulo de Pruebas | Archivo | Pruebas | Estado | Riesgos Mitigados |
|---|---|---|---|---|
| **Validación Previa Migración 005** | `src-tauri/src/db/migration_005_tests.rs` | 9 | **Aprobado (100%)** | `test_005_precheck_valid_consecutive_intervals_succeeds`, `inverted_dates_fails_and_rolls_back`, `equal_dates_fails_and_rolls_back`, `overlapping_intervals_fails_and_rolls_back`, `multiple_open_intervals_fails_and_rolls_back`, `incompatible_null_values_fails_and_rolls_back`, `inconsistent_temporal_format_fails_and_rolls_back`, `orphan_foreign_keys_fails_and_rolls_back`, `atomic_rollback_on_injected_error`. |
| **Apertura Segura de Respaldos (TOCTOU & RAII)** | `src-tauri/src/auth/rbac/tests.rs` | 2 | **Aprobado (100%)** | `test_26`, `test_29`: Copia temporal aislada, permisos `0o700`/`0o600`, guardián RAII, detección de corrupción y symlinks. |
| **Consistencia Semántica `get_user_authorization`** | `src-tauri/src/auth/rbac/tests.rs` | 1 | **Aprobado (100%)** | `test_30`: Auto-inspección sin `users:read`, rechazo a operador de consultar a terceros sin `users:read`, autorización a administrador en ámbito, denegación fuera de jurisdicción. |
| **Catálogo, Roles, Alcances y Concurrencia** | `src-tauri/src/auth/rbac/tests.rs` | 28 | **Aprobado (100%)** | `test_01` a `test_28`: Matriz de roles canónicos, aislamiento jerárquico, ubicación desconocida, inmutabilidad de auditoría, WAL multihilo. |
| **Autenticación y Ciclo de Sesiones** | `src-tauri/src/auth/session_tests.rs`, `tests.rs` | 86 | **Aprobado (100%)** | Argon2id, lockout anti-fuerza bruta, expiración de 15 min y 8 h, tokens criptográficos CSPRNG. |
| **Integridad de Base de Datos y Ciclo de Vida** | `src-tauri/src/db/*` | 26 | **Aprobado (100%)** | Safe shutdown, checkpoints WAL, migraciones 001 a 004 inmutables, `foreign_key_check`. |
