# MATRIZ INTEGRAL DE SEGURIDAD Y CONTROL DE ACCESO IPC (PROMPT 03B.4C)
**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Fase:** 03B.4C — Cierre de consistencia del catálogo RBAC, política de ubicación desconocida e integridad de respaldos y migración  
**Fecha:** 2026-11-29  
**Principios Rectores:** Denegación por defecto (*fail closed*), mínimo privilegio estricto, aislamiento territorial jerárquico, denegación de acceso a registros sin acreditación de ubicación histórica (`LOCATION_UNKNOWN`), mitigación de TOCTOU en apertura de archivos de respaldo y trazabilidad criptográfica inmutable.

---

## 1. RESUMEN EJECUTIVO Y UNIFICACIÓN DE ARQUITECTURA IPC

El sistema TEMPERA expone exactamente **23 comandos IPC** a través de la macro `tauri::generate_handler!`. La auditoría técnica de la entrega 03B.4C resolvió las discrepancias documentales previas y formalizó las siguientes políticas y garantías verificadas:

1. **Unificación Canónica del Catálogo de Permisos:**
   - La entrega anterior (03B.4B) introdujo inadvertidamente en su matriz documental los identificadores `temperatures:create`, `temperatures:read` y unificó bajo `equipment:read` consultas de áreas y termómetros.
   - En el código Rust real (`src/auth/rbac/catalog.rs`) y en el esquema persistente (`004_rbac_subsystem.sql`), los identificadores canónicos aprobados son:
     - `measurements:create` (Operación de registro de temperatura)
     - `measurements:read` (Consulta de lecturas)
     - `areas:read` (Consulta de áreas institucionales)
     - `equipment:read` (Consulta de equipos de frío por área)
     - `measurement_points:read` (Consulta de termómetros y puntos de medición)
   - `temperatures:create` y `temperatures:read` **no existen** en el catálogo ni en la base de datos y fueron purgados de toda referencia.

2. **Política Definitiva de Ubicación Histórica Desconocida (`LOCATION_UNKNOWN`):**
   - Una asignación operativa actual a un equipo (`EQUIPMENT`) o termómetro (`POINT`) no acredita custodia histórica sobre periodos en los cuales el equipo estuvo en ubicaciones no documentadas.
   - Si la ubicación histórica en el momento de la medición o del incidente no puede acreditarse en `equipment_location_history` (`loc.area_id IS NULL`), el acceso queda **estrictamente restringido a `GLOBAL` (`SUPERADMIN`)**.
   - Los alcances `FACILITY`, `AREA`, `EQUIPMENT` y `POINT` quedan **denegados** para todo registro con ubicación desconocida, evitando filtraciones de datos entre sedes o custodias anteriores.
   - Esta política se aplica de forma homogénea en:
     - `get_recent_records` (lecturas excluidas)
     - `get_recent_incidents` (incidentes excluidos)
     - `get_system_stats` (conteos `records_today_count` y `active_incidents_count` no contabilizan registros fuera de alcance o con ubicación desconocida)
     - `resolve_target_hierarchy` (falla con `Unauthorized` para `TargetResource::HistoricalReading` sin ubicación).

3. **Protección Endurecida contra TOCTOU y Sustitución de Respaldos:**
   - `check_backup_integrity` y `verify_backup_integrity` protegen el flujo de apertura de archivos de respaldo mediante:
     1. Prohibición estricta de secuencias `..`.
     2. Validación de extensión permitida (`.db`, `.bak`, `.sqlite`) insensible a mayúsculas/minúsculas.
     3. Comprobación mediante `symlink_metadata` de que el archivo **no es un enlace simbólico** y **es un archivo regular** (rechazo explícito de directorios con extensión `.db` y FIFOs/sockets).
     4. Canonicalización forzada y comprobación estricta de pertenencia dentro de `backup_dir_canon`.
     5. Apertura previa de descriptor de lectura de bajo nivel (`File::open`) con validación de metadatos en el descriptor abierto antes de abrir la conexión SQLite con `SQLITE_OPEN_READONLY | SQLITE_OPEN_URI`.
     6. Reconocimiento técnico honesto de los límites del sistema de archivos del host frente a procesos locales concurrentes con privilegios equivalentes.

4. **Matriz de Inspección de Usuarios con Múltiples Alcances (`validate_actor_can_inspect_user`):**
   - Un actor solo puede inspeccionar a usuarios de rango inferior si **todos** los alcances activos del usuario objetivo están cubiertos por los alcances del actor.
   - Si el usuario objetivo posee un alcance fuera de la jurisdicción del administrador (alcances mixtos), la consulta se deniega por completo (`Unauthorized`), impidiendo fuga de información de ámbitos no autorizados.
   - Si el administrador actor no posee ningún alcance activo (0 asignaciones activas) y no es Superadmin, carece de jurisdicción territorial y no puede inspeccionar a ningún otro usuario.
   - Los alcances revocados o inactivos (`is_active = 0`) no bloquean la inspección de usuarios cuyos alcances activos vigentes están cubiertos.
   - La auto-inspección siempre está permitida.

---

## 2. MATRIZ DE SEGURIDAD DE LOS 23 COMANDOS IPC

A continuación se detalla la correspondencia exacta entre cada comando registrado en `tauri::generate_handler!`, su permiso canónico en `PERMISSIONS_CATALOG`, sus validaciones y sus pruebas verificables:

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
| 10 | `commands::system::check_backup_integrity` | `backups:read` | Archivo de respaldo en disco | Restringido exclusivamente a `GLOBAL` / `SUPERADMIN` | N/A (Operación administrativa centralizada) | Superadmin | `test_15`, `test_23`, `test_24`, `test_26` |
| 11 | `commands::auth::verify_credentials` | *Público (Pre-auth)* | Verificación de credenciales | N/A (Mitigación temporal con hash dummy en cuentas inexistentes) | N/A | Público | `test_01` a `test_30` (suite auth) |
| 12 | `commands::auth::login` | *Público (Pre-auth)* | Autenticación y creación de sesión | N/A (Argon2id, CSPRNG, hash SHA-256 en DB, rate-limiting) | N/A | Público | `test_a` a `test_i` (suite session) |
| 13 | `commands::auth::validate_session` | *Autenticado* | Sesión activa del usuario | Identidad del token autenticado; valida expiración y cuarentena | N/A | Autenticado (Cualquier rol válido) | `test_d`, `test_e`, `test_g` |
| 14 | `commands::auth::logout` | *Autenticado* | Cierre voluntario de sesión | Revocación inmediata del token en DB; idempotente | N/A | Autenticado (Cualquier rol válido) | `test_f` |
| 15 | `commands::rbac::get_roles` | `roles:read` | Catálogo de roles canónicos | N/A (Catálogo público para usuarios autenticados autorizados) | N/A | Superadmin, Administrator, Auditor | `test_02`, `test_24` |
| 16 | `commands::rbac::get_permissions_catalog` | `permissions:read` | Catálogo de permisos tipados | N/A (Catálogo de permisos canónicos del sistema) | N/A | Superadmin, Administrator, Auditor | `test_01`, `test_24` |
| 17 | `commands::rbac::get_user_authorization` | `roles:read` | Perfil y alcances del usuario | Subordinados en jurisdicción (`validate_actor_can_inspect_user`) o propio | N/A | Superadmin, Administrator, Auditor | `test_06`, `test_21`, `test_27` |
| 18 | `commands::rbac::assign_user_role` | `roles:assign` | Rol de usuario objetivo | Jerarquía estricta contra escalamiento; anti-auto-modificación | N/A | Superadmin, Administrator | `test_05`, `test_16` |
| 19 | `commands::rbac::assign_user_scope` | `roles:assign` | Alcances del usuario objetivo | Alcance asignado debe estar estrictamente dentro del alcance del actor | N/A | Superadmin, Administrator | `test_05`, `test_06`, `test_22` |
| 20 | `commands::rbac::revoke_user_scope` | `roles:assign` | Alcance existente de usuario | Alcance a revocar debe estar dentro de la jurisdicción del actor | N/A | Superadmin, Administrator | `test_06`, `test_22`, `test_27` |
| 21 | `commands::rbac::get_authorization_history` | `audit:read` | Historial forense de privilegios | Subordinados en jurisdicción (`validate_actor_can_inspect_user`) o propio | N/A | Superadmin, Administrator, Auditor | `test_07`, `test_21`, `test_27` |
| 22 | `commands::rbac::revoke_user_role` | `roles:assign` | Rol de usuario objetivo | Rango inferior estricto; protección obligatoria del último Superadmin | N/A | Superadmin, Administrator | `test_05`, `test_16` |
| 23 | `commands::rbac::update_role_permissions` | `permissions:assign` | Matriz de permisos de roles | Restringido exclusivamente a `SUPERADMIN` | N/A | Superadmin | `test_17`, `test_24` |

---

## 3. POLÍTICA DEFINITIVA DE `LOCATION_UNKNOWN`

### 3.1. Escenario Auditado
1. Un equipo pertenece inicialmente a la Sede Alpha / Área 1.
2. Se registran lecturas históricas.
3. El equipo es transferido o se omite el registro temporal de ubicación en `equipment_location_history`.
4. El registro histórico queda con `loc.area_id IS NULL` en el LEFT JOIN de resolución temporal.
5. Posteriormente, el equipo se traslada a la Sede Beta / Área 2 y un operador recibe alcance sobre `EQUIPMENT` o `POINT`.

### 3.2. Decisión y Regla de Autorización
- **Regla:** Ningún usuario no global puede inferir ni acceder a registros históricos cuya ubicación no esté documentada y acreditada en `equipment_location_history`.
- **Implementación SQL:**
```sql
WHERE r.is_deleted = 0
  AND (?1 = 1 OR (
      loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
          SELECT 1 FROM user_authorization_scopes s
          WHERE s.user_id = ?2
            AND s.is_active = 1
            AND (
                s.scope_type = 'GLOBAL'
                OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
            )
      )
  ))
```
- **Resultado:** Si `loc.area_id IS NULL`, la expresión `loc.area_id IS NOT NULL` evalúa a falso, impidiendo que `EQUIPMENT`, `POINT`, `AREA` o `FACILITY` coincidan. Únicamente si `?1 = 1` (`auth_ctx.is_global()`) el registro es visible.
- **Homogeneidad:** Esta condición se aplica en `get_recent_records`, `get_recent_incidents` y en las subconsultas de agregación de `get_system_stats` (`records_today_count` y `active_incidents_count`).

---

## 4. AUDITORÍA DE LA MIGRACIÓN 005 Y DISPOSITIVOS TEMPORALES

La migración `005_location_history_temporal_integrity.sql` no altera los datos históricos preexistentes y garantiza integridad mediante cuatro triggers en SQLite:

1. `trg_equipment_location_validate_range_insert`: Rechaza inserciones con `assigned_to_utc <= assigned_from_utc`.
2. `trg_equipment_location_validate_range_update`: Rechaza actualizaciones con `assigned_to_utc <= assigned_from_utc`.
3. `trg_equipment_location_prevent_overlap_insert`: Detecta superposiciones en `[assigned_from_utc, assigned_to_utc)` usando `COALESCE(assigned_to_utc, '9999-12-31T23:59:59Z')`. Impide múltiples intervalos abiertos simultáneos para un mismo equipo.
4. `trg_equipment_location_prevent_overlap_update`: Excluye `loc.id != NEW.id` para permitir la edición de campos descriptivos (ej. `reason`) sin colisionar consigo mismo.
5. **Intervalos Adyacentes:** Permite explícitamente traslados consecutivos donde `loc1.assigned_to_utc == loc2.assigned_from_utc` debido al principio de inicio inclusivo y fin exclusivo `[T0, T1)` y `[T1, T2)`.
6. **Inmutabilidad de Migraciones Anteriores:** Las migraciones `001`, `002`, `003` y `004` permanecen intactas y sin ninguna modificación.

---

## 5. TRAZABILIDAD DE PRUEBAS DE SEGURIDAD (SUITE COMPLETA 03B.4C)

| Grupo de Pruebas | Módulo Rust | Cantidad de Pruebas | Resultado | Cobertura de Riesgos |
|---|---|---|---|---|
| Catálogo y Roles RBAC | `auth::rbac::tests` | 3 | Aprobado (100%) | `test_01`, `test_02`, `test_24`: Catálogo canónico tipado, homonimia purgada, roles canónicos. |
| Escalación y Alcances | `auth::rbac::tests` | 6 | Aprobado (100%) | `test_03`, `test_04`, `test_05`, `test_06`, `test_22`, `test_27`: Mínimo privilegio, aislamiento horizontal, prevención de auto-promoción. |
| Consultas Aisladas IPC | `auth::rbac::tests` | 5 | Aprobado (100%) | `test_10`, `test_11`, `test_12`, `test_14`, `test_25`: Filtrado territorial de áreas, equipos, termómetros y estadísticas. |
| Ubicación Histórica y No Inferencia | `auth::rbac::tests` | 3 | Aprobado (100%) | `test_13`, `test_20`, `test_25`: Traslados, no inferencia de ubicaciones pasadas, denegación estricta de `LOCATION_UNKNOWN`. |
| Respaldos y Protección TOCTOU | `auth::rbac::tests` | 3 | Aprobado (100%) | `test_15`, `test_23`, `test_26`: Restricción Superadmin, derivación de identidad, prevención de path traversal, rechazo de symlinks y directorios, apertura de descriptor previa. |
| Triggers Integridad Temporal 005 | `auth::rbac::tests` | 2 | Aprobado (100%) | `test_19`, `test_28`: Fechas invertidas, solapamientos, múltiples intervalos abiertos, transiciones adyacentes y actualizaciones descriptivas. |
| Concurrencia WAL y Revocación | `auth::rbac::tests` | 4 | Aprobado (100%) | `test_08`, `test_16`, `test_17`, `test_18`: Revocación inmediata en WAL multihilo, invalidación atómica de versión de autorización. |
| Criptografía y Cadena Forense | `auth::rbac::tests` | 2 | Aprobado (100%) | `test_07`, `test_09`: Inmutabilidad de historial, encadenamiento SHA-256 en audit_trail, cero fuga de tokens o contraseñas. |
| Suite de Autenticación y Sesiones | `auth::session_tests`, `auth::tests` | 86 | Aprobado (100%) | Ciclo de vida de sesiones, CSPRNG, expiración de 15 min y 8 h, Argon2id, lockout anti-fuerza bruta. |
| Integridad de Ciclo SQLite | `db::migration_*`, `tests` | 26 | Aprobado (100%) | Safe shutdown, checkpoints WAL, migración 001 a 005, integridad referencial y de claves foráneas. |

---

## 6. CONCLUSIONES Y CUMPLIMIENTO DE REGLAS DE ENTREGA

1. **Catálogo Canónico Unificado:** `measurements:create`, `measurements:read`, `areas:read`, `equipment:read`, `measurement_points:read` son los únicos nombres canónicos reconocidos por el sistema.
2. **Denegación por Defecto de `LOCATION_UNKNOWN`:** No se filtran datos históricos de periodos sin ubicación acreditada a usuarios con alcance a nivel de equipo o punto.
3. **Migración 005 Inalterada y Aditiva:** Comprobada en base de datos física y en memoria; migraciones 001–004 intactas.
4. **Protección Endurecida contra TOCTOU en Respaldos:** La validación de tipos regulares, el rechazo de enlaces simbólicos y la apertura previa de descriptor minimizan la ventana de carrera.
5. **Inspección Multi-Alcance Restringida:** Los usuarios con asignaciones mixtas fuera de la jurisdicción del actor están totalmente protegidos de inspección indebida.
6. **Frontend y Base de Datos Operativa Preservados:** No se implementó interfaz gráfica (STOP estricto) ni se alteraron datos de producción.
