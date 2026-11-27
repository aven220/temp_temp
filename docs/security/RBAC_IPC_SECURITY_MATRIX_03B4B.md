# MATRIZ INTEGRAL DE SEGURIDAD Y CONTROL DE ACCESO IPC (PROMPT 03B.4B)
**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Fase:** 03B.4B — Auditoría de seguridad y cierre de riesgos RBAC  
**Fecha:** 2026-11-27  
**Principios Rectores:** Denegación por defecto (*fail closed*), mínimo privilegio, aislamiento territorial estricto, no inferencia de ubicación histórica y trazabilidad criptográfica inmutable.

---

## 1. RESUMEN EJECUTIVO Y ARQUITECTURA DE SEGURIDAD IPC

El sistema TEMPERA expone 23 comandos IPC a través del puente Tauri. Cada comando opera bajo las siguientes garantías verificadas:
1. **Autenticación Fuerte:** Los comandos protegidos exigen un token de sesión criptográfico (CSPRNG, 256 bits de entropía).
2. **Autorización Granular Atómica:** La autorización se valida en Rust antes de invocar la lógica de negocio, verificando permiso formal en catálogo, matriz institucional persistida y vigencia de la versión de autorización (`authorization_version`).
3. **Aislamiento Territorial Jerárquico (RBAC):** Las consultas y mutaciones filtran recursos según los alcances organizacionales asignados (`GLOBAL`, `FACILITY`, `AREA`, `EQUIPMENT`, `POINT`).
4. **Ubicación Histórica Determinista (Sin Inferencias):** Las lecturas y estadísticas históricas se resuelven exclusivamente mediante intervalos temporales confirmados `[assigned_from_utc, assigned_to_utc)`. Si la ubicación histórica es desconocida (`LOCATION_UNKNOWN`), los usuarios con alcance parcial no pueden acceder al registro.
5. **Mitigación de Temporización en Autenticación:** El cálculo con hash dummy reduce drásticamente las discrepancias temporales en login, documentándose como mitigación práctica de ingeniería y no como garantía teórica de tiempo constante absoluto.
6. **Protección de Identidad y Rutas:** Prohibición estricta de secuencias de path traversal (`..`), resolución canónica forzada contra directorios autorizados y derivación estricta de la identidad responsable desde el contexto de sesión.

---

## 2. MATRIZ DE SEGURIDAD DE LOS 23 COMANDOS IPC

### 1. `record_temperature`
- **Archivo y función Rust:** `src-tauri/src/commands/temperature.rs` -> `record_temperature`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `temperatures:create`
- **Rol y jerarquía:** Operador, Supervisor, Administrador o Superadmin (con permiso asignado).
- **Validación de recurso y alcance:** Punto de medición (`TargetResource::MeasurementPoint(thermometer_id)`). Valida que el termómetro pertenezca a un equipo y área cubiertos por los alcances activos del usuario.
- **Validaciones de entrada:** Valor de temperatura numérico válido, timestamp ISO 8601 UTC, notas sanitizadas.
- **Sin autenticar / Token inválido:** Retorna error de autenticación (`Unauthorized`). No ejecuta inserción.
- **No autorizado / Sin permiso:** Retorna `Unauthorized` y registra intento denegado en `audit_trail`.
- **Fuera de alcance:** Deniega con `Unauthorized` (`RESOURCE_OUT_OF_SCOPE`). No revela existencia del termómetro.
- **Protección de identificadores:** `thermometer_id` validado contra la jerarquía activa de base de datos.
- **Manejo de errores:** Transaccional atómico. *Fail closed*.
- **Pruebas asociadas:** `test_04_hierarchical_scopes_and_horizontal_isolation`, `test_19_ipc_uniform_rejection_across_all_failure_causes`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 2. `get_recent_records`
- **Archivo y función Rust:** `src-tauri/src/commands/temperature.rs` -> `get_recent_records`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `temperatures:read`
- **Rol y jerarquía:** Cualquier rol con permiso `temperatures:read`.
- **Validación de recurso y alcance:** Consulta filtrada en SQL mediante `user_authorization_scopes`. Para registros históricos, resuelve mediante `equipment_location_history` sin inferir ubicaciones actuales (`COALESCE` eliminado).
- **Validaciones de entrada:** Límite numérico positivo acotado (máx. 1000).
- **Sin autenticar / Token inválido:** Retorna error `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Registros fuera del alcance del usuario o con `LOCATION_UNKNOWN` son completamente excluidos del result-set.
- **Protección de identificadores:** Parámetros de consulta sanitizados y parametrizados en SQLite.
- **Manejo de errores:** Retorna lista vacía o error controlado. No filtra metadatos globales.
- **Pruebas asociadas:** `test_13_historical_reading_isolation_on_equipment_relocation`, `test_prompt_03b4b_historical_location_without_inference`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 3. `get_areas`
- **Archivo y función Rust:** `src-tauri/src/commands/equipment.rs` -> `get_areas`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `equipment:read`
- **Rol y jerarquía:** Cualquiera con permiso `equipment:read`.
- **Validación de recurso y alcance:** Filtro SQL territorial estricto. Un usuario solo recibe las áreas contenidas en su sede, su área asignada o todas si posee `GLOBAL`.
- **Validaciones de entrada:** Parámetros nulos o sesión opcional validada como obligatoria.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized` y registra denegación.
- **Fuera de alcance:** Las áreas ajenas no se devuelven en la lista (aislamiento horizontal completo).
- **Protección de identificadores:** Mapeo tipado en Rust sin inyección SQL.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_10_ipc_query_isolation_get_areas`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 4. `get_equipment_by_area`
- **Archivo y función Rust:** `src-tauri/src/commands/equipment.rs` -> `get_equipment_by_area`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `equipment:read`
- **Rol y jerarquía:** Cualquiera con permiso `equipment:read`.
- **Validación de recurso y alcance:** Área objetivo (`TargetResource::Area(area_id)`). Si el área solicitada está fuera del alcance del usuario, la consulta es rechazada de inmediato.
- **Validaciones de entrada:** `area_id` no vacío, existente y activo.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Retorna `Unauthorized` (`RESOURCE_OUT_OF_SCOPE`). No devuelve lista vacía simulando inexistencia.
- **Protección de identificadores:** Comprobación estricta de pertenencia del área antes de ejecutar SELECT de equipos.
- **Manejo de errores:** Denegación explícita con error tipado.
- **Pruebas asociadas:** `test_11_ipc_query_isolation_get_equipment_by_area`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 5. `get_thermometers`
- **Archivo y función Rust:** `src-tauri/src/commands/equipment.rs` -> `get_thermometers`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `equipment:read`
- **Rol y jerarquía:** Cualquiera con permiso `equipment:read`.
- **Validación de recurso y alcance:** Si se pasa `equipment_id`, valida `TargetResource::Equipment(equipment_id)`. Si es global, filtra por los alcances activos del usuario.
- **Validaciones de entrada:** `equipment_id` opcional sanitizado.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Si solicita un equipo ajeno, deniega con `Unauthorized`. Si consulta lista general, solo devuelve termómetros de su jurisdicción.
- **Protección de identificadores:** Verificación jerárquica de equipo -> área -> sede.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_12_ipc_query_isolation_get_thermometers`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 6. `get_system_stats`
- **Archivo y función Rust:** `src-tauri/src/commands/system.rs` -> `get_system_stats`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `reports:read`
- **Rol y jerarquía:** Cualquiera con `reports:read`.
- **Validación de recurso y alcance:** Métricas agregadas acotadas a la jurisdicción territorial del usuario. `db_size_bytes` se ofusca a 0 para usuarios no globales para evitar filtraciones de canal lateral.
- **Validaciones de entrada:** Validación de token de sesión.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Conteos agregados limitados a las áreas y equipos autorizados. Registros con ubicación histórica desconocida excluidos de usuarios no globales.
- **Protección de identificadores:** Invocación segura mediante subconsultas parametrizadas.
- **Manejo de errores:** Retorna estructura vacía o error controlado.
- **Pruebas asociadas:** `test_14_system_stats_and_incidents_scope_isolation`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 7. `get_recent_incidents`
- **Archivo y función Rust:** `src-tauri/src/commands/system.rs` -> `get_recent_incidents`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `incidents:read`
- **Rol y jerarquía:** Cualquiera con `incidents:read`.
- **Validación de recurso y alcance:** Filtro SQL territorial estricto sobre incidentes activos. Resolución de ubicación histórica basada en `detected_at` sin inferencias.
- **Validaciones de entrada:** Límite entero positivo (máx. 1000).
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Incidentes en áreas fuera de jurisdicción o sin ubicación histórica confirmada son excluidos.
- **Protección de identificadores:** Parametrización estricta de consultas.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_14_system_stats_and_incidents_scope_isolation`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 8. `get_recent_audits`
- **Archivo y función Rust:** `src-tauri/src/commands/system.rs` -> `get_recent_audits`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `audit:read`
- **Rol y jerarquía:** Auditor, Administrador, Superadmin (con `audit:read`).
- **Validación de recurso y alcance:** Los usuarios no globales solo pueden ver eventos de auditoría originados por ellos mismos o asociados a entidades (`temperature_record`, `incident`, `equipment`, `area`) dentro de su jurisdicción territorial.
- **Validaciones de entrada:** Límite numérico positivo.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Los registros de auditoría de otras sedes o globales no son visibles.
- **Protección de identificadores:** Subconsultas vinculadas a `user_authorization_scopes`.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_09_audit_trail_crypto_chain_and_no_token_leakage`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 9. `trigger_backup`
- **Archivo y función Rust:** `src-tauri/src/commands/system.rs` -> `trigger_backup`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `backups:create`
- **Rol y jerarquía:** Exclusivo de SUPERADMIN (Rango 100) con alcance GLOBAL.
- **Validación de recurso y alcance:** Operación global obligatoria.
- **Validaciones de entrada:** `user_id` opcional suministrado debe coincidir obligatoriamente con `auth_ctx.user_id`. De lo contrario se rechaza por suplantación.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`. Denegación estricta si el rol no es Superadmin o el alcance no es global.
- **Fuera de alcance:** Rechazo inmediato.
- **Protección de identificadores:** La identidad responsable persistida en los metadatos de respaldo deriva exclusivamente de la sesión verificada en memoria.
- **Manejo de errores:** Ejecución atómica vía SQLite Backup API.
- **Pruebas asociadas:** `test_15_backup_commands_strictly_superadmin_exclusive`, `test_prompt_03b4b_backup_security_and_path_traversal`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 10. `check_backup_integrity`
- **Archivo y función Rust:** `src-tauri/src/commands/system.rs` -> `check_backup_integrity`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `backups:read`
- **Rol y jerarquía:** Exclusivo de SUPERADMIN (Rango 100) con alcance GLOBAL.
- **Validación de recurso y alcance:** Archivo de respaldo en el directorio autorizado.
- **Validaciones de entrada:** Prohibición estricta de `..`. Validación de extensiones autorizadas (`.db`, `.bak`, `.sqlite`). Canonicalización forzada mediante `std::fs::canonicalize` verificando contención dentro de `db.backup_dir`.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Rutas fuera del directorio de respaldos o intentos de traversal son bloqueados de inmediato con error descriptivo.
- **Protección de identificadores:** Prevención absoluta de path traversal y symlink attack.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_15_backup_commands_strictly_superadmin_exclusive`, `test_prompt_03b4b_backup_security_and_path_traversal`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 11. `verify_credentials`
- **Archivo y función Rust:** `src-tauri/src/commands/auth.rs` -> `verify_credentials`
- **Requiere sesión:** No (Punto de entrada de pre-autenticación)
- **Permiso requerido:** N/A (Público de autenticación)
- **Rol y jerarquía:** N/A
- **Validación de recurso y alcance:** N/A
- **Validaciones de entrada:** Nombre de usuario y contraseña requeridos no vacíos.
- **Sin autenticar / Token inválido:** N/A
- **No autorizado / Sin permiso:** Falla si las credenciales no son válidas.
- **Fuera de alcance:** N/A
- **Protección de identificadores:** No revela existencia de cuenta, estado activo/inactivo ni bloqueo. Ejecuta derivación completa con dummy hash en cuentas inexistentes o bloqueadas como mitigación de temporización.
- **Manejo de errores:** Respuestas uniformes sin fuga de información.
- **Pruebas asociadas:** `test_19_ipc_uniform_rejection_across_all_failure_causes`, `test_10_dummy_hash_execution_on_missing_user`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 12. `login`
- **Archivo y función Rust:** `src-tauri/src/commands/auth.rs` -> `login`
- **Requiere sesión:** No (Establece sesión)
- **Permiso requerido:** N/A (Autenticación)
- **Rol y jerarquía:** Cuentas activas con rol canónico reconocido.
- **Validación de recurso y alcance:** N/A
- **Validaciones de entrada:** Credenciales validadas contra Argon2id. Control de tasa y concurrencia.
- **Sin autenticar / Token inválido:** N/A
- **No autorizado / Sin permiso:** Incrementa contador de intentos fallidos. Bloquea cuenta tras 5 intentos por 15 minutos.
- **Fuera de alcance:** N/A
- **Protección de identificadores:** Solo retorna el token opaco de sesión al cliente. La base de datos solo almacena SHA-256 del token. Cero exposición de contraseñas o hashes.
- **Manejo de errores:** Control atómico bajo WAL.
- **Pruebas asociadas:** `test_c_session_creation_bound_to_authentication_and_anomalous_states`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 13. `validate_session`
- **Archivo y función Rust:** `src-tauri/src/commands/auth.rs` -> `validate_session`
- **Requiere sesión:** Sí (Token a validar)
- **Permiso requerido:** N/A (Control de ciclo de vida de sesión)
- **Rol y jerarquía:** Cualquiera con sesión activa.
- **Validación de recurso y alcance:** N/A
- **Validaciones de entrada:** Token no vacío.
- **Sin autenticar / Token inválido:** Retorna estado inválido / expirado.
- **No autorizado / Sin permiso:** Si el usuario fue desactivado, puesto en cuarentena o su rol revocado, la sesión es invalidada de inmediato.
- **Fuera de alcance:** N/A
- **Protección de identificadores:** Búsqueda exclusiva por hash criptográfico SHA-256 del token.
- **Manejo de errores:** Actualización atómica de `last_activity_utc`.
- **Pruebas asociadas:** `test_d_idle_expiration_at_exactly_fifteen_minutes`, `test_e_absolute_expiration_at_eight_hours_despite_constant_activity`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 14. `logout`
- **Archivo y función Rust:** `src-tauri/src/commands/auth.rs` -> `logout`
- **Requiere sesión:** Sí (Token a revocar)
- **Permiso requerido:** N/A (Cierre voluntario de sesión)
- **Rol y jerarquía:** Usuario titular de la sesión.
- **Validación de recurso y alcance:** N/A
- **Validaciones de entrada:** Token no vacío.
- **Sin autenticar / Token inválido:** Idempotente, retorna éxito sin alterar estado.
- **No autorizado / Sin permiso:** N/A
- **Fuera de alcance:** N/A
- **Protección de identificadores:** Solo puede revocar la sesión del token presentado.
- **Manejo de errores:** Marcado atómico `is_revoked = 1, revoked_reason = 'USER_LOGOUT'`.
- **Pruebas asociadas:** `test_f_explicit_revocation_logout_and_idempotence`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 15. `get_roles`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `get_roles`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `roles:read`
- **Rol y jerarquía:** Administrador, Superadmin (con `roles:read`).
- **Validación de recurso y alcance:** Catálogo general institucional.
- **Validaciones de entrada:** Validación de sesión.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** N/A
- **Protección de identificadores:** Consulta de solo lectura sobre tabla formal `roles`.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_02_four_canonical_roles_permissions_matrix`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 16. `get_permissions_catalog`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `get_permissions_catalog`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `permissions:read`
- **Rol y jerarquía:** Administrador, Superadmin (con `permissions:read`).
- **Validación de recurso y alcance:** Catálogo central inmutable en Rust (`PERMISSIONS_CATALOG`).
- **Validaciones de entrada:** Validación de sesión.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** N/A
- **Protección de identificadores:** Catálogo constante en memoria; previene inyecciones.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_01_migration_004_tables_catalog_and_integrity`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 17. `get_user_authorization`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `get_user_authorization`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** Libre para el propio perfil (`auth_ctx.user_id == user_id`); requiere `users:read` para consultar a terceros.
- **Rol y jerarquía:**
  - Auto-consulta: cualquier rol activo.
  - Terceros:
    - SUPERADMIN: consulta a cualquier usuario.
    - Administrador: solo consulta usuarios con rango estrictamente inferior (`target_rank < actor_rank`) y cuyos alcances activos estén contenidos dentro de la jurisdicción del actor.
- **Validación de recurso y alcance:** Control de jurisdicción territorial. Si el usuario objetivo posee alcances en sedes/áreas ajenas al actor, la consulta es rechazada con `Unauthorized`.
- **Validaciones de entrada:** `user_id` existente y válido.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Denegación con `Unauthorized`. No revela información de usuarios de otras sedes o rangos superiores.
- **Protección de identificadores:** Regla de autogestión protegida vs inspección administrativa controlada.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_06_scope_assignment_revocation_and_summary`, `test_prompt_03b4b_cross_user_inspection_and_jurisdiction`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 18. `assign_user_role`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `assign_user_role`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `roles:assign`
- **Rol y jerarquía:**
  - Prohibición estricta de auto-modificación (`actor_user_id == target_user_id` rechaza con `Conflict`).
  - SUPERADMIN puede asignar cualquier rol (salvo revocar al último Superadmin).
  - Administrador solo puede asignar roles de rango inferior al propio (`new_role.hierarchy_rank() < actor_role.hierarchy_rank()`), sobre usuarios de rango inferior que estén dentro de su jurisdicción territorial.
- **Validación de recurso y alcance:** Jurisdicción sobre el usuario objetivo comprobada mediante `validate_actor_can_manage_user`.
- **Validaciones de entrada:** Rol canónico válido, motivo de trazabilidad obligatorio no vacío.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized` y registra intento de escalamiento en `user_authorization_history` y `audit_trail`.
- **Fuera de alcance:** Rechaza con `Unauthorized` si el usuario objetivo pertenece a otra sede.
- **Protección de identificadores:** Invalida de inmediato el contexto del usuario elevando atómicamente `authorization_version`.
- **Manejo de errores:** Transacción atómica inmediata. *Fail closed*.
- **Pruebas asociadas:** `test_05_privilege_escalation_guards`, `test_prompt_03b4b_scope_administration_hierarchy`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 19. `assign_user_scope`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `assign_user_scope`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `roles:assign`
- **Rol y jerarquía:**
  - Prohibición de auto-modificación.
  - Administrador no puede asignar alcances a usuarios de rango igual o superior, ni a usuarios con alcances ajenos a su jurisdicción.
  - Alcance `GLOBAL` reservado exclusivamente a SUPERADMIN.
  - No-Superadmin solo puede asignar alcances contenidos dentro de sus propios alcances activos.
- **Validación de recurso y alcance:**
  - Los recursos referenciados (`facility`, `area`, `equipment`, `point`) deben existir y estar activos (`is_active == 1`).
  - La jerarquía organizacional completa se resuelve y valida de forma estricta.
- **Validaciones de entrada:** Tipo de alcance reconocido, consistencia de identificadores padres e hijos, motivo no vacío.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Rechazo con `Unauthorized` si se intenta asignar un alcance no cubierto por los alcances propios del actor.
- **Protección de identificadores:** Incremento atómico de `authorization_version` del objetivo.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_05_privilege_escalation_guards`, `test_prompt_03b4b_scope_administration_hierarchy`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 20. `revoke_user_scope`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `revoke_user_scope`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `roles:assign`
- **Rol y jerarquía:**
  - Prohibición de auto-revocación.
  - Superioridad jerárquica del actor sobre el usuario objetivo (`target_rank < actor_rank`).
  - No-Superadmin solo puede revocar alcances que caen dentro de su propia jurisdicción territorial.
- **Validación de recurso y alcance:** Cobertura de alcance comprobada antes de revocar.
- **Validaciones de entrada:** `scope_id` existente y activo, motivo obligatorio no vacío.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Rechaza con `Unauthorized` si el alcance pertenece a otra sede o usuario fuera de jurisdicción.
- **Protección de identificadores:** Transacción atómica que actualiza `user_authorization_scopes` e incrementa `users.authorization_version`.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_06_scope_assignment_revocation_and_summary`, `test_prompt_03b4b_scope_administration_hierarchy`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 21. `get_authorization_history`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `get_authorization_history`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** Libre para el propio perfil (`auth_ctx.user_id == user_id`); requiere `audit:read` para terceros.
- **Rol y jerarquía:**
  - Auto-consulta: cualquier rol activo.
  - Terceros:
    - SUPERADMIN: cualquier usuario.
    - Administrador: solo usuarios de rango inferior dentro de su jurisdicción territorial.
- **Validación de recurso y alcance:** Validación de jurisdicción con `validate_actor_can_inspect_user`.
- **Validaciones de entrada:** `user_id` existente.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Denegación con `Unauthorized`. No revela historial de cambios de otras sedes o usuarios de mayor rango.
- **Protección de identificadores:** Historial inmutable en base de datos protegido por triggers contra modificación o borrado.
- **Manejo de errores:** *Fail closed*.
- **Pruebas asociadas:** `test_07_immutability_of_user_authorization_history`, `test_prompt_03b4b_cross_user_inspection_and_jurisdiction`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 22. `revoke_user_role`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `revoke_user_role`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `roles:assign`
- **Rol y jerarquía:**
  - Prohibición de auto-revocación.
  - Superioridad jerárquica del actor (`target_rank < actor_rank`) y cobertura de jurisdicción.
  - Protección estricta del último Superadministrador activo.
- **Validación de recurso y alcance:** Jurisdicción comprobada con `validate_actor_can_manage_user`.
- **Validaciones de entrada:** Usuario con rol activo existente, motivo obligatorio no vacío.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized`.
- **Fuera de alcance:** Deniega con `Unauthorized` si el usuario objetivo posee alcances ajenos.
- **Protección de identificadores:**
  - Asigna `users.role = 'NONE'`.
  - Incrementa `users.authorization_version`.
  - Revoca todas las sesiones activas en `user_sessions` con motivo `ADMIN_REVOCATION`.
  - **Desactiva todos los alcances activos en `user_authorization_scopes` con motivo `USER_ROLE_REVOKED`**.
- **Manejo de errores:** Transacción atómica inmediata bajo SQLite.
- **Pruebas asociadas:** `test_16_role_revocation_full_lifecycle`, `test_prompt_03b4b_scope_administration_hierarchy`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

### 23. `update_role_permissions`
- **Archivo y función Rust:** `src-tauri/src/commands/rbac.rs` -> `update_role_permissions`
- **Requiere sesión:** Sí (Token obligatorio)
- **Permiso requerido:** `permissions:assign`
- **Rol y jerarquía:** Exclusivo de SUPERADMIN (Rango 100).
- **Validación de recurso y alcance:** Operación global sobre el catálogo canónico de roles.
- **Validaciones de entrada:**
  - Permisos pertenecientes al catálogo formal y activos en base de datos.
  - Protección obligatoria de permisos esenciales para SUPERADMIN (`users:create`, `roles:assign`, `permissions:assign`, `security:manage`, `audit:read`).
  - Motivo de cambio obligatorio no vacío.
- **Sin autenticar / Token inválido:** Retorna `Unauthorized`.
- **No autorizado / Sin permiso:** Retorna `Unauthorized` y registra intento de escalamiento.
- **Fuera de alcance:** Rechazo si no es Superadmin.
- **Protección de identificadores:** Incrementa atómicamente la versión de autorización de todos los usuarios que posean el rol modificado.
- **Manejo de errores:** Transacción atómica inmediata y registro en audit_trail con encadenamiento SHA-256.
- **Pruebas asociadas:** `test_17_update_role_permissions_matrix`.
- **Estado:** Aprobado / Auditado 03B.4B.

---

## 3. RESUMEN DE CUMPLIMIENTO GLOBAL DE LOS 23 COMANDOS

| # | Comando IPC | Sesión Requerida | Permiso Requerido | Nivel Jerárquico Mínimo | Alcance Territorial | Estado |
|---|---|---|---|---|---|---|
| 1 | `record_temperature` | Sí | `temperatures:create` | Operador (25) | Punto / Equipo / Área | Aprobado |
| 2 | `get_recent_records` | Sí | `temperatures:read` | Cualquiera | Aislamiento Histórico / Territorial | Aprobado |
| 3 | `get_areas` | Sí | `equipment:read` | Cualquiera | Sede / Área / Global | Aprobado |
| 4 | `get_equipment_by_area` | Sí | `equipment:read` | Cualquiera | Área asignada | Aprobado |
| 5 | `get_thermometers` | Sí | `equipment:read` | Cualquiera | Equipo / Punto asignado | Aprobado |
| 6 | `get_system_stats` | Sí | `reports:read` | Cualquiera | Filtrado territorial / db_size ofuscado | Aprobado |
| 7 | `get_recent_incidents` | Sí | `incidents:read` | Cualquiera | Territorial / Histórico sin inferencia | Aprobado |
| 8 | `get_recent_audits` | Sí | `audit:read` | Auditor (25) | Eventos propios o de su ámbito | Aprobado |
| 9 | `trigger_backup` | Sí | `backups:create` | Superadmin (100) | Global exclusivo (identidad de sesión) | Aprobado |
| 10 | `check_backup_integrity` | Sí | `backups:read` | Superadmin (100) | Global exclusivo (sin path traversal) | Aprobado |
| 11 | `verify_credentials` | No | N/A (Login) | N/A | Público (Timing dummy hash) | Aprobado |
| 12 | `login` | No | N/A (Login) | Cuentas activas | Público (Bloqueo 5 intentos) | Aprobado |
| 13 | `validate_session` | Sí | N/A (Sesión) | Titular sesión | Propia sesión | Aprobado |
| 14 | `logout` | Sí | N/A (Sesión) | Titular sesión | Propia sesión | Aprobado |
| 15 | `get_roles` | Sí | `roles:read` | Administrador (75) | Institucional | Aprobado |
| 16 | `get_permissions_catalog` | Sí | `permissions:read` | Administrador (75) | Institucional | Aprobado |
| 17 | `get_user_authorization` | Sí | Propio / `users:read` | Libre / Administrador (75) | Jurisdicción territorial | Aprobado |
| 18 | `assign_user_role` | Sí | `roles:assign` | Administrador (75) | Jurisdicción (subordinado) | Aprobado |
| 19 | `assign_user_scope` | Sí | `roles:assign` | Administrador (75) | Jurisdicción propia (entidades activas) | Aprobado |
| 20 | `revoke_user_scope` | Sí | `roles:assign` | Administrador (75) | Jurisdicción propia | Aprobado |
| 21 | `get_authorization_history` | Sí | Propio / `audit:read` | Libre / Administrador (75) | Jurisdicción territorial | Aprobado |
| 22 | `revoke_user_role` | Sí | `roles:assign` | Administrador (75) | Jurisdicción (desactiva alcances) | Aprobado |
| 23 | `update_role_permissions` | Sí | `permissions:assign` | Superadmin (100) | Global exclusivo | Aprobado |
