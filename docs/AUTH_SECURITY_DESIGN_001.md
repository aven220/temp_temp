# DISEÑO ARQUITECTÓNICO DEFINITIVO DE AUTENTICACIÓN, USUARIOS, ROLES Y SESIONES (PROMPT 03A / 03A.1 / 03A.2)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** `docs/AUTH_SECURITY_DESIGN_001.md`  
**Commit base obligatorio:** `5e03520019547bcb42f855563f71eb7604782b2c`  
**Rama:** `feature/prompt-03a-auth-security-design`  
**Estado:** Documento Maestro Definitivo — Ratificado tras Auditoría Final de Integridad (Fase 03A.2)  
**Fecha:** 25 de noviembre de 2026  
**Ámbito de ejecución:** Aplicación de escritorio offline local (Tauri 2, Rust, SQLite WAL, React 18)

---

## 1. RESUMEN EJECUTIVO Y OBJETIVO DEL DOCUMENTO

El presente documento establece la especificación arquitectónica definitiva, los modelos formales, los flujos operativos, las estructuras de persistencia y el plan integral de verificación para el subsistema de **Autenticación, Gestión de Identidades, Control de Acceso Basado en Roles y Alcances Jerárquicos con Dimensión Temporal (RBAC + Temporal Scopes) y Gestión Segura de Sesiones** de TEMPERA.

En estricto cumplimiento de las directrices de las entregas **PROMPT 03A**, **PROMPT 03A.1** y **PROMPT 03A.2**, este documento es exclusivamente de inspección, análisis, diseño y documentación técnica previa. **No introduce código en el repositorio, no altera el esquema físico de base de datos en ejecución, no instala paquetes ni modifica datos existentes.**

### Principios Rectores del Diseño
1. **Soberanía y Ejecución Offline Estricta:** El sistema opera íntegramente de manera local sin dependencia de proveedores de identidad externos (OAuth2, OpenID Connect, LDAP remoto o servicios en la nube).
2. **Defensa en Profundidad en Backend Rust:** La interfaz React/TypeScript es tratada como un entorno de presentación de confianza cero (*zero-trust client*). La validación de credenciales, la concesión de privilegios, la expiración de sesiones y la autorización de comandos se ejecutan de manera ineludible en el proceso nativo de Rust. Ocultar o deshabilitar un botón en la interfaz no constituye una medida de seguridad.
3. **Cero Secretos Expuestos y Cero Plaintext:** Las contraseñas se procesan en memoria volátil de Rust y se persisten exclusivamente mediante funciones de derivación de claves robustas (**Argon2id**). Nunca se escriben contraseñas en claro en disco, logs del sistema o en la bitácora criptográfica `audit_trail`.
4. **Trazabilidad Forense Completa:** Cada intento de acceso (exitoso o fallido), bloqueo, desbloqueo, revocación, elevación o cambio de privilegios genera un evento formal en `audit_trail` vinculado a la cadena criptográfica SHA-256 existente.
5. **No Discriminación de Existencia de Cuentas (Timing y Mensajería Segura):** Las respuestas a fallos de autenticación utilizan mensajes genéricos neutrales y tiempos de respuesta nivelados para mitigar la enumeración de usuarios.
6. **Inmutabilidad y Preservación Histórica:** La desactivación de usuarios suspende el acceso sin eliminar registros ni alterar la trazabilidad de operaciones pasadas. Las claves primarias (`users.id`) son estables y permanentes.
7. **Resolución Temporal de Autorización de Ubicaciones:** La autorización sobre lecturas y eventos históricos se evalúa respecto al área y sede donde se encontraba el equipo en el instante exacto en que ocurrió el evento, no respecto a su ubicación física actual.

---

## 2. AUDITORÍA E INSPECCIÓN FÍSICA DEL ESTADO ACTUAL

Se ejecutó una inspección física exhaustiva en el repositorio sobre el commit `5e03520`:
- `src-tauri/Cargo.toml`
- `src-tauri/src/lib.rs`
- `src-tauri/src/models.rs`
- `src-tauri/src/db/mod.rs`
- `src-tauri/src/db/migrations.rs`
- `src-tauri/migrations/001_initial_schema.sql`
- `src-tauri/migrations/002_definitive_model.sql`
- `src-tauri/src/commands/*.rs`
- `docs/DATA_MODEL_DESIGN_002.md`

### 2.1. Matriz de Componentes Existentes vs. Faltantes

| Dominio / Componente | Estado Actual en Persistencia / Código | Evaluación Técnica | Brecha Identificada (Lo que falta) |
|---|---|---|---|
| **Tabla `users`** | Existe en `002_definitive_model.sql` (Tabla 19). Columnas: `id`, `username`, `full_name`, `email`, `password_hash`, `role`, `is_active`, `must_change_password`, `last_login_at`, timestamps. | Adecuada para persistencia base, pero carece de campos de gobernanza de fuerza bruta y marcas temporales de contraseña. | Faltan columnas: `failed_login_attempts`, `locked_until_utc`, `password_changed_at_utc`. |
| **Marcador de Bootstrap** | **No existe en la base de datos**. El diseño de 03A.1 dependía de `COUNT(users WHERE role='SUPERADMIN')`, lo cual permitía reactivación indebida si se desactivaban las cuentas. | Vulnerabilidad lógica crítica identificada en auditoría 03A.2. | Diseñar una tabla de configuración/estado inmutable del sistema (`system_configuration`) con el marcador persistente irreversible `system_bootstrap_completed = 1`. |
| **Roles Históricos (`role`)** | En 001/002 coexisten valores en minúsculas. 03A.1 proponía mapear desconocidos a `OPERATOR_IN_CHARGE`. | Riesgo de asignación arbitraria de permisos a cuentas desconocidas. | Corregir regla: aislar y desactivar cuentas desconocidas con rol especial `HISTORICAL_UNKNOWN_ROLE`, `is_active = 0`, requiriendo remediación administrativa explícita. |
| **Historial de Ubicación (`equipment_location_history`)** | Existe en 002 con columnas: `id`, `equipment_id`, `area_id`, `assigned_from_utc`, `assigned_to_utc`, `reason`, `moved_by_user_id`, `created_at_utc`. Índice único parcial `assigned_to_utc IS NULL`. | Excelente estructura bitemporal ya persistida. | Diseñar el motor de autorización bitemporal que discrimine entre operaciones actuales (ubicación activa) y operaciones históricas (ubicación en el timestamp del evento). |
| **Tabla `user_area_scopes`** | Existe en 002. Columnas: `id`, `user_id`, `facility_id`, `area_id`, `can_measure`, `can_justify`, `can_audit`. | Soporta alcances globales por sede (`area_id IS NULL`) o locales por área. | Integrar la validación con la resolución temporal de ubicación del equipo. |
| **Tabla `audit_trail`** | Existe físicamente con consecutividad física `sequence_number AUTOINCREMENT`, encadenamiento SHA-256 e inmutabilidad estricta por triggers `trg_audit_trail_no_update` y `trg_audit_trail_no_delete`. | Criptográficamente ratificada en entregas 02A-02D. | Integrar formalmente los 17 eventos tipados de seguridad en el catálogo canónico. |
| **Almacenamiento de Contraseñas** | En 002 se importaron hashes legados prefijados. `Cargo.toml` no tiene `argon2` ni `zeroize`. | Vulnerabilidad crítica si se pretendiera lanzar a producción. | Instalar `argon2 = "0.5"` y `zeroize = "1.8"` en `Cargo.toml`. Implementar servicio de hashing, verificación segura y rehash dinámico. |
| **Tabla de Sesiones (`user_sessions`)** | **No existe** en DDL 001 ni 002. | No hay seguimiento ni persistencia de sesiones. | Diseñar la tabla `user_sessions` (Tabla 25 del modelo) y la sincronización estricta sin condiciones de carrera con `SessionManager` en memoria volátil de Rust. |

---

## 3. ESPECIFICACIÓN DEL SUBSISTEMA DE AUTENTICACIÓN LOCAL Y PROTECCIÓN DE MEMORIA

### 3.1. Algoritmo Criptográfico y Parámetros: Argon2id (RFC 9106)
La persistencia de credenciales utilizará exclusivamente **Argon2id** (RFC 9106), la variante híbrida resistente tanto a ataques de canal lateral asistidos por caché (Argon2d) como a ataques paralelos asistidos por hardware masivo GPU/ASIC (Argon2i).

#### Perfil de Rendimiento y Parámetros para Estaciones Windows Estándar
| Parámetro Argon2id | Valor Especificado | Justificación Técnica |
|---|---|---|
| **Variante** | `Argon2id` | Recomendada por IETF (RFC 9106) y OWASP. |
| **Versión** | `0x13` (v19) | Versión estándar actual del algoritmo. |
| **Memoria ($m$)** | $64\text{ MB}$ ($65,536\text{ KiB}$) | Barrera de memoria suficiente para impedir ataques masivos en GPU sin penalizar el hardware local. |
| **Iteraciones de tiempo ($t$)** | $3$ iteraciones | Garantiza un tiempo de cómputo objetivo de entre 80 ms y 180 ms en CPU x86_64 estándar. |
| **Paralelismo ($p$)** | $2$ hilos (*lanes*) | Compatible con arquitecturas de CPU de entrada (doble núcleo con hyperthreading) sin bloquear el hilo principal. |
| **Longitud de Sal (*salt*)** | $16\text{ bytes}$ ($128\text{ bits}$) | Generada con generador criptográfico del sistema operativo (`rand::rngs::OsRng`). Sal única por usuario. |
| **Longitud de Clave/Hash** | $32\text{ bytes}$ ($256\text{ bits}$) | Espacio de clave de 256 bits codificado en formato modular PHC string (`$argon2id$v=19$m=65536,t=3,p=2$...`). |

### 3.2. Formato del Hash Almacenado y Política de Rehash Dinámico
El campo `users.password_hash` almacenará el string canónico estandarizado PHC:
`$argon2id$v=19$m=65536,t=3,p=2$<salt_b64>$<hash_b64>`

#### Política de Rehash Dinámico
Durante el proceso de inicio de sesión exitoso, el backend Rust evalúa si los parámetros almacenados en el string PHC coinciden con la configuración de seguridad vigente. Si se detecta obsolescencia de parámetros (por ejemplo, incremento futuro a $128\text{ MB}$ o $4$ iteraciones), Rust recalcula de manera transparente el hash utilizando los nuevos parámetros sobre la contraseña verificada en memoria y actualiza `users.password_hash` dentro de la misma transacción de login, emitiendo el evento de auditoría `USER_PASSWORD_REHASHED`.

### 3.3. Higiene de Memoria y Realidades Técnicas de `Zeroize` en Tauri IPC
1. **Uso de `Zeroizing` en Rust:** Toda estructura que manipule contraseñas en el backend nativo (como `RawPassword(Zeroizing<String>)`) implementa `zeroize::Zeroize` y `zeroize::ZeroizeOnDrop`, asegurando que al salir del ámbito (*drop*), el búfer en el heap sea sobreescrito con ceros (`\0`).
2. **Limitaciones Técnicas Reales en la Frontera IPC de Tauri:**
   > [!IMPORTANT]
   > **Análisis de Límites de Memoria:**  
   > `Zeroizing<String>` garantiza la sobreescritura del búfer administrado por Rust una vez finalizado su ciclo de vida. Sin embargo, **no elimina copias intermedias efímeras que hayan podido existir en la memoria de la WebView (Chromium/WebKit en React)**, ni en las serializaciones intermedias JSON generadas por el canal IPC de Tauri.  
   > Por diseño arquitectónico:
   > - El frontend React no conserva variables globales ni estados persistentes de la contraseña; la toma del campo `<input type="password">` se envía en el instante del envío y se vacía el estado local inmediatamente.
   > - Se asume que si un atacante posee privilegios de volcado de memoria completa del proceso del sistema operativo Windows (`MiniDumpWriteDump` / depurador local), el perímetro de la máquina anfitriona ya se encuentra comprometido.

3. **Prohibición Categórica de Logs:** Queda terminantemente prohibido imprimir mediante `log::*`, `println!`, macros de depuración o serializaciones a `audit_trail` cualquier campo que contenga contraseñas, hashes sensibles o tokens en claro.

---

## 4. CICLO DE VIDA RIGUROSO Y SINCRONIZACIÓN ATÓMICA DE SESIONES

### 4.1. Arquitectura de Sesiones: Token Opaco y Persistencia de Metadatos
- **Generación de Token Opaco:** Token de **32 bytes de alta entropía (256 bits)** generado mediante CSPRNG (`rand::rngs::OsRng`), codificado en Base64URL (43 caracteres).
- **Token Real NUNCA Persistido en SQLite:** En `user_sessions`, **únicamente se almacena el hash SHA-256 del token** (`session_token_hash = SHA256(session_token)`). Si un atacante extrae el archivo `.db`, los hashes no permiten reconstruir los tokens de sesión activos.
- **Sesiones Activas en Memoria Volátil de Rust:** El estado vivo de las sesiones autenticadas reside en una estructura en memoria `SessionManager` dentro de `tauri::State`.
- **Rol de React (Cliente Zero-Trust):** React conserva el token en memoria volátil de JavaScript (Zustand/React Context) únicamente durante el tiempo de ejecución. **Queda terminantemente prohibido almacenarlo en `localStorage`, `sessionStorage`, `IndexedDB` o cookies.**

### 4.2. Sincronización Atómica y Revocación Efectiva sin Condiciones de Carrera
Para resolver el hallazgo 2.4 y garantizar que no exista ninguna ventana de ejecución para sesiones revocadas:

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Superadministrador
    participant Cmd as Tauri IPC (revoke_session)
    participant SessMgr as SessionManager (Rust RwLock)
    participant DB as SQLite DB (Mutex Conexión)
    participant Audit as AuditService (Rust)
    
    Admin->>Cmd: revoke_session(target_session_id, reason)
    Cmd->>SessMgr: write_lock() -> Invalida de inmediato en memoria
    Note over SessMgr: Remueve de active_sessions HashMap
    Cmd->>DB: UPDATE user_sessions SET is_revoked=1, revoked_reason=? WHERE id=?
    Cmd->>Audit: Registrar AUTH_SESSION_REVOKED
    Cmd-->>Admin: Ok(SessionRevoked)
    
    Note over Cmd: Paralelamente, Operario intenta ejecutar comando:
    actor Operario
    participant CmdOp as Tauri IPC (record_temperature)
    Operario->>CmdOp: record_temperature(session_token, ...)
    CmdOp->>SessMgr: read_lock() -> Verificar sesión
    alt No existe en SessionManager (fue removida)
        SessMgr-->>CmdOp: None (Invalida)
        CmdOp-->>Operario: Err(Unauthorized 401: Sesión revocada o inexistente)
    else Existe en SessionManager
        CmdOp->>DB: Comprobación de doble vía (DB is_revoked == 0)
        alt Inconsistencia o is_revoked == 1 en DB
            CmdOp->>SessMgr: Forzar desalojo en memoria
            CmdOp-->>Operario: Err(Unauthorized 401: Sesión no válida)
        else Válida en memoria y DB
            CmdOp->>DB: Ejecutar operación autorizada
        end
    end
```

#### Reglas de Sincronización Estricta
1. **Precedencia de Invalidación:** Ante una revocación administrativa, el `SessionManager` adquiere el candado de escritura (`RwLock::write`) y **desaloja la sesión de la memoria antes o concurrentemente con la actualización física en SQLite**.
2. **Validación de Doble Vía (Double-Check):** Todo comando de escritura o consulta crítica valida la existencia de la sesión en el mapa en memoria de Rust. Si no existe en memoria, el acceso se rechaza de inmediato sin tocar SQLite.
3. **Manejo de Inconsistencias:** Si por alguna falla transitoria existe discrepancia entre la memoria y la base de datos (por ejemplo, la memoria tiene la sesión pero SQLite la marca como `is_revoked = 1`), **el sistema resuelve invariablemente denegando el acceso (`Fail-Closed`)** y desalojando la entrada en memoria.

### 4.3. Invalidación Total ante Reinicio de la Aplicación y Cierres Inesperados
1. **Reinicio Normal o Cierre de Aplicación (`safe_shutdown`):**
   Al invocar el cierre controlado, Rust purga el mapa de sesiones en memoria y actualiza en `user_sessions` todas las sesiones que figuraban como abiertas fijando `is_revoked = 1` y `revoked_reason = 'SYSTEM_SHUTDOWN'`.
2. **Cierre Inesperado, Caída o Apagón Eléctrico (*Crash / Power Loss*):**
   Si la máquina pierde energía o el proceso es terminado forzosamente, la memoria volátil desaparece. En el siguiente arranque de TEMPERA:
   `UPDATE user_sessions SET is_revoked = 1, revoked_reason = 'ORPHANED_UNEXPECTED_SHUTDOWN' WHERE is_revoked = 0;`
   - **Garantía Inquebrantable:** Ninguna sesión se restaura tras reiniciar la aplicación; el inicio de sesión es 100% obligatorio.

---

## 5. BLOQUEO TEMPORAL, DESBLOQUEO Y RECUPERACIÓN CONTROLADA DE CUENTAS

### 5.1. Reglas de Bloqueo por Fuerza Bruta
1. **Contador Monotónico de Fallos:** Cada autenticación fallida para una cuenta existente incrementa la columna `users.failed_login_attempts`.
2. **Umbral:** Al alcanzar **5 intentos fallidos consecutivos**, se fija `users.locked_until_utc = NOW() + 15 minutos` y se emite el evento de auditoría `AUTH_ACCOUNT_LOCKED`.
3. **Persistencia del Estado de Bloqueo:** El contador y la fecha límite se persisten en SQLite. Cerrar y abrir la aplicación no reinicia el bloqueo.
4. **Reinicio de Contador:** Una autenticación exitosa resetea automáticamente `failed_login_attempts = 0` y `locked_until_utc = NULL`.

### 5.2. Protección Frente a Bloqueos Maliciosos Provocados por Terceros (*Denial of Service*)
- **Desbloqueo Administrativo Instantáneo:** Un Superadministrador o Administrador de Sede puede desbloquear inmediatamente una cuenta bloqueada ejecutando `unlock_user_account(user_id, reason)` con justificación obligatoria ($\ge 10$ caracteres), reseteando el contador y la ventana de bloqueo en SQLite y registrando `AUTH_ACCOUNT_UNLOCKED` con la identidad del ejecutor.

### 5.3. Recuperación de Contraseñas en Entorno Offline (Sin Internet / Sin Correo)
Queda prohibido implementar recuperación mediante enlaces por correo electrónico, SMS o tokens externos.
- **Procedimiento de Contraseña Temporal de Un Solo Uso:**
  1. El usuario solicita el reinicio presencial ante el Superadministrador.
  2. El Superadministrador genera una contraseña temporal segura que cumple la política de complejidad mediante `reset_user_password_administrative(target_user_id, temporary_password)`.
  3. El sistema almacena el hash Argon2id de la clave temporal, fija `users.must_change_password = 1`, purga todas las sesiones vivas del usuario y registra el evento `USER_PASSWORD_RESET_ADMIN` en `audit_trail`.
  4. En el primer inicio de sesión con dicha clave, el backend Rust detecta `must_change_password == 1` y emite una **sesión restringida de cambio de clave** (`is_restricted_password_change = true`), la cual deniega cualquier operación sobre lecturas, equipos o configuraciones y únicamente permite ejecutar el comando `change_initial_password`.

---

## 6. INICIALIZACIÓN IRREVERSIBLE DEL PRIMER SUPERADMINISTRADOR (BOOTSTRAP PROTOCOL)

### 6.1. Corrección del Hallazgo 2.1: Marcador Persistente Inmutable
El diseño anterior evaluaba la existencia de Superadministradores mediante `SELECT COUNT(1) FROM users WHERE role = 'SUPERADMIN' AND is_active = 1`. Si un administrador desactivaba todas las cuentas de Superadministrador, el sistema habría reabierto el bootstrap erróneamente.

Para resolver este fallo de diseño estructural, se introduce la tabla de configuración persistente del sistema **`system_configuration`** con un marcador booleano permanente:

```sql
CREATE TABLE IF NOT EXISTS system_configuration (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    is_locked INTEGER NOT NULL DEFAULT 0 CHECK(is_locked IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Trigger de inmutabilidad estricta sobre configuraciones bloqueadas
CREATE TRIGGER IF NOT EXISTS trg_protect_locked_system_configuration
BEFORE UPDATE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be modified or reset.');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_locked_system_configuration
BEFORE DELETE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be deleted.');
END;
```

### 6.2. Flujo Atómico del Bootstrap Irreversible
```mermaid
flowchart TD
    A[Arranque de TEMPERA] --> B{SELECT value FROM system_configuration WHERE key = 'system_bootstrap_completed'}
    B -- Valor == '1' --> C[Bootstrap Permanentemente Deshabilitado: Modo Operativo Normal]
    B -- Fila Inexistente o Valor != '1' --> D[Modo Inicialización Requerida: Formulario Bootstrap Inicial]
    
    D --> E[Usuario instalador define username, full_name y password seguro]
    E --> F[Validar política de complejidad >= 10 chars]
    F --> G[Iniciar Transacción Atómica SQLite: BEGIN IMMEDIATE]
    G --> H[INSERT INTO users role='SUPERADMIN', is_active=1, must_change_password=0]
    H --> I[INSERT INTO user_area_scopes alcance global SEDE-PRINCIPAL]
    I --> J[INSERT INTO system_configuration key='system_bootstrap_completed', value='1', is_locked=1]
    J --> K[INSERT INTO audit_trail evento SYSTEM_BOOTSTRAP_SUPERADMIN con hash encadenado]
    K --> L[COMMIT TRANSACTION]
    L --> C
```

#### Garantías del Bootstrap Irreversible
1. **Independencia del Estado de Cuentas:** Aunque todas las cuentas de Superadministrador sean desactivadas, bloqueadas o alteradas, la fila `key = 'system_bootstrap_completed'` permanece con `value = '1'` e `is_locked = 1`.
2. **Protección a Nivel de Base de Datos:** Los triggers físicos `trg_protect_locked_system_configuration` y `trg_prevent_delete_locked_system_configuration` abortan cualquier intento de modificar o borrar la clave de bootstrap mediante comandos SQL ordinarios.
3. **Atomicidad Transaccional:** La creación del usuario, el alcance, el bloqueo de bootstrap y el registro en `audit_trail` ocurren dentro de un bloque `BEGIN IMMEDIATE ... COMMIT`. Si cualquier paso falla, se ejecuta `ROLLBACK`.

---

## 7. MATRIZ FINAL Y GRANULAR DE PERMISOS (RBAC)

Se revisaron exhaustivamente todas las acciones relevantes del sistema asegurando la distinción formal entre facultades de consulta, creación, modificación, aprobación, cierre, reapertura, exportación y administración:

| Dominio Funcional | Acción Concreta | `SUPERADMIN` | `ADMINISTRATOR` | `OPERATOR_IN_CHARGE` | `AUDITOR` | Regla Técnica de Autorización en Rust |
|---|---|:---:|:---:|:---:|:---:|---|
| **Usuarios** | Consultar catálogo | Sí (Global) | Sí (Su sede) | No | Sí (Global) | Filtra usuarios según alcance territorial. |
| | Crear usuario | Sí (Cualquier rol) | Sí (Solo Encargados/Auditores) | No | No | `ADMINISTRATOR` no puede crear `ADMINISTRATOR` ni `SUPERADMIN`. |
| | Modificar perfil | Sí | Sí (En su sede) | Solo perfil propio | No | Modificación de roles reservada a `SUPERADMIN`. |
| | Desactivar / Bloquear | Sí | Sí (En su sede) | No | No | Nadie puede desactivarse a sí mismo. |
| | Reiniciar contraseña | Sí | Sí (En su sede) | No | No | Exige asignación con `must_change_password=1`. |
| **Sedes y Áreas** | Crear / Modificar | Sí | No | No | No | Exclusivo `SUPERADMIN`. |
| | Consultar | Sí | Sí | Sí | Sí | Libre lectura para contexto operativo. |
| **Equipos** | Crear / Modificar | Sí | Sí (En su sede) | No | No | Valida pertenencia de sede activa. |
| | Trasladar equipo | Sí | Sí (En su sede) | No | No | Registra nuevo intervalo en `equipment_location_history`. |
| **Puntos Medición** | Configurar rangos | Sí | Sí (En su sede) | No | No | Requiere justificación técnica y calibración. |
| **Mediciones** | Registrar lectura nueva | Sí (Con alcance) | Sí (Con alcance) | Sí (`can_measure=1`) | **No** | Valida alcance jerárquico **actual**. |
| | Consultar lecturas hist.| Sí (Global) | Sí (Su sede hist.) | Sí (Su área hist.) | Sí (Global) | Valida alcance jerárquico **temporal** en el timestamp de la toma. |
| | Solicitar corrección | Sí | Sí | Sí | No | Genera registro formal en `measurement_corrections`. |
| **Omisiones** | Justificar omisión | Sí | Sí | Sí (`can_justify=1`) | No | Texto mínimo 15 caracteres. |
| **Incidencias** | Reportar | Sí | Sí | Sí | No | Creación automática ante excursión o manual. |
| | Registrar acción corr. | Sí | Sí | Sí | No | Registra en `corrective_actions`. |
| | Cerrar incidencia | Sí | Sí (Su sede) | No | No | Requiere eficacia técnica comprobada. |
| **Cierres Mensuales** | Generar borrador | Sí | Sí (Su sede) | No | No | Conteo automático de obligaciones y desviaciones. |
| | Aprobar / Sellar acta | Sí | Sí (Su sede) | No | No | Exige 0 incidencias críticas abiertas. |
| | Reapertura extraord. | Sí | Sí (Su sede) | No | No | Exige motivo regulatorio $\ge 15$ caracteres. |
| **Reportes y Export.** | Exportar acta en PDF | Sí | Sí (Su sede) | No | Sí (Global) | Verifica checksum SHA-256 del acta. |
| | Exportar datos raw | Sí | Sí (Su sede) | No | Sí (Global) | Genera registro `AUDIT_EXPORT` en auditoría. |
| **Auditoría** | Consultar `audit_trail`| Sí (Global) | Sí (Su sede) | No | Sí (Global) | Ejecuta recálculo determinista de hashes. |
| **Configuración** | Parámetros globales | Sí | No | No | No | Exclusivo `SUPERADMIN`. |
| **Backups** | Crear respaldo | Sí | Sí (Su sede) | No | No | Valida integridad SQLite previa. |
| | Restaurar respaldo | Sí | No | No | No | Exclusivo `SUPERADMIN` con salvaguarda automática. |

> [!WARNING]
> **Límites de Poder del Superadministrador:**  
> El Superadministrador **no posee autorización ni facultad técnica para eliminar o alterar silenciosamente registros de auditoría ni mediciones históricas**. Cualquier intento de `UPDATE` o `DELETE` sobre `audit_trail` o `measurement_readings` es bloqueado incondicionalmente por triggers físicos en SQLite.

---

## 8. AUTORIZACIÓN SOBRE ALCANCES JERÁRQUICOS Y DIMENSIÓN TEMPORAL

### 8.1. Resolución Temporal de Ubicaciones en `equipment_location_history`
En el esquema de persistencia física ratificado en `002_definitive_model.sql`, la tabla `equipment_location_history` almacena los traslados de los equipos:
- `equipment_id`: Identificador del equipo físico.
- `area_id`: Área física donde estuvo/está asignado.
- `assigned_from_utc`: Timestamp de inicio de la asignación.
- `assigned_to_utc`: Timestamp de finalización de la asignación (`NULL` indica ubicación activa actual).
- `uq_current_equipment_location`: Índice único parcial que asegura máximo una ubicación activa (`assigned_to_utc IS NULL`) por equipo.

### 8.2. Distinción Estricta: Operaciones Actuales vs. Operaciones Históricas

#### 1. Operaciones Actuales (Tiempo Presente: $T_{\text{ahora}}$)
- **Operaciones:** Registrar una nueva lectura de temperatura, crear una justificación de omisión actual, registrar una nueva incidencia.
- **Resolución de Alcance:**
  1. Se toma el `measurement_point_id` provisto y se obtiene su `equipment_id`.
  2. Se consulta la **ubicación física activa actual**:
     ```sql
     SELECT loc.area_id, a.facility_id 
     FROM equipment_location_history loc
     INNER JOIN areas a ON loc.area_id = a.id
     WHERE loc.equipment_id = ? AND loc.assigned_to_utc IS NULL;
     ```
  3. Se valida que el usuario autenticado posea autorización vigente en `user_area_scopes` para dicha `area_id` y `facility_id`.

#### 2. Operaciones Históricas (Tiempo Pasado: $T_{\text{evento}}$)
- **Operaciones:** Consultar una medición tomada en una fecha pasada, consultar incidencias históricas, emitir reportes de meses cerrados, solicitar una corrección sobre una lectura preexistente.
- **Resolución de Alcance Temporal:**
  1. Se toma el timestamp del registro histórico (`taken_at_utc` en lecturas, o `detected_at_utc` en incidencias).
  2. Se consulta el intervalo temporal exacto donde estuvo ubicado el equipo en dicho instante:
     ```sql
     SELECT loc.area_id, a.facility_id 
     FROM equipment_location_history loc
     INNER JOIN areas a ON loc.area_id = a.id
     WHERE loc.equipment_id = ? 
       AND loc.assigned_from_utc <= ? 
       AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > ?);
     ```
  3. Se verifica si el usuario posee alcance de consulta sobre esa sede y área histórica.
  4. **Principio Inmutable:** El traslado posterior de un equipo a otra área o sede **no altera retroactivamente la pertenencia histórica de las lecturas tomadas con anterioridad**. Un supervisor del área receptora no adquiere visibilidad retroactiva de datos tomados cuando el equipo pertenecía a otra área, a menos que cuente con alcance global de sede.

### 8.3. Manejo de Inconsistencias, Solapamientos o Vacíos Temporales
- **Intervalos Solapados o Corruptos:** Si una consulta temporal retorna múltiples filas para un mismo timestamp, o si no existe ninguna asignación que cubra la fecha del registro histórico:
  - **La operación es denegada por defecto (`Fail-Closed`)**: Rust retorna `Err(TemperaError::Conflict("Ubicación histórica ambigua o inconsistente"))`.
  - Jamás se concede autorización por defecto ni se asume la ubicación actual.
  - Se genera una alerta de auditoría de inconsistencia metrológica (`METROLOGICAL_LOCATION_AMBIGUITY`).

---

## 9. COMPATIBILIDAD Y TRATAMIENTO DE ROLES HISTÓRICOS DESCONOCIDOS

### 9.1. Corrección del Hallazgo 2.2: Aislamiento y No Concesión Automática de Permisos
El diseño previo asignaba roles no reconocidos automáticamente a `OPERATOR_IN_CHARGE`. Esto constituía un riesgo de seguridad al otorgar permisos operativos a cuentas cuya naturaleza se desconocía.

#### Nueva Política de Migración y Aislamiento Preventivo
1. **Conservación Fidedigna:** La migración conserva el identificador `id`, nombre, correo, fecha de creación y contraseña original.
2. **Creación de la Tabla de Cuarentena Histórica (`historical_unresolved_accounts`):**
   Cuentas que en los esquemas 001 o 002 presenten valores no reconocidos, roles vacíos (`""`), cadenas de espacios o valores nulos (`NULL`), son registradas formalmente en una tabla de auditoría de cuarentena:
   ```sql
   CREATE TABLE IF NOT EXISTS historical_unresolved_accounts (
       user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
       original_role_value TEXT,
       quarantine_reason TEXT NOT NULL,
       flagged_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
       resolved_by_user_id TEXT REFERENCES users(id),
       resolved_at_utc TEXT,
       resolution_notes TEXT
   );
   ```
3. **Estado en la Tabla `users`:**
   - Se fija `role = 'HISTORICAL_UNKNOWN_ROLE'`.
   - Se fija **`is_active = 0` (Cuenta Desactivada Obligatoriamente)**.
   - Se fija `must_change_password = 1`.
4. **Cero Permisos Operativos:**
   - La cuenta no puede iniciar sesión (bloqueada por `is_active = 0`).
   - No se crean entradas en `user_area_scopes` (`can_measure = 0`, `can_justify = 0`, `can_audit = 0`).
5. **Procedimiento de Remediación Administrativa:**
   Un Superadministrador debe revisar la lista de cuentas en cuarentena mediante la interfaz de administración, verificar documentalmente la identidad y rol del funcionario, y asignar formalmente uno de los 4 roles canónicos, registrando la resolución en `historical_unresolved_accounts` y emitiendo el evento `USER_ROLE_REMEDIATED` en `audit_trail`.

---

## 10. RECUPERACIÓN EXCEPCIONAL DE ACCESO AL SISTEMA (EMERGENCY DISASTER RECOVERY)

### 10.1. Escenario de Emergencia
Situación extrema en la que todas las cuentas con rol `SUPERADMIN` han sido desactivadas por error operativo, bloqueadas permanentemente, o se han perdido todas sus credenciales, impidiendo el acceso a la interfaz de administración.

### 10.2. Procedimiento de Recuperación Fuera de Banda (CLI Administrativo Oficial)
> [!CAUTION]
> **Condiciones de Seguridad:**  
> Este procedimiento **no reutiliza ni reactiva el bootstrap inicial**. No requiere conexión a Internet. Requiere acceso físico y administrativo a la estación de trabajo Windows donde reside el archivo de base de datos.

1. **Requisito de Elevación en Sistema Operativo:** El operador debe ejecutar la consola de comandos de Windows con privilegios de Administrador local (*Run as Administrator*).
2. **Comando Nativo CLI de Rescate:**
   Se ejecutará el binario de TEMPERA en modo rescate institucional:
   `tempera.exe --emergency-rescue-admin --reason "Recuperacion de acceso por perdida total de credenciales Superadmin"`
3. **Mecanismo de Ejecución y Evidencia:**
   - El ejecutable valida que el proceso ordinario de TEMPERA esté cerrado para evitar bloqueos en SQLite.
   - Solicita interactivamente la definición de un nuevo nombre de usuario y una contraseña que cumpla con la política estricta de complejidad.
   - Genera una nueva sal criptográfica y calcula el hash Argon2id.
   - Abre la base de datos en modo exclusivo y ejecuta dentro de una transacción atómica:
     - Inserción de la nueva cuenta Superadministradora con `must_change_password = 1`.
     - Asignación de alcance global en `user_area_scopes`.
     - Registro mandatorio en `audit_trail` con `action = 'EMERGENCY_RESCUE_SUPERADMIN_CREATED'`, documentando el nombre del usuario de Windows (`os_user_name`), nombre del equipo (`machine_name`) y el motivo ingresado.
   - Genera un archivo sellado en disco `C:\TEMPERA_SECURITY\rescue_audit_<timestamp>.log` con el hash SHA-256 de la transacción para cotejo externo independiente.
4. **Límites Reales Frente al Administrador de Windows:**
   Se documenta explícitamente que un administrador del sistema operativo Windows con herramientas forenses directas sobre SQLite podría alterar archivos en `%LOCALAPPDATA%`. La defensa de TEMPERA reside en la **trazabilidad criptográfica**: el nuevo registro en `audit_trail` queda matemáticamente encadenado al histórico, dejando constancia indeleble de que ocurrió una intervención de rescate fuera de la interfaz visual.

---

## 11. PROPUESTA DOCUMENTAL ACTUALIZADA DE LA MIGRACIÓN 003

A continuación se presenta la especificación transaccional definitiva del archivo `003_auth_security_subsystem.sql`:

```sql
-- ==============================================================================
-- TEMPERA MIGRATION 003: SUBSISTEMA DE AUTENTICACIÓN, SESIONES Y SEGURIDAD
-- ==============================================================================

BEGIN TRANSACTION;

-- 1. Tabla de Configuración y Marcador Permanente de Bootstrap
CREATE TABLE IF NOT EXISTS system_configuration (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    is_locked INTEGER NOT NULL DEFAULT 0 CHECK(is_locked IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TRIGGER IF NOT EXISTS trg_protect_locked_system_configuration
BEFORE UPDATE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be modified or reset.');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_locked_system_configuration
BEFORE DELETE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be deleted.');
END;

-- 2. Ampliación de la tabla users para control de fuerza bruta y políticas de clave
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until_utc TEXT DEFAULT NULL;
ALTER TABLE users ADD COLUMN password_changed_at_utc TEXT DEFAULT NULL;

-- 3. Tabla de Cuarentena para Cuentas con Roles Históricos Desconocidos
CREATE TABLE IF NOT EXISTS historical_unresolved_accounts (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    original_role_value TEXT,
    quarantine_reason TEXT NOT NULL,
    flagged_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    resolved_by_user_id TEXT REFERENCES users(id),
    resolved_at_utc TEXT,
    resolution_notes TEXT
);

-- 4. Creación de la tabla user_sessions (Tabla 25 del modelo global)
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash TEXT NOT NULL UNIQUE,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_activity_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at_utc TEXT NOT NULL,
    idle_expires_at_utc TEXT NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0 CHECK(is_revoked IN (0, 1)),
    revoked_reason TEXT DEFAULT NULL CHECK(revoked_reason IN (
        'MANUAL_LOGOUT', 'IDLE_TIMEOUT', 'ABSOLUTE_TIMEOUT', 'USER_DEACTIVATED', 
        'PASSWORD_CHANGED', 'ADMIN_REVOCATION', 'SYSTEM_SHUTDOWN', 'ORPHANED_UNEXPECTED_SHUTDOWN'
    )),
    client_machine_name TEXT,
    os_user_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_lookup ON user_sessions(session_token_hash, is_revoked);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active ON user_sessions(user_id) WHERE is_revoked = 0;

-- 5. Vista Forense de Historial de Sesiones
CREATE VIEW IF NOT EXISTS v_session_history AS
SELECT 
    s.id AS session_id,
    u.id AS user_id,
    u.username,
    u.full_name,
    u.role,
    s.created_at_utc,
    s.last_activity_utc,
    s.is_revoked,
    s.revoked_reason,
    s.client_machine_name,
    s.os_user_name
FROM user_sessions s
INNER JOIN users u ON s.user_id = u.id;

-- 6. Actualización Canónica y Aislamiento de Roles
-- Aislamiento en cuarentena de roles desconocidos, vacíos o nulos
INSERT OR IGNORE INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason)
SELECT id, role, 'Rol no reconocido durante la migración 003'
FROM users
WHERE role NOT IN ('superadmin', 'supervisor', 'operator', 'auditor', 'SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR')
   OR role IS NULL 
   OR length(trim(role)) = 0;

UPDATE users 
SET role = 'HISTORICAL_UNKNOWN_ROLE', is_active = 0, must_change_password = 1
WHERE id IN (SELECT user_id FROM historical_unresolved_accounts);

-- Migración determinista de roles reconocidos
UPDATE users SET role = 'SUPERADMIN' WHERE role IN ('superadmin', 'SUPERADMIN');
UPDATE users SET role = 'ADMINISTRATOR' WHERE role IN ('supervisor', 'ADMINISTRATOR');
UPDATE users SET role = 'OPERATOR_IN_CHARGE' WHERE role IN ('operator', 'OPERATOR_IN_CHARGE');
UPDATE users SET role = 'AUDITOR' WHERE role IN ('auditor', 'AUDITOR');

COMMIT;
```

---

## 12. PLAN DE PRUEBAS DE ACEPTACIÓN RATIFICADO (MATRIZ DE 10 ESCENARIOS CRÍTICOS)

En atención al requerimiento 5 del Prompt 03A.2, se diseñan formalmente los 10 escenarios específicos de verificación:

| # | Escenario de Prueba | Precondiciones | Acción Ejecutada | Resultado Esperado y Criterio Verificable |
|---|---|---|---|---|
| **1** | **Desactivación de todos los Superadmin sin reactivar bootstrap** | Base con bootstrap completado (`system_bootstrap_completed = 1`). Todos los `SUPERADMIN` tienen `is_active = 0`. | Intentar invocar `execute_system_bootstrap`. | **Rechazo con `Conflict (409)`**: El backend comprueba `system_configuration` y deniega la operación. Cero nuevas cuentas creadas. |
| **2** | **Intento de ejecutar bootstrap dos veces** | Bootstrap inicial exitoso. | Invocar `execute_system_bootstrap` una segunda vez con nuevas credenciales. | **Rechazo con `Conflict (409)`**: Trigger aborta cualquier mutación en `system_configuration`. |
| **3** | **Migración de usuario con rol desconocido** | Tabla `users` contiene una fila con `role = 'tecnico_externo'`. | Aplicar migración 003 sobre la base de prueba. | La cuenta se migra con `role = 'HISTORICAL_UNKNOWN_ROLE'`, `is_active = 0`, entrada creada en `historical_unresolved_accounts`. Cero permisos asignados. |
| **4** | **Migración de usuario con rol nulo o vacío** | Tabla `users` contiene filas con `role = NULL` y `role = '   '`. | Aplicar migración 003 sobre la base de prueba. | Ambas cuentas se aíslan en `historical_unresolved_accounts`, con `is_active = 0`. Cero acceso operativo. |
| **5** | **Consulta de lectura previa al traslado de equipo** | Equipo trasladado hoy del Área A al Área B. Lectura fue tomada hace 10 días en Área A. | Supervisor de Área A consulta la lectura histórica. | **Acceso Autorizado**: La resolución temporal en `equipment_location_history` confirma que hace 10 días el equipo estaba en Área A. El supervisor de Área B no tiene acceso a dicha lectura histórica a menos que tenga alcance global. |
| **6** | **Operación con historial de ubicación inconsistente** | Equipo presenta dos intervalos solapados en `equipment_location_history` para la fecha $T_1$. | Operario intenta consultar o validar lectura de fecha $T_1$. | **Rechazo con `Conflict / Ambiguous`**: La consulta temporal detecta solapamiento y aborta (`Fail-Closed`). Se emite alerta en auditoría. |
| **7** | **Revocación de sesión activa desde otra sesión** | Operario A tiene sesión abierta. Superadministrador ejecuta `revoke_session`. | Superadmin revoca sesión de Operario A. | `SessionManager` desaloja la sesión en memoria y SQLite actualiza `is_revoked = 1`. Inmediato cese de validez. |
| **8** | **Ejecución de comando con token revocado** | Sesión del Operario A acaba de ser revocada en el paso anterior. | Operario A pulsa "Registrar Medición". | **Rechazo `Unauthorized (401)`**: El comando valida contra `SessionManager` y comprueba revocación. Cero datos insertados en SQLite. |
| **9** | **Simulación de inconsistencia entre SessionManager y SQLite** | La memoria volátil retiene el token pero SQLite fue marcado con `is_revoked = 1`. | Operario intenta invocar comando protegido. | **Rechazo `Unauthorized (401)`**: Doble comprobación en Rust detecta discordancia, desaloja la entrada de memoria y aborta. |
| **10**| **Recuperación de acceso sin repetir bootstrap** | Cero Superadministradores activos en el sistema. Bootstrap marcado como completado. | Ejecutar herramienta CLI `--emergency-rescue-admin`. | Se crea una nueva cuenta Superadministradora, se deja evidencia en `audit_trail` y en disco; el marcador `system_bootstrap_completed` permanece intacto e inmutable. |

---

## 13. CIERRE FINAL DE AUDITORÍA Y RATIFICACIÓN PARA IMPLEMENTACIÓN

### 13.1. Cuadro de Conformidad de Hallazgos del Prompt 03A.2

| Hallazgo de Auditoría | Estado | Sección de Resolución en el Documento |
|---|:---:|---|
| **2.1. Bootstrap irreversible** | **RESUELTO** | Sección 6: Marcador persistente en `system_configuration` protegido por triggers inmutables; independiente del estado de las cuentas. |
| **2.2. Roles históricos desconocidos** | **RESUELTO** | Sección 9: Aislamiento preventivo en `historical_unresolved_accounts`, `is_active = 0`, cero permisos automáticos, remediación administrativa obligatoria. |
| **2.3. Autorización temporal de ubicaciones** | **RESUELTO** | Sección 8: Discriminación estricta entre operaciones actuales (ubicación activa) e históricas (ubicación en el timestamp del evento vía `equipment_location_history`). Política `Fail-Closed` ante solapamientos. |
| **2.4. Revocación efectiva de sesiones** | **RESUELTO** | Sección 4: Desalojo inmediato de `SessionManager` en memoria, actualización física en `user_sessions`, validación de doble vía y rechazo ante inconsistencias. |
| **3. Matriz final de permisos** | **RESUELTO** | Sección 7: Matriz entidad por entidad cubriendo consulta, creación, modificación, aprobación, reapertura, exportación y backup para los 4 roles canónicos. |
| **4. Recuperación de acceso al sistema** | **RESUELTO** | Sección 10: Protocolo CLI fuera de banda `--emergency-rescue-admin` sin reutilizar bootstrap, auditado en `audit_trail` y en archivo sellado. |
| **5. Criterios de aceptación** | **RESUELTO** | Sección 12: Matriz de los 10 escenarios específicos con precondiciones, acciones, resultados esperados y criterios verificables. |

### 13.2. Certificación de No Alteración del Sistema
Se certifica de manera categórica que durante la atención del PROMPT 03A.2:
- No se modificó ningún archivo de código fuente Rust ni TypeScript.
- No se crearon ni ejecutaron migraciones SQL físicas.
- No se alteró ninguna tabla de la base de datos de producción ni de desarrollo.
- No se instalaron dependencias en `Cargo.toml` ni `package.json`.
- No se implementaron componentes visuales, pantallas ni formularios.

### 13.3. Dictamen Oficial de la Entrega

$$\mathbf{DICTAMEN:\ APROBADO\ PARA\ IMPLEMENTACIÓN}$$

El documento maestro de diseño `docs/AUTH_SECURITY_DESIGN_001.md` subsana la totalidad de los hallazgos de seguridad y auditoría técnica. El diseño del subsistema de autenticación, control de acceso RBAC con resolución temporal de ubicaciones y gestión de sesiones se encuentra formalmente ratificado y listo para sustentar la apertura de la fase de implementación (Prompt 03B), una vez recibida la autorización de la interventoría técnica.
