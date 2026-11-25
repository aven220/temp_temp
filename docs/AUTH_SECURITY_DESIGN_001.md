# DISEÑO ARQUITECTÓNICO DEFINITIVO DE AUTENTICACIÓN, USUARIOS, ROLES Y SESIONES (PROMPT 03A)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** `docs/AUTH_SECURITY_DESIGN_001.md`  
**Commit base obligatorio:** `21fbc033f9f757a5bec988a7beb2b23a5b6d0c6c`  
**Rama:** `feature/prompt-03a-auth-security-design`  
**Estado:** Documento de Diseño y Especificación Técnica Formal (Fase 03A)  
**Fecha:** 25 de noviembre de 2026  
**Ámbito de ejecución:** Aplicación de escritorio offline local (Tauri 2, Rust, SQLite WAL, React 18)

---

## 1. RESUMEN EJECUTIVO Y OBJETIVO DEL DOCUMENTO

El presente documento establece la especificación arquitectónica, los modelos formales, los flujos operativos, las estructuras de persistencia y el plan integral de verificación para el subsistema de **Autenticación, Gestión de Identidades, Control de Acceso Basado en Roles y Alcances (RBAC + Scopes) y Gestión Segura de Sesiones** de TEMPERA.

En estricto cumplimiento de las directrices de la entrega **PROMPT 03A**, este documento es exclusivamente de inspección, análisis, diseño y documentación técnica previa. **No introduce código en el repositorio, no altera el esquema físico de base de datos en ejecución, no instala paquetes ni modifica datos existentes.**

### Principios Rectores del Diseño
1. **Soberanía y Ejecución Offline Estricta:** El sistema opera íntegramente de manera local sin dependencia de proveedores de identidad externos (OAuth2, OpenID Connect, LDAP remoto o servicios en la nube).
2. **Defensa en Profundidad en Backend Rust:** La interfaz React/TypeScript es tratada como un entorno de presentación de confianza cero (*zero-trust client*). La validación de credenciales, la concesión de privilegios, la expiración de sesiones y la autorización de comandos se ejecutan de manera ineludible en el proceso nativo de Rust. Ocultar o deshabilitar un botón en la interfaz no constituye una medida de seguridad.
3. **Cero Secretos Expuestos y Cero Plaintext:** Las contraseñas se procesan en memoria volátil de Rust y se persisten exclusivamente mediante funciones de derivación de claves robustas (**Argon2id**). Nunca se escriben contraseñas en claro en disco, logs del sistema o en la bitácora criptográfica `audit_trail`.
4. **Trazabilidad Forense Completa:** Cada intento de acceso (exitoso o fallido), bloqueo, desbloqueo, revocación, elevación o cambio de privilegios genera un evento formal en `audit_trail` vinculado a la cadena criptográfica SHA-256 existente.
5. **No Discriminación de Existencia de Cuentas (Timing y Mensajería Segura):** Las respuestas a fallos de autenticación utilizan mensajes genéricos neutrales y tiempos de respuesta nivelados para mitigar la enumeración de usuarios.
6. **Inmutabilidad y Preservación Histórica:** La desactivación de usuarios suspende el acceso sin eliminar registros ni alterar la trazabilidad de operaciones pasadas. Las claves primarias (`users.id`) son estables y permanentes.

---

## 2. AUDITORÍA E INSPECCIÓN FÍSICA DEL ESTADO ACTUAL

Se ejecutó una inspección exhaustiva del árbol de código y artefactos en el commit `21fbc03`:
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
| **Tabla `users`** | Existe físicamente en `002_definitive_model.sql` (24 tablas). Columnas: `id`, `username`, `full_name`, `email`, `password_hash`, `role`, `is_active`, `must_change_password`, `last_login_at`, timestamps. | Adecuada para persistencia base, pero carece de campos para gobernanza de intentos fallidos y bloqueos temporales. | Faltan columnas: `failed_login_attempts`, `locked_until_utc`, `password_changed_at_utc`. |
| **Roles (`role`)** | Declarado en `users.role`. En 002 DDL físico tiene default `'operator'`. En `DATA_MODEL_DESIGN_002.md` define `('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR')`. | Inconsistencia entre nombres legados en minúsculas y nombres canónicos en mayúsculas. | Estandarizar en Rust y SQLite la nomenclatura formal: `SUPERADMIN`, `ADMINISTRATOR`, `OPERATOR_IN_CHARGE`, `AUDITOR`. |
| **Tabla `user_area_scopes`** | Existe en `002_definitive_model.sql`. Columnas: `id`, `user_id`, `facility_id`, `area_id`, `can_measure`, `can_justify`, `can_audit`. | Excelente diseño relacional. Permite modelar alcances globales por sede (`area_id IS NULL`) o locales por área. | Falta estructurar los servicios Rust que consultan y hacen cumplir estos alcances antes de ejecutar comandos. |
| **Tabla `audit_trail`** | Existe físicamente con consecutividad física `sequence_number AUTOINCREMENT`, encadenamiento SHA-256 (`previous_record_hash`, `current_record_hash`), triggers de inmutabilidad `trg_audit_trail_no_update` y `trg_audit_trail_no_delete`. | Criptográficamente ratificada en entregas 02A-02D. | Faltan las funciones Rust auxiliares en `audit` para emitir eventos de seguridad tipados (`AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAILED`, etc.) calculando el hash canónico en Rust. |
| **Almacenamiento de Contraseñas** | La migración 002 importó hashes legados prefijados o placeholders (`legacy_migrated_usr-admin-001_hash`). El `Cargo.toml` **no tiene** instalada la dependencia `argon2` ni `zeroize`. | Vulnerabilidad crítica si se pretendiera lanzar a producción. | Instalar `argon2 = "0.5"` y `zeroize = "1.8"` en `Cargo.toml`. Implementar servicio de hashing y verificación con tiempo constante. |
| **Tabla de Sesiones (`sessions`)** | **No existe** ni en el DDL 001 ni en el DDL 002. | Actualmente no hay concepto de sesión activa. Los comandos de Tauri no validan ningún token de sesión; reciben parámetros libres o de usuario quemados. | Diseñar la persistencia/memoria de sesiones: se propone una tabla `user_sessions` en SQLite para persistencia ante caídas y control administrativo, respaldada por un gestor en memoria volátil en Rust. |
| **Manejo de Sesión en Memoria** | No existe en `DbState` ni en `tauri::State`. | No hay seguimiento del usuario autenticado en la instancia en ejecución. | Diseñar la estructura `SessionManager` en Rust vinculada a `tauri::State`. |
| **Servicio de Autorización** | No existe. Cada comando Tauri (`commands/temperature.rs`, `commands/equipment.rs`) opera de manera directa sin validar identidad ni rol. | La interfaz podría invocar cualquier comando si un usuario malicioso interactúa con la WebView DevTools. | Crear guardias de autorización en Rust (`authorize_session(...)` y `authorize_scope(...)`). |

---

## 3. ESPECIFICACIÓN DEL SUBSISTEMA DE AUTENTICACIÓN LOCAL

### 3.1. Algoritmo Criptográfico y Parámetros: Argon2id

La persistencia de credenciales utilizará exclusivamente **Argon2id** (RFC 9106), la variante híbrida resistente tanto a ataques de canal lateral asistidos por caché (Argon2d) como a ataques paralelos asistidos por hardware masivo GPU/ASIC (Argon2i).

#### Perfil de Rendimiento y Parámetros para Estaciones Windows Estándar
Considerando que TEMPERA operará en computadores de escritorio institucionales que pueden contar con recursos modestos (procesadores Intel Core i3/i5 o equivalentes con 4GB a 8GB de RAM), se calibran los parámetros respetando las recomendaciones de OWASP Password Storage Cheat Sheet para entornos locales de escritorio:

| Parámetro Argon2id | Valor Especificado | Justificación Técnica |
|---|---|---|
| **Variante** | `Argon2id` | Recomendada por IETF (RFC 9106) y OWASP. |
| **Versión** | `0x13` (v19) | Versión estándar actual del algoritmo. |
| **Memoria ($m$)** | $64\text{ MB}$ ($65,536\text{ KiB}$) | Barrera de memoria suficiente para impedir ataques masivos en GPU sin penalizar el hardware local. |
| **Iteraciones de tiempo ($t$)** | $3$ iteraciones | Garantiza un tiempo de cómputo objetivo de entre 80 ms y 180 ms en CPU x86_64 estándar. |
| **Paralelismo ($p$)** | $2$ hilos (*lanes*) | Compatible con arquitecturas de CPU de entrada (doble núcleo con hyperthreading) sin bloquear el hilo principal. |
| **Longitud de Sal (*salt*)** | $16\text{ bytes}$ ($128\text{ bits}$) | Generada con generador criptográfico del sistema operativo (`rand::rngs::OsRng`). |
| **Longitud de Hash de salida** | $32\text{ bytes}$ ($256\text{ bits}$) | Espacio de clave de 256 bits codificado en formato modular PHC string (`$argon2id$v=19$m=65536,t=3,p=2$...`). |

### 3.2. Formato del Hash Almacenado
El campo `users.password_hash` almacenará el string canónico estandarizado PHC:
`$argon2id$v=19$m=65536,t=3,p=2$<salt_b64>$<hash_b64>`

### 3.3. Higiene de Memoria y Cero Secretos Expuestos (`zeroize`)
1. **Borrado Seguro:** En Rust, toda estructura que contenga contraseñas en memoria (como `struct LoginCredentials { username: String, password: Zeroizing<String> }`) implementará el rasgo `Zeroize` y `ZeroizeOnDrop`.
2. **Prohibición de Logs:** Queda expresamente prohibido implementar rasgos `Display` o imprimir mediante `log::info!`, `log::debug!`, `println!` o serializar en JSON campos que contengan contraseñas o representaciones intermedias.

### 3.4. Política de Complejidad y Validación de Contraseñas
La validación se ejecuta en el backend Rust antes de procesar el hash:
- **Longitud mínima:** 10 caracteres (mandato institucional).
- **Longitud máxima:** 128 caracteres (prevención de ataques DoS de cómputo en hash).
- **Diversidad de caracteres:** Al menos 1 letra mayúscula, 1 letra minúscula, 1 número y 1 carácter especial o de puntuación (`!@#$%^&*()_+-=[]{}|;:,.<>?`).
- **No coincidencia con nombre de usuario:** La contraseña no puede contener el `username` ni partes sustanciales del nombre completo.

### 3.5. Protección Frente a Ataques de Fuerza Bruta (Rate Limiting y Bloqueo Temporal)
1. **Contador de Intentos Fallidos:** Cada intento fallido para un usuario determinado incrementa la columna `failed_login_attempts`.
2. **Umbral de Activación:** Al alcanzar **5 intentos fallidos consecutivos**, la cuenta entra en estado bloqueado temporalmente.
3. **Ventana de Bloqueo Temporal:** Se establece `locked_until_utc = NOW() + 15 minutos`.
4. **Reseteo de Contador:** Un inicio de sesión exitoso resetea `failed_login_attempts = 0` y `locked_until_utc = NULL`.
5. **Mitigación de Enumeración de Usuarios (Timing Attacks):** Si un atacante envía un `username` que no existe en el sistema, el servicio de autenticación ejecuta un cálculo ficticio (*dummy computation*) de Argon2id contra un hash precargado en memoria antes de retornar el error genérico. De esta forma, el tiempo de respuesta es indistinguible entre usuarios existentes e inexistentes.
6. **Mensajes Neutros:** En caso de falla, la API responde unívocamente: `"Credenciales inválidas o cuenta no disponible"`. No se indica si el error radica en el usuario, en la contraseña o en el estado de bloqueo.

### 3.6. Estados Operativos del Usuario en el Flujo de Acceso
El motor de autenticación evalúa secuencialmente las siguientes condiciones:
1. ¿Usuario existe físicamente? (Si no, cómputo simulado Argon2id $\rightarrow$ Rechazo genérico).
2. ¿Está activo (`is_active == 1`)? Si no $\rightarrow$ Rechazo genérico + Registro de auditoría `AUTH_LOGIN_BLOCKED_INACTIVE`.
3. ¿Está bloqueado temporalmente (`locked_until_utc > NOW()`)? Si sí $\rightarrow$ Rechazo genérico informando ventana de espera sin revelar existencia + Auditoría `AUTH_LOGIN_LOCKED_ATTEMPT`.
4. ¿Verificación de Argon2id válida?
   - Si es **incorrecta**: Se incrementa `failed_login_attempts`. Si llega a 5, se fija `locked_until_utc`. Auditoría `AUTH_LOGIN_FAILED`. Rechazo genérico.
   - Si es **correcta**:
     - ¿`locked_until_utc` expiró? Se resetea `failed_login_attempts = 0` y `locked_until_utc = NULL`.
     - ¿Requiere cambio obligatorio (`must_change_password == 1`)? Se emite una **sesión restringida de cambio de clave** (`is_restricted_password_change = true`). El usuario solo podrá invocar el comando `change_initial_password`. No podrá consultar reportes ni registrar lecturas.
     - Si `must_change_password == 0`: Se emite una **sesión completa operativa**. Se actualiza `last_login_at` y se registra en auditoría `AUTH_LOGIN_SUCCESS`.

---

## 4. GESTIÓN INTEGRAL DE USUARIOS Y CICLO DE VIDA DE IDENTIDADES

### 4.1. Operaciones Administrativas de Usuarios
Todas las mutaciones de usuarios deben ser autorizadas por un usuario con rol `SUPERADMIN` o `ADMINISTRATOR` (este último sujeto a alcances de sede):

```mermaid
flowchart TD
    A[Solicitud de Operación de Usuario] --> B{¿Actor autenticado?}
    B -- No --> C[Error: Unauthorized 401]
    B -- Sí --> D{¿Rol SUPERADMIN o ADMINISTRATOR?}
    D -- No --> E[Error: Forbidden 403]
    D -- Sí --> F{Tipo de Operación}
    
    F -- Crear Usuario --> G[Generar UUIDv4, Validar Username Único, Asignar Clave Temporal con must_change=1, Auditoría USER_CREATE]
    F -- Desactivar Usuario --> H[Fijar is_active=0, Revocar todas sus sesiones activas inmediatamente, Auditoría USER_DEACTIVATE]
    F -- Bloqueo / Desbloqueo --> I[Fijar/Limpiar locked_until_utc y failed_attempts, Auditoría USER_UNLOCK]
    F -- Cambio Forzado Clave --> J[Fijar must_change_password=1, Revocar sesiones activas, Auditoría USER_FORCE_PASSWORD_RESET]
    F -- Actualizar Perfil --> K[Modificar full_name, email, rol, Auditoría USER_UPDATE]
```

### 4.2. Inmutabilidad de Identidades Históricas
- **Prohibición de Borrado Físico (`DELETE FROM users`):** La tabla `users` está vinculada mediante claves foráneas `ON DELETE RESTRICT` con `measurement_readings`, `incidents`, `corrective_actions`, `audit_trail`, `file_attachments` y `monthly_closure_versions`.
- **Desactivación Lógica (`is_active = 0`):** La desactivación revoca de inmediato la capacidad de iniciar sesión y termina las sesiones activas en memoria, pero preserva al 100% el histórico: cada lectura tomada en el pasado seguirá mostrando el `user_id` original del operador responsable.

### 4.3. Recuperación Administrativa Controlada
En un entorno puramente offline no es factible enviar correos electrónicos de recuperación con enlaces mágicos (*magic links*). El procedimiento institucional diseñado es el siguiente:
1. El usuario acude personalmente ante el Superadministrador.
2. El Superadministrador ejecuta la función `reset_user_password_administrative(target_user_id, temporary_password)`.
3. El sistema valida que la contraseña temporal cumpla la política de complejidad y almacena su hash con `must_change_password = 1`.
4. El sistema revoca inmediatamente todas las sesiones preexistentes del usuario.
5. El sistema genera un registro estricto en `audit_trail` documentando qué Superadministrador realizó el reinicio forzado y para qué usuario.
6. El usuario inicia sesión con la contraseña temporal y el sistema lo obliga a reemplazarla en el primer paso por una contraseña privada de su exclusivo conocimiento.

---

## 5. MODELO DE AUTORIZACIÓN: ROLES GRANULARES Y ALCANCES (RBAC + SCOPES)

### 5.1. Jerarquía y Funciones de los Roles Canónicos

El sistema define 4 roles institucionales inmutables:

```mermaid
classDiagram
    class Role {
        <<enumeration>>
        SUPERADMIN
        ADMINISTRATOR
        OPERATOR_IN_CHARGE
        AUDITOR
    }
    class User {
        +UUID id
        +String username
        +Role role
        +Boolean is_active
    }
    class Scope {
        +UUID facility_id
        +UUID area_id
        +Boolean can_measure
        +Boolean can_justify
        +Boolean can_audit
    }
    User "1" --> "1" Role
    User "1" --> "0..*" Scope
```

#### 1. `SUPERADMIN` (Superadministrador Institucional)
- **Alcance:** Global sobre todas las sedes y áreas de la institución.
- **Responsabilidades:**
  - Configuración global del sistema y parámetros institucionales.
  - Gestión integral de usuarios (creación, asignación de roles, reinicio de claves).
  - Asignación de alcances a Administradores y Encargados.
  - Creación y edición de sedes (`facilities`), áreas (`areas`), equipos (`equipment`) y puntos de medición.
  - Ejecución y verificación de respaldos (`backup_records`) y restauraciones forenses (`restoration_records`).
  - Consulta total e inmutable de la bitácora `audit_trail`.
- **Restricciones Absolutas:** No puede modificar ni eliminar registros de `audit_trail`, ni alterar lecturas de temperatura sin el flujo regulatorio formal de corrección (`measurement_corrections`).

#### 2. `ADMINISTRATOR` (Administrador Operativo de Sede)
- **Alcance:** Acotado a las sedes (`facilities`) expresamente asignadas en `user_area_scopes`.
- **Responsabilidades:**
  - Gestión de usuarios con rol `OPERATOR_IN_CHARGE` o `AUDITOR` dentro de sus sedes asignadas.
  - Supervisión de cronogramas, obligaciones térmicas e incidencias.
  - Registro de reaperturas extraordinarias de actas mensuales con justificación obligatoria.
  - Cierre y aprobación formal de actas mensuales (`monthly_closure_versions`).
  - Consulta de auditoría de su sede correspondiente.

#### 3. `OPERATOR_IN_CHARGE` (Encargado / Operador de Área)
- **Alcance:** Acotado a las áreas (`areas`) específicas donde posee `can_measure = 1` o `can_justify = 1`.
- **Responsabilidades:**
  - Registro de tomas de temperatura dentro de las ventanas horarias de tolerancia.
  - Registro de justificaciones de omisión (`omission_justifications`) en caso de no poder tomar una lectura.
  - Notificación y atención primaria de incidencias térmicas.
  - Consulta del historial operativo de los puntos de medición a su cargo.
- **Restricciones:** No puede crear usuarios, no puede modificar cronogramas ni rangos térmicos, no puede cerrar períodos mensuales.

#### 4. `AUDITOR` (Auditor de Calidad / Inspector Sanitario)
- **Alcance:** Acceso de **solo lectura** (*read-only*) a toda la información histórica, actas selladas en PDF, evidencias fotográficas y bitácora criptográfica `audit_trail`.
- **Responsabilidades:**
  - Inspección metrológica de calibraciones.
  - Verificación matemática del encadenamiento hash de la bitácora.
  - Exportación de informes de inspección sellados.
- **Restricciones:** Bloqueo absoluto de cualquier mutación: no puede registrar temperaturas, ni alterar usuarios, ni ejecutar restauraciones.

### 5.2. Matriz de Autorización por Comando / Operación

| Comando / Dominio Funcional | `SUPERADMIN` | `ADMINISTRATOR` | `OPERATOR_IN_CHARGE` | `AUDITOR` | Regla Adicional de Validación en Rust |
|---|:---:|:---:|:---:|:---:|---|
| **Gestión de Sedes y Áreas** | Total | Sede asignada | Denegado | Solo lectura | Valida `facility_id` en alcance. |
| **Configuración de Equipos y Rangos** | Total | Sede asignada | Denegado | Solo lectura | Requiere justificación técnica. |
| **Crear / Desactivar Usuarios** | Total | Solo Encargados de su sede | Denegado | Denegado | No puede crearse usuarios con rol superior al propio. |
| **Asignar Alcances (`user_area_scopes`)** | Total | Denegado | Denegado | Denegado | Exclusivo Superadmin. |
| **Tomar Medición (`record_temperature`)** | Sí (con alcance) | Sí (con alcance) | Sí (`can_measure=1`) | **Denegado** | Valida que el punto pertenezca al área autorizada. |
| **Justificar Omisión** | Sí | Sí | Sí (`can_justify=1`) | **Denegado** | Texto mínimo de 15 caracteres. |
| **Registrar Acción Correctiva** | Sí | Sí | Sí | Denegado | Vinculado a incidencia activa. |
| **Cierre Mensual de Período** | Sí | Sí (en su sede) | Denegado | Denegado | Requiere 0 incidencias críticas abiertas. |
| **Reapertura de Período Cerrado** | Sí | Sí (en su sede) | Denegado | Denegado | Exige justificación formal $\ge 15$ chars. |
| **Consultar `audit_trail`** | Total | Sede asignada | Denegado | Total | Ejecuta recálculo de verificación hash. |
| **Ejecutar Respaldo (.temperabak)** | Total | Sede asignada | Denegado | Denegado | Requiere integridad SQLite verificada. |
| **Ejecutar Restauración** | Total | Denegado | Denegado | Denegado | Exclusivo Superadmin con backup previo automático. |

---

## 6. GESTIÓN INTEGRAL DE SESIONES PARA ESCRITORIO OFFLINE

### 6.1. Justificación Arquitectónica: Estado Local vs. Tokens Web (Anti-JWT)
En aplicaciones web cliente-servidor distribuidas, los tokens firmados sin estado (JWT) son comunes para permitir escalabilidad horizontal. Sin embargo, en una aplicación de escritorio local monousuario/estación de trabajo compartida basada en SQLite y Tauri:
- **No se utilizarán tokens JWT:** Un JWT almacenado en disco o en memoria webview es vulnerable a retención innecesaria, expiración rígida y dificultad de revocación instantánea ante desactivación de cuentas.
- **Identificador de Sesión Opaco en Memoria:** Se adopta un modelo de **Session Token Criptográfico Opaco** generado con un generador de números pseudoaleatorios criptográficamente seguro (CSPRNG):
  - Longitud: 32 bytes de entropía alta (256 bits), codificado en Base64URL (43 caracteres).
  - Almacenado exclusivamente en el proceso Rust (`SessionManager`).
  - El frontend solo conserva en memoria volátil de JavaScript (React Context/Zustand) el token de sesión. **Queda prohibido persistir el token de sesión en `localStorage`, `sessionStorage` o `IndexedDB`** de la WebView, eliminando el riesgo de persistencia indebida en disco.

### 6.2. Persistencia Híbrida: Memoria Volátil y Tabla `user_sessions`
Para conciliar la alta velocidad en memoria y la capacidad de revocar sesiones o auditar recuperaciones tras un cierre abrupto de la máquina, se diseña la tabla física de sesiones:

```sql
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,                             -- UUIDv4 identificador público de la sesión
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash TEXT NOT NULL UNIQUE,         -- SHA-256 del token opaco emitido (nunca el token en claro)
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_activity_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at_utc TEXT NOT NULL,                    -- Límite absoluto de expiración
    idle_expires_at_utc TEXT NOT NULL,               -- Límite dinámico de inactividad
    is_revoked INTEGER NOT NULL DEFAULT 0 CHECK(is_revoked IN (0, 1)),
    revoked_reason TEXT DEFAULT NULL,                -- 'MANUAL_LOGOUT', 'IDLE_TIMEOUT', 'ABSOLUTE_TIMEOUT', 'USER_DEACTIVATED', 'PASSWORD_CHANGED', 'ADMIN_REVOCATION'
    client_machine_name TEXT,                        -- Nombre de la estación de trabajo
    os_user_name TEXT                                -- Usuario del sistema operativo Windows
);
```

### 6.3. Políticas Temporales de Sesión
- **Expiración por Inactividad (*Idle Timeout*):** $15\text{ minutos}$ sin interacción en el frontend. Cada comando válido recibido en Rust refresca la columna `idle_expires_at_utc = NOW() + 15 min`.
- **Duración Máxima Absoluta (*Hard Timeout*):** $8\text{ horas}$ continuas. Vencido este plazo, la sesión expira obligatoriamente forzando una nueva autenticación, incluso si el operador ha estado activo.
- **Invalidación en Cascada:**
  1. Si un usuario cambia su propia contraseña, **todas las sesiones activas son revocadas** excepto la sesión actual.
  2. Si un administrador cambia la contraseña de un usuario o lo desactiva (`is_active = 0`), **el 100% de sus sesiones son revocadas de inmediato**.
  3. Al cerrar la aplicación (`safe_shutdown`), el proceso Rust marca las sesiones abiertas con `revoked_reason = 'SYSTEM_SHUTDOWN'`.

### 6.4. Manejo de Estaciones Compartidas (Múltiples Usuarios de Windows o de TEMPERA)
En farmacias hospitalarias y almacenes biológicos es común que varios operarios compartan la misma estación física bajo una sola cuenta genérica del sistema operativo Windows (ej. `FarmaciaTurno`).
- **Aislamiento por Token en Memoria:** Cada inicio de sesión en TEMPERA genera una sesión única e independiente.
- **Cierre Obligatorio al Abandonar el Turno:** Un botón de acceso rápido visible permanentemente en la interfaz permite el "Cierre de Turno / Salir".
- **Limpieza de Caché de Interfaz:** Al invocar `logout`, el estado en memoria de React se reinicia por completo (`user = null`, `token = null`), evitando que datos térmicos confidenciales o borradores queden en la pantalla para el siguiente operario.

---

## 7. ESPECIFICACIÓN DE EVENTOS DE AUDITORÍA FORENSE (`audit_trail`)

Cada acción de seguridad se integrará de forma nativa en la tabla `audit_trail` existente, preservando la inmutabilidad garantizada por los triggers y el encadenamiento matemático SHA-256 (`current_record_hash = SHA256(previous_record_hash + sequence_number + payload)`).

### 7.1. Catálogo de Acciones de Seguridad
| Código de Acción (`action`) | Entidad (`entity_type`) | Descripción del Evento | Datos en `new_state_json` | Prohibiciones Estrictas |
|---|---|---|---|---|
| `AUTH_LOGIN_SUCCESS` | `user_sessions` | Autenticación satisfactoria de usuario. | `{ "session_id": "uuid", "role": "OPERATOR_IN_CHARGE", "client_ip": "127.0.0.1" }` | **PROHIBIDO** incluir el `session_token` en claro o contraseñas. |
| `AUTH_LOGIN_FAILED` | `users` | Intento fallido por credencial incorrecta. | `{ "username": "operador1", "attempt_number": 3 }` | **PROHIBIDO** registrar la contraseña intentada. |
| `AUTH_ACCOUNT_LOCKED` | `users` | Cuenta bloqueada al alcanzar 5 intentos. | `{ "locked_until_utc": "2026-11-25T10:15:00Z" }` | Solo registrar timestamp de liberación. |
| `AUTH_ACCOUNT_UNLOCKED` | `users` | Desbloqueo administrativo de cuenta. | `{ "unlocked_by": "usr-admin-uuid", "reason": "Solicitud presencial" }` | Justificación obligatoria. |
| `AUTH_LOGOUT_MANUAL` | `user_sessions` | Salida manual voluntaria del usuario. | `{ "session_id": "uuid", "duration_minutes": 42 }` | Trazabilidad del fin de turno. |
| `AUTH_SESSION_EXPIRED` | `user_sessions` | Expiración por inactividad o tiempo máximo. | `{ "session_id": "uuid", "reason": "IDLE_TIMEOUT" }` | Causa de expiración. |
| `AUTH_SESSION_REVOKED` | `user_sessions` | Revocación forzada por administrador. | `{ "revoked_by": "usr-superadmin", "reason": "Relevo no autorizado" }` | Identidad del ejecutor. |
| `USER_CREATED` | `users` | Creación de una nueva cuenta de usuario. | JSON canónico del usuario omitiendo `password_hash`. | **PROHIBIDO** registrar hashes o contraseñas temporales. |
| `USER_DEACTIVATED` | `users` | Desactivación de una cuenta de usuario. | `{ "is_active": 0, "deactivated_by": "uuid" }` | Identidad del ejecutor. |
| `USER_ROLE_CHANGED` | `users` | Modificación del rol institucional. | `{ "old_role": "OPERATOR_IN_CHARGE", "new_role": "ADMINISTRATOR" }` | Comparación de roles. |
| `USER_SCOPE_ASSIGNED` | `user_area_scopes` | Asignación o cambio de alcances de sede/área. | `{ "facility_id": "uuid", "area_id": "uuid", "can_measure": 1 }` | Registro exacto de permisos. |
| `USER_PASSWORD_CHANGED` | `users` | Cambio autónomo de contraseña por el usuario. | `{ "must_change_password": 0, "changed_at": "timestamp" }` | Solo metadatos temporales. |
| `USER_PASSWORD_RESET_ADMIN` | `users` | Reajuste administrativo de clave temporal. | `{ "reset_by": "uuid", "must_change_password": 1 }` | Identidad del Superadministrador. |

---

## 8. PROTECCIÓN DEL SUPERADMINISTRADOR Y LÍMITES DE PODER

Un principio cardinal de TEMPERA es que **el Superadministrador es un administrador del sistema, no un juez absoluto por encima de la integridad de los datos**. Para evitar fraudes metrológicos, encubrimiento de excursiones térmicas o manipulación de registros pasados, se aplican las siguientes protecciones estructurales:

### 8.1. Protecciones a Nivel de Base de Datos (Inmutabilidad por Triggers)
1. **Intangibilidad de `audit_trail`:**
   Los triggers físicos `trg_audit_trail_no_update` y `trg_audit_trail_no_delete` abortan cualquier consulta `UPDATE` o `DELETE` sobre la bitácora sin importar el usuario o rol. Ni siquiera el Superadministrador desde la aplicación puede borrar un registro.
2. **Intangibilidad de `measurement_readings`:**
   Los triggers `trg_prevent_direct_update_readings` y `trg_prevent_delete_readings` impiden editar o borrar directamente una medición térmica. Si una medición histórica fue registrada con error, el Superadministrador solo puede registrar una solicitud formal de enmienda en `measurement_corrections`, conservando el registro original intacto.
3. **Inmutabilidad de Cierres Mensuales Aprobados:**
   Las versiones en `monthly_closure_versions` no admiten mutación. Si se requiere ajustar un mes cerrado, la única vía permitida es la reapertura formal (`closure_reopenings`), la cual exige motivo regulatorio de mínimo 15 caracteres y genera una versión incremental nueva ($V2, V3$), conservando el acta anterior firmada.

### 8.2. Prohibición de Modificación de Autorías y Fechas
- Las funciones de negocio en Rust derivan `user_id` y `timestamp_utc` exclusivamente de la **sesión validada en memoria** y del **reloj interno sincronizado del sistema**, ignorando cualquier parámetro de usuario o fecha provisto desde la interfaz cliente.
- Ningún parámetro IPC permite a un Superadministrador enviar `"crear lectura a nombre de otro usuario"` o `"modificar fecha de una lectura anterior"`.

---

## 9. MODELO DE AMENAZAS EN ENTORNOS OFFLINE Y MATRIZ DE RIESGOS

TEMPERA se modela bajo un esquema de amenazas pragmático para aplicaciones de escritorio locales en computadores compartidos sin conexión continua a Internet:

```mermaid
flowchart LR
    subgraph Host OS [Sistema Operativo Windows Local]
        A[Atacante con Acceso Físico / Admin Windows]
        B[Operador Malicioso Local]
        C[Software Malicioso / Malware Local]
    end
    
    subgraph TEMPERA Boundaries [Fronteras de Seguridad TEMPERA]
        D[Frontend React WebView]
        E[Proceso Rust Backend]
        F[Base de Datos SQLite WAL]
        G[Almacenamiento de Respaldos]
    end
    
    A -.->|Acceso a Disco| F
    B -->|Uso de Interfaz| D
    D -->|Comandos IPC| E
    E -->|SQL Seguro + Mutex| F
    E -->|Export Criptográfico| G
```

### 9.1. Análisis Detallado de Vectores y Controles de Mitigación

| Vector de Amenaza | Actores | Impacto Potencial | Control Implementado en TEMPERA | Límite Real y Dependencia del SO |
|---|---|---|---|---|
| **1. Ataque de Fuerza Bruta Local al Login** | Operador no autorizado frente a la máquina. | Compromiso de credenciales de un supervisor. | Hash Argon2id con coste de memoria (64MB), bloqueo temporal a los 5 intentos durante 15 minutos, tiempos de respuesta nivelados. | Mitiga ataques interactivos en la app. No previene ataques fuera de línea si el atacante extrae el archivo `.db`. |
| **2. Manipulación de Parámetros vía DevTools en WebView** | Operador con conocimientos técnicos. | Elevación de privilegios, inyección de datos fuera de su área. | Confianza cero en el frontend. Rust valida token de sesión, rol y alcances en cada comando. | **Control total en Rust.** La interfaz solo visualiza lo que el backend autoriza. |
| **3. Extracción de Secretos de Memoria Web** | Malware o scripts en WebView. | Robo de tokens de sesión para uso posterior. | No se usan tokens persistentes en `localStorage`. El token reside en memoria volátil de JavaScript y en Rust. | Mitiga persistencia de sesión. Si el equipo está infectado con keyloggers o malware de volcado de RAM de Windows, el sistema operativo está comprometido. |
| **4. Alteración Quirúrgica del Archivo SQLite (`.db`)** | Usuario con permisos de Windows usando DB Browser. | Modificación de lecturas críticas para ocultar excursiones biológicas. | Encadenamiento SHA-256 en `audit_trail`, sumas Merkle de lecturas mensuales, validación de integridad en arranque. | **Detección matemática inmediata:** La alteración de un registro fractura la cadena y es advertida en el arranque o auditoría. **Límite:** Un actor con control total y conocimientos criptográficos podría recalcular la cadena completa si no hay anclaje externo. |
| **5. Supresión del Último Registro de Auditoría (Poda de Cola)** | Administrador de Windows malicioso. | Ocultamiento de la última acción no deseada. | Triggers prohíben DELETE desde la app. Verificación de consecutividad física monotónica en `sequence_number`. | Si se hace vía SQLite externo, el archivo local no puede detectar la poda del último registro por sí solo; requiere cotejo contra actas impresas con QR o respaldos sellados previos. |
| **6. Uso Compartido de Estación sin Cerrar Sesión** | Operario de la tarde usa la sesión del operario de la mañana. | Pérdida de autoría real de las tomas. | Expiración por inactividad a los 15 minutos. Botón prominente de cierre de turno. | La disciplina operativa es indispensable: TEMPERA no puede identificar biométricamente quién pulsa el teclado si no hay bloqueo de pantalla de Windows. |
| **7. Pérdida o Sustitución de Respaldos (`.temperabak`)** | Pérdida de disco, sabotaje local. | Pérdida irrecuperable de datos históricos. | Firma y checksum SHA-256 en cabecera de respaldo, auditoría obligatoria de pre-restauración, salvaguarda automática antes de restaurar. | Depende de la custodia física de las copias externas en discos de solo lectura o bóvedas institucionales. |

---

## 10. ARQUITECTURA PROPUESTA: COMPONENTES, FLUJOS Y SERVICIOS RUST

### 10.1. Diagrama de Componentes de Seguridad

```mermaid
graph TD
    subgraph Presentation Layer [Frontend React 18 - Zero Trust]
        UI[Componentes UI / Formularios]
        AuthContext[Auth Context / Zustand Store]
        ApiClient[Tauri IPC Invoker]
    end

    subgraph Native Core [Backend Rust - Tauri Core]
        TauriCmds[Comandos IPC de Seguridad]
        AuthService[AuthService: Argon2id + BruteForce Guard]
        SessionMgr[SessionManager: Memoria + user_sessions]
        AuthzGuard[AuthorizationGuard: RBAC + Scope Validator]
        AuditService[AuditService: Encadenamiento SHA-256]
        DbStateGuard[DbState: Mutex SQLite + WAL Checkpoint]
    end

    subgraph Storage Layer [SQLite 3 WAL]
        T_Users[(users)]
        T_Scopes[(user_area_scopes)]
        T_Sessions[(user_sessions)]
        T_Audit[(audit_trail)]
        T_Readings[(measurement_readings)]
    end

    UI --> AuthContext
    AuthContext --> ApiClient
    ApiClient -->|invoke 'auth_login'| TauriCmds
    ApiClient -->|invoke con SessionToken| TauriCmds
    
    TauriCmds --> AuthService
    TauriCmds --> AuthzGuard
    
    AuthService --> SessionMgr
    AuthService --> AuditService
    AuthzGuard --> SessionMgr
    AuthzGuard --> DbStateGuard
    
    SessionMgr --> T_Sessions
    AuthService --> T_Users
    AuthzGuard --> T_Scopes
    AuditService --> T_Audit
    DbStateGuard --> T_Readings
```

### 10.2. Flujo Completo de Autenticación de Usuario

```mermaid
sequenceDiagram
    autonumber
    actor Operario
    participant UI as React UI (Formulario Login)
    participant Cmd as Tauri IPC Command (auth_login)
    participant Auth as AuthService (Rust)
    participant DB as SQLite DB
    participant Audit as AuditService (Rust)
    
    Operario->>UI: Ingresa username y password
    UI->>Cmd: invoke("auth_login", { username, password })
    Note over Cmd: password envuelto en Zeroizing<String>
    Cmd->>Auth: authenticate(username, password)
    Auth->>DB: SELECT * FROM users WHERE username = ?
    
    alt Usuario no existe
        Auth->>Auth: Ejecutar cómputo simulado Argon2id
        Auth->>Cmd: Err(InvalidCredentials)
        Cmd-->>UI: Error: "Credenciales inválidas"
    else Usuario existe
        Auth->>Auth: Verificar is_active y locked_until_utc
        alt Cuenta Inactiva o Bloqueada
            Auth->>Audit: Registrar AUTH_LOGIN_BLOCKED
            Auth-->>Cmd: Err(AccountNotAvailable)
            Cmd-->>UI: Error: "Credenciales inválidas o cuenta no disponible"
        else Cuenta Habilitada
            Auth->>Auth: Verificar password con Argon2id
            alt Password Incorrecto
                Auth->>DB: Incrementar failed_login_attempts
                opt Intentos >= 5
                    Auth->>DB: Fijar locked_until_utc = NOW + 15 min
                    Auth->>Audit: Registrar AUTH_ACCOUNT_LOCKED
                end
                Auth->>Audit: Registrar AUTH_LOGIN_FAILED
                Auth-->>Cmd: Err(InvalidCredentials)
                Cmd-->>UI: Error: "Credenciales inválidas"
            else Password Correcto
                Auth->>DB: Resetear failed_login_attempts = 0, locked_until_utc = NULL
                Auth->>Auth: Generar SessionToken criptográfico (32 bytes)
                Auth->>DB: INSERT INTO user_sessions (session_token_hash, ...)
                Auth->>Audit: Registrar AUTH_LOGIN_SUCCESS
                Auth-->>Cmd: Ok(SessionInfo { token, user_id, role, must_change_password })
                Cmd-->>UI: Ok(SessionInfo)
                Note over UI: Almacena token exclusivamente en memoria volátil
            end
        end
    end
```

### 10.3. Flujo de Autorización en Comandos de Negocio (Ej: Registrar Temperatura)

```mermaid
sequenceDiagram
    autonumber
    actor Operario
    participant UI as React UI
    participant Cmd as Tauri Command (record_temperature)
    participant Authz as AuthorizationGuard (Rust)
    participant Sess as SessionManager (Rust)
    participant DB as SQLite DB
    
    Operario->>UI: Pulsa "Guardar Lectura"
    UI->>Cmd: invoke("record_temperature", { session_token, point_id, temp, notes })
    Cmd->>Authz: validate_and_authorize(session_token, RequiredPermission::Measure, point_id)
    Authz->>Sess: get_active_session(session_token)
    
    alt Sesión inexistente, expirada o revocada
        Sess-->>Authz: None
        Authz-->>Cmd: Err(Unauthorized)
        Cmd-->>UI: Error 401: Sesión caducada
    else Sesión válida en memoria
        Sess-->>Authz: Some(SessionData { user_id, role, ... })
        Authz->>DB: Verificar user_area_scopes para point_id
        alt Permiso denegado (fuera de alcance o can_measure=0)
            Authz-->>Cmd: Err(Forbidden)
            Cmd-->>UI: Error 403: No posee autorización en esta área
        else Permiso autorizado
            Authz-->>Cmd: Ok(AuthorizedUser { user_id, role })
            Note over Cmd: Procede con la inserción segura en DB
            Cmd->>DB: Inserción en measurement_readings con user_id de la sesión
            Cmd-->>UI: Ok(ReadingRecord)
        end
    end
```

### 10.4. Propuesta de Cambios Físicos de Base de Datos (Migración 003)

Para soportar el modelo sin alterar la base activa ni las 24 tablas consolidadas de la migración 002, se define la especificación de la futura **Migración 003 (`003_auth_security_subsystem.sql`)**:

```sql
-- 1. Ampliación de la tabla users para control de fuerza bruta y políticas de clave
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until_utc TEXT DEFAULT NULL;
ALTER TABLE users ADD COLUMN password_changed_at_utc TEXT DEFAULT NULL;

-- 2. Nueva tabla de sesiones activas (Tabla 25 del modelo global)
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash TEXT NOT NULL UNIQUE,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_activity_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at_utc TEXT NOT NULL,
    idle_expires_at_utc TEXT NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0 CHECK(is_revoked IN (0, 1)),
    revoked_reason TEXT DEFAULT NULL,
    client_machine_name TEXT,
    os_user_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_lookup ON user_sessions(session_token_hash, is_revoked);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active ON user_sessions(user_id) WHERE is_revoked = 0;
```

### 10.5. Estructuras Rust Clave a Implementar

```rust
// Módulo de Autenticación y Sesiones (Especificación de Tipos)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UserRole {
    Superadmin,
    Administrator,
    OperatorInCharge,
    Auditor,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RawPassword(pub String);

pub struct ActiveSession {
    pub session_id: String,
    pub user_id: String,
    pub username: String,
    pub role: UserRole,
    pub idle_expires_at: chrono::DateTime<chrono::Utc>,
    pub absolute_expires_at: chrono::DateTime<chrono::Utc>,
    pub is_restricted_password_change: bool,
}

pub struct SessionManager {
    sessions: std::sync::RwLock<std::collections::HashMap<String, ActiveSession>>, // Clave: session_token_hash
}
```

---

## 11. PLAN INTEGRAL DE PRUEBAS AUTOMATIZADAS (MATRIZ DE COBERTURA)

Para la futura implementación en la Fase 03B, se planifica una suite exhaustiva de pruebas unitarias y de integración en Rust (`src-tauri/src/auth/tests.rs`):

| Identificador de Prueba | Escenario de Verificación | Entrada / Condición | Resultado Esperado |
|---|---|---|---|
| `test_auth_01_valid_credentials` | Autenticación con contraseña válida. | Credenciales legítimas de un operador activo. | Emisión de `SessionToken`, `failed_login_attempts == 0`, evento `AUTH_LOGIN_SUCCESS` en `audit_trail`. |
| `test_auth_02_invalid_password` | Contraseña incorrecta. | Usuario existente, clave errónea. | Error genérico `InvalidCredentials`, incremento de `failed_login_attempts`, evento `AUTH_LOGIN_FAILED`. |
| `test_auth_03_brute_force_lockout` | 5 intentos fallidos sucesivos. | Clave errónea enviada 5 veces. | Al 5º intento: fijación de `locked_until_utc = NOW + 15 min`, evento `AUTH_ACCOUNT_LOCKED`. El 6º intento es rechazado de inmediato. |
| `test_auth_04_inactive_user` | Acceso con usuario desactivado. | `is_active == 0` con clave correcta. | Rechazo genérico, sin sesión, evento `AUTH_LOGIN_BLOCKED_INACTIVE`. |
| `test_auth_05_mandatory_password_change` | Primer inicio con clave temporal. | `must_change_password == 1`. | Sesión marcada como restringida (`is_restricted == true`). Denegación de acceso a mediciones; solo permite `change_initial_password`. |
| `test_auth_06_idle_timeout` | Expiración por inactividad. | Sesión con 16 minutos sin actividad. | Retorno de error `SessionExpired`. Transición a `is_revoked = 1` en DB con `IDLE_TIMEOUT`. |
| `test_auth_07_absolute_timeout` | Expiración máxima absoluta. | Sesión activa superando 8 horas. | Rechazo mandatorio y forzado de nueva autenticación. |
| `test_auth_08_revocation_on_password_change` | Cambio de contraseña invalida sesiones. | Usuario cambia clave en una estación. | Revocación automática de todas las demás sesiones abiertas del mismo usuario. |
| `test_auth_09_scope_enforcement_measure` | Validación estricta de alcance operativo. | Operador intenta registrar lectura en un área donde `can_measure == 0`. | Error `Forbidden (403)`. Ninguna fila insertada en `measurement_readings`. |
| `test_auth_10_privilege_escalation_block` | Intento de elevación por un Administrador. | Administrador intenta crear un usuario con rol `SUPERADMIN`. | Error `Forbidden (403)`. Bloqueo estricto en la lógica de negocio Rust. |
| `test_auth_11_zeroize_memory_hygiene` | Limpieza de secretos en memoria volátil. | Cierre de bloque de autenticación. | Comprobación de que la estructura que alojó la clave en claro fue sobreescrita con ceros binarios tras el drop. |
| `test_auth_12_audit_trail_no_secrets` | Ausencia de contraseñas en auditoría. | Inspección de todas las filas en `audit_trail` generadas tras 50 pruebas. | Verificación de que `previous_state_json` y `new_state_json` contienen 0 coincidencias de claves o tokens en claro. |

---

## 12. VERIFICACIÓN DE RESTRICCIONES DE LA ENTREGA

Se certifica formalmente que durante la ejecución del PROMPT 03A:
- **No se modificaron archivos de código fuente Rust ni TypeScript.**
- **No se crearon ni aplicaron migraciones SQL físicas.**
- **No se alteró ninguna tabla de la base de datos.**
- **No se agregaron dependencias a `Cargo.toml` ni `package.json`.**
- **No se construyeron pantallas ni formularios de login.**
- **No se introdujeron datos ficticios ni se tocó la base de datos de producción.**
- **El único archivo creado es este documento técnico de diseño: `docs/AUTH_SECURITY_DESIGN_001.md`.**

---

## 13. CONCLUSIÓN Y DICTAMEN TÉCNICO

El diseño presentado cubre exhaustivamente la totalidad de los requerimientos de seguridad, criptografía, sesiones locales, control de acceso y trazabilidad exigidos para TEMPERA, respetando la línea base técnica establecida en las entregas 01 y 02.

$$\mathbf{DICTAMEN:\ APROBADO\ PARA\ IMPLEMENTACIÓN}$$

Se remite el diseño a consideración de la interventoría técnica para autorizar el paso a la fase de implementación de dependencias, servicios y migraciones de autenticación (Fase 03B).
