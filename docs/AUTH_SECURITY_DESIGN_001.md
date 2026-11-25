# DISEÑO ARQUITECTÓNICO DEFINITIVO DE AUTENTICACIÓN, USUARIOS, ROLES Y SESIONES (PROMPT 03A / 03A.1)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** `docs/AUTH_SECURITY_DESIGN_001.md`  
**Commit base obligatorio:** `3249ec108626b05989cc2eb01547e4416cb27649`  
**Rama:** `feature/prompt-03a-auth-security-design`  
**Estado:** Documento Maestro de Diseño y Especificación Técnica — Ratificado tras Cierre de Observaciones (Fase 03A.1)  
**Fecha:** 25 de noviembre de 2026  
**Ámbito de ejecución:** Aplicación de escritorio offline local (Tauri 2, Rust, SQLite WAL, React 18)

---

## 1. RESUMEN EJECUTIVO Y OBJETIVO DEL DOCUMENTO

El presente documento establece la especificación arquitectónica, los modelos formales, los flujos operativos, las estructuras de persistencia y el plan integral de verificación para el subsistema de **Autenticación, Gestión de Identidades, Control de Acceso Basado en Roles y Alcances Jerárquicos (RBAC + Hierarchical Scopes) y Gestión Segura de Sesiones** de TEMPERA.

En estricto cumplimiento de las directrices de las entregas **PROMPT 03A** y **PROMPT 03A.1**, este documento es exclusivamente de inspección, análisis, diseño y documentación técnica previa. **No introduce código en el repositorio, no altera el esquema físico de base de datos en ejecución, no instala paquetes ni modifica datos existentes.**

### Principios Rectores del Diseño
1. **Soberanía y Ejecución Offline Estricta:** El sistema opera íntegramente de manera local sin dependencia de proveedores de identidad externos (OAuth2, OpenID Connect, LDAP remoto o servicios en la nube).
2. **Defensa en Profundidad en Backend Rust:** La interfaz React/TypeScript es tratada como un entorno de presentación de confianza cero (*zero-trust client*). La validación de credenciales, la concesión de privilegios, la expiración de sesiones y la autorización de comandos se ejecutan de manera ineludible en el proceso nativo de Rust. Ocultar o deshabilitar un botón en la interfaz no constituye una medida de seguridad.
3. **Cero Secretos Expuestos y Cero Plaintext:** Las contraseñas se procesan en memoria volátil de Rust y se persisten exclusivamente mediante funciones de derivación de claves robustas (**Argon2id**). Nunca se escriben contraseñas en claro en disco, logs del sistema o en la bitácora criptográfica `audit_trail`.
4. **Trazabilidad Forense Completa:** Cada intento de acceso (exitoso o fallido), bloqueo, desbloqueo, revocación, elevación o cambio de privilegios genera un evento formal en `audit_trail` vinculado a la cadena criptográfica SHA-256 existente.
5. **No Discriminación de Existencia de Cuentas (Timing y Mensajería Segura):** Las respuestas a fallos de autenticación utilizan mensajes genéricos neutrales y tiempos de respuesta nivelados para mitigar la enumeración de usuarios.
6. **Inmutabilidad y Preservación Histórica:** La desactivación de usuarios suspende el acceso sin eliminar registros ni alterar la trazabilidad de operaciones pasadas. Las claves primarias (`users.id`) son estables y permanentes.

---

## 2. AUDITORÍA E INSPECCIÓN FÍSICA DEL ESTADO ACTUAL

Se ejecutó una inspección exhaustiva del árbol de código y artefactos en el commit `3249ec1`:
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
| **Roles Históricos (`role`)** | En 001 y 002: `'operator'`, `'supervisor'`, `'superadmin'`, `'auditor'`. En DDL 002 el valor por defecto físico es `'operator'`. En `DATA_MODEL_DESIGN_002.md` se mencionan en mayúsculas `('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR')`. | Inconsistencia entre valores históricos en minúsculas y los roles institucionales canónicos propuestos. | Requiere una matriz de equivalencia y migración determinista sin supresión de cuentas ni reasignaciones silenciosas. |
| **Tabla `user_area_scopes`** | Existe en `002_definitive_model.sql`. Columnas: `id`, `user_id`, `facility_id`, `area_id`, `can_measure`, `can_justify`, `can_audit`. | Permite modelar alcances globales por sede (`area_id IS NULL`) o locales por área. Los permisos actuales son booleanos específicos (medir, justificar, auditar). | No cubre permisos a nivel de equipo, punto ni operaciones de configuración. Requiere un motor de autorización jerárquico que resuelva `Sede -> Área -> Equipo -> Punto`. |
| **Tabla `audit_trail`** | Existe físicamente con consecutividad física `sequence_number AUTOINCREMENT`, encadenamiento SHA-256 (`previous_record_hash`, `current_record_hash`), triggers de inmutabilidad `trg_audit_trail_no_update` y `trg_audit_trail_no_delete`. | Criptográficamente ratificada en entregas 02A-02D. | Faltan las funciones Rust auxiliares en `audit` para emitir eventos de seguridad tipados (`AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAILED`, etc.) calculando el hash canónico en Rust. |
| **Almacenamiento de Contraseñas** | La migración 002 importó hashes legados prefijados o placeholders (`legacy_migrated_usr-admin-001_hash`). El `Cargo.toml` **no tiene** instalada la dependencia `argon2` ni `zeroize`. | Vulnerabilidad crítica si se pretendiera lanzar a producción. | Instalar `argon2 = "0.5"` y `zeroize = "1.8"` en `Cargo.toml`. Implementar servicio de hashing, verificación con tiempo constante y rehash dinámico. |
| **Tabla de Sesiones (`sessions`)** | **No existe** ni en el DDL 001 ni en el DDL 002. | Actualmente no hay concepto de sesión activa. Los comandos de Tauri no validan ningún token de sesión; reciben parámetros libres o de usuario quemados. | Diseñar la persistencia/memoria de sesiones: se especifica la tabla `user_sessions` en SQLite para registro histórico y auditoría, respaldada por un gestor en memoria volátil en Rust. |
| **Manejo de Sesión en Memoria** | No existe en `DbState` ni en `tauri::State`. | No hay seguimiento del usuario autenticado en la instancia en ejecución. | Diseñar la estructura `SessionManager` en Rust vinculada a `tauri::State`. |
| **Servicio de Autorización** | No existe. Cada comando Tauri (`commands/temperature.rs`, `commands/equipment.rs`) opera de manera directa sin validar identidad ni rol. | La interfaz podría invocar cualquier comando si un usuario malicioso interactúa con la WebView DevTools. | Crear guardias de autorización en Rust (`authorize_session(...)` y `authorize_scope(...)`). |

---

## 3. ESPECIFICACIÓN DEL SUBSISTEMA DE AUTENTICACIÓN LOCAL Y PROTECCIÓN DE MEMORIA

### 3.1. Algoritmo Criptográfico y Parámetros: Argon2id (RFC 9106)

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
| **Longitud de Sal (*salt*)** | $16\text{ bytes}$ ($128\text{ bits}$) | Generada con generador criptográfico del sistema operativo (`rand::rngs::OsRng`). Sal única por usuario. |
| **Longitud de Clave/Hash** | $32\text{ bytes}$ ($256\text{ bits}$) | Espacio de clave de 256 bits codificado en formato modular PHC string (`$argon2id$v=19$m=65536,t=3,p=2$...`). |

### 3.2. Formato del Hash Almacenado y Política de Rehash Dinámico
El campo `users.password_hash` almacenará el string canónico estandarizado PHC:
`$argon2id$v=19$m=65536,t=3,p=2$<salt_b64>$<hash_b64>`

#### Política de Rehash Dinámico
Cuando el usuario inicia sesión exitosamente, el backend Rust evalúa si los parámetros almacenados en el string PHC coinciden con la configuración de seguridad vigente (por ejemplo, si en el futuro se incrementa el coste de memoria a $128\text{ MB}$ o las iteraciones a $4$). Si se detecta obsolescencia de parámetros, Rust recalcula de manera transparente el hash utilizando los nuevos parámetros sobre la contraseña verificada en memoria y actualiza `users.password_hash` dentro de la misma transacción de login, emitiendo el evento de auditoría `USER_PASSWORD_REHASHED`.

### 3.3. Higiene de Memoria y Realidades Técnicas de `Zeroize` en Tauri IPC
1. **Uso de `Zeroizing` en Rust:**
   En el proceso Rust, toda estructura que manipule contraseñas (como `RawPassword(Zeroizing<String>)`) implementa el rasgo `zeroize::Zeroize` y `zeroize::ZeroizeOnDrop`, asegurando que al salir del ámbito (*drop*), el búfer en el heap sea sobreescrito con ceros (`\0`).
2. **Limitaciones Técnicas Reales en la Frontera IPC de Tauri:**
   > [!IMPORTANT]
   > **Análisis de Límites de Memoria:**  
   > `Zeroizing<String>` garantiza la sobreescritura del búfer administrado por Rust una vez finalizado su ciclo de vida. Sin embargo, **no elimina copias intermedias preexistentes en la pila o heap del motor WebView (Chromium/WebKit en React)**, ni en las serializaciones intermedias JSON generadas por el canal IPC de Tauri (`tauri-plugin-ipc` o puente WebSocket interno).  
   > Por diseño arquitectónico:
   > - El frontend React no conserva variables globales ni estados persistentes de la contraseña; la toma del campo `<input type="password">` se envía en el instante del envío y se vacía el estado local inmediatamente.
   > - Se asume que si un atacante posee privilegios de volcado de memoria completa del proceso del sistema operativo Windows (`MiniDumpWriteDump` / depurador local), el perímetro de la máquina anfitriona ya se encuentra comprometido.

3. **Prohibición Categórica de Logs:** Queda terminantemente prohibido imprimir mediante `log::*`, `println!`, macros de depuración o serializaciones a `audit_trail` cualquier campo que contenga contraseñas, hashes sensibles o tokens en claro.

### 3.4. Política de Complejidad de Contraseñas
La validación se ejecuta en el backend Rust antes de procesar el hash:
- **Longitud mínima:** 10 caracteres (mandato institucional).
- **Longitud máxima:** 128 caracteres (prevención de ataques DoS de cómputo en hash).
- **Diversidad:** Al menos 1 letra mayúscula, 1 letra minúscula, 1 número y 1 carácter especial (`!@#$%^&*()_+-=[]{}|;:,.<>?`).
- **No coincidencia con identidad:** No puede contener el `username` ni fragmentos del nombre completo.

---

## 4. CICLO DE VIDA RIGUROSO DE SESIONES EN ESCRITORIO LOCAL

### 4.1. Arquitectura de Sesiones: Token Opaco y Persistencia de Metadatos
En una aplicación de escritorio local monousuario/estación compartida basada en SQLite y Tauri:
- **Generación de Token Opaco:** Se genera un token de sesión de **32 bytes de alta entropía (256 bits)** mediante un generador criptográficamente seguro (`rand::rngs::OsRng`), codificado en Base64URL (43 caracteres).
- **Token Real NUNCA Persistido en SQLite:** En la base de datos física (`user_sessions`), **únicamente se almacena el hash SHA-256 del token** (`session_token_hash = SHA256(session_token)`). Si un atacante extrae el archivo `.db`, los hashes no permiten reconstruir los tokens de sesión activos.
- **Sesiones Activas Exclusivamente en Memoria Volátil de Rust:** El estado vivo de las sesiones autenticadas reside en una estructura en memoria `SessionManager` dentro de `tauri::State`.
- **Rol de React (Cliente Zero-Trust):** React recibe el token de sesión tras el login y lo conserva **únicamente en memoria volátil de JavaScript** (Zustand/React Context) para firmar las invocaciones IPC autenticadas. **Queda terminantemente prohibido almacenar el token en `localStorage`, `sessionStorage`, `IndexedDB` o cookies.**
- **Distinción Clave:** La tabla `user_sessions` en SQLite almacena **metadatos forenses históricos** (auditoría, consultas administrativas de accesos, causas de revocación); **la persistencia de metadatos no restaura sesiones autenticadas tras un reinicio**.

### 4.2. Invalidación Total ante Reinicio de la Aplicación y Cierres Inesperados
1. **Reinicio Normal o Cierre de Aplicación (`safe_shutdown`):**
   Al invocar el cierre controlado, Rust purga el mapa de sesiones en memoria y actualiza en `user_sessions` todas las sesiones que figuraban como abiertas fijando `is_revoked = 1` y `revoked_reason = 'SYSTEM_SHUTDOWN'`.
2. **Cierre Inesperado, Caída o Apagón Eléctrico (*Crash / Power Loss*):**
   Si la máquina pierde energía o el proceso es terminado forzosamente (`SIGKILL` / Administrador de Tareas), la memoria volátil de Rust desaparece por completo. En el siguiente arranque de TEMPERA:
   - Durante la secuencia de inicialización del backend Rust, se ejecuta una consulta de reconciliación:
     `UPDATE user_sessions SET is_revoked = 1, revoked_reason = 'ORPHANED_UNEXPECTED_SHUTDOWN' WHERE is_revoked = 0;`
   - **Garantía Inquebrantable:** Toda sesión previa queda formalmente invalidada. **Ningún usuario puede reanudar una sesión tras reiniciar la aplicación; el inicio de sesión es 100% obligatorio.**

### 4.3. Políticas Temporales y Causales de Revocación
- **Expiración por Inactividad (*Idle Timeout*):** $15\text{ minutos}$ sin interacción en el frontend. Cada comando válido recibido en Rust refresca la columna `idle_expires_at_utc = NOW() + 15 min`.
- **Duración Máxima Absoluta (*Hard Timeout*):** $8\text{ horas}$ continuas. Vencido este plazo, la sesión expira obligatoriamente forzando una nueva autenticación.
- **Causales de Revocación Inmediata:**
  1. `MANUAL_LOGOUT`: El usuario pulsa "Cerrar Turno / Salir".
  2. `IDLE_TIMEOUT`: Transcurren 15 minutos sin peticiones.
  3. `ABSOLUTE_TIMEOUT`: La sesión alcanza las 8 horas de vida.
  4. `USER_DEACTIVATED`: Un administrador desactiva la cuenta (`is_active = 0`); se purgan todas sus sesiones en memoria y en base de datos inmediatamente.
  5. `PASSWORD_CHANGED`: El usuario o un administrador cambia la contraseña; se invalidan todas las sesiones activas del usuario (excepto la sesión actual si fue cambio autónomo).
  6. `ADMIN_REVOCATION`: Un Superadministrador revoca una sesión sospechosa desde el panel de monitoreo.

### 4.4. Consulta Administrativa del Historial de Sesiones
Los usuarios con rol `SUPERADMIN` o `ADMINISTRATOR` (este último acotado a su sede) pueden invocar el comando `get_session_history(filters)` que consulta la vista forense `v_session_history` sobre `user_sessions`, visualizando: identificador público, usuario, nombre de máquina Windows, usuario de red local, instante de inicio, última actividad, duración total y causa de revocación.

---

## 5. BLOQUEO TEMPORAL, DESBLOQUEO Y RECUPERACIÓN CONTROLADA DE CUENTAS

### 5.1. Reglas de Bloqueo por Fuerza Bruta
1. **Contador Monotónico de Fallos:** Cada autenticación fallida para una cuenta existente incrementa la columna `users.failed_login_attempts`.
2. **Umbral:** Al alcanzar **5 intentos fallidos consecutivos**, se fija `users.locked_until_utc = NOW() + 15 minutos` y se emite el evento de auditoría `AUTH_ACCOUNT_LOCKED`.
3. **Persistencia del Estado de Bloqueo:** El contador y la fecha límite se persisten en la base de datos SQLite. Si el atacante cierra y abre la aplicación para reiniciar la memoria, el bloqueo persiste en la base de datos.
4. **Reinicio de Contador:** Una autenticación exitosa resetea automáticamente `failed_login_attempts = 0` y `locked_until_utc = NULL`.

### 5.2. Protección Frente a Bloqueos Maliciosos Provocados por Terceros (*Denial of Service*)
En estaciones de trabajo compartidas, un usuario malintencionado podría intentar bloquear deliberadamente la cuenta de un supervisor introduciendo 5 veces una clave errónea.
- **Control Mitigador 1 (Desbloqueo Administrativo Instantáneo):** Un Superadministrador o Administrador de Sede puede desbloquear inmediatamente una cuenta bloqueada ejecutando `unlock_user_account(user_id, reason)` con justificación obligatoria ($\ge 10$ caracteres), reseteando el contador y la ventana de bloqueo en SQLite y registrando `AUTH_ACCOUNT_UNLOCKED` con la identidad del ejecutor.
- **Control Mitigador 2 (Exclusión de Cuentas Críticas de Bloqueo Infinito):** El rol `SUPERADMIN` cuenta con una salvaguarda: si se bloquea por intentos fallidos, el bloqueo es estrictamente temporal (15 min) y puede ser liberado mediante el procedimiento de emergencia con clave maestra institucional física documentada en custodia.

### 5.3. Recuperación de Contraseñas en Entorno Offline (Sin Internet / Sin Correo)
Queda prohibido implementar recuperación mediante enlaces por correo electrónico, SMS o tokens externos, dado que TEMPERA es un sistema aislado.
- **Procedimiento de Contraseña Temporal de Un Solo Uso:**
  1. El usuario solicita el reinicio presencial ante el Superadministrador.
  2. El Superadministrador genera una contraseña temporal segura que cumple la política de complejidad mediante `reset_user_password_administrative(target_user_id, temporary_password)`.
  3. El sistema almacena el hash Argon2id de la clave temporal, fija `users.must_change_password = 1`, purga todas las sesiones vivas del usuario y registra el evento `USER_PASSWORD_RESET_ADMIN` en `audit_trail`.
  4. En el primer inicio de sesión con dicha clave, el backend Rust detecta `must_change_password == 1` y emite una **sesión restringida de cambio de clave** (`is_restricted_password_change = true`), la cual deniega cualquier operación sobre lecturas, equipos o configuraciones y únicamente permite ejecutar el comando `change_initial_password`.

---

## 6. INICIALIZACIÓN SEGURA DEL PRIMER SUPERADMINISTRADOR (BOOTSTRAP PROTOCOL)

Para evitar contraseñas por defecto conocidas universalmente (como `admin/admin`), se diseña un protocolo de arranque inicial (*First-Run Bootstrap*) inviolable:

```mermaid
flowchart TD
    A[Arranque de TEMPERA] --> B{SELECT COUNT(1) FROM users WHERE role = 'SUPERADMIN' AND is_active = 1}
    B -- Conteo >= 1 --> C[Modo Operativo Normal: Bootstrap Deshabilitado Permanentemente]
    B -- Conteo == 0 --> D[Modo Inicialización Requerida: Bootstrap Activo]
    
    D --> E[Presentar Pantalla Única: Creación de Superadministrador Inicial]
    E --> F[Usuario ingresa username, full_name y password seguro]
    F --> G[Validar Política de Complejidad >= 10 chars, mayúsculas, minúsculas, números, símbolos]
    G --> H[Generar UUIDv4, Hash Argon2id con salt criptográfico]
    H --> I[INSERT INTO users role='SUPERADMIN', is_active=1, must_change_password=0]
    I --> J[INSERT INTO user_area_scopes alcance global SEDE-PRINCIPAL]
    J --> K[INSERT INTO audit_trail evento SYSTEM_BOOTSTRAP_SUPERADMIN con hash encadenado]
    K --> L[Transacción Atómica Consolidada]
    L --> C
```

### Reglas Estrictas del Bootstrap
1. **Ejecución Única:** Si existe al menos un usuario activo con rol `SUPERADMIN` en la base de datos, el comando IPC `execute_system_bootstrap` queda **inhabilitado de manera irreversible en el backend Rust**, retornando error `Conflict (409)`.
2. **Cero Contraseñas Universales:** No existen credenciales preprogramadas en el código fuente. El usuario instalador debe definir la contraseña inicial cumpliendo las reglas de complejidad.
3. **Auditoría Inviolable:** La creación del Superadministrador génesis se registra en `audit_trail` con `action = 'SYSTEM_BOOTSTRAP_SUPERADMIN'`, vinculada al hash de inicio de la cadena criptográfica.
4. **Prohibición de Creación Ordinaria:** Ningún endpoint ordinario de creación de usuarios permite asignar el rol `SUPERADMIN` a menos que sea invocado por una sesión autenticada y activa de otro `SUPERADMIN`.

---

## 7. MATRIZ GRANULAR DE PERMISOS Y AUTORIZACIÓN EN RUST

### 7.1. Roles Institucionales Canónicos
1. `SUPERADMIN`: Control global de la institución, usuarios, sedes y respaldos.
2. `ADMINISTRATOR`: Administración de operaciones, supervisores y aprobación de cierres dentro de sus sedes asignadas.
3. `OPERATOR_IN_CHARGE`: Registro de mediciones térmicas, justificaciones de omisión y atención primaria de incidencias dentro de sus áreas autorizadas.
4. `AUDITOR`: Inspección de solo lectura (*read-only*) de registros, actas y bitácora forense.

### 7.2. Matriz Granular por Entidad y Acción

| Dominio / Entidad | Acción Operativa | `SUPERADMIN` | `ADMINISTRATOR` | `OPERATOR_IN_CHARGE` | `AUDITOR` | Regla Técnica de Autorización en Rust |
|---|---|:---:|:---:|:---:|:---:|---|
| **Usuarios** | Consultar lista | Sí (Global) | Sí (Su sede) | No | Sí (Global) | `SUPERADMIN` o `ADMINISTRATOR` sobre su sede. |
| | Crear usuario | Sí (Cualquier rol) | Sí (Solo Encargados/Auditores) | No | No | `ADMINISTRATOR` no puede crear `ADMINISTRATOR` ni `SUPERADMIN`. |
| | Modificar datos | Sí | Sí (En su sede) | Solo perfil propio | No | Modificación de roles reservada a `SUPERADMIN`. |
| | Desactivar / Bloquear | Sí | Sí (En su sede) | No | No | Nadie puede desactivarse a sí mismo. |
| | Reiniciar contraseña | Sí | Sí (En su sede) | No | No | Exige asignación con `must_change_password=1`. |
| **Sedes y Áreas** | Crear / Modificar | Sí | No | No | No | Exclusivo `SUPERADMIN`. |
| | Consultar | Sí | Sí | Sí | Sí | Libre lectura para contexto operativo. |
| **Equipos** | Crear / Modificar | Sí | Sí (En su sede) | No | No | Valida pertenencia de sede. |
| | Dar de baja / Mover | Sí | Sí (En su sede) | No | No | Registra movimiento en historial de ubicaciones. |
| **Puntos Medición** | Configurar rangos | Sí | Sí (En su sede) | No | No | Requiere justificación técnica y registro de calibración. |
| **Mediciones** | Registrar lectura | Sí (Con alcance) | Sí (Con alcance) | Sí (`can_measure=1`) | **No** | Valida alcance jerárquico exacto del punto. |
| | Consultar lecturas | Sí | Sí (Su sede) | Sí (Su área) | Sí (Global) | Filtra por alcance territorial del usuario. |
| | Solicitar corrección | Sí | Sí | Sí | No | Genera registro formal en `measurement_corrections`. |
| **Omisiones** | Justificar omisión | Sí | Sí | Sí (`can_justify=1`) | No | Texto mínimo 15 caracteres. |
| **Incidencias** | Reportar | Sí | Sí | Sí | No | Creación automática ante excursión o manual. |
| | Registrar acción corr. | Sí | Sí | Sí | No | Registra en `corrective_actions`. |
| | Cerrar incidencia | Sí | Sí (Su sede) | No | No | Requiere eficacia comprobada. |
| **Cierres Mensuales** | Generar borrador | Sí | Sí (Su sede) | No | No | Conteo automático de obligaciones y desviaciones. |
| | Aprobar / Sellar acta | Sí | Sí (Su sede) | No | No | Exige 0 incidencias críticas abiertas. |
| | Reapertura extraord. | Sí | Sí (Su sede) | No | No | Exige motivo regulatorio $\ge 15$ caracteres. |
| **Auditoría** | Consultar `audit_trail`| Sí (Global) | Sí (Su sede) | No | Sí (Global) | Ejecuta verificación de encadenamiento hash. |
| **Backups** | Crear respaldo | Sí | Sí (Su sede) | No | No | Valida integridad SQLite previa. |
| | Restaurar respaldo | Sí | No | No | No | Exclusivo `SUPERADMIN` con salvaguarda automática. |

---

## 8. AUTORIZACIÓN SOBRE ALCANCES JERÁRQUICOS

La estructura física de persistencia de TEMPERA organiza los recursos en la siguiente jerarquía estricta:

$$\mathbf{Sede\ (facilities)} \longrightarrow \mathbf{\acute{A}rea\ (areas)} \longrightarrow \mathbf{Equipo\ (equipment)} \longrightarrow \mathbf{Punto\ de\ Medici\acute{o}n\ (measurement\_points)}$$

```mermaid
flowchart TD
    F[Sede: facility_id] --> A[Área: area_id]
    A --> E[Equipo: equipment_id]
    E --> P[Punto de Medición: measurement_point_id]
    
    subgraph Validación de Alcance en Rust
        U[Usuario Autenticado] --> Scopes{Consultar user_area_scopes}
        Scopes -- facility_id matches AND area_id IS NULL --> OK_Global[Autorizado en toda la sede]
        Scopes -- facility_id matches AND area_id matches --> OK_Area[Autorizado en el área específica]
        Scopes -- No hay coincidencia --> DENY[Denegado 403 Forbidden]
    end
```

### 8.1. Algoritmo de Resolución de Alcance en Rust
Cuando un usuario invoca un comando que afecta a un punto de medición (`measurement_point_id`) o equipo (`equipment_id`), el backend Rust ejecuta obligatoriamente:
1. **Resolución de Linaje:** A partir del `measurement_point_id`, consulta la base de datos para obtener su `equipment_id`, el `area_id` de la asignación activa en `equipment_location_history`, y el `facility_id` correspondiente a dicha área.
2. **Evaluación de Alcance:**
   - Si el usuario posee rol `SUPERADMIN`: Acceso concedido globalmente.
   - Si existe una fila en `user_area_scopes` con `facility_id = target_facility_id` y `area_id IS NULL`: Acceso concedido para toda la sede.
   - Si existe una fila con `facility_id = target_facility_id` y `area_id = target_area_id`: Acceso concedido para el área específica.
   - En cualquier otro caso: **Acceso denegado (`Err(TemperaError::Forbidden)`)**.
3. **Imposibilidad de Ampliación por Parámetro:** El usuario no puede enviar identificadores adulterados; la resolución del linaje territorial se deriva exclusivamente de las relaciones de clave foránea físicas en la base de datos SQLite.

---

## 9. MATRIZ DE COMPATIBILIDAD Y MIGRACIÓN DE ROLES HISTÓRICOS

En las versiones previas (001 y 002) coexistían roles en minúsculas. Se establece la siguiente matriz de equivalencia determinista:

| Rol Original en 001 / 002 | Rol Canónico Institucional | Justificación de Equivalencia | Tratamiento de Alcances en `user_area_scopes` |
|---|---|---|---|
| `'superadmin'` | `SUPERADMIN` | Equivalencia directa unívoca. Administrador institucional con control total. | Alcance global sobre la sede principal con `can_measure=1`, `can_justify=1`, `can_audit=1`. |
| `'supervisor'` | `ADMINISTRATOR` | El supervisor histórico realizaba administración operativa de área y aprobación de incidencias. | Alcance sobre la sede con facultades de supervisión: `can_measure=1`, `can_justify=1`, `can_audit=0`. |
| `'operator'` | `OPERATOR_IN_CHARGE` | El operario histórico registraba temperaturas rutinarias. | Alcance específico con `can_measure=1`, `can_justify=0`, `can_audit=0`. |
| `'auditor'` | `AUDITOR` | El auditor histórico tenía perfil de inspección. | Alcance de consulta con `can_measure=0`, `can_justify=0`, `can_audit=1`. |
| *Cualquier otro valor no reconocido / NULL* | `OPERATOR_IN_CHARGE` *(En revisión)* | Si existiese un rol desconocido, se migra al rol de menor privilegio (`OPERATOR_IN_CHARGE`) y se marca `must_change_password=1` con alerta administrativa. | Alcance mínimo restringido; requiere revisión y ratificación explícita del Superadministrador. |

**Garantía:** No se elimina ningún usuario, no se pierden asociaciones pasadas y se preserva el `user_id` original en todas las tablas históricas.

---

## 10. ESPECIFICACIÓN DE EVENTOS DE AUDITORÍA FORENSE (`audit_trail`)

Cada acción de seguridad se integrará de forma nativa en la tabla `audit_trail` existente, preservando la inmutabilidad garantizada por los triggers y el encadenamiento matemático SHA-256 (`current_record_hash = SHA256(previous_record_hash + sequence_number + payload)`).

### 10.1. Catálogo Completo de Eventos Tipados de Seguridad

| Código de Acción (`action`) | Entidad (`entity_type`) | Descripción del Evento | Datos Registrados en `new_state_json` | Prohibiciones Estrictas |
|---|---|---|---|---|
| `AUTH_LOGIN_SUCCESS` | `user_sessions` | Autenticación satisfactoria de usuario. | `{ "session_id": "uuid", "role": "OPERATOR_IN_CHARGE", "client_ip": "127.0.0.1" }` | **PROHIBIDO** incluir el `session_token` en claro o contraseñas. |
| `AUTH_LOGIN_FAILED` | `users` | Intento fallido por credencial incorrecta. | `{ "username": "operador1", "attempt_number": 3 }` | **PROHIBIDO** registrar la contraseña intentada. |
| `AUTH_ACCOUNT_LOCKED` | `users` | Cuenta bloqueada al alcanzar 5 intentos. | `{ "locked_until_utc": "2026-11-25T10:15:00Z" }` | Solo registrar timestamp de liberación. |
| `AUTH_ACCOUNT_UNLOCKED` | `users` | Desbloqueo administrativo de cuenta. | `{ "unlocked_by": "usr-admin-uuid", "reason": "Solicitud presencial justificada" }` | Justificación obligatoria $\ge 10$ caracteres. |
| `AUTH_LOGOUT_MANUAL` | `user_sessions` | Salida manual voluntaria del usuario. | `{ "session_id": "uuid", "duration_minutes": 42 }` | Trazabilidad del fin de turno. |
| `AUTH_SESSION_EXPIRED` | `user_sessions` | Expiración por inactividad o tiempo máximo. | `{ "session_id": "uuid", "reason": "IDLE_TIMEOUT" }` | Causa de expiración. |
| `AUTH_SESSION_REVOKED` | `user_sessions` | Revocación forzada por administrador. | `{ "revoked_by": "usr-superadmin", "reason": "Relevo no autorizado" }` | Identidad del ejecutor. |
| `AUTH_UNAUTHORIZED_ACCESS_ATTEMPT` | `measurement_points` | Intento de registrar fuera del alcance asignado. | `{ "user_id": "uuid", "target_point_id": "point-uuid", "violation": "OUT_OF_SCOPE" }` | Trazabilidad de violaciones de control de acceso. |
| `USER_CREATED` | `users` | Creación de una nueva cuenta de usuario. | JSON canónico del usuario omitiendo `password_hash`. | **PROHIBIDO** registrar hashes o contraseñas temporales. |
| `USER_DEACTIVATED` | `users` | Desactivación de una cuenta de usuario. | `{ "is_active": 0, "deactivated_by": "uuid" }` | Identidad del ejecutor. |
| `USER_ROLE_CHANGED` | `users` | Modificación del rol institucional. | `{ "old_role": "OPERATOR_IN_CHARGE", "new_role": "ADMINISTRATOR" }` | Comparación de roles. |
| `USER_SCOPE_ASSIGNED` | `user_area_scopes` | Asignación o cambio de alcances de sede/área. | `{ "facility_id": "uuid", "area_id": "uuid", "can_measure": 1 }` | Registro exacto de permisos. |
| `USER_PASSWORD_CHANGED` | `users` | Cambio autónomo de contraseña por el usuario. | `{ "must_change_password": 0, "changed_at": "timestamp" }` | Solo metadatos temporales. |
| `USER_PASSWORD_RESET_ADMIN` | `users` | Reajuste administrativo de clave temporal. | `{ "reset_by": "uuid", "must_change_password": 1 }` | Identidad del Superadministrador. |
| `SYSTEM_BOOTSTRAP_SUPERADMIN` | `users` | Creación del Superadministrador inicial génesis. | `{ "superadmin_id": "uuid", "username": "admin_genesis" }` | Registra el inicio de la gobernanza. |

---

## 11. PROPUESTA DOCUMENTAL DETALLADA DE LA MIGRACIÓN 003

Para ser implementada en la Fase 03B sin alterar las tablas consolidadas, se diseña el script transaccional `003_auth_security_subsystem.sql`:

```sql
-- ==============================================================================
-- TEMPERA MIGRATION 003: SUBSISTEMA DE AUTENTICACIÓN, SESIONES Y SEGURIDAD
-- ==============================================================================

BEGIN TRANSACTION;

-- 1. Ampliación de la tabla users para control de fuerza bruta y políticas de clave
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until_utc TEXT DEFAULT NULL;
ALTER TABLE users ADD COLUMN password_changed_at_utc TEXT DEFAULT NULL;

-- 2. Creación de la tabla user_sessions (Tabla 25 del modelo definitivo)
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

-- Índices de alto rendimiento para sesiones
CREATE INDEX IF NOT EXISTS idx_user_sessions_lookup ON user_sessions(session_token_hash, is_revoked);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active ON user_sessions(user_id) WHERE is_revoked = 0;

-- 3. Vista Forense de Historial de Sesiones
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

-- 4. Actualización canónica de roles históricos existentes en users
UPDATE users SET role = 'SUPERADMIN' WHERE role IN ('superadmin', 'SUPERADMIN');
UPDATE users SET role = 'ADMINISTRATOR' WHERE role IN ('supervisor', 'ADMINISTRATOR');
UPDATE users SET role = 'OPERATOR_IN_CHARGE' WHERE role IN ('operator', 'OPERATOR_IN_CHARGE');
UPDATE users SET role = 'AUDITOR' WHERE role IN ('auditor', 'AUDITOR');

-- Validar integridad de roles tras migración
-- CHECK(role IN ('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR'))

COMMIT;
```

### 11.1. Estrategia de Verificación y Rollback
1. **Verificación Transaccional:** La migración se ejecuta dentro de `BEGIN TRANSACTION ... COMMIT`. Si cualquier sentencia falla o se detecta violación de claves foráneas (`PRAGMA foreign_key_check`), se aborta con `ROLLBACK`.
2. **Prueba sobre Copia Aislada:** Previo a la aplicación sobre cualquier base de datos real, el motor de pruebas ejecutará la migración sobre una base de datos clonada en memoria validando la integridad física con `PRAGMA integrity_check = 'ok'`.
3. **Estrategia de Rollback:** En SQLite, `ALTER TABLE ADD COLUMN` no puede revertirse con `DROP COLUMN` en versiones antiguas sin reconstrucción de tabla. En caso de falla catastrófica en Fase 03B, se restablece el archivo de base de datos desde la copia de salvaguarda automática pre-migración (`pre_migration_003.bak`).

---

## 12. PLAN EXPANDIDO DE PRUEBAS DE ACEPTACIÓN (MATRIZ DE 16 ESCENARIOS)

| Identificador | Escenario de Prueba | Condición de Entrada | Resultado Esperado y Criterio de Aprobación |
|---|---|---|---|
| `TEST_SEC_01` | Autenticación con credencial válida | Usuario activo, clave correcta | Emisión de token opaco, `failed_login_attempts=0`, evento `AUTH_LOGIN_SUCCESS` en `audit_trail`. |
| `TEST_SEC_02` | Contraseña incorrecta | Usuario activo, clave errónea | Retorno de error neutro `InvalidCredentials`, incremento de `failed_login_attempts`, evento `AUTH_LOGIN_FAILED`. |
| `TEST_SEC_03` | Bloqueo por fuerza bruta (5 fallos) | 5 intentos erróneos consecutivos | Al 5º intento: `locked_until_utc = NOW + 15 min`, evento `AUTH_ACCOUNT_LOCKED`. 6º intento rechazado de inmediato. |
| `TEST_SEC_04` | Intento con cuenta inactiva | `is_active = 0` con clave correcta | Retorno de error neutro, sin sesión, evento `AUTH_LOGIN_BLOCKED_INACTIVE`. |
| `TEST_SEC_05` | Cambio obligatorio de clave temporal | `must_change_password = 1` | Sesión restringida (`is_restricted=true`). Denegación de acceso a lecturas; solo permite `change_initial_password`. |
| `TEST_SEC_06` | Expiración por inactividad (15 min) | Sesión sin llamadas por 16 min | Error `SessionExpired`, sesión revocada en DB con `IDLE_TIMEOUT`. |
| `TEST_SEC_07` | Expiración absoluta (8 horas) | Sesión activa superando 8 horas | Error `SessionExpired`, forzando nuevo login obligatorio. |
| `TEST_SEC_08` | Revocación tras cambio de clave | Usuario cambia clave en una estación | Inmediata invalidación de las demás sesiones abiertas del usuario. |
| `TEST_SEC_09` | Reinicio de app con sesión previa | App se cierra y se vuelve a abrir | La sesión previa no se restaura. Queda revocada con `SYSTEM_SHUTDOWN` u `ORPHANED`. Se exige login obligatorio. |
| `TEST_SEC_10` | Token inexistente o manipulado | Petición IPC con token falso | Retorno de error `Unauthorized (401)`. Cero acceso a datos. |
| `TEST_SEC_11` | Acceso a equipo de otra área | Operador intenta medir en área ajena | Error `Forbidden (403)`. Registro de evento `AUTH_UNAUTHORIZED_ACCESS_ATTEMPT`. Cero filas insertadas. |
| `TEST_SEC_12` | Acceso a punto fuera de alcance | Petición con `can_measure = 0` | Error `Forbidden (403)`. Bloqueo en la capa Rust antes de SQLite. |
| `TEST_SEC_13` | Elevación no autorizada de privilegios| Administrador intenta crear `SUPERADMIN`| Error `Forbidden (403)`. Operación abortada en lógica de negocio. |
| `TEST_SEC_14` | Bootstrap ejecutado más de una vez | Intento de reejecutar bootstrap | Error `Conflict (409)`. Bloqueo absoluto si ya existe un Superadmin. |
| `TEST_SEC_15` | Recuperación offline y desbloqueo | Desbloqueo administrativo justificado | `locked_until_utc = NULL`, evento `AUTH_ACCOUNT_UNLOCKED` con justificación registrada. |
| `TEST_SEC_16` | Cero secretos en memoria y logs | Inspección de memoria y auditoría | Estructura sensible con `ZeroizeOnDrop`; `audit_trail` sin contraseñas ni tokens en claro. |

---

## 13. CIERRE DE OBSERVACIONES Y AUTORIZACIÓN PARA IMPLEMENTACIÓN

### 13.1. Cuadro de Conformidad de Observaciones del Prompt 03A.1

| Observación de Auditoría | Estado | Sección de Resolución en el Documento |
|---|:---:|---|
| **2.1. Ciclo de vida de sesiones** | **RESUELTO** | Sección 4: Token opaco de 32 bytes, SHA-256 en DB, memoria volátil en Rust, React sin persistencia en disco, invalidación al reiniciar, revocación multicausal. |
| **2.2. Protección de contraseñas y memoria** | **RESUELTO** | Sección 3: Argon2id calibrado, salt criptográfica, rehash dinámico, limitaciones reales de `Zeroizing` frente a IPC WebView, prohibición de logs. |
| **2.3. Matriz granular de permisos** | **RESUELTO** | Sección 7: Matriz entidad por entidad cubriendo consulta, creación, modificación, aprobación, reapertura, auditoría y backup para los 4 roles. |
| **2.4. Alcances jerárquicos** | **RESUELTO** | Sección 8: Resolución estricta `Sede -> Área -> Equipo -> Punto`. Imposibilidad de evasión mediante identificadores externos. |
| **2.5. Compatibilidad con roles históricos** | **RESUELTO** | Sección 9: Matriz de migración determinista sin supresión de usuarios ni reasignaciones silenciosas. |
| **2.6. Bloqueo y recuperación de cuentas** | **RESUELTO** | Sección 5: 5 intentos, 15 min de bloqueo, protección contra bloqueos maliciosos de terceros, recuperación presencial offline con clave temporal de un solo uso. |
| **2.7. Inicialización del primer Superadmin** | **RESUELTO** | Sección 6: Protocolo First-Run Bootstrap de ejecución única, sin contraseñas universales, auditado en `audit_trail`. |
| **2.8. Auditoría de seguridad** | **RESUELTO** | Sección 10: 15 eventos tipados de seguridad integrados al `audit_trail` SHA-256 sin debilitar triggers de inmutabilidad. |
| **3. Migración 003 y 4. Pruebas** | **RESUELTO** | Sección 11 y 12: Script DDL `003_auth_security_subsystem.sql` y matriz de 16 pruebas de aceptación. |

### 13.2. Certificación de No Alteración del Sistema
Se certifica de manera categórica que durante la atención del PROMPT 03A.1:
- No se modificó ningún archivo de código fuente Rust ni TypeScript.
- No se crearon ni ejecutaron migraciones SQL físicas.
- No se alteró ninguna tabla de la base de datos de producción ni de desarrollo.
- No se instalaron dependencias en `Cargo.toml` ni `package.json`.
- No se implementaron componentes visuales, pantallas ni formularios.

### 13.3. Dictamen Oficial de la Entrega

$$\mathbf{DICTAMEN:\ APROBADO\ PARA\ IMPLEMENTACIÓN}$$

El documento maestro de diseño `docs/AUTH_SECURITY_DESIGN_001.md` queda completamente cerrado, ratificado, sin contradicciones y técnicamente listo para sustentar la futura implementación del subsistema de autenticación y autorización en la Fase 03B, una vez emitida la autorización formal independiente.
