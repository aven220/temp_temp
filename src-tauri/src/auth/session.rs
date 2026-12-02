// ==============================================================================
// TEMPERA — ADMINISTRADOR DE SESIONES, TOKENS CRIPTOGRÁFICOS Y AUDITORÍA
//
// Reglas institucionales (docs/AUTH_SECURITY_DESIGN_001.md Sección 6):
// - Tokens criptográficos: 32 bytes de entropía OS CSPRNG, Base64 URL-safe (sin relleno).
// - Persistencia de tokens: Exclusivamente SHA-256 (64 caracteres hexadecimales en minúsculas).
// - El token en texto plano NUNCA se persiste, loguea ni expone en auditoría.
// - Expiración por inactividad: 15 minutos en UTC.
// - Expiración absoluta: 8 horas fijas en UTC desde la creación (no extensible por actividad).
// - Atomicidad y concurrencia: Transacciones inmediatas con reintentos exponenciales.
// - Trazabilidad forense: Eventos de ciclo de vida encadenados criptográficamente en audit_trail.
// ==============================================================================

use std::fmt;
use rusqlite::{params, Connection, OptionalExtension};
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Sha256, Digest};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{TemperaError, TemperaResult};
use crate::db::migrations::{compute_canonical_audit_hash, CanonicalAuditRecord, GENESIS_AUDIT_HASH};
use super::models::AuthenticatedUser;

/// Tiempo máximo de inactividad permitido (en minutos)
pub const IDLE_TIMEOUT_MINUTES: i64 = 15;
/// Tiempo máximo absoluto de vida de una sesión (en horas)
pub const ABSOLUTE_TIMEOUT_HOURS: i64 = 8;

/// Envoltorio de seguridad en memoria para tokens de sesión.
/// Aplica Zeroize al destruirse y previene fugas accidentales
/// sobrescribiendo Display y Debug con indicadores de redacción.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionToken(String);

impl SessionToken {
    pub fn new(token: String) -> Self {
        Self(token)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0.clone()
    }
}

impl fmt::Display for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED_SESSION_TOKEN]")
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionToken([REDACTED])")
    }
}

/// Genera un token criptográficamente seguro utilizando el CSPRNG del sistema operativo (32 bytes = 256 bits).
/// Devuelve el token envuelto en `SessionToken` y su hash SHA-256 en formato hexadecimal de 64 caracteres.
pub fn generate_session_token() -> (SessionToken, String) {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let raw_token = URL_SAFE_NO_PAD.encode(&entropy);
    entropy.zeroize();
    let token_hash = hash_session_token(&raw_token);
    (SessionToken::new(raw_token), token_hash)
}

/// Calcula el hash SHA-256 de un token de sesión en formato hexadecimal minúscula de 64 caracteres.
pub fn hash_session_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Información completa de una sesión creada.
#[derive(Debug)]
pub struct CreatedSession {
    pub token: SessionToken,
    pub session_id: String,
    pub created_at_utc: String,
    pub expires_at_utc: String,
    pub idle_expires_at_utc: String,
    pub user: AuthenticatedUser,
}

/// Resultado de la validación atómica del ciclo de vida de una sesión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionValidationResult {
    /// Sesión válida y vigente; actividad renovada exitosamente
    Valid {
        session_id: String,
        user: AuthenticatedUser,
        expires_at_utc: String,
        idle_expires_at_utc: String,
    },
    /// Sesión expirada por inactividad (superó los 15 minutos sin peticiones)
    ExpiredIdle {
        session_id: String,
    },
    /// Sesión expirada por límite absoluto de duración (superó las 8 horas desde su creación)
    ExpiredAbsolute {
        session_id: String,
    },
    /// Sesión revocada explícita o administrativamente
    Revoked {
        session_id: String,
        reason: Option<String>,
    },
    /// Usuario desactivado o en cuarentena detectado en validación
    UserInactiveOrQuarantined {
        session_id: String,
    },
    /// Token no encontrado en la base de datos
    NotFound,
}

/// Transacción exclusiva SQLite con reintentos para mitigar contención y rollback automático por RAII.
pub(crate) struct ImmediateTx<'a> {
    conn: &'a mut Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    pub(crate) fn begin(conn: &'a mut Connection) -> TemperaResult<Self> {
        let max_retries = 30;
        for attempt in 0..max_retries {
            match conn.execute("BEGIN IMMEDIATE", []) {
                Ok(_) => return Ok(Self { conn, committed: false }),
                Err(rusqlite::Error::SqliteFailure(err, msg)) if err.code == rusqlite::ffi::ErrorCode::DatabaseBusy => {
                    if attempt == max_retries - 1 {
                        return Err(TemperaError::Database(rusqlite::Error::SqliteFailure(err, msg)));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15 + (attempt * 10)));
                }
                Err(e) => return Err(TemperaError::Database(e)),
            }
        }
        Err(TemperaError::Database(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("Timeout al adquirir bloqueo exclusivo SQLite para sesión".into()),
        )))
    }

    pub(crate) fn commit(mut self) -> TemperaResult<()> {
        self.conn.execute("COMMIT", []).map_err(TemperaError::Database)?;
        self.committed = true;
        Ok(())
    }
}

impl<'a> Drop for ImmediateTx<'a> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute("ROLLBACK", []);
        }
    }
}

impl<'a> std::ops::Deref for ImmediateTx<'a> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn
    }
}

/// Registra un evento en audit_trail garantizando encadenamiento criptográfico SHA-256.
pub fn log_canonical_audit_entry(
    conn: &Connection,
    user_id: Option<&str>,
    action: &str,
    entity_type: &str,
    entity_id: &str,
    prev_state: Option<&str>,
    new_state: Option<&str>,
    reason: Option<&str>,
    ip_address: Option<&str>,
    client_ctx: Option<&str>,
    timestamp_utc: &str,
) -> TemperaResult<()> {
    let last_record: Option<(i64, String)> = conn
        .query_row(
            "SELECT sequence_number, current_record_hash FROM audit_trail ORDER BY sequence_number DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(TemperaError::Database)?;

    let (next_seq, prev_hash) = match last_record {
        Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
        None => (1, GENESIS_AUDIT_HASH.to_string()),
    };

    let event_id = format!("aud-ses-{}", uuid::Uuid::new_v4());

    let record = CanonicalAuditRecord {
        sequence_number: next_seq,
        id: &event_id,
        timestamp_utc,
        user_id,
        action,
        entity_type,
        entity_id,
        previous_state_json: prev_state,
        new_state_json: new_state,
        reason,
        ip_address,
        client_context_json: client_ctx,
        event_origin: "SYSTEM_GENERATED_V2",
        previous_record_hash: &prev_hash,
    };

    let current_hash = compute_canonical_audit_hash(&record)?;

    conn.execute(
        "INSERT INTO audit_trail (
            sequence_number, id, timestamp_utc, user_id, action, entity_type, entity_id,
            previous_state_json, new_state_json, reason, ip_address, client_context_json,
            previous_record_hash, current_record_hash, event_origin
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'SYSTEM_GENERATED_V2')",
        rusqlite::params![
            next_seq,
            event_id,
            timestamp_utc,
            user_id,
            action,
            entity_type,
            entity_id,
            prev_state,
            new_state,
            reason,
            ip_address,
            client_ctx,
            prev_hash,
            current_hash,
        ],
    ).map_err(TemperaError::Database)?;

    Ok(())
}

/// Registra un evento de ciclo de vida de sesiones en audit_trail garantizando encadenamiento criptográfico.
pub fn log_session_audit_entry(
    conn: &Connection,
    user_id: Option<&str>,
    action: &str,
    entity_id: &str,
    prev_state: Option<&str>,
    new_state: Option<&str>,
    reason: Option<&str>,
    ip_address: Option<&str>,
    client_ctx: Option<&str>,
    timestamp_utc: &str,
) -> TemperaResult<()> {
    log_canonical_audit_entry(
        conn,
        user_id,
        action,
        "user_sessions",
        entity_id,
        prev_state,
        new_state,
        reason,
        ip_address,
        client_ctx,
        timestamp_utc,
    )
}

/// Crea una nueva sesión persistente vinculada estrictamente al resultado de una autenticación exitosa.
/// En producción utiliza exclusivamente el reloj real del sistema.
pub fn create_session(
    conn: &mut Connection,
    user: &AuthenticatedUser,
    client_machine_name: Option<&str>,
    os_user_name: Option<&str>,
) -> TemperaResult<CreatedSession> {
    create_session_internal(conn, user, client_machine_name, os_user_name, None)
}

/// Función exclusiva de pruebas para crear sesiones con control temporal y coordinación determinista.
#[cfg(test)]
pub fn create_session_with_coordination(
    conn: &mut Connection,
    user: &AuthenticatedUser,
    client_machine_name: Option<&str>,
    os_user_name: Option<&str>,
    simulated_now: Option<DateTime<Utc>>,
    pre_tx_hook: Option<&dyn Fn()>,
) -> TemperaResult<CreatedSession> {
    if let Some(hook) = pre_tx_hook {
        hook();
    }
    create_session_internal(conn, user, client_machine_name, os_user_name, simulated_now)
}

fn create_session_internal(
    conn: &mut Connection,
    user: &AuthenticatedUser,
    client_machine_name: Option<&str>,
    os_user_name: Option<&str>,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<CreatedSession> {
    let tx = ImmediateTx::begin(conn)?;

    // 1. Re-verificación atómica del estado del usuario bajo bloqueo exclusivo
    let user_state: Option<(i64, i64, Option<String>, i64)> = tx
        .query_row(
            "SELECT is_active, failed_login_attempts, locked_until_utc,
                    EXISTS(SELECT 1 FROM historical_unresolved_accounts WHERE user_id = users.id) AS is_quarantined
             FROM users WHERE id = ?1",
            params![user.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(TemperaError::Database)?;

    let (is_active, _failed_attempts, locked_until_utc, is_quarantined) = match user_state {
        Some(state) => state,
        None => return Err(TemperaError::Unauthorized("Usuario no encontrado al intentar crear sesión".into())),
    };

    let now = simulated_now.unwrap_or_else(Utc::now);

    if is_active != 1 {
        return Err(TemperaError::Unauthorized("No se puede crear sesión para un usuario inactivo".into()));
    }
    if is_quarantined == 1 {
        return Err(TemperaError::Unauthorized("No se puede crear sesión para un usuario en cuarentena".into()));
    }
    if let Some(ref lock_ts) = locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_ts) {
            if lock_time.with_timezone(&Utc) > now {
                return Err(TemperaError::Unauthorized("No se puede crear sesión para un usuario bloqueado".into()));
            }
        }
    }

    // 2. Generación del token y hash SHA-256
    let (token, token_hash) = generate_session_token();
    let session_id = uuid::Uuid::new_v4().to_string();

    let created_at_utc = now.to_rfc3339();
    let last_activity_utc = created_at_utc.clone();
    let expires_at_utc = (now + chrono::Duration::hours(ABSOLUTE_TIMEOUT_HOURS)).to_rfc3339();
    let idle_expires_at_utc = (now + chrono::Duration::minutes(IDLE_TIMEOUT_MINUTES)).to_rfc3339();

    // 3. Persistencia en user_sessions: Solo se almacena session_token_hash
    tx.execute(
        "INSERT INTO user_sessions (
            id, user_id, session_token_hash, created_at_utc, last_activity_utc,
            expires_at_utc, idle_expires_at_utc, is_revoked, revoked_reason,
            client_machine_name, os_user_name
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8, ?9)",
        params![
            session_id,
            user.id,
            token_hash,
            created_at_utc,
            last_activity_utc,
            expires_at_utc,
            idle_expires_at_utc,
            client_machine_name,
            os_user_name,
        ],
    ).map_err(TemperaError::Database)?;

    // 4. Registro forense en audit_trail (sin exponer token ni hash)
    let new_state = serde_json::json!({
        "session_id": session_id,
        "user_id": user.id,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
        "idle_expires_at_utc": idle_expires_at_utc,
    }).to_string();

    let client_ctx = serde_json::json!({
        "client_machine_name": client_machine_name,
        "os_user_name": os_user_name,
    }).to_string();

    log_session_audit_entry(
        &tx,
        Some(&user.id),
        "SESSION_CREATED",
        &session_id,
        None,
        Some(&new_state),
        None,
        Some("127.0.0.1"),
        Some(&client_ctx),
        &created_at_utc,
    )?;

    tx.commit()?;

    Ok(CreatedSession {
        token,
        session_id,
        created_at_utc,
        expires_at_utc,
        idle_expires_at_utc,
        user: user.clone(),
    })
}

/// Valida una sesión en producción a partir de su token en texto plano presentado por el cliente.
/// Actualiza atómicamente la actividad (`last_activity_utc` e `idle_expires_at_utc`) si es válida.
pub fn validate_session(
    conn: &mut Connection,
    token: &str,
) -> TemperaResult<SessionValidationResult> {
    validate_session_internal(conn, token, None)
}

/// Función exclusiva de pruebas para validar sesiones con tiempo simulado y coordinación determinista.
#[cfg(test)]
pub fn validate_session_with_coordination(
    conn: &mut Connection,
    token: &str,
    simulated_now: Option<DateTime<Utc>>,
    pre_decision_hook: Option<&dyn Fn()>,
) -> TemperaResult<SessionValidationResult> {
    if let Some(hook) = pre_decision_hook {
        hook();
    }
    validate_session_internal(conn, token, simulated_now)
}

fn validate_session_internal(
    conn: &mut Connection,
    token: &str,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<SessionValidationResult> {
    let token_hash = hash_session_token(token);
    let tx = ImmediateTx::begin(conn)?;
    let now = simulated_now.unwrap_or_else(Utc::now);
    let now_utc = now.to_rfc3339();

    // 1. Búsqueda atómica de la sesión y datos vigentes del usuario
    let session_row = tx.query_row(
        "SELECT 
            s.id, s.user_id, s.created_at_utc, s.last_activity_utc, s.expires_at_utc, s.idle_expires_at_utc,
            s.is_revoked, s.revoked_reason,
            u.id, u.username, u.full_name, u.email, u.role, u.must_change_password, u.is_active,
            EXISTS(SELECT 1 FROM historical_unresolved_accounts WHERE user_id = u.id) AS is_quarantined
         FROM user_sessions s
         INNER JOIN users u ON s.user_id = u.id
         WHERE s.session_token_hash = ?1",
        params![token_hash],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<String>>(7)?,
                AuthenticatedUser {
                    id: r.get::<_, String>(8)?,
                    username: r.get::<_, String>(9)?,
                    full_name: r.get::<_, String>(10)?,
                    email: r.get::<_, Option<String>>(11)?,
                    role: r.get::<_, String>(12)?,
                    must_change_password: r.get::<_, i64>(13)? == 1,
                },
                r.get::<_, i64>(14)?,
                r.get::<_, i64>(15)?,
            ))
        },
    ).optional().map_err(TemperaError::Database)?;

    let (
        session_id, user_id, _created_at, _last_activity, expires_at_str, idle_expires_at_str,
        is_revoked, revoked_reason, user, is_active, is_quarantined
    ) = match session_row {
        Some(data) => data,
        None => return Ok(SessionValidationResult::NotFound),
    };

    // 2. Si la sesión ya está revocada
    if is_revoked == 1 {
        return Ok(SessionValidationResult::Revoked {
            session_id,
            reason: revoked_reason,
        });
    }

    // 3. Si el usuario fue desactivado o colocado en cuarentena administrativamente
    if is_active != 1 || is_quarantined == 1 {
        tx.execute(
            "UPDATE user_sessions SET is_revoked = 1, revoked_reason = 'USER_DEACTIVATED' WHERE id = ?1",
            params![session_id],
        ).map_err(TemperaError::Database)?;

        log_session_audit_entry(
            &tx,
            Some(&user_id),
            "SESSION_REVOKED",
            &session_id,
            None,
            Some(r#"{"status":"REVOKED","reason":"USER_DEACTIVATED"}"#),
            Some("USER_DEACTIVATED"),
            Some("127.0.0.1"),
            None,
            &now_utc,
        )?;

        tx.commit()?;
        return Ok(SessionValidationResult::UserInactiveOrQuarantined { session_id });
    }

    // 4. Parsear tiempos de expiración
    let expires_at = DateTime::parse_from_rfc3339(&expires_at_str)
        .map_err(|e| TemperaError::System(format!("Formato de fecha inválido en expires_at_utc: {}", e)))?
        .with_timezone(&Utc);

    let idle_expires_at = DateTime::parse_from_rfc3339(&idle_expires_at_str)
        .map_err(|e| TemperaError::System(format!("Formato de fecha inválido en idle_expires_at_utc: {}", e)))?
        .with_timezone(&Utc);

    // 5. Expiración absoluta: superó las 8 horas desde creación (prioridad sobre idle)
    if now >= expires_at {
        tx.execute(
            "UPDATE user_sessions SET is_revoked = 1, revoked_reason = 'ABSOLUTE_TIMEOUT' WHERE id = ?1",
            params![session_id],
        ).map_err(TemperaError::Database)?;

        log_session_audit_entry(
            &tx,
            Some(&user_id),
            "SESSION_EXPIRED_ABSOLUTE",
            &session_id,
            None,
            Some(r#"{"status":"EXPIRED","reason":"ABSOLUTE_TIMEOUT"}"#),
            Some("ABSOLUTE_TIMEOUT"),
            Some("127.0.0.1"),
            None,
            &now_utc,
        )?;

        tx.commit()?;
        return Ok(SessionValidationResult::ExpiredAbsolute { session_id });
    }

    // 6. Expiración por inactividad: superó los 15 minutos sin peticiones
    if now >= idle_expires_at {
        tx.execute(
            "UPDATE user_sessions SET is_revoked = 1, revoked_reason = 'IDLE_TIMEOUT' WHERE id = ?1",
            params![session_id],
        ).map_err(TemperaError::Database)?;

        log_session_audit_entry(
            &tx,
            Some(&user_id),
            "SESSION_EXPIRED_IDLE",
            &session_id,
            None,
            Some(r#"{"status":"EXPIRED","reason":"IDLE_TIMEOUT"}"#),
            Some("IDLE_TIMEOUT"),
            Some("127.0.0.1"),
            None,
            &now_utc,
        )?;

        tx.commit()?;
        return Ok(SessionValidationResult::ExpiredIdle { session_id });
    }

    // 7. Sesión válida: Actualizar actividad sin extender duración absoluta
    let new_idle_expires_at = (now + chrono::Duration::minutes(IDLE_TIMEOUT_MINUTES)).to_rfc3339();

    tx.execute(
        "UPDATE user_sessions 
         SET last_activity_utc = ?1, idle_expires_at_utc = ?2 
         WHERE id = ?3",
        params![now_utc, new_idle_expires_at, session_id],
    ).map_err(TemperaError::Database)?;

    tx.commit()?;

    Ok(SessionValidationResult::Valid {
        session_id,
        user,
        expires_at_utc: expires_at_str,
        idle_expires_at_utc: new_idle_expires_at,
    })
}

/// Revoca explícitamente una sesión (logout) a partir de su token en texto plano presentado por el cliente.
pub fn revoke_session(
    conn: &mut Connection,
    token: &str,
    reason: &str,
) -> TemperaResult<bool> {
    revoke_session_internal(conn, token, reason, None)
}

/// Función exclusiva de pruebas para revocar sesiones con tiempo simulado.
#[cfg(test)]
pub fn revoke_session_with_coordination(
    conn: &mut Connection,
    token: &str,
    reason: &str,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<bool> {
    revoke_session_internal(conn, token, reason, simulated_now)
}

fn revoke_session_internal(
    conn: &mut Connection,
    token: &str,
    reason: &str,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<bool> {
    let token_hash = hash_session_token(token);
    let tx = ImmediateTx::begin(conn)?;
    let now = simulated_now.unwrap_or_else(Utc::now);
    let now_utc = now.to_rfc3339();

    let session: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT id, user_id, is_revoked FROM user_sessions WHERE session_token_hash = ?1",
            params![token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(TemperaError::Database)?;

    let (session_id, user_id, is_revoked) = match session {
        Some(s) => s,
        None => return Ok(false),
    };

    if is_revoked == 1 {
        // Idempotencia: sesión ya se encontraba revocada
        return Ok(true);
    }

    tx.execute(
        "UPDATE user_sessions SET is_revoked = 1, revoked_reason = ?1 WHERE id = ?2",
        params![reason, session_id],
    ).map_err(TemperaError::Database)?;

    let audit_details = format!(r#"{{"status":"REVOKED","reason":"{}"}}"#, reason);
    log_session_audit_entry(
        &tx,
        Some(&user_id),
        "SESSION_REVOKED",
        &session_id,
        None,
        Some(&audit_details),
        Some(reason),
        Some("127.0.0.1"),
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(true)
}

/// Invalida todas las sesiones activas en la base de datos al arrancar la aplicación (limpieza de sesiones huérfanas).
/// Garantiza que no persistan sesiones activas entre ejecuciones del proceso de escritorio.
pub fn invalidate_previous_sessions(conn: &mut Connection) -> TemperaResult<usize> {
    let tx = ImmediateTx::begin(conn)?;
    let now_utc = Utc::now().to_rfc3339();

    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM user_sessions WHERE is_revoked = 0",
            [],
            |r| r.get(0),
        )
        .map_err(TemperaError::Database)?;

    if count > 0 {
        tx.execute(
            "UPDATE user_sessions 
             SET is_revoked = 1, 
                 revoked_reason = 'ORPHANED_UNEXPECTED_SHUTDOWN' 
             WHERE is_revoked = 0",
            [],
        ).map_err(TemperaError::Database)?;

        let details = serde_json::json!({
            "invalidated_sessions_count": count,
            "action": "ORPHANED_UNEXPECTED_SHUTDOWN"
        }).to_string();

        log_session_audit_entry(
            &tx,
            None,
            "PREVIOUS_SESSIONS_INVALIDATED",
            "all_active_sessions",
            None,
            Some(&details),
            Some("ORPHANED_UNEXPECTED_SHUTDOWN"),
            Some("127.0.0.1"),
            None,
            &now_utc,
        )?;
    }

    tx.commit()?;
    Ok(count as usize)
}
