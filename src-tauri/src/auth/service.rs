// ==============================================================================
// TEMPERA — SERVICIO DE AUTENTICACIÓN Y CONTROL DE FUERZA BRUTA
//
// Reglas institucionales (docs/AUTH_SECURITY_DESIGN_001.md Sección 5):
// - Umbral de fuerza bruta: Máximo 5 intentos fallidos consecutivos.
// - Ventana de bloqueo: 15 minutos en UTC.
// - Atomicidad: Transacciones inmediatas SQLite con reintentos para mitigar contención.
// - Protección de timing: Verificación dummy para usuarios inexistentes, inactivos
//   o en cuarentena.
// - Cuentas en cuarentena o inactivas: Rechazadas invariablemente sin revelar su condición.
// ==============================================================================

use rusqlite::{params, Connection};
use chrono::{DateTime, Utc};
use crate::error::{TemperaError, TemperaResult};
use super::crypto::{self, RawPassword};
use super::models::{
    AuthenticatedUser, AuthenticationFailureReason, AuthenticationResult,
};

/// Umbral máximo de intentos fallidos antes de bloquear la cuenta.
pub const MAX_FAILED_ATTEMPTS: i64 = 5;
/// Duración del bloqueo temporal en minutos.
pub const LOCKOUT_MINUTES: i64 = 15;

/// Transacción exclusiva SQLite con reintentos para mitigar contención y rollback automático por RAII.
struct ImmediateTx<'a> {
    conn: &'a mut Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a mut Connection) -> TemperaResult<Self> {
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
            Some("Timeout al adquirir bloqueo exclusivo SQLite".into()),
        )))
    }

    fn commit(mut self) -> TemperaResult<()> {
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

/// Verifica de forma atómica y segura las credenciales de un usuario en producción.
/// Utiliza exclusivamente el reloj real UTC, sin puntos de coordinación ni inyección de tiempos.
pub fn verify_user_credentials(
    conn: &mut Connection,
    username: &str,
    candidate_password: &RawPassword,
) -> TemperaResult<AuthenticationResult> {
    let now_utc = Utc::now();

    // 1. Buscar al usuario por username mediante lectura directa (WAL no bloquea lectores)
    let user_row: Option<(String, String, String, Option<String>, String, String, i64, i64, i64, Option<String>)> = conn
        .query_row(
            "SELECT id, username, full_name, email, password_hash, role, is_active, must_change_password, failed_login_attempts, locked_until_utc 
             FROM users 
             WHERE username = ?1",
            params![username],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            err => Err(TemperaError::Database(err)),
        })?;

    // 2. Caso: Usuario inexistente en el sistema
    let (
        user_id,
        _user_name,
        _full_name,
        _email,
        stored_hash,
        role,
        is_active,
        _must_change_password,
        _failed_attempts,
        locked_until_utc,
    ) = match user_row {
        Some(data) => data,
        None => {
            // Mitigación de timing attack: ejecutar cálculo dummy idéntico en CPU
            crypto::verify_dummy(candidate_password.as_str());
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 3. Caso: Cuenta en cuarentena administrativa (historical_unresolved_accounts o rol no resuelto)
    let in_quarantine: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
        || role == "HISTORICAL_UNKNOWN_ROLE";

    if in_quarantine {
        crypto::verify_dummy(candidate_password.as_str());
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountQuarantined {
                reason: "Cuenta en cuarentena administrativa preventiva.".into(),
            },
        ));
    }

    // 4. Caso: Cuenta inactiva (baja lógica is_active = 0)
    if is_active == 0 {
        crypto::verify_dummy(candidate_password.as_str());
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountInactive,
        ));
    }

    // 5. Caso: Verificación de bloqueo temporal vigente (locked_until_utc)
    if let Some(ref lock_str) = locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > now_utc {
                // El bloqueo aún está vigente. Consumir tiempo dummy para no dar oráculo temporal
                crypto::verify_dummy(candidate_password.as_str());
                let remaining_secs = (lock_time_utc - now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                return Ok(AuthenticationResult::Failure(
                    AuthenticationFailureReason::AccountLocked {
                        locked_until_utc: lock_str.clone(),
                        remaining_minutes,
                    },
                ));
            }
        }
    }

    // 6. Validar si el hash almacenado es un hash Argon2id válido
    if !stored_hash.starts_with("$argon2id$") {
        // Hash heredado placeholder, sha256 antiguo o valor no inicializado
        crypto::verify_dummy(candidate_password.as_str());
        let tx = ImmediateTx::begin(conn)?;
        let _ = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::UninitializedPassword,
        ));
    }

    // 7. Verificación criptográfica con Argon2id (se ejecuta FUERA de transacciones de escritura SQLite)
    let password_matches = match crypto::verify_password(candidate_password.as_str(), &stored_hash) {
        Ok(matches) => matches,
        Err(TemperaError::Validation(_)) => {
            // Hash corrupto o formato inválido en base de datos: tratar como credencial inválida
            crypto::verify_dummy(candidate_password.as_str());
            let tx = ImmediateTx::begin(conn)?;
            let _ = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
            tx.commit()?;
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
        Err(err) => {
            // Error a nivel de sistema (ej. saturación extrema de recursos criptográficos): fail-closed
            return Err(err);
        }
    };

    // 8. Si la contraseña no coincide: registrar fallo de forma atómica y evaluar bloqueo
    if !password_matches {
        let tx = ImmediateTx::begin(conn)?;
        let failure_reason = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(failure_reason));
    }

    // 9. DECISIÓN FINAL ATÓMICA PROTEGIDA (PROMPT 03B.2B / 03B.2C)
    // Se inicia una transacción exclusiva para comprobar el estado FRESCO de la cuenta y asegurar
    // que ningún evento concurrente (bloqueo por 5 fallos, desactivación o cuarentena) haya alterado
    // la elegibilidad de la cuenta mientras se calculaba Argon2id.
    let tx = ImmediateTx::begin(conn)?;

    // 9.1. Re-consultar estado FRESCO de la cuenta en SQLite
    let fresh_row: Option<(String, String, String, Option<String>, String, String, i64, i64, i64, Option<String>)> = tx
        .query_row(
            "SELECT id, username, full_name, email, password_hash, role, is_active, must_change_password, failed_login_attempts, locked_until_utc 
             FROM users 
             WHERE id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            err => Err(TemperaError::Database(err)),
        })?;

    let (
        fresh_id,
        fresh_username,
        fresh_full_name,
        fresh_email,
        fresh_stored_hash,
        fresh_role,
        fresh_is_active,
        fresh_must_change_password,
        fresh_failed_attempts,
        fresh_locked_until_utc,
    ) = match fresh_row {
        Some(data) => data,
        None => {
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 9.2. Validar cuarentena administrativa FRESCA
    let fresh_in_quarantine: bool = tx
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![fresh_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
        || fresh_role == "HISTORICAL_UNKNOWN_ROLE";

    if fresh_in_quarantine {
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountQuarantined {
                reason: "Cuenta en cuarentena administrativa preventiva.".into(),
            },
        ));
    }

    // 9.3. Validar estado activo FRESCO
    if fresh_is_active == 0 {
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountInactive,
        ));
    }

    // 9.4. Validar estado de bloqueo FRESCO
    let decision_now_utc = Utc::now();
    if let Some(ref lock_str) = fresh_locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > decision_now_utc {
                let remaining_secs = (lock_time_utc - decision_now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                // Bloqueo activo confirmado: rechazar formalmente sin modificar contadores
                return Ok(AuthenticationResult::Failure(
                    AuthenticationFailureReason::AccountLocked {
                        locked_until_utc: lock_str.clone(),
                        remaining_minutes,
                    },
                ));
            }
        }
    }

    // Si no había fecha de bloqueo pero los intentos fallidos alcanzaron el umbral:
    if fresh_locked_until_utc.is_none() && fresh_failed_attempts >= MAX_FAILED_ATTEMPTS {
        let lock_until = decision_now_utc + chrono::Duration::minutes(LOCKOUT_MINUTES);
        let lock_until_str = lock_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        tx.execute(
            "UPDATE users 
             SET locked_until_utc = ?1,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?2",
            params![lock_until_str, fresh_id],
        )?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountLocked {
                locked_until_utc: lock_until_str,
                remaining_minutes: LOCKOUT_MINUTES,
            },
        ));
    }

    // 9.5. Autenticación exitosa confirmada: resetear contadores de fallo y limpiar bloqueo
    tx.execute(
        "UPDATE users 
         SET failed_login_attempts = 0,
             locked_until_utc = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?1",
        params![fresh_id],
    )?;

    // 9.6. Evaluar rehash dinámico transparente si se requiere
    if crypto::needs_rehash(&fresh_stored_hash) {
        if let Ok(new_phc) = crypto::hash_password(candidate_password.as_str()) {
            let _ = tx.execute(
                "UPDATE users 
                 SET password_hash = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ?2",
                params![new_phc, fresh_id],
            );
        }
    }

    // Confirmar transacción atómica
    tx.commit()?;

    Ok(AuthenticationResult::Success(AuthenticatedUser {
        id: fresh_id,
        username: fresh_username,
        full_name: fresh_full_name,
        email: fresh_email,
        role: fresh_role,
        must_change_password: fresh_must_change_password != 0,
    }))
}

/// Variante con puntos de coordinación y reloj inyectable para pruebas deterministas de concurrencia y expiración.
/// Exclusivamente compilada y disponible en entornos de prueba (`cfg(test)`).
#[cfg(test)]
pub fn verify_user_credentials_with_coordination(
    conn: &mut Connection,
    username: &str,
    candidate_password: &RawPassword,
    post_hash_hook: Option<&dyn Fn()>,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<AuthenticationResult> {
    verify_user_credentials_internal_test(conn, username, candidate_password, post_hash_hook, simulated_now)
}

#[cfg(test)]
fn verify_user_credentials_internal_test(
    conn: &mut Connection,
    username: &str,
    candidate_password: &RawPassword,
    post_hash_hook: Option<&dyn Fn()>,
    simulated_now: Option<DateTime<Utc>>,
) -> TemperaResult<AuthenticationResult> {
    let now_utc = simulated_now.unwrap_or_else(Utc::now);

    // 1. Buscar al usuario por username mediante lectura directa (WAL no bloquea lectores)
    let user_row: Option<(String, String, String, Option<String>, String, String, i64, i64, i64, Option<String>)> = conn
        .query_row(
            "SELECT id, username, full_name, email, password_hash, role, is_active, must_change_password, failed_login_attempts, locked_until_utc 
             FROM users 
             WHERE username = ?1",
            params![username],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            err => Err(TemperaError::Database(err)),
        })?;

    // 2. Caso: Usuario inexistente en el sistema
    let (
        user_id,
        _user_name,
        _full_name,
        _email,
        stored_hash,
        role,
        is_active,
        _must_change_password,
        _failed_attempts,
        locked_until_utc,
    ) = match user_row {
        Some(data) => data,
        None => {
            crypto::verify_dummy(candidate_password.as_str());
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 3. Caso: Cuenta en cuarentena administrativa (historical_unresolved_accounts o rol no resuelto)
    let in_quarantine: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
        || role == "HISTORICAL_UNKNOWN_ROLE";

    if in_quarantine {
        crypto::verify_dummy(candidate_password.as_str());
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountQuarantined {
                reason: "Cuenta en cuarentena administrativa preventiva.".into(),
            },
        ));
    }

    // 4. Caso: Cuenta inactiva (baja lógica is_active = 0)
    if is_active == 0 {
        crypto::verify_dummy(candidate_password.as_str());
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountInactive,
        ));
    }

    // 5. Caso: Verificación de bloqueo temporal vigente (locked_until_utc)
    if let Some(ref lock_str) = locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > now_utc {
                crypto::verify_dummy(candidate_password.as_str());
                let remaining_secs = (lock_time_utc - now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                return Ok(AuthenticationResult::Failure(
                    AuthenticationFailureReason::AccountLocked {
                        locked_until_utc: lock_str.clone(),
                        remaining_minutes,
                    },
                ));
            }
        }
    }

    // 6. Validar si el hash almacenado es un hash Argon2id válido
    if !stored_hash.starts_with("$argon2id$") {
        crypto::verify_dummy(candidate_password.as_str());
        let tx = ImmediateTx::begin(conn)?;
        let _ = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::UninitializedPassword,
        ));
    }

    // 7. Verificación criptográfica con Argon2id (se ejecuta FUERA de transacciones de escritura SQLite)
    let password_matches = match crypto::verify_password(candidate_password.as_str(), &stored_hash) {
        Ok(matches) => matches,
        Err(TemperaError::Validation(_)) => {
            crypto::verify_dummy(candidate_password.as_str());
            let tx = ImmediateTx::begin(conn)?;
            let _ = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
            tx.commit()?;
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
        Err(err) => {
            return Err(err);
        }
    };

    // 8. Punto de coordinación para pruebas deterministas de concurrencia
    if let Some(hook) = post_hash_hook {
        hook();
    }

    // 9. Si la contraseña no coincide: registrar fallo de forma atómica y evaluar bloqueo
    if !password_matches {
        let tx = ImmediateTx::begin(conn)?;
        let failure_reason = register_failed_attempt_tx(&tx, &user_id, now_utc)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(failure_reason));
    }

    // 10. DECISIÓN FINAL ATÓMICA PROTEGIDA (Sección 2)
    let tx = ImmediateTx::begin(conn)?;

    // 10.1. Re-consultar estado FRESCO de la cuenta en SQLite
    let fresh_row: Option<(String, String, String, Option<String>, String, String, i64, i64, i64, Option<String>)> = tx
        .query_row(
            "SELECT id, username, full_name, email, password_hash, role, is_active, must_change_password, failed_login_attempts, locked_until_utc 
             FROM users 
             WHERE id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            err => Err(TemperaError::Database(err)),
        })?;

    let (
        fresh_id,
        fresh_username,
        fresh_full_name,
        fresh_email,
        fresh_stored_hash,
        fresh_role,
        fresh_is_active,
        fresh_must_change_password,
        fresh_failed_attempts,
        fresh_locked_until_utc,
    ) = match fresh_row {
        Some(data) => data,
        None => {
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 10.2. Validar cuarentena administrativa FRESCA
    let fresh_in_quarantine: bool = tx
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![fresh_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
        || fresh_role == "HISTORICAL_UNKNOWN_ROLE";

    if fresh_in_quarantine {
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountQuarantined {
                reason: "Cuenta en cuarentena administrativa preventiva.".into(),
            },
        ));
    }

    // 10.3. Validar estado activo FRESCO
    if fresh_is_active == 0 {
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountInactive,
        ));
    }

    // 10.4. Validar estado de bloqueo FRESCO
    let decision_now_utc = simulated_now.unwrap_or_else(Utc::now);
    if let Some(ref lock_str) = fresh_locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > decision_now_utc {
                let remaining_secs = (lock_time_utc - decision_now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                return Ok(AuthenticationResult::Failure(
                    AuthenticationFailureReason::AccountLocked {
                        locked_until_utc: lock_str.clone(),
                        remaining_minutes,
                    },
                ));
            }
        }
    }

    // Si no había fecha de bloqueo pero los intentos fallidos alcanzaron el umbral:
    if fresh_locked_until_utc.is_none() && fresh_failed_attempts >= MAX_FAILED_ATTEMPTS {
        let lock_until = decision_now_utc + chrono::Duration::minutes(LOCKOUT_MINUTES);
        let lock_until_str = lock_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        tx.execute(
            "UPDATE users 
             SET locked_until_utc = ?1,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?2",
            params![lock_until_str, fresh_id],
        )?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountLocked {
                locked_until_utc: lock_until_str,
                remaining_minutes: LOCKOUT_MINUTES,
            },
        ));
    }

    // 10.5. Autenticación exitosa confirmada: resetear contadores de fallo y limpiar bloqueo
    tx.execute(
        "UPDATE users 
         SET failed_login_attempts = 0,
             locked_until_utc = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?1",
        params![fresh_id],
    )?;

    // 10.6. Evaluar rehash dinámico transparente si se requiere
    if crypto::needs_rehash(&fresh_stored_hash) {
        if let Ok(new_phc) = crypto::hash_password(candidate_password.as_str()) {
            let _ = tx.execute(
                "UPDATE users 
                 SET password_hash = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ?2",
                params![new_phc, fresh_id],
            );
        }
    }

    // Confirmar transacción atómica
    tx.commit()?;

    Ok(AuthenticationResult::Success(AuthenticatedUser {
        id: fresh_id,
        username: fresh_username,
        full_name: fresh_full_name,
        email: fresh_email,
        role: fresh_role,
        must_change_password: fresh_must_change_password != 0,
    }))
}

/// Incrementa de forma atómica el contador de intentos fallidos y aplica bloqueo si se alcanza el umbral.
fn register_failed_attempt_tx(
    conn: &Connection,
    user_id: &str,
    now_utc: DateTime<Utc>,
) -> TemperaResult<AuthenticationFailureReason> {
    // Consultar el contador actual de forma exclusiva dentro de la transacción inmediata
    let (current_attempts, current_locked_until): (i64, Option<String>) = conn.query_row(
        "SELECT failed_login_attempts, locked_until_utc FROM users WHERE id = ?1",
        params![user_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let new_attempts = current_attempts + 1;

    // Si ya existía un bloqueo activo vigente:
    if let Some(ref existing_lock_str) = current_locked_until {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(existing_lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > now_utc {
                let remaining_secs = (lock_time_utc - now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                conn.execute(
                    "UPDATE users 
                     SET failed_login_attempts = ?1,
                         updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                     WHERE id = ?2",
                    params![new_attempts, user_id],
                )?;
                return Ok(AuthenticationFailureReason::AccountLocked {
                    locked_until_utc: existing_lock_str.clone(),
                    remaining_minutes,
                });
            }
        }
    }

    if new_attempts >= MAX_FAILED_ATTEMPTS {
        // Bloquear por 15 minutos en UTC
        let lock_until = now_utc + chrono::Duration::minutes(LOCKOUT_MINUTES);
        let lock_until_str = lock_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();

        conn.execute(
            "UPDATE users 
             SET failed_login_attempts = ?1,
                 locked_until_utc = COALESCE(locked_until_utc, ?2),
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?3",
            params![new_attempts, lock_until_str, user_id],
        )?;

        Ok(AuthenticationFailureReason::AccountLocked {
            locked_until_utc: lock_until_str,
            remaining_minutes: LOCKOUT_MINUTES,
        })
    } else {
        conn.execute(
            "UPDATE users 
             SET failed_login_attempts = ?1,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?2",
            params![new_attempts, user_id],
        )?;

        Ok(AuthenticationFailureReason::InvalidCredentials)
    }
}

/// Restablece la contraseña de un usuario generando un hash Argon2id nuevo y reiniciando bloqueos.
/// Función interna para uso de servicios de Rust. Rechaza expresamente cuentas en cuarentena.
pub fn reset_user_password(
    conn: &mut Connection,
    user_id: &str,
    new_password: &RawPassword,
    must_change: bool,
) -> TemperaResult<()> {
    // Prohibir terminantemente resetear credenciales de cuentas en cuarentena
    let in_quarantine: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if in_quarantine {
        return Err(TemperaError::Validation(
            "Operación rechazada: Las cuentas en cuarentena administrativa no pueden reactivarse ni resetear credenciales sin un proceso formal de resolución de rol.".into(),
        ));
    }

    let phc_hash = crypto::hash_password(new_password.as_str())?;
    let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    let rows_affected = conn.execute(
        "UPDATE users 
         SET password_hash = ?1,
             password_changed_at_utc = ?2,
             must_change_password = ?3,
             failed_login_attempts = 0,
             locked_until_utc = NULL,
             updated_at = ?2
         WHERE id = ?4",
        params![phc_hash, now_str, if must_change { 1 } else { 0 }, user_id],
    )?;

    if rows_affected == 0 {
        return Err(TemperaError::NotFound(format!("Usuario con ID {} no encontrado para reinicio de contraseña", user_id)));
    }

    Ok(())
}

/// Desbloquea administrativamente una cuenta bloqueada reseteando el contador y la fecha límite.
/// Función interna para uso de servicios de Rust. Rechaza expresamente cuentas en cuarentena.
pub fn unlock_user_account(conn: &mut Connection, user_id: &str) -> TemperaResult<()> {
    // Prohibir terminantemente desbloquear cuentas en cuarentena
    let in_quarantine: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM historical_unresolved_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if in_quarantine {
        return Err(TemperaError::Validation(
            "Operación rechazada: Las cuentas en cuarentena administrativa no pueden desbloquearse sin resolución previa de rol.".into(),
        ));
    }

    let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    let rows_affected = conn.execute(
        "UPDATE users 
         SET failed_login_attempts = 0,
             locked_until_utc = NULL,
             updated_at = ?1
         WHERE id = ?2",
        params![now_str, user_id],
    )?;

    if rows_affected == 0 {
        return Err(TemperaError::NotFound(format!("Usuario con ID {} no encontrado para desbloqueo", user_id)));
    }

    Ok(())
}
