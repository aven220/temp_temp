// ==============================================================================
// TEMPERA — SERVICIO DE AUTENTICACIÓN Y CONTROL DE FUERZA BRUTA
//
// Reglas institucionales (docs/AUTH_SECURITY_DESIGN_001.md Sección 5):
// - Umbral de fuerza bruta: Máximo 5 intentos fallidos consecutivos.
// - Ventana de bloqueo: 15 minutos en UTC.
// - Atomicidad: Transacciones inmediatas SQLite para prevenir condiciones de carrera.
// - Protección de timing: Verificación dummy para usuarios inexistentes, inactivos
//   o en cuarentena.
// - Cuentas en cuarentena o inactivas: Rechazadas invariablemente sin revelar su condición.
// ==============================================================================

use rusqlite::{params, Connection, TransactionBehavior};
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

/// Verifica de forma atómica y segura las credenciales de un usuario.
/// Aplica mitigación de timing attacks mediante ejecución de hash dummy y garantiza
/// actualización serializada de contadores de fallo y bloqueos temporales.
pub fn verify_user_credentials(
    conn: &mut Connection,
    username: &str,
    candidate_password: &RawPassword,
) -> TemperaResult<AuthenticationResult> {
    // 1. Iniciar transacción inmediata SQLite para garantizar exclusividad y evitar carreras
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    // 2. Buscar al usuario por username
    let user_row: Option<(String, String, String, Option<String>, String, String, i64, i64, i64, Option<String>)> = tx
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

    // 3. Caso: Usuario inexistente en el sistema
    let (
        user_id,
        user_name,
        full_name,
        email,
        stored_hash,
        role,
        is_active,
        must_change_password,
        failed_attempts,
        locked_until_utc,
    ) = match user_row {
        Some(data) => data,
        None => {
            // Mitigación de timing attack: ejecutar cálculo dummy idéntico en CPU
            crypto::verify_dummy(candidate_password.as_str());
            tx.commit()?;
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 4. Caso: Cuenta en cuarentena administrativa (historical_unresolved_accounts o rol no resuelto)
    let in_quarantine: bool = tx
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
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountQuarantined {
                reason: "Cuenta en cuarentena administrativa preventiva.".into(),
            },
        ));
    }

    // 5. Caso: Cuenta inactiva (baja lógica is_active = 0)
    if is_active == 0 {
        crypto::verify_dummy(candidate_password.as_str());
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::AccountInactive,
        ));
    }

    // 6. Caso: Verificación de bloqueo temporal vigente (locked_until_utc)
    let now_utc = Utc::now();
    if let Some(ref lock_str) = locked_until_utc {
        if let Ok(lock_time) = DateTime::parse_from_rfc3339(lock_str) {
            let lock_time_utc = lock_time.with_timezone(&Utc);
            if lock_time_utc > now_utc {
                // El bloqueo aún está vigente. Consumir tiempo dummy para no dar oráculo temporal
                crypto::verify_dummy(candidate_password.as_str());
                let remaining_secs = (lock_time_utc - now_utc).num_seconds();
                let remaining_minutes = (remaining_secs + 59) / 60;
                tx.commit()?;
                return Ok(AuthenticationResult::Failure(
                    AuthenticationFailureReason::AccountLocked {
                        locked_until_utc: lock_str.clone(),
                        remaining_minutes,
                    },
                ));
            }
        }
    }

    // 7. Validar si el hash almacenado es un hash Argon2id válido
    if !stored_hash.starts_with("$argon2id$") {
        // Hash heredado placeholder, sha256 antiguo o valor no inicializado
        crypto::verify_dummy(candidate_password.as_str());
        // Registrar intento fallido
        register_failed_attempt_tx(&tx, &user_id, failed_attempts)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(
            AuthenticationFailureReason::UninitializedPassword,
        ));
    }

    // 8. Verificación criptográfica con Argon2id
    let password_matches = match crypto::verify_password(candidate_password.as_str(), &stored_hash) {
        Ok(matches) => matches,
        Err(_) => {
            // Hash corrupto: tratar como fallo
            crypto::verify_dummy(candidate_password.as_str());
            register_failed_attempt_tx(&tx, &user_id, failed_attempts)?;
            tx.commit()?;
            return Ok(AuthenticationResult::Failure(
                AuthenticationFailureReason::InvalidCredentials,
            ));
        }
    };

    // 9. Si la contraseña no coincide: registrar fallo de forma atómica y evaluar bloqueo
    if !password_matches {
        let failure_reason = register_failed_attempt_tx(&tx, &user_id, failed_attempts)?;
        tx.commit()?;
        return Ok(AuthenticationResult::Failure(failure_reason));
    }

    // 10. Autenticación exitosa: resetear contadores de fallo y limpiar bloqueo
    tx.execute(
        "UPDATE users 
         SET failed_login_attempts = 0,
             locked_until_utc = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?1",
        params![user_id],
    )?;

    // 11. Evaluar si se requiere rehash dinámico transparente por actualización de parámetros
    if crypto::needs_rehash(&stored_hash) {
        if let Ok(new_phc) = crypto::hash_password(candidate_password.as_str()) {
            let _ = tx.execute(
                "UPDATE users 
                 SET password_hash = ?1,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ?2",
                params![new_phc, user_id],
            );
        }
    }

    // Confirmar transacción atómica
    tx.commit()?;

    Ok(AuthenticationResult::Success(AuthenticatedUser {
        id: user_id,
        username: user_name,
        full_name,
        email,
        role,
        must_change_password: must_change_password != 0,
    }))
}

/// Incrementa de forma atómica el contador de intentos fallidos y aplica bloqueo si se alcanza el umbral.
fn register_failed_attempt_tx(
    tx: &rusqlite::Transaction,
    user_id: &str,
    current_failed_attempts: i64,
) -> TemperaResult<AuthenticationFailureReason> {
    let new_attempts = current_failed_attempts + 1;

    if new_attempts >= MAX_FAILED_ATTEMPTS {
        // Bloquear por 15 minutos en UTC
        let lock_until = Utc::now() + chrono::Duration::minutes(LOCKOUT_MINUTES);
        let lock_until_str = lock_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();

        tx.execute(
            "UPDATE users 
             SET failed_login_attempts = ?1,
                 locked_until_utc = ?2,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?3",
            params![new_attempts, lock_until_str, user_id],
        )?;

        Ok(AuthenticationFailureReason::AccountLocked {
            locked_until_utc: lock_until_str,
            remaining_minutes: LOCKOUT_MINUTES,
        })
    } else {
        tx.execute(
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
pub fn reset_user_password(
    conn: &mut Connection,
    user_id: &str,
    new_password: &RawPassword,
    must_change: bool,
) -> TemperaResult<()> {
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
pub fn unlock_user_account(conn: &mut Connection, user_id: &str) -> TemperaResult<()> {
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
