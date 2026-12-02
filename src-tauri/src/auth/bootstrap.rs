// ==============================================================================
// TEMPERA — SUBSISTEMA DE BOOTSTRAP IRREVERSIBLE DEL PRIMER SUPERADMINISTRADOR
//
// Principios de seguridad (docs/AUTH_SECURITY_DESIGN_001.md Sección 6 & 03B.5F):
// 1. Consulta pública de solo lectura `get_bootstrap_status` sin exponer usuarios,
//    IDs, hashes ni metadatos internos.
// 2. Ejecución única e irreversible `execute_system_bootstrap` bajo bloqueo exclusivo
//    SQLite (`BEGIN IMMEDIATE`) con doble verificación (pre-hash y post-lock).
// 3. Reutilización del motor Argon2id (`crypto::hash_password`), `RawPassword` con
//    `Zeroize` y la política canónica compartida (`service::validate_password_policy`).
// 4. Manejo seguro de cuenta heredada `usr-admin-001` (hash SHA-256 legacy):
//    reutilización controlada si elige `superadmin` o desactivación preservando
//    integridad referencial e historial de auditoría.
// 5. Sellado permanente mediante `system_bootstrap_completed = '1'` (`is_locked = 1`)
//    protegido por triggers físicos en `system_configuration`.
// ==============================================================================

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{TemperaError, TemperaResult};

use super::crypto::{self, RawPassword};
use super::models::BootstrapStatusResponse;
use super::service;
use super::session::{self, ImmediateTx};

pub const BOOTSTRAP_COMPLETED_KEY: &str = "system_bootstrap_completed";
const LEGACY_SEED_ADMIN_ID: &str = "usr-admin-001";

/// Evalúa en base de datos si el bootstrap inicial del sistema ya fue completado.
///
/// Se considera completado si:
/// 1. Existe `system_configuration.key = 'system_bootstrap_completed'` con `value = '1'`, O
/// 2. Existe al menos un usuario activo con rol `SUPERADMIN` cuyo `password_hash`
///    tenga formato Argon2id válido (`$argon2id$%`) y no esté en cuarentena.
///
/// Una cuenta heredada con hash SHA-256 (no Argon2id) NO se considera administrador válido.
pub fn is_bootstrap_completed(conn: &Connection) -> TemperaResult<bool> {
    let marker_present: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM system_configuration WHERE key = ?1 AND value = '1'",
            params![BOOTSTRAP_COMPLETED_KEY],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .map_err(TemperaError::Database)?;

    if marker_present {
        return Ok(true);
    }

    let valid_superadmin_exists: bool = conn
        .query_row(
            "SELECT COUNT(1)
             FROM users u
             WHERE u.role IN ('superadmin', 'SUPERADMIN')
               AND u.is_active = 1
               AND u.password_hash LIKE '$argon2id$%'
               AND NOT EXISTS (
                   SELECT 1 FROM historical_unresolved_accounts h WHERE h.user_id = u.id
               )",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .map_err(TemperaError::Database)?;

    Ok(valid_superadmin_exists)
}

/// Retorna el estado mínimo sanitizado del bootstrap para el arranque de la aplicación.
pub fn get_bootstrap_status(conn: &Connection) -> TemperaResult<BootstrapStatusResponse> {
    let completed = is_bootstrap_completed(conn)?;
    Ok(BootstrapStatusResponse {
        bootstrap_completed: completed,
        bootstrap_required: !completed,
    })
}

/// Ejecuta de manera atómica e irreversible el bootstrap del primer Superadministrador.
///
/// No acepta `user_id`, `role`, `scope` ni permisos desde el cliente.
/// Asigna exclusivamente el rol `SUPERADMIN` y alcance `GLOBAL`.
pub fn execute_system_bootstrap(
    conn: &mut Connection,
    username: &str,
    full_name: &str,
    password: &RawPassword,
) -> TemperaResult<()> {
    // 1. Validación estricta de entradas en backend
    let trimmed_username = username.trim();
    if trimmed_username.is_empty() {
        return Err(TemperaError::Validation(
            "El nombre de usuario es obligatorio.".into(),
        ));
    }
    let username_len = trimmed_username.chars().count();
    if username_len < 3
        || username_len > 64
        || trimmed_username.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(TemperaError::Validation(
            "El nombre de usuario debe tener entre 3 y 64 caracteres sin espacios.".into(),
        ));
    }

    let trimmed_full_name = full_name.trim();
    if trimmed_full_name.is_empty() {
        return Err(TemperaError::Validation(
            "El nombre completo es obligatorio.".into(),
        ));
    }
    let full_name_len = trimmed_full_name.chars().count();
    if full_name_len < 2
        || full_name_len > 120
        || trimmed_full_name.chars().any(|c| c.is_control())
    {
        return Err(TemperaError::Validation(
            "El nombre completo debe tener entre 2 y 120 caracteres válidos.".into(),
        ));
    }

    // Reutilización de la política canónica unificada de contraseña (03B.5E / 03B.5F)
    service::validate_password_policy(password)?;

    // 2. Comprobación previa (evita consumo innecesario de Argon2id si ya se completó)
    if is_bootstrap_completed(conn)? {
        return Err(TemperaError::Conflict(
            "El sistema ya ha sido inicializado. El bootstrap inicial no puede ejecutarse nuevamente."
                .into(),
        ));
    }

    // 3. Derivación criptográfica Argon2id con parámetros canónicos y sal CSPRNG (fuera del bloqueo SQLite)
    let phc_hash = crypto::hash_password(password.as_str())?;
    let now_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    // 4. Transacción exclusiva e inmediata para garantizar atomicidad y protección frente a concurrencia
    let tx = ImmediateTx::begin(conn)?;

    // 4.1. Re-verificación atómica dentro del bloqueo exclusivo
    if is_bootstrap_completed(&tx)? {
        return Err(TemperaError::Conflict(
            "El sistema ya ha sido inicializado. El bootstrap inicial no puede ejecutarse nuevamente."
                .into(),
        ));
    }

    // 4.2. Verificar que el rol canónico SUPERADMIN existe en el catálogo RBAC
    let superadmin_role_exists: bool = tx
        .query_row(
            "SELECT COUNT(1) FROM roles WHERE name = 'SUPERADMIN'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if !superadmin_role_exists {
        return Err(TemperaError::System(
            "Error de integridad RBAC: El rol canónico 'SUPERADMIN' no está presente en el catálogo."
                .into(),
        ));
    }

    // 4.3. Resolver colisiones de username y tratamiento seguro de la cuenta heredada `usr-admin-001`
    let existing_match: Option<(String, String, String, i64)> = tx
        .query_row(
            "SELECT u.id, u.role, u.password_hash,
                    EXISTS(SELECT 1 FROM historical_unresolved_accounts h WHERE h.user_id = u.id) AS is_quarantined
             FROM users u
             WHERE LOWER(u.username) = LOWER(?1)",
            params![trimmed_username],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(TemperaError::Database)?;

    let (target_user_id, reused_legacy) = match existing_match {
        Some((existing_id, existing_role, existing_hash, is_quarantined)) => {
            let is_legacy_uninitialized_superadmin = existing_id == LEGACY_SEED_ADMIN_ID
                && matches!(existing_role.as_str(), "superadmin" | "SUPERADMIN")
                && !existing_hash.starts_with("$argon2id$")
                && is_quarantined == 0;

            if !is_legacy_uninitialized_superadmin {
                return Err(TemperaError::Conflict(
                    "El nombre de usuario seleccionado ya se encuentra registrado en el sistema."
                        .into(),
                ));
            }

            // Reutilizar de forma segura `usr-admin-001` preservando sus referencias de auditoría histórica
            tx.execute(
                "UPDATE users
                 SET username = ?1,
                     full_name = ?2,
                     password_hash = ?3,
                     role = 'SUPERADMIN',
                     is_active = 1,
                     must_change_password = 0,
                     failed_login_attempts = 0,
                     locked_until_utc = NULL,
                     password_changed_at_utc = ?4,
                     authorization_version = authorization_version + 1,
                     updated_at = ?4
                 WHERE id = ?5",
                params![
                    trimmed_username,
                    trimmed_full_name,
                    phc_hash,
                    now_utc,
                    LEGACY_SEED_ADMIN_ID
                ],
            )?;

            // Desactivar cualquier otra cuenta heredada no inicializada para no dejar accesos paralelos
            tx.execute(
                "UPDATE users
                 SET is_active = 0,
                     authorization_version = authorization_version + 1,
                     updated_at = ?1
                 WHERE id != ?2
                   AND role IN ('superadmin', 'SUPERADMIN')
                   AND password_hash NOT LIKE '$argon2id$%'
                   AND is_active = 1",
                params![now_utc, LEGACY_SEED_ADMIN_ID],
            )?;

            (LEGACY_SEED_ADMIN_ID.to_string(), true)
        }
        None => {
            // Desactivar toda cuenta Superadmin heredada con hash no Argon2id (ej. `usr-admin-001`)
            // conservando intactos el registro y todas sus referencias en audit_logs / historial.
            tx.execute(
                "UPDATE users
                 SET is_active = 0,
                     authorization_version = authorization_version + 1,
                     updated_at = ?1
                 WHERE role IN ('superadmin', 'SUPERADMIN')
                   AND password_hash NOT LIKE '$argon2id$%'
                   AND is_active = 1",
                params![now_utc],
            )?;

            let new_user_id = format!("usr-sup-{}", Uuid::new_v4());
            tx.execute(
                "INSERT INTO users (
                    id, username, full_name, email, password_hash, role,
                    is_active, must_change_password, failed_login_attempts,
                    locked_until_utc, password_changed_at_utc, authorization_version,
                    created_at, updated_at
                 ) VALUES (?1, ?2, ?3, NULL, ?4, 'SUPERADMIN', 1, 0, 0, NULL, ?5, 1, ?5, ?5)",
                params![
                    new_user_id,
                    trimmed_username,
                    trimmed_full_name,
                    phc_hash,
                    now_utc
                ],
            )?;

            (new_user_id, false)
        }
    };

    // 4.4. Garantizar que no haya otro SUPERADMIN activo además del recién creado/activado
    let active_superadmins: i64 = tx.query_row(
        "SELECT COUNT(1) FROM users WHERE role IN ('superadmin', 'SUPERADMIN') AND is_active = 1",
        [],
        |r| r.get(0),
    )?;
    if active_superadmins != 1 {
        return Err(TemperaError::Conflict(
            "Inconsistencia de estado: Existe más de un Superadministrador activo tras el bootstrap."
                .into(),
        ));
    }

    // 4.5. Revocar alcances previos de cuentas heredadas (incluyendo pre-bootstrap si se reutilizó `usr-admin-001`)
    tx.execute(
        "UPDATE user_authorization_scopes
         SET is_active = 0,
             revoked_at_utc = ?1,
             revocation_reason = 'REPLACED_BY_SYSTEM_BOOTSTRAP'
         WHERE is_active = 1
           AND (user_id = ?2 OR user_id IN (
               SELECT id FROM users WHERE role IN ('superadmin', 'SUPERADMIN') AND is_active = 0
           ))",
        params![now_utc, target_user_id],
    )?;

    // 4.6. Asignar alcance GLOBAL obligatorio mediante las estructuras RBAC existentes
    let scope_id = format!("scp-global-{}", Uuid::new_v4());
    tx.execute(
        "INSERT INTO user_authorization_scopes (
            id, user_id, scope_type, facility_id, area_id, equipment_id, measurement_point_id,
            is_active, assigned_by_user_id, assigned_at_utc
         ) VALUES (?1, ?2, 'GLOBAL', NULL, NULL, NULL, NULL, 1, ?2, ?3)",
        params![scope_id, target_user_id, now_utc],
    )?;

    // 4.7. Registrar asignación de rol SUPERADMIN y alcance GLOBAL en historial RBAC inmutable
    let role_hist_id = format!("ath-hist-{}", Uuid::new_v4());
    let role_details = serde_json::json!({
        "bootstrap": true,
        "reused_legacy_account": reused_legacy,
        "role": "SUPERADMIN",
    })
    .to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_role, details, reason, performed_at_utc
         ) VALUES (?1, ?2, ?2, 'ROLE_ASSIGNED', 'SUPERADMIN', ?3, ?4, ?5)",
        params![
            role_hist_id,
            target_user_id,
            role_details,
            "Inicialización del sistema: asignación de rol SUPERADMIN al primer administrador",
            now_utc
        ],
    )?;

    let scope_hist_id = format!("ath-hist-{}", Uuid::new_v4());
    let scope_details = serde_json::json!({
        "bootstrap": true,
        "scope_type": "GLOBAL",
        "scope_id": scope_id,
    })
    .to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_scope_id, details, reason, performed_at_utc
         ) VALUES (?1, ?2, ?2, 'SCOPE_ASSIGNED', ?3, ?4, ?5, ?6)",
        params![
            scope_hist_id,
            target_user_id,
            scope_id,
            scope_details,
            "Inicialización del sistema: asignación de alcance GLOBAL al primer administrador",
            now_utc
        ],
    )?;

    // 4.8. Sellar marcador irreversible en `system_configuration` (`is_locked = 1`)
    tx.execute(
        "INSERT INTO system_configuration (key, value, is_locked, created_at_utc, updated_at_utc)
         VALUES (?1, '1', 1, ?2, ?2)",
        params![BOOTSTRAP_COMPLETED_KEY, now_utc],
    )?;

    // 4.9. Registrar evento SYSTEM_BOOTSTRAP_SUPERADMIN en mecanismos de auditoría (cero secretos)
    let audit_log_id = format!("aud-boot-{}", Uuid::new_v4());
    tx.execute(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details)
         VALUES (?1, ?2, 'SYSTEM_BOOTSTRAP_SUPERADMIN', 'user', ?2,
                 'Inicialización irreversible del sistema: primer Superadministrador configurado con rol SUPERADMIN y alcance GLOBAL.')",
        params![audit_log_id, target_user_id],
    )?;

    let audit_new_state = serde_json::json!({
        "role": "SUPERADMIN",
        "scope": "GLOBAL",
        "system_bootstrap_completed": true,
        "reused_legacy_account": reused_legacy,
    })
    .to_string();

    session::log_canonical_audit_entry(
        &tx,
        Some(&target_user_id),
        "SYSTEM_BOOTSTRAP_SUPERADMIN",
        "users",
        &target_user_id,
        None,
        Some(&audit_new_state),
        Some("Inicialización irreversible del primer Superadministrador (bootstrap)"),
        None,
        None,
        &now_utc,
    )?;

    // 5. Confirmación atómica final
    tx.commit()?;

    Ok(())
}
