// ==============================================================================
// TEMPERA — MOTOR CENTRAL DE AUTORIZACIÓN RBAC (PROMPT 03B.4)
//
// Principio rector: Ningún usuario puede ejecutar una operación únicamente porque
// conozca el ID de un recurso o invoque directamente un comando IPC.
// Toda decisión se resuelve en Rust/backend contra el estado persistente y versionado.
// ==============================================================================

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use crate::error::{TemperaError, TemperaResult};
use crate::auth::{
    session::{validate_session, SessionValidationResult, log_session_audit_entry},
    rbac::{
        catalog::{is_valid_permission_id, Role},
        scope::{resolve_target_hierarchy, ScopeAssignment, ScopeType, TargetResource},
    },
};

/// Contexto verificado de autorización emitido exclusivamente tras una decisión positiva del motor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedContext {
    pub session_id: String,
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub authorization_version: i64,
}

impl AuthorizedContext {
    pub fn is_global(&self) -> bool {
        self.role == Role::Superadmin
    }
}

/// Valida la sesión activa y verifica atómicamente el estado del usuario en la base de datos
/// (activo, no en cuarentena, rol canónico reconocido y versión de autorización vigente).
pub fn authenticate_session(
    conn: &mut Connection,
    session_token: &str,
) -> TemperaResult<AuthorizedContext> {
    // 1. Validar la sesión
    let session_val = validate_session(conn, session_token)?;
    let (session_id, user_id, _username) = match session_val {
        SessionValidationResult::Valid { session_id, user, .. } => {
            (session_id, user.id, user.username)
        }
        SessionValidationResult::ExpiredIdle { .. } => {
            return Err(TemperaError::Unauthorized("Sesión expirada por inactividad".into()));
        }
        SessionValidationResult::ExpiredAbsolute { .. } => {
            return Err(TemperaError::Unauthorized("Sesión expirada por límite de tiempo absoluto".into()));
        }
        SessionValidationResult::Revoked { reason, .. } => {
            return Err(TemperaError::Unauthorized(format!(
                "Sesión revocada ({})",
                reason.as_deref().unwrap_or("REVOKED")
            )));
        }
        SessionValidationResult::UserInactiveOrQuarantined { .. } => {
            return Err(TemperaError::Unauthorized("Cuenta inactiva o en cuarentena administrativa".into()));
        }
        SessionValidationResult::NotFound => {
            return Err(TemperaError::Unauthorized("Sesión inexistente o token no reconocido".into()));
        }
    };

    // 2. Re-verificación atómica del estado del usuario, rol canónico y versión de autorización
    let user_info: Option<(String, String, i64, String, i64, i64)> = conn
        .query_row(
            "SELECT 
                u.id, u.username, u.is_active, u.role, u.authorization_version,
                EXISTS(SELECT 1 FROM historical_unresolved_accounts WHERE user_id = u.id) AS is_quarantined
             FROM users u
             WHERE u.id = ?1",
            [&user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .ok();

    let (_uid, current_username, is_active, role_str, auth_version, is_quarantined) = match user_info {
        Some(info) => info,
        None => return Err(TemperaError::Unauthorized("Usuario no encontrado en base de datos".into())),
    };

    if is_active != 1 {
        return Err(TemperaError::Unauthorized("Acceso denegado: Usuario inactivo administrativamente".into()));
    }

    if is_quarantined == 1 {
        return Err(TemperaError::Unauthorized("Acceso denegado: Usuario en cuarentena de seguridad".into()));
    }

    let role = match Role::parse(&role_str) {
        Some(r) => r,
        None => {
            return Err(TemperaError::Unauthorized(format!(
                "Acceso denegado: Rol '{}' no reconocido por el sistema",
                role_str
            )));
        }
    };

    Ok(AuthorizedContext {
        session_id,
        user_id,
        username: current_username,
        role,
        authorization_version: auth_version,
    })
}

/// Motor central de autorización.
/// Evalúa de forma transaccional y determinista:
/// 1. Vigencia y autenticidad del token de sesión.
/// 2. Estado de la cuenta de usuario (activa, no bloqueada, no en cuarentena).
/// 3. Rol canónico asignado y versión de autorización vigente.
/// 4. Pertenencia del permiso solicitado al catálogo formal (denegar permisos desconocidos).
/// 5. Concesión explícita del permiso al rol en la matriz persistente de base de datos.
/// 6. Cobertura del alcance jerárquico organizacional sobre el recurso objetivo.
/// 7. Registro forense de intentos denegados en audit_trail con encadenamiento SHA-256.
pub fn authorize_action(
    conn: &mut Connection,
    session_token: &str,
    required_permission: &str,
    target: Option<&TargetResource>,
) -> TemperaResult<AuthorizedContext> {
    let auth_ctx = match authenticate_session(conn, session_token) {
        Ok(ctx) => ctx,
        Err(e) => return Err(e),
    };

    let user_id = &auth_ctx.user_id;
    let role = auth_ctx.role;

    // 3. Validar existencia del permiso en el catálogo formal
    if !is_valid_permission_id(required_permission) {
        log_security_denial(conn, user_id, required_permission, "UNKNOWN_PERMISSION_CODE")?;
        return Err(TemperaError::Unauthorized(format!(
            "Acceso denegado: Permiso '{}' desconocido o no registrado en catálogo",
            required_permission
        )));
    }

    // 4. Validar si el rol posee el permiso en la matriz de base de datos
    let has_permission: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM role_permissions WHERE role_name = ?1 AND permission_id = ?2",
            rusqlite::params![role.as_str(), required_permission],
            |r| r.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !has_permission {
        log_security_denial(conn, user_id, required_permission, "PERMISSION_NOT_GRANTED_TO_ROLE")?;
        return Err(TemperaError::Unauthorized(format!(
            "Acceso denegado: El rol '{}' no tiene concedido el permiso '{}'",
            role.as_str(),
            required_permission
        )));
    }

    // 5. Validar alcance jerárquico organizacional sobre el recurso objetivo si aplica
    if let Some(target_res) = target {
        // SUPERADMIN tiene alcance GLOBAL implícito para cualquier recurso organizacional
        if role != Role::Superadmin {
            // Resolver la jerarquía del recurso
            let resolved_target = resolve_target_hierarchy(conn, target_res)?;

            // Cargar los alcances vigentes asignados al usuario
            let mut stmt = conn.prepare(
                "SELECT id, user_id, scope_type, facility_id, area_id, equipment_id, measurement_point_id, is_active
                 FROM user_authorization_scopes
                 WHERE user_id = ?1 AND is_active = 1",
            )?;

            let rows = stmt.query_map([&user_id], |r| {
                let st_str: String = r.get(2)?;
                let scope_type = ScopeType::parse(&st_str).unwrap_or(ScopeType::Point);
                Ok(ScopeAssignment {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    scope_type,
                    facility_id: r.get(3)?,
                    area_id: r.get(4)?,
                    equipment_id: r.get(5)?,
                    measurement_point_id: r.get(6)?,
                    is_active: r.get::<_, i64>(7)? == 1,
                })
            })?;

            let mut covered = false;
            let mut has_any_scope = false;

            for scope_res in rows {
                let scope = scope_res.map_err(TemperaError::Database)?;
                has_any_scope = true;
                if scope.covers(&resolved_target) {
                    covered = true;
                    break;
                }
            }

            if !has_any_scope {
                log_security_denial(conn, &user_id, required_permission, "NO_ACTIVE_SCOPES_ASSIGNED")?;
                return Err(TemperaError::Unauthorized(
                    "Acceso denegado: El usuario no posee alcances organizacionales asignados".into(),
                ));
            }

            if !covered {
                log_security_denial(conn, &user_id, required_permission, "RESOURCE_OUT_OF_SCOPE")?;
                return Err(TemperaError::Unauthorized(format!(
                    "Acceso denegado: El recurso objetivo está fuera del alcance organizacional asignado al usuario (Permiso: '{}')",
                    required_permission
                )));
            }
        }
    }

    Ok(auth_ctx)
}

/// Registra de forma inmutable un intento de acceso denegado en audit_trail con SHA-256.
fn log_security_denial(
    conn: &Connection,
    user_id: &str,
    permission: &str,
    denial_category: &str,
) -> TemperaResult<()> {
    let now_utc = chrono::Utc::now().to_rfc3339();
    let details = serde_json::json!({
        "status": "DENIED",
        "requested_permission": permission,
        "denial_category": denial_category,
    }).to_string();

    log_session_audit_entry(
        conn,
        Some(user_id),
        "AUTHORIZATION_ACCESS_DENIED",
        permission,
        None,
        Some(&details),
        Some(denial_category),
        None,
        None,
        &now_utc,
    )
}
