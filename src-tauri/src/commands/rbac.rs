// ==============================================================================
// TEMPERA — COMANDOS IPC DE AUTORIZACIÓN Y RBAC (PROMPT 03B.4)
//
// Gobernanza:
// - Toda operación protegida exige un token de sesión válido.
// - La autorización se valida en Rust antes de ejecutar la lógica de negocio.
// - No se permite auto-modificación ni escalamiento de privilegios.
// ==============================================================================

use tauri::State;
use serde::{Deserialize, Serialize};
use crate::db::DbState;
use crate::auth::rbac::{
    self,
    catalog::{Role, PERMISSIONS_CATALOG},
    scope::ScopeType,
    service::{UserAuthorizationSummary, UserAuthHistoryRecord},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleSummary {
    pub name: String,
    pub description: String,
    pub hierarchy_level: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionSummary {
    pub id: String,
    pub domain: String,
    pub resource: String,
    pub action: String,
    pub description: String,
}

/// Consulta el catálogo de roles canónicos institucionales.
/// Permiso requerido: `roles:read`.
#[tauri::command]
pub fn get_roles(
    db: State<DbState>,
    session_token: String,
) -> Result<Vec<RoleSummary>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        rbac::authorize_action(conn, &session_token, "roles:read", None)?;

        let mut stmt = conn.prepare("SELECT name, description, hierarchy_level FROM roles ORDER BY hierarchy_level DESC")?;
        let roles = stmt.query_map([], |r| {
            Ok(RoleSummary {
                name: r.get(0)?,
                description: r.get(1)?,
                hierarchy_level: r.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into);

        roles
    })
    .map_err(|e| e.to_string())
}

/// Consulta el catálogo centralizado de permisos granulares.
/// Permiso requerido: `permissions:read`.
#[tauri::command]
pub fn get_permissions_catalog(
    db: State<DbState>,
    session_token: String,
) -> Result<Vec<PermissionSummary>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        rbac::authorize_action(conn, &session_token, "permissions:read", None)?;

        let list = PERMISSIONS_CATALOG.iter().map(|p| PermissionSummary {
            id: p.id.to_string(),
            domain: p.domain.to_string(),
            resource: p.resource.to_string(),
            action: p.action.to_string(),
            description: p.description.to_string(),
        }).collect();

        Ok(list)
    })
    .map_err(|e| e.to_string())
}

/// Consulta el estado de autorización vigente de un usuario (rol, permisos y alcances).
/// Reglas de control de acceso (PROMPT 03B.4B):
/// - Un usuario puede consultar su propio estado de autorización sin permisos de administración general.
/// - Consultar a terceros exige permiso `users:read`, superioridad jerárquica y cobertura de jurisdicción.
#[tauri::command]
pub fn get_user_authorization(
    db: State<DbState>,
    user_id: String,
    session_token: String,
) -> Result<UserAuthorizationSummary, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authenticate_session(conn, &session_token)?;
        if auth_ctx.user_id != user_id {
            rbac::authorize_action(conn, &session_token, "users:read", None)?;
            rbac::validate_actor_can_inspect_user(conn, &auth_ctx.user_id, &user_id)?;
        }
        rbac::get_user_authorization(conn, &user_id)
    })
    .map_err(|e| e.to_string())
}

/// Asigna un rol institucional canónico a un usuario objetivo con protección estricta contra escalamiento.
/// Permiso requerido: `roles:assign`.
#[tauri::command]
pub fn assign_user_role(
    db: State<DbState>,
    target_user_id: String,
    new_role: String,
    reason: String,
    session_token: String,
) -> Result<(), String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    let parsed_role = Role::parse(&new_role)
        .ok_or_else(|| format!("Rol '{}' no válido o desconocido", new_role))?;

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authorize_action(conn, &session_token, "roles:assign", None)?;
        rbac::assign_role(conn, &auth_ctx.user_id, &target_user_id, parsed_role, &reason)
    })
    .map_err(|e| e.to_string())
}

/// Asigna un alcance jerárquico organizacional a un usuario objetivo.
/// Permiso requerido: `roles:assign`.
#[tauri::command]
pub fn assign_user_scope(
    db: State<DbState>,
    target_user_id: String,
    scope_type: String,
    facility_id: Option<String>,
    area_id: Option<String>,
    equipment_id: Option<String>,
    measurement_point_id: Option<String>,
    reason: String,
    session_token: String,
) -> Result<String, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    let parsed_scope = ScopeType::parse(&scope_type)
        .ok_or_else(|| format!("Tipo de alcance '{}' no válido", scope_type))?;

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authorize_action(conn, &session_token, "roles:assign", None)?;
        rbac::assign_scope(
            conn,
            &auth_ctx.user_id,
            &target_user_id,
            parsed_scope,
            facility_id.as_deref(),
            area_id.as_deref(),
            equipment_id.as_deref(),
            measurement_point_id.as_deref(),
            &reason,
        )
    })
    .map_err(|e| e.to_string())
}

/// Revoca un alcance asignado a un usuario objetivo.
/// Permiso requerido: `roles:assign`.
#[tauri::command]
pub fn revoke_user_scope(
    db: State<DbState>,
    scope_id: String,
    reason: String,
    session_token: String,
) -> Result<(), String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authorize_action(conn, &session_token, "roles:assign", None)?;
        rbac::revoke_scope(conn, &auth_ctx.user_id, &scope_id, &reason)
    })
    .map_err(|e| e.to_string())
}

/// Consulta el historial inmutable de cambios de autorización y privilegios de un usuario.
/// Reglas de control de acceso (PROMPT 03B.4B):
/// - Un usuario puede consultar su propio historial sin permisos de auditoría general.
/// - Consultar a terceros exige permiso `audit:read`, superioridad jerárquica y cobertura de jurisdicción.
#[tauri::command]
pub fn get_authorization_history(
    db: State<DbState>,
    user_id: String,
    session_token: String,
) -> Result<Vec<UserAuthHistoryRecord>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authenticate_session(conn, &session_token)?;
        if auth_ctx.user_id != user_id {
            rbac::authorize_action(conn, &session_token, "audit:read", None)?;
            rbac::validate_actor_can_inspect_user(conn, &auth_ctx.user_id, &user_id)?;
        }

        let mut stmt = conn.prepare(
            "SELECT id, user_id, actor_user_id, action_type, target_role, target_scope_id, details, reason, performed_at_utc
             FROM user_authorization_history
             WHERE user_id = ?1
             ORDER BY performed_at_utc DESC"
        )?;

        let records = stmt.query_map([&user_id], |r| {
            Ok(UserAuthHistoryRecord {
                id: r.get(0)?,
                user_id: r.get(1)?,
                actor_user_id: r.get(2)?,
                action_type: r.get(3)?,
                target_role: r.get(4)?,
                target_scope_id: r.get(5)?,
                details: r.get(6)?,
                reason: r.get(7)?,
                performed_at_utc: r.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into);

        records
    })
    .map_err(|e| e.to_string())
}

/// Revoca el rol asignado a un usuario objetivo (estableciéndolo en NONE), invalidando sus sesiones.
/// Permiso requerido: `roles:assign`.
#[tauri::command]
pub fn revoke_user_role(
    db: State<DbState>,
    target_user_id: String,
    reason: String,
    session_token: String,
) -> Result<(), String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authorize_action(conn, &session_token, "roles:assign", None)?;
        rbac::revoke_user_role(conn, &auth_ctx.user_id, &target_user_id, &reason)
    })
    .map_err(|e| e.to_string())
}

/// Actualiza atómicamente la matriz de permisos asignada a un rol institucional.
/// Exclusivo de SUPERADMIN.
/// Permiso requerido: `permissions:assign`.
#[tauri::command]
pub fn update_role_permissions(
    db: State<DbState>,
    role_name: String,
    permissions: Vec<String>,
    reason: String,
    session_token: String,
) -> Result<(), String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = rbac::authorize_action(conn, &session_token, "permissions:assign", None)?;
        rbac::update_role_permissions(conn, &auth_ctx.user_id, &role_name, &permissions, &reason)
    })
    .map_err(|e| e.to_string())
}
