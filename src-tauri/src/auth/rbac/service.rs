// ==============================================================================
// TEMPERA — SERVICIO DE ADMINISTRACIÓN RBAC Y PROTECCIÓN DE PRIVILEGIOS
//
// Reglas institucionales contra escalamiento de privilegios (Sección 6.1):
// - Ningún usuario puede modificar su propio rol, alcance o permisos.
// - Ningún usuario puede promoverse a un rol superior ni asignar permisos que no posee.
// - Ningún usuario (salvo SUPERADMIN) puede crear o asignar SUPERADMIN.
// - El último SUPERADMIN activo está estrictamente protegido y no puede ser revocado.
// - Asignación, versionado y auditoría son atómicos (transacción inmediata).
// ==============================================================================

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::error::{TemperaError, TemperaResult};
use crate::auth::{
    session::log_session_audit_entry,
    rbac::{
        catalog::{self, Role},
        scope::{ScopeAssignment, ScopeType, TargetResource, ResolvedHierarchy, resolve_target_hierarchy},
    },
};

/// Resumen completo de autorización para un usuario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAuthorizationSummary {
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub authorization_version: i64,
    pub permissions: Vec<String>,
    pub scopes: Vec<ScopeAssignment>,
}

/// Registro histórico inmutable de cambios de privilegios y autorización.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAuthHistoryRecord {
    pub id: String,
    pub user_id: String,
    pub actor_user_id: String,
    pub action_type: String,
    pub target_role: Option<String>,
    pub target_scope_id: Option<String>,
    pub details: Option<String>,
    pub reason: String,
    pub performed_at_utc: String,
}

/// Consulta todos los alcances activos de un usuario.
pub fn get_user_active_scope_assignments(
    conn: &Connection,
    user_id: &str,
) -> TemperaResult<Vec<ScopeAssignment>> {
    let mut stmt = conn.prepare(
        "SELECT id, user_id, scope_type, facility_id, area_id, equipment_id, measurement_point_id, is_active
         FROM user_authorization_scopes
         WHERE user_id = ?1 AND is_active = 1
         ORDER BY assigned_at_utc ASC",
    )?;

    let rows = stmt.query_map([user_id], |r| {
        let st_str: String = r.get(2)?;
        Ok(ScopeAssignment {
            id: r.get(0)?,
            user_id: r.get(1)?,
            scope_type: ScopeType::parse(&st_str).unwrap_or(ScopeType::Point),
            facility_id: r.get(3)?,
            area_id: r.get(4)?,
            equipment_id: r.get(5)?,
            measurement_point_id: r.get(6)?,
            is_active: r.get::<_, i64>(7)? == 1,
        })
    })?;

    let mut list = Vec::new();
    for r in rows {
        list.push(r.map_err(TemperaError::Database)?);
    }
    Ok(list)
}

/// Valida si un actor tiene jurisdicción y jerarquía institucional para inspeccionar
/// los privilegios, resumen o historial de un usuario objetivo.
/// Reglas:
/// - Un usuario siempre puede inspeccionar su propio perfil.
/// - SUPERADMIN puede inspeccionar a cualquier usuario.
/// - Administradores u otros roles solo pueden inspeccionar a usuarios de rango inferior
///   cuyos alcances activos estén contenidos/cubiertos por los alcances del actor.
pub fn validate_actor_can_inspect_user(
    conn: &Connection,
    actor_user_id: &str,
    target_user_id: &str,
) -> TemperaResult<()> {
    if actor_user_id == target_user_id {
        return Ok(());
    }

    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    if actor_role == Role::Superadmin {
        return Ok(());
    }

    let target_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1", [target_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::NotFound(format!("Usuario objetivo '{}' no encontrado", target_user_id)))?;

    let target_role = Role::parse(&target_role_str)
        .ok_or_else(|| TemperaError::Validation("Rol del usuario objetivo no reconocido".into()))?;

    if target_role.hierarchy_rank() >= actor_role.hierarchy_rank() {
        return Err(TemperaError::Unauthorized(
            "No se permite consultar la información de un usuario de rango igual o superior al propio".into(),
        ));
    }

    let actor_scopes = get_user_active_scope_assignments(conn, actor_user_id)?;
    let target_scopes = get_user_active_scope_assignments(conn, target_user_id)?;

    // Si el actor no es Superadmin y carece de alcances activos, no tiene jurisdicción territorial u operativa
    if actor_scopes.is_empty() {
        return Err(TemperaError::Unauthorized(
            "El administrador no posee alcances activos para ejercer jurisdicción".into(),
        ));
    }

    for ts in &target_scopes {
        let ts_resolved = ResolvedHierarchy {
            facility_id: ts.facility_id.clone(),
            area_id: ts.area_id.clone(),
            equipment_id: ts.equipment_id.clone(),
            measurement_point_id: ts.measurement_point_id.clone(),
        };

        if !actor_scopes.iter().any(|ascope| ascope.covers(&ts_resolved)) {
            return Err(TemperaError::Unauthorized(
                "El usuario objetivo posee alcances fuera de la jurisdicción del administrador".into(),
            ));
        }
    }

    Ok(())
}

/// Valida si un actor tiene jerarquía y jurisdicción institucional para modificar
/// los privilegios, rol o alcances de un usuario objetivo (impide auto-modificación).
pub fn validate_actor_can_manage_user(
    conn: &Connection,
    actor_user_id: &str,
    target_user_id: &str,
) -> TemperaResult<()> {
    if actor_user_id == target_user_id {
        return Err(TemperaError::Conflict(
            "Un usuario no puede gestionar o alterar sus propios privilegios o alcances".into(),
        ));
    }

    validate_actor_can_inspect_user(conn, actor_user_id, target_user_id)
}

/// Asigna un rol institucional canónico a un usuario objetivo con protección estricta contra escalamiento.
pub fn assign_role(
    conn: &mut Connection,
    actor_user_id: &str,
    target_user_id: &str,
    new_role: Role,
    reason: &str,
) -> TemperaResult<()> {
    if reason.trim().is_empty() {
        return Err(TemperaError::Validation("El motivo de asignación de rol es obligatorio para trazabilidad".into()));
    }

    // 1. Prohibición de auto-modificación y validación de jerarquía y jurisdicción
    validate_actor_can_manage_user(conn, actor_user_id, target_user_id)?;

    // 2. Obtener rol actual del actor y del usuario objetivo
    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    let (target_role_str, current_auth_version): (String, i64) = conn
        .query_row(
            "SELECT role, authorization_version FROM users WHERE id = ?1",
            [target_user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| TemperaError::NotFound(format!("Usuario objetivo '{}' no encontrado", target_user_id)))?;

    let target_current_role = Role::parse(&target_role_str)
        .ok_or_else(|| TemperaError::Validation("Rol actual del usuario objetivo no reconocido".into()))?;

    // 3. Reglas de jerarquía y no escalamiento
    if actor_role != Role::Superadmin {
        // Ningún no-Superadmin puede crear o asignar SUPERADMIN
        if new_role == Role::Superadmin {
            log_escalation_attempt(conn, actor_user_id, target_user_id, "UNAUTHORIZED_SUPERADMIN_ASSIGNMENT_BLOCKED")?;
            return Err(TemperaError::Unauthorized(
                "Solo un Superadministrador puede promover cuentas al rol SUPERADMIN".into(),
            ));
        }

        // Ningún usuario puede asignar un rol igual o superior a su propio rango
        if new_role.hierarchy_rank() >= actor_role.hierarchy_rank() {
            log_escalation_attempt(conn, actor_user_id, target_user_id, "ROLE_EQUAL_OR_HIGHER_RANK_BLOCKED")?;
            return Err(TemperaError::Unauthorized(
                "No se puede asignar un rol de rango igual o superior al propio".into(),
            ));
        }

        // Ningún usuario puede modificar a un usuario de rango igual o superior al propio
        if target_current_role.hierarchy_rank() >= actor_role.hierarchy_rank() {
            log_escalation_attempt(conn, actor_user_id, target_user_id, "MODIFY_EQUAL_OR_HIGHER_USER_BLOCKED")?;
            return Err(TemperaError::Unauthorized(
                "No se puede modificar el rol de un usuario con rango igual o superior al propio".into(),
            ));
        }
    }

    // 4. Protección del último Superadministrador activo (Sección 6.1)
    if target_current_role == Role::Superadmin && new_role != Role::Superadmin {
        let active_superadmins: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM users WHERE role IN ('superadmin', 'SUPERADMIN') AND is_active = 1",
                [],
                |r| r.get(0),
            )
            .map_err(TemperaError::Database)?;

        if active_superadmins <= 1 {
            return Err(TemperaError::Conflict(
                "Operación cancelada: No se puede revocar o degradar al último Superadministrador activo del sistema".into(),
            ));
        }
    }

    // 5. Transacción atómica de asignación, versionado e historial
    let tx = conn.transaction()?;

    // Actualizar rol y elevar versión de autorización para invalidación inmediata de contextos en memoria
    let new_auth_version = current_auth_version + 1;
    tx.execute(
        "UPDATE users SET role = ?1, authorization_version = ?2, updated_at = CURRENT_TIMESTAMP WHERE id = ?3",
        params![new_role.as_str(), new_auth_version, target_user_id],
    )?;

    // Registrar en user_authorization_history
    let history_id = format!("ath-hist-{}", Uuid::new_v4());
    let now_utc = chrono::Utc::now().to_rfc3339();
    let details = serde_json::json!({
        "previous_role": target_current_role.as_str(),
        "new_role": new_role.as_str(),
        "new_authorization_version": new_auth_version,
    }).to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_role, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'ROLE_ASSIGNED', ?4, ?5, ?6, ?7)",
        params![history_id, target_user_id, actor_user_id, new_role.as_str(), details, reason, now_utc],
    )?;

    // Registrar evento en la pista inmutable audit_trail con encadenamiento SHA-256
    log_session_audit_entry(
        &tx,
        Some(actor_user_id),
        "USER_ROLE_ASSIGNED",
        target_user_id,
        Some(&format!(r#"{{"role":"{}"}}"#, target_current_role.as_str())),
        Some(&format!(r#"{{"role":"{}","auth_version":{}}}"#, new_role.as_str(), new_auth_version)),
        Some(reason),
        None,
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(())
}

/// Asigna un alcance jerárquico a un usuario objetivo.
pub fn assign_scope(
    conn: &mut Connection,
    actor_user_id: &str,
    target_user_id: &str,
    scope_type: ScopeType,
    facility_id: Option<&str>,
    area_id: Option<&str>,
    equipment_id: Option<&str>,
    measurement_point_id: Option<&str>,
    reason: &str,
) -> TemperaResult<String> {
    if reason.trim().is_empty() {
        return Err(TemperaError::Validation("El motivo de asignación de alcance es obligatorio".into()));
    }

    // 1. Prohibición de auto-modificación y validación de jerarquía y jurisdicción institucional
    validate_actor_can_manage_user(conn, actor_user_id, target_user_id)?;

    // 2. Verificar que actor y objetivo existan
    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    let target_auth_version: i64 = conn
        .query_row("SELECT authorization_version FROM users WHERE id = ?1", [target_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::NotFound(format!("Usuario objetivo '{}' no encontrado", target_user_id)))?;

    // 3. Un usuario no-Superadmin solo puede asignar alcances contenidos dentro de sus propios alcances vigentes
    if actor_role != Role::Superadmin {
        if scope_type == ScopeType::Global {
            return Err(TemperaError::Unauthorized("Solo un Superadministrador puede conceder alcance GLOBAL".into()));
        }

        // Resolver la jerarquía del alcance que se desea asignar para comprobar contención
        let requested_res = match scope_type {
            ScopeType::Global => TargetResource::Global,
            ScopeType::Facility => TargetResource::Facility(facility_id.unwrap_or_default().to_string()),
            ScopeType::Area => TargetResource::Area(area_id.unwrap_or_default().to_string()),
            ScopeType::Equipment => TargetResource::Equipment(equipment_id.unwrap_or_default().to_string()),
            ScopeType::Point => TargetResource::MeasurementPoint(measurement_point_id.unwrap_or_default().to_string()),
        };

        let resolved_req = resolve_target_hierarchy(conn, &requested_res)?;
        let actor_scopes = get_user_active_scope_assignments(conn, actor_user_id)?;

        let mut actor_covers = false;
        for sc in actor_scopes {
            if sc.covers(&resolved_req) {
                actor_covers = true;
                break;
            }
        }

        if !actor_covers {
            log_escalation_attempt(conn, actor_user_id, target_user_id, "BROADER_SCOPE_ASSIGNMENT_BLOCKED")?;
            return Err(TemperaError::Unauthorized(
                "No se puede asignar un alcance superior o ajeno a los alcances propios".into(),
            ));
        }
    }

    // 4. Validar existencia y consistencia de los recursos referenciados, resolviendo la jerarquía completa
    let (eff_facility, eff_area, eff_equipment, eff_point) = match scope_type {
        ScopeType::Global => (None, None, None, None),
        ScopeType::Facility => {
            let fac = facility_id.ok_or_else(|| TemperaError::Validation("facility_id requerido para alcance FACILITY".into()))?;
            let res = resolve_target_hierarchy(conn, &TargetResource::Facility(fac.to_string()))?;
            (res.facility_id, None, None, None)
        }
        ScopeType::Area => {
            let area = area_id.ok_or_else(|| TemperaError::Validation("area_id requerido para alcance AREA".into()))?;
            let res = resolve_target_hierarchy(conn, &TargetResource::Area(area.to_string()))?;
            (res.facility_id, res.area_id.or_else(|| Some(area.to_string())), None, None)
        }
        ScopeType::Equipment => {
            let eq = equipment_id.ok_or_else(|| TemperaError::Validation("equipment_id requerido para alcance EQUIPMENT".into()))?;
            let res = resolve_target_hierarchy(conn, &TargetResource::Equipment(eq.to_string()))?;
            (
                res.facility_id,
                res.area_id,
                res.equipment_id.or_else(|| Some(eq.to_string())),
                None,
            )
        }
        ScopeType::Point => {
            let pt = measurement_point_id.ok_or_else(|| TemperaError::Validation("measurement_point_id requerido para alcance POINT".into()))?;
            let res = resolve_target_hierarchy(conn, &TargetResource::MeasurementPoint(pt.to_string()))?;
            (
                res.facility_id,
                res.area_id,
                res.equipment_id,
                res.measurement_point_id.or_else(|| Some(pt.to_string())),
            )
        }
    };

    // 5. Inserción atómica y elevación de versión de autorización
    let tx = conn.transaction()?;

    let scope_id = format!("scp-{}", Uuid::new_v4());
    let now_utc = chrono::Utc::now().to_rfc3339();

    tx.execute(
        "INSERT INTO user_authorization_scopes (
            id, user_id, scope_type, facility_id, area_id, equipment_id, measurement_point_id,
            is_active, assigned_by_user_id, assigned_at_utc
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
        params![
            scope_id, target_user_id, scope_type.as_str(),
            eff_facility, eff_area, eff_equipment, eff_point,
            actor_user_id, now_utc
        ],
    )?;

    let new_auth_version = target_auth_version + 1;
    tx.execute(
        "UPDATE users SET authorization_version = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
        params![new_auth_version, target_user_id],
    )?;

    // Registrar en user_authorization_history
    let history_id = format!("ath-hist-{}", Uuid::new_v4());
    let details = serde_json::json!({
        "scope_type": scope_type.as_str(),
        "facility_id": facility_id,
        "area_id": area_id,
        "equipment_id": equipment_id,
        "measurement_point_id": measurement_point_id,
        "new_authorization_version": new_auth_version,
    }).to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_scope_id, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'SCOPE_ASSIGNED', ?4, ?5, ?6, ?7)",
        params![history_id, target_user_id, actor_user_id, scope_id, details, reason, now_utc],
    )?;

    log_session_audit_entry(
        &tx,
        Some(actor_user_id),
        "USER_SCOPE_ASSIGNED",
        target_user_id,
        None,
        Some(&details),
        Some(reason),
        None,
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(scope_id)
}

/// Revoca un alcance previamente asignado a un usuario.
pub fn revoke_scope(
    conn: &mut Connection,
    actor_user_id: &str,
    scope_id: &str,
    reason: &str,
) -> TemperaResult<()> {
    if reason.trim().is_empty() {
        return Err(TemperaError::Validation("El motivo de revocación de alcance es obligatorio".into()));
    }

    let (target_user_id, is_active, scope_type_str, fac_opt, area_opt, eq_opt, pt_opt): (
        String, i64, String, Option<String>, Option<String>, Option<String>, Option<String>
    ) = conn
        .query_row(
            "SELECT user_id, is_active, scope_type, facility_id, area_id, equipment_id, measurement_point_id
             FROM user_authorization_scopes WHERE id = ?1",
            [scope_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .map_err(|_| TemperaError::NotFound(format!("Alcance con ID '{}' no encontrado", scope_id)))?;

    if is_active != 1 {
        return Err(TemperaError::Conflict("El alcance ya se encuentra revocado o inactivo".into()));
    }

    // Prohibición de auto-revocación y validación de jerarquía y jurisdicción institucional
    validate_actor_can_manage_user(conn, actor_user_id, &target_user_id)?;

    // Verificar si el actor cubre el alcance que se intenta revocar (no-Superadmin)
    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    if actor_role != Role::Superadmin {
        let target_res = ResolvedHierarchy {
            facility_id: fac_opt,
            area_id: area_opt,
            equipment_id: eq_opt,
            measurement_point_id: pt_opt,
        };
        let actor_scopes = get_user_active_scope_assignments(conn, actor_user_id)?;
        if !actor_scopes.iter().any(|s| s.covers(&target_res)) {
            return Err(TemperaError::Unauthorized(
                "No se puede revocar un alcance fuera de la propia jurisdicción".into(),
            ));
        }
    }

    let target_auth_version: i64 = conn
        .query_row("SELECT authorization_version FROM users WHERE id = ?1", [&target_user_id], |r| r.get(0))
        .unwrap_or(1);

    let tx = conn.transaction()?;
    let now_utc = chrono::Utc::now().to_rfc3339();

    tx.execute(
        "UPDATE user_authorization_scopes 
         SET is_active = 0, revoked_by_user_id = ?1, revoked_at_utc = ?2, revocation_reason = ?3
         WHERE id = ?4",
        params![actor_user_id, now_utc, reason, scope_id],
    )?;

    let new_auth_version = target_auth_version + 1;
    tx.execute(
        "UPDATE users SET authorization_version = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
        params![new_auth_version, target_user_id],
    )?;

    let history_id = format!("ath-hist-{}", Uuid::new_v4());
    let details = serde_json::json!({
        "revoked_scope_id": scope_id,
        "scope_type": scope_type_str,
        "new_authorization_version": new_auth_version,
    }).to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_scope_id, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'SCOPE_REVOKED', ?4, ?5, ?6, ?7)",
        params![history_id, target_user_id, actor_user_id, scope_id, details, reason, now_utc],
    )?;

    log_session_audit_entry(
        &tx,
        Some(actor_user_id),
        "USER_SCOPE_REVOKED",
        &target_user_id,
        Some(&format!(r#"{{"scope_id":"{}"}}"#, scope_id)),
        Some(&details),
        Some(reason),
        None,
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(())
}

/// Obtiene el resumen de autorización vigente de un usuario.
pub fn get_user_authorization(
    conn: &Connection,
    user_id: &str,
) -> TemperaResult<UserAuthorizationSummary> {
    let (username, role_str, auth_version): (String, String, i64) = conn
        .query_row(
            "SELECT username, role, authorization_version FROM users WHERE id = ?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| TemperaError::NotFound(format!("Usuario '{}' no encontrado", user_id)))?;

    let role = Role::parse(&role_str).unwrap_or(Role::Auditor);

    // Obtener permisos efectivos desde role_permissions
    let mut perm_stmt = conn.prepare(
        "SELECT permission_id FROM role_permissions WHERE role_name = ?1 ORDER BY permission_id ASC",
    )?;
    let perms = perm_stmt.query_map([role.as_str()], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(TemperaError::Database)?;

    // Obtener alcances activos
    let mut scope_stmt = conn.prepare(
        "SELECT id, user_id, scope_type, facility_id, area_id, equipment_id, measurement_point_id, is_active
         FROM user_authorization_scopes
         WHERE user_id = ?1 AND is_active = 1
         ORDER BY assigned_at_utc ASC",
    )?;

    let scopes = scope_stmt.query_map([user_id], |r| {
        let st_str: String = r.get(2)?;
        Ok(ScopeAssignment {
            id: r.get(0)?,
            user_id: r.get(1)?,
            scope_type: ScopeType::parse(&st_str).unwrap_or(ScopeType::Point),
            facility_id: r.get(3)?,
            area_id: r.get(4)?,
            equipment_id: r.get(5)?,
            measurement_point_id: r.get(6)?,
            is_active: r.get::<_, i64>(7)? == 1,
        })
    })?
    .collect::<Result<Vec<_>, _>>()
    .map_err(TemperaError::Database)?;

    Ok(UserAuthorizationSummary {
        user_id: user_id.to_string(),
        username,
        role,
        authorization_version: auth_version,
        permissions: perms,
        scopes,
    })
}

/// Registra un intento de escalamiento de privilegios en el registro histórico y pista de auditoría.
fn log_escalation_attempt(
    conn: &Connection,
    actor_user_id: &str,
    target_user_id: &str,
    escalation_type: &str,
) -> TemperaResult<()> {
    let now_utc = chrono::Utc::now().to_rfc3339();
    let history_id = format!("ath-esc-{}", Uuid::new_v4());
    let details = serde_json::json!({
        "status": "BLOCKED",
        "escalation_type": escalation_type,
        "target_user_id": target_user_id,
    }).to_string();

    let _ = conn.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'PRIVILEGE_ESCALATION_BLOCKED', ?4, ?5, ?6)",
        params![history_id, target_user_id, actor_user_id, details, escalation_type, now_utc],
    );

    let _ = log_session_audit_entry(
        conn,
        Some(actor_user_id),
        "PRIVILEGE_ESCALATION_ATTEMPT_BLOCKED",
        target_user_id,
        None,
        Some(&details),
        Some(escalation_type),
        None,
        None,
        &now_utc,
    );

    Ok(())
}

/// Revoca el rol activo de un usuario, dejándolo sin privilegios operativos (`role = 'NONE'`)
/// e invalidando inmediatamente sus sesiones activas de forma atómica.
pub fn revoke_user_role(
    conn: &mut Connection,
    actor_user_id: &str,
    target_user_id: &str,
    reason: &str,
) -> TemperaResult<()> {
    if reason.trim().is_empty() {
        return Err(TemperaError::Validation("El motivo de revocación de rol es obligatorio".into()));
    }

    // 1. Prohibición de auto-revocación y validación de jerarquía y jurisdicción institucional
    validate_actor_can_manage_user(conn, actor_user_id, target_user_id)?;

    // 2. Verificar existencia y rol de actor y objetivo
    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    let (target_role_str, current_auth_version): (String, i64) = conn
        .query_row(
            "SELECT role, authorization_version FROM users WHERE id = ?1",
            [target_user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| TemperaError::NotFound(format!("Usuario objetivo '{}' no encontrado", target_user_id)))?;

    // Si ya no tiene rol o ya está revocado
    if target_role_str == "NONE" || target_role_str.trim().is_empty() {
        return Err(TemperaError::Conflict("El usuario objetivo ya no posee ningún rol activo".into()));
    }

    let target_current_role = Role::parse(&target_role_str)
        .ok_or_else(|| TemperaError::Validation("Rol actual del usuario objetivo no reconocido".into()))?;

    // 3. Reglas de jerarquía y no escalamiento
    if actor_role != Role::Superadmin {
        // Ningún no-Superadmin puede revocar a un usuario de rango igual o superior
        if target_current_role.hierarchy_rank() >= actor_role.hierarchy_rank() {
            log_escalation_attempt(conn, actor_user_id, target_user_id, "REVOKE_EQUAL_OR_HIGHER_USER_BLOCKED")?;
            return Err(TemperaError::Unauthorized(
                "No se puede revocar el rol de un usuario con rango igual o superior al propio".into(),
            ));
        }
    }

    // 4. Protección del último Superadministrador activo
    if target_current_role == Role::Superadmin {
        let active_superadmins: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM users WHERE role IN ('superadmin', 'SUPERADMIN') AND is_active = 1",
                [],
                |r| r.get(0),
            )
            .map_err(TemperaError::Database)?;

        if active_superadmins <= 1 {
            return Err(TemperaError::Conflict(
                "Operación cancelada: No se puede revocar al último Superadministrador activo del sistema".into(),
            ));
        }
    }

    // 5. Transacción atómica: actualizar rol a 'NONE', elevar versión de autorización,
    //    revocar sesiones activas y desactivar todos sus alcances vigentes
    let tx = conn.transaction()?;

    let new_auth_version = current_auth_version + 1;
    let now_utc = chrono::Utc::now().to_rfc3339();

    tx.execute(
        "UPDATE users SET role = 'NONE', authorization_version = ?1, updated_at = CURRENT_TIMESTAMP WHERE id = ?2",
        params![new_auth_version, target_user_id],
    )?;

    // Revocar todas las sesiones activas del usuario objetivo para que no continúe operando con autorizaciones residuales
    tx.execute(
        "UPDATE user_sessions 
         SET is_revoked = 1, revoked_reason = 'ADMIN_REVOCATION'
         WHERE user_id = ?1 AND is_revoked = 0",
        params![target_user_id],
    )?;

    // Desactivar todos los alcances activos del usuario objetivo
    tx.execute(
        "UPDATE user_authorization_scopes 
         SET is_active = 0, revoked_by_user_id = ?1, revoked_at_utc = ?2, revocation_reason = 'USER_ROLE_REVOKED'
         WHERE user_id = ?3 AND is_active = 1",
        params![actor_user_id, now_utc, target_user_id],
    )?;

    // Registrar en user_authorization_history
    let history_id = format!("ath-hist-{}", Uuid::new_v4());
    let details = serde_json::json!({
        "previous_role": target_current_role.as_str(),
        "new_role": "NONE",
        "new_authorization_version": new_auth_version,
        "sessions_revoked": true,
        "scopes_deactivated": true,
    }).to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_role, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'ROLE_REVOKED', 'NONE', ?4, ?5, ?6)",
        params![history_id, target_user_id, actor_user_id, details, reason, now_utc],
    )?;

    // Registrar en audit_trail
    log_session_audit_entry(
        &tx,
        Some(actor_user_id),
        "USER_ROLE_REVOKED",
        target_user_id,
        Some(&serde_json::json!({ "role": target_current_role.as_str() }).to_string()),
        Some(&serde_json::json!({ "role": "NONE", "authorization_version": new_auth_version }).to_string()),
        Some(reason),
        None,
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(())
}

/// Modifica la matriz institucional de permisos para un rol canónico.
/// Reservado exclusivamente para SUPERADMIN (Rango 100).
/// Valida pertenencia al catálogo, actualiza la matriz atómicamente y eleva la versión de
/// autorización de todos los usuarios que posean el rol.
pub fn update_role_permissions(
    conn: &mut Connection,
    actor_user_id: &str,
    target_role_name: &str,
    new_permissions: &[String],
    reason: &str,
) -> TemperaResult<()> {
    if reason.trim().is_empty() {
        return Err(TemperaError::Validation("El motivo de actualización de matriz de permisos es obligatorio".into()));
    }

    // 1. Verificar que el actor sea SUPERADMIN activo
    let actor_role_str: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1 AND is_active = 1", [actor_user_id], |r| r.get(0))
        .map_err(|_| TemperaError::Unauthorized("Actor no encontrado o inactivo".into()))?;

    let actor_role = Role::parse(&actor_role_str)
        .ok_or_else(|| TemperaError::Unauthorized("Rol del actor no reconocido".into()))?;

    if actor_role != Role::Superadmin {
        log_escalation_attempt(conn, actor_user_id, target_role_name, "ROLE_PERMISSIONS_UPDATE_UNAUTHORIZED")?;
        return Err(TemperaError::Unauthorized(
            "Solo un Superadministrador puede modificar la matriz de permisos de roles".into(),
        ));
    }

    // 2. Verificar que el rol objetivo exista y sea reconocido
    let target_role = Role::parse(target_role_name)
        .ok_or_else(|| TemperaError::Validation(format!("Rol '{}' no reconocido por el sistema", target_role_name)))?;

    // 3. Proteger rol SUPERADMIN para que conserve permisos esenciales del sistema
    if target_role == Role::Superadmin {
        let essential_perms = ["users:create", "roles:assign", "permissions:assign", "security:manage", "audit:read"];
        for ep in &essential_perms {
            if !new_permissions.iter().any(|p| p == ep) {
                return Err(TemperaError::Validation(format!(
                    "No se puede retirar el permiso esencial '{}' del rol SUPERADMIN",
                    ep
                )));
            }
        }
    }

    // 4. Validar que todos los permisos solicitados existan en el catálogo formal y estén activos
    for p_id in new_permissions {
        if !catalog::is_valid_permission_id(p_id) {
            return Err(TemperaError::Validation(format!(
                "El permiso '{}' no existe en el catálogo formal de permisos",
                p_id
            )));
        }

        let is_active: Option<i64> = conn
            .query_row("SELECT is_active FROM permissions WHERE id = ?1", [p_id], |r| r.get(0))
            .ok();

        if is_active != Some(1) {
            return Err(TemperaError::Validation(format!(
                "El permiso '{}' está inactivo o no habilitado en la base de datos",
                p_id
            )));
        }
    }

    // 5. Transacción atómica
    let tx = conn.transaction()?;
    let now_utc = chrono::Utc::now().to_rfc3339();

    // Consultar permisos anteriores para trazabilidad
    let old_perms: Vec<String> = {
        let mut stmt = tx.prepare("SELECT permission_id FROM role_permissions WHERE role_name = ?1 ORDER BY permission_id ASC")?;
        let res = stmt
            .query_map([target_role.as_str()], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        res
    };

    // Reemplazar permisos en role_permissions
    tx.execute("DELETE FROM role_permissions WHERE role_name = ?1", [target_role.as_str()])?;

    for p_id in new_permissions {
        tx.execute(
            "INSERT INTO role_permissions (role_name, permission_id, granted_at_utc) VALUES (?1, ?2, ?3)",
            params![target_role.as_str(), p_id, now_utc],
        )?;
    }

    // Incrementar authorization_version de todos los usuarios con este rol
    tx.execute(
        "UPDATE users SET authorization_version = authorization_version + 1, updated_at = CURRENT_TIMESTAMP
         WHERE role = ?1",
        [target_role.as_str()],
    )?;

    // Registrar en user_authorization_history
    let history_id = format!("ath-hist-{}", Uuid::new_v4());
    let details = serde_json::json!({
        "role_name": target_role.as_str(),
        "previous_permissions_count": old_perms.len(),
        "new_permissions_count": new_permissions.len(),
        "previous_permissions": old_perms,
        "new_permissions": new_permissions,
    }).to_string();

    tx.execute(
        "INSERT INTO user_authorization_history (
            id, user_id, actor_user_id, action_type, target_role, details, reason, performed_at_utc
        ) VALUES (?1, ?2, ?3, 'AUTH_VERSION_BUMPED', ?4, ?5, ?6, ?7)",
        params![history_id, actor_user_id, actor_user_id, target_role.as_str(), details, reason, now_utc],
    )?;

    // Registrar en audit_trail con encadenamiento criptográfico
    log_session_audit_entry(
        &tx,
        Some(actor_user_id),
        "ROLE_PERMISSIONS_MATRIX_UPDATED",
        target_role.as_str(),
        Some(&serde_json::to_string(&old_perms).unwrap_or_default()),
        Some(&serde_json::to_string(&new_permissions).unwrap_or_default()),
        Some(reason),
        None,
        None,
        &now_utc,
    )?;

    tx.commit()?;
    Ok(())
}
