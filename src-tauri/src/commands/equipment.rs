use tauri::State;
use rusqlite::{params, OptionalExtension};
use crate::auth::rbac::{authorize_action, TargetResource};
use crate::db::DbState;
use crate::models::{Area, Equipment, Thermometer};

#[tauri::command]
pub fn get_areas(db: State<DbState>, session_token: String) -> Result<Vec<Area>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        let auth_ctx = authorize_action(conn, &session_token, "areas:read", None)?;

        let query = "
            SELECT a.id, a.name, a.code, a.description, a.is_active, a.created_at
            FROM areas a
            WHERE a.is_active = 1
              AND (?1 = 1 OR EXISTS (
                  SELECT 1 FROM user_authorization_scopes s
                  WHERE s.user_id = ?2
                    AND s.is_active = 1
                    AND (
                        s.scope_type = 'GLOBAL'
                        OR (s.scope_type = 'FACILITY' AND s.facility_id = a.facility_id)
                        OR (s.scope_type = 'AREA' AND s.area_id = a.id)
                        OR (s.scope_type = 'EQUIPMENT' AND EXISTS (
                            SELECT 1 FROM equipment eq WHERE eq.id = s.equipment_id AND eq.area_id = a.id
                        ))
                        OR (s.scope_type = 'POINT' AND EXISTS (
                            SELECT 1 FROM thermometers th
                            JOIN equipment eq2 ON th.equipment_id = eq2.id
                            WHERE th.id = s.measurement_point_id AND eq2.area_id = a.id
                        ))
                    )
              ))
            ORDER BY a.name ASC";

        let mut stmt = conn.prepare(query)?;
        let rows = stmt.query_map(params![auth_ctx.is_global() as i64, auth_ctx.user_id], |row| {
            Ok(Area {
                id: row.get(0)?,
                name: row.get(1)?,
                code: row.get(2)?,
                description: row.get(3)?,
                is_active: row.get::<_, i64>(4)? == 1,
                created_at: row.get(5)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_equipment_by_area(
    db: State<DbState>,
    area_id: Option<String>,
    session_token: String,
) -> Result<Vec<Equipment>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        if let Some(ref aid) = area_id {
            // Verificar existencia y estado del área antes de autorizar
            let area_info: Option<i64> = conn
                .query_row("SELECT is_active FROM areas WHERE id = ?1", [aid], |r| r.get(0))
                .optional()?;

            match area_info {
                None => return Err(crate::error::TemperaError::NotFound(format!("El área especificada '{}' no existe", aid))),
                Some(0) => return Err(crate::error::TemperaError::Validation(format!("El área especificada '{}' se encuentra inactiva", aid))),
                _ => {}
            }

            // Validar autorización estricta sobre el área objetivo
            let _auth_ctx = authorize_action(conn, &session_token, "equipment:read", Some(&TargetResource::Area(aid.clone())))?;

            let query = "
                SELECT e.id, e.area_id, a.name, e.name, e.code, e.brand, e.model, e.serial_number, e.equipment_type, e.is_active, e.notes, e.created_at
                FROM equipment e
                JOIN areas a ON e.area_id = a.id
                WHERE e.area_id = ?1 AND e.is_active = 1 AND a.is_active = 1
                ORDER BY e.name ASC";

            let mut stmt = conn.prepare(query)?;
            let rows = stmt.query_map([aid], map_equipment_row)?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        } else {
            // Si area_id es None, validar permiso general y restringir SQL a los alcances autorizados del usuario
            let auth_ctx = authorize_action(conn, &session_token, "equipment:read", None)?;

            let query = "
                SELECT e.id, e.area_id, a.name, e.name, e.code, e.brand, e.model, e.serial_number, e.equipment_type, e.is_active, e.notes, e.created_at
                FROM equipment e
                JOIN areas a ON e.area_id = a.id
                WHERE e.is_active = 1 AND a.is_active = 1
                  AND (?1 = 1 OR EXISTS (
                      SELECT 1 FROM user_authorization_scopes s
                      WHERE s.user_id = ?2
                        AND s.is_active = 1
                        AND (
                            s.scope_type = 'GLOBAL'
                            OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                            OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                            OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                            OR (s.scope_type = 'POINT' AND EXISTS (
                                SELECT 1 FROM thermometers th WHERE th.equipment_id = e.id AND th.id = s.measurement_point_id
                            ))
                        )
                  ))
                ORDER BY e.name ASC";

            let mut stmt = conn.prepare(query)?;
            let rows = stmt.query_map(params![auth_ctx.is_global() as i64, auth_ctx.user_id], map_equipment_row)?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        }
    })
    .map_err(|e| e.to_string())
}

fn map_equipment_row(row: &rusqlite::Row) -> rusqlite::Result<Equipment> {
    Ok(Equipment {
        id: row.get(0)?,
        area_id: row.get(1)?,
        area_name: row.get(2)?,
        name: row.get(3)?,
        code: row.get(4)?,
        brand: row.get(5)?,
        model: row.get(6)?,
        serial_number: row.get(7)?,
        equipment_type: row.get(8)?,
        is_active: row.get::<_, i64>(9)? == 1,
        notes: row.get(10)?,
        created_at: row.get(11)?,
    })
}

#[tauri::command]
pub fn get_thermometers(
    db: State<DbState>,
    equipment_id: Option<String>,
    session_token: String,
) -> Result<Vec<Thermometer>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        if let Some(ref eid) = equipment_id {
            // Verificar existencia y estado del equipo y su área antes de autorizar
            let eq_info: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT e.is_active, a.is_active FROM equipment e JOIN areas a ON e.area_id = a.id WHERE e.id = ?1",
                    [eid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            match eq_info {
                None => return Err(crate::error::TemperaError::NotFound(format!("El equipo especificado '{}' no existe", eid))),
                Some((0, _)) => return Err(crate::error::TemperaError::Validation(format!("El equipo especificado '{}' se encuentra inactivo", eid))),
                Some((_, 0)) => return Err(crate::error::TemperaError::Validation(format!("El área del equipo '{}' se encuentra inactiva", eid))),
                _ => {}
            }

            // Validar autorización estricta sobre el equipo objetivo
            let _auth_ctx = authorize_action(conn, &session_token, "measurement_points:read", Some(&TargetResource::Equipment(eid.clone())))?;

            let query = "
                SELECT t.id, t.equipment_id, e.name, t.name, t.code, t.location_in_equipment,
                        t.temp_min_critical, t.temp_min_warning, t.temp_max_warning, t.temp_max_critical,
                        t.unit, t.calibration_offset, t.is_active, t.created_at
                FROM thermometers t
                JOIN equipment e ON t.equipment_id = e.id
                JOIN areas a ON e.area_id = a.id
                WHERE t.equipment_id = ?1 AND t.is_active = 1 AND e.is_active = 1 AND a.is_active = 1
                ORDER BY t.name ASC";

            let mut stmt = conn.prepare(query)?;
            let rows = stmt.query_map([eid], map_thermometer_row)?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        } else {
            // Si equipment_id es None, validar permiso general y restringir SQL a los alcances autorizados del usuario
            let auth_ctx = authorize_action(conn, &session_token, "measurement_points:read", None)?;

            let query = "
                SELECT t.id, t.equipment_id, e.name, t.name, t.code, t.location_in_equipment,
                        t.temp_min_critical, t.temp_min_warning, t.temp_max_warning, t.temp_max_critical,
                        t.unit, t.calibration_offset, t.is_active, t.created_at
                FROM thermometers t
                JOIN equipment e ON t.equipment_id = e.id
                JOIN areas a ON e.area_id = a.id
                WHERE t.is_active = 1 AND e.is_active = 1 AND a.is_active = 1
                  AND (?1 = 1 OR EXISTS (
                      SELECT 1 FROM user_authorization_scopes s
                      WHERE s.user_id = ?2
                        AND s.is_active = 1
                        AND (
                            s.scope_type = 'GLOBAL'
                            OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                            OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                            OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                            OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                        )
                  ))
                ORDER BY t.name ASC";

            let mut stmt = conn.prepare(query)?;
            let rows = stmt.query_map(params![auth_ctx.is_global() as i64, auth_ctx.user_id], map_thermometer_row)?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        }
    })
    .map_err(|e| e.to_string())
}

fn map_thermometer_row(row: &rusqlite::Row) -> rusqlite::Result<Thermometer> {
    Ok(Thermometer {
        id: row.get(0)?,
        equipment_id: row.get(1)?,
        equipment_name: row.get(2)?,
        name: row.get(3)?,
        code: row.get(4)?,
        location_in_equipment: row.get(5)?,
        temp_min_critical: row.get(6)?,
        temp_min_warning: row.get(7)?,
        temp_max_warning: row.get(8)?,
        temp_max_critical: row.get(9)?,
        unit: row.get(10)?,
        calibration_offset: row.get(11)?,
        is_active: row.get::<_, i64>(12)? == 1,
        created_at: row.get(13)?,
    })
}
