use tauri::State;
use std::path::Path;
use rusqlite::params;
use crate::auth::rbac::{authorize_action, catalog::Role};
use crate::db::{backup, DbState};
use crate::models::{AuditLog, Incident, SystemStats};

#[tauri::command]
pub fn get_system_stats(db: State<DbState>, session_token: Option<String>) -> Result<SystemStats, String> {
    let token = session_token.ok_or_else(|| "Acceso denegado: Se requiere sesión autenticada.".to_string())?;

    let (areas_count, equipment_count, thermometers_count, records_today_count, active_incidents_count, sqlite_version, is_global) =
        db.with_write_conn(|conn| {
            let auth_ctx = authorize_action(conn, &token, "reports:read", None)?;
            let is_global = auth_ctx.is_global();
            let is_global_flag = is_global as i64;
            let user_id = &auth_ctx.user_id;

            let a_count: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM areas a
                     WHERE a.is_active = 1
                       AND (?1 = 1 OR EXISTS (
                           SELECT 1 FROM user_authorization_scopes s
                           WHERE s.user_id = ?2 AND s.is_active = 1
                             AND (
                                 s.scope_type = 'GLOBAL'
                                 OR (s.scope_type = 'FACILITY' AND s.facility_id = a.facility_id)
                                 OR (s.scope_type = 'AREA' AND s.area_id = a.id)
                                 OR (s.scope_type = 'EQUIPMENT' AND EXISTS (SELECT 1 FROM equipment eq WHERE eq.id = s.equipment_id AND eq.area_id = a.id))
                                 OR (s.scope_type = 'POINT' AND EXISTS (SELECT 1 FROM thermometers th JOIN equipment eq2 ON th.equipment_id = eq2.id WHERE th.id = s.measurement_point_id AND eq2.area_id = a.id))
                             )
                       ))",
                    params![is_global_flag, user_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let eq_count: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM equipment e
                     JOIN areas a ON e.area_id = a.id
                     WHERE e.is_active = 1 AND a.is_active = 1
                       AND (?1 = 1 OR EXISTS (
                           SELECT 1 FROM user_authorization_scopes s
                           WHERE s.user_id = ?2 AND s.is_active = 1
                             AND (
                                 s.scope_type = 'GLOBAL'
                                 OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                                 OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                                 OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                                 OR (s.scope_type = 'POINT' AND EXISTS (SELECT 1 FROM thermometers th WHERE th.equipment_id = e.id AND th.id = s.measurement_point_id))
                             )
                       ))",
                    params![is_global_flag, user_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let th_count: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM thermometers t
                     JOIN equipment e ON t.equipment_id = e.id
                     JOIN areas a ON e.area_id = a.id
                     WHERE t.is_active = 1 AND e.is_active = 1 AND a.is_active = 1
                       AND (?1 = 1 OR EXISTS (
                           SELECT 1 FROM user_authorization_scopes s
                           WHERE s.user_id = ?2 AND s.is_active = 1
                             AND (
                                 s.scope_type = 'GLOBAL'
                                 OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                                 OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                                 OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                                 OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                             )
                       ))",
                    params![is_global_flag, user_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let rec_today: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM temperature_records r
                     JOIN thermometers t ON r.thermometer_id = t.id
                     JOIN equipment e ON t.equipment_id = e.id
                     LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
                       AND loc.assigned_from_utc <= r.recorded_at
                       AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > r.recorded_at)
                     LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
                     WHERE date(r.recorded_at) = date('now', 'localtime') AND r.is_deleted = 0
                       AND (?1 = 1 OR (
                           loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                               SELECT 1 FROM user_authorization_scopes s
                               WHERE s.user_id = ?2 AND s.is_active = 1
                                 AND (
                                     s.scope_type = 'GLOBAL'
                                     OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                                     OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                                     OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                                     OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                                 )
                           )
                       ))",
                    params![is_global_flag, user_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let act_inc: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM incidents i
                     JOIN thermometers t ON i.thermometer_id = t.id
                     JOIN equipment e ON t.equipment_id = e.id
                     LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
                       AND loc.assigned_from_utc <= i.detected_at
                       AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > i.detected_at)
                     LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
                     WHERE i.status IN ('open', 'in_progress')
                       AND (?1 = 1 OR (
                           loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                               SELECT 1 FROM user_authorization_scopes s
                               WHERE s.user_id = ?2 AND s.is_active = 1
                                 AND (
                                     s.scope_type = 'GLOBAL'
                                     OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                                     OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                                     OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                                     OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                                 )
                           )
                       ))",
                    params![is_global_flag, user_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let sql_ver: String = conn
                .query_row("SELECT sqlite_version()", [], |r| r.get(0))
                .unwrap_or_else(|_| "Unknown".to_string());

            Ok((a_count, eq_count, th_count, rec_today, act_inc, sql_ver, is_global))
        })
        .map_err(|e| e.to_string())?;

    // Si el usuario tiene alcance parcial, db_size_bytes se fija en 0 para no filtrar información global
    let db_size_bytes = if is_global {
        std::fs::metadata(&db.db_path)
            .map(|m| m.len() as i64)
            .unwrap_or(0)
    } else {
        0
    };

    Ok(SystemStats {
        areas_count,
        equipment_count,
        thermometers_count,
        records_today_count,
        active_incidents_count,
        db_size_bytes,
        sqlite_version,
    })
}

#[tauri::command]
pub fn get_recent_incidents(
    db: State<DbState>,
    limit: i64,
    session_token: Option<String>,
) -> Result<Vec<Incident>, String> {
    let token = session_token.ok_or_else(|| "Acceso denegado: Se requiere sesión autenticada.".to_string())?;

    db.with_write_conn(|conn| {
        let auth_ctx = authorize_action(conn, &token, "incidents:read", None)?;

        let query = "
            SELECT i.id, i.thermometer_id, t.name, i.severity, i.title, i.description,
                    i.detected_at, i.reported_by_user_id, i.status, i.corrective_action, i.resolved_at
            FROM incidents i
            JOIN thermometers t ON i.thermometer_id = t.id
            JOIN equipment e ON t.equipment_id = e.id
            LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
              AND loc.assigned_from_utc <= i.detected_at
              AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > i.detected_at)
            LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
            WHERE (?1 = 1 OR (
                loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                    SELECT 1 FROM user_authorization_scopes s
                    WHERE s.user_id = ?2 AND s.is_active = 1
                      AND (
                          s.scope_type = 'GLOBAL'
                          OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                          OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                          OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                          OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                      )
                )
            ))
            ORDER BY i.detected_at DESC
            LIMIT ?3";

        let mut stmt = conn.prepare(query)?;
        let rows = stmt.query_map(
            params![auth_ctx.is_global() as i64, auth_ctx.user_id, limit],
            |row| {
                Ok(Incident {
                    id: row.get(0)?,
                    thermometer_id: row.get(1)?,
                    thermometer_name: row.get(2)?,
                    severity: row.get(3)?,
                    title: row.get(4)?,
                    description: row.get(5)?,
                    detected_at: row.get(6)?,
                    reported_by_user_id: row.get(7)?,
                    status: row.get(8)?,
                    corrective_action: row.get(9)?,
                    resolved_at: row.get(10)?,
                })
            },
        )?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_recent_audits(
    db: State<DbState>,
    limit: i64,
    session_token: Option<String>,
) -> Result<Vec<AuditLog>, String> {
    let token = session_token.ok_or_else(|| "Acceso denegado: Se requiere sesión autenticada.".to_string())?;

    db.with_write_conn(|conn| {
        let auth_ctx = authorize_action(conn, &token, "audit:read", None)?;

        let query = "
            SELECT al.id, al.user_id, al.action, al.entity_type, al.entity_id, al.details, al.created_at
            FROM audit_logs al
            WHERE (?1 = 1 OR (
                al.user_id = ?2
                OR (
                    al.entity_type = 'temperature_record' AND EXISTS (
                        SELECT 1 FROM temperature_records tr
                        JOIN thermometers th ON tr.thermometer_id = th.id
                        JOIN equipment eq ON th.equipment_id = eq.id
                        JOIN user_authorization_scopes s ON s.user_id = ?2 AND s.is_active = 1
                        WHERE tr.id = al.entity_id
                          AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = eq.facility_id) OR (s.scope_type = 'AREA' AND s.area_id = eq.area_id) OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = eq.id) OR (s.scope_type = 'POINT' AND s.measurement_point_id = th.id))
                    )
                )
                OR (
                    al.entity_type = 'incident' AND EXISTS (
                        SELECT 1 FROM incidents inc
                        JOIN thermometers th ON inc.thermometer_id = th.id
                        JOIN equipment eq ON th.equipment_id = eq.id
                        JOIN user_authorization_scopes s ON s.user_id = ?2 AND s.is_active = 1
                        WHERE inc.id = al.entity_id
                          AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = eq.facility_id) OR (s.scope_type = 'AREA' AND s.area_id = eq.area_id) OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = eq.id) OR (s.scope_type = 'POINT' AND s.measurement_point_id = th.id))
                    )
                )
                OR (
                    al.entity_type = 'equipment' AND EXISTS (
                        SELECT 1 FROM equipment eq
                        JOIN user_authorization_scopes s ON s.user_id = ?2 AND s.is_active = 1
                        WHERE eq.id = al.entity_id
                          AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = eq.facility_id) OR (s.scope_type = 'AREA' AND s.area_id = eq.area_id) OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = eq.id))
                    )
                )
                OR (
                    al.entity_type = 'area' AND EXISTS (
                        SELECT 1 FROM areas a
                        JOIN user_authorization_scopes s ON s.user_id = ?2 AND s.is_active = 1
                        WHERE a.id = al.entity_id
                          AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = a.facility_id) OR (s.scope_type = 'AREA' AND s.area_id = a.id))
                    )
                )
            ))
            ORDER BY al.created_at DESC
            LIMIT ?3";

        let mut stmt = conn.prepare(query)?;
        let rows = stmt.query_map(
            params![auth_ctx.is_global() as i64, auth_ctx.user_id, limit],
            |row| {
                Ok(AuditLog {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    action: row.get(2)?,
                    entity_type: row.get(3)?,
                    entity_id: row.get(4)?,
                    details: row.get(5)?,
                    created_at: row.get(6)?,
                })
            },
        )?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn trigger_backup(
    db: State<DbState>,
    user_id: Option<String>,
    session_token: Option<String>,
) -> Result<String, String> {
    let token = session_token.ok_or_else(|| "Acceso denegado: Se requiere sesión autenticada.".to_string())?;

    db.with_write_conn(|conn| {
        let auth_ctx = authorize_action(conn, &token, "backups:create", None)?;
        if auth_ctx.role != Role::Superadmin || !auth_ctx.is_global() {
            return Err(crate::error::TemperaError::Unauthorized(
                "Acceso denegado: Los respaldos de base de datos son operaciones globales restringidas exclusivamente a SUPERADMIN".to_string()
            ));
        }

        // Protección de identidad: La identidad responsable se deriva estrictamente del contexto de sesión
        if let Some(ref supplied_uid) = user_id {
            if supplied_uid != &auth_ctx.user_id {
                return Err(crate::error::TemperaError::Unauthorized(
                    "Identidad manipulada: el user_id suministrado no coincide con la identidad autenticada de la sesión".to_string()
                ));
            }
        }

        backup::create_sqlite_backup(conn, &db.backup_dir, Some(&auth_ctx.user_id), "manual")
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn check_backup_integrity(
    db: State<DbState>,
    file_path: String,
    session_token: Option<String>,
) -> Result<bool, String> {
    let token = session_token.ok_or_else(|| "Acceso denegado: Se requiere sesión autenticada.".to_string())?;

    db.with_write_conn(|conn| {
        let auth_ctx = authorize_action(conn, &token, "backups:read", None)?;
        if auth_ctx.role != Role::Superadmin || !auth_ctx.is_global() {
            return Err(crate::error::TemperaError::Unauthorized(
                "Acceso denegado: La verificación de respaldos es exclusiva de SUPERADMIN con alcance global".to_string()
            ));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;

    // Protección estricta contra Path Traversal, sustitución (TOCTOU) y symlinks:
    // 1. Prohibir secuencias de escape de directorio '..'
    if file_path.contains("..") {
        return Err("Ruta de archivo no permitida: intento de path traversal detectado".to_string());
    }

    // 2. Obtener ruta canónica del directorio autorizado de respaldos
    let backup_dir_canon = std::fs::canonicalize(&db.backup_dir)
        .map_err(|e| format!("Directorio de respaldos inaccesible o inexistente: {}", e))?;

    let path = Path::new(&file_path);
    let resolved_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        backup_dir_canon.join(path)
    };

    // 3. Validación de extensión permitida (.db, .bak, .sqlite) insensible a mayúsculas
    let ext = resolved_path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if ext != "db" && ext != "bak" && ext != "sqlite" {
        return Err(format!("Extensión de archivo de respaldo no válida: '{}'. Se requiere .db, .bak o .sqlite", ext));
    }

    // 4. Rechazar explícitamente enlaces simbólicos y tipos de archivo no regulares antes de canonicalizar
    let pre_meta = std::fs::symlink_metadata(&resolved_path)
        .map_err(|e| format!("Archivo de respaldo no encontrado o inaccesible: {}", e))?;
    if pre_meta.file_type().is_symlink() {
        return Err("Acceso denegado: no se permiten enlaces simbólicos en archivos de respaldo".to_string());
    }
    if !pre_meta.is_file() {
        return Err("Acceso denegado: el destino especificado no es un archivo regular".to_string());
    }

    // 5. Verificar que el archivo exista y esté canónicamente contenido dentro de db.backup_dir
    let canonical_file = std::fs::canonicalize(&resolved_path)
        .map_err(|e| format!("Archivo de respaldo no encontrado o inaccesible tras canonicalización: {}", e))?;

    if !canonical_file.starts_with(&backup_dir_canon) {
        return Err("Acceso denegado: el archivo especificado se encuentra fuera del directorio autorizado de respaldos".to_string());
    }

    // 6. Validación post-canonicalización: re-verificar que la ruta canónica tampoco sea symlink ni directorio
    let post_meta = std::fs::symlink_metadata(&canonical_file)
        .map_err(|e| format!("Inaccesibilidad de metadatos en archivo canónico: {}", e))?;
    if post_meta.file_type().is_symlink() || !post_meta.is_file() {
        return Err("Acceso denegado: la ruta canónica no corresponde a un archivo regular válido".to_string());
    }

    // 7. Apertura y validación de integridad delegada a verify_backup_integrity
    backup::verify_backup_integrity(&canonical_file).map_err(|e| e.to_string())
}
