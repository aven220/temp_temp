use tauri::State;
use std::path::Path;
use crate::db::{backup, DbState};
use crate::models::{AuditLog, Incident, SystemStats};

#[tauri::command]
pub fn get_system_stats(db: State<DbState>) -> Result<SystemStats, String> {
    let conn = db.conn.lock().map_err(|e| e.to_string())?;

    let areas_count: i64 = conn
        .query_row("SELECT COUNT(1) FROM areas WHERE is_active = 1", [], |r| r.get(0))
        .unwrap_or(0);

    let equipment_count: i64 = conn
        .query_row("SELECT COUNT(1) FROM equipment WHERE is_active = 1", [], |r| r.get(0))
        .unwrap_or(0);

    let thermometers_count: i64 = conn
        .query_row("SELECT COUNT(1) FROM thermometers WHERE is_active = 1", [], |r| r.get(0))
        .unwrap_or(0);

    let records_today_count: i64 = conn
        .query_row(
            "SELECT COUNT(1) FROM temperature_records 
             WHERE date(recorded_at) = date('now', 'localtime') AND is_deleted = 0",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let active_incidents_count: i64 = conn
        .query_row(
            "SELECT COUNT(1) FROM incidents WHERE status IN ('open', 'in_progress')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let sqlite_version: String = conn
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap_or_else(|_| "Unknown".to_string());

    let db_size_bytes = std::fs::metadata(&db.db_path)
        .map(|m| m.len() as i64)
        .unwrap_or(0);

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
pub fn get_recent_incidents(db: State<DbState>, limit: i64) -> Result<Vec<Incident>, String> {
    let conn = db.conn.lock().map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare(
            "SELECT i.id, i.thermometer_id, t.name, i.severity, i.title, i.description,
                    i.detected_at, i.reported_by_user_id, i.status, i.corrective_action, i.resolved_at
             FROM incidents i
             JOIN thermometers t ON i.thermometer_id = t.id
             ORDER BY i.detected_at DESC
             LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;

    let rows = stmt
        .query_map([limit], |row| {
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
        })
        .map_err(|e| e.to_string())?;

    let mut list = Vec::new();
    for r in rows {
        list.push(r.map_err(|e| e.to_string())?);
    }
    Ok(list)
}

#[tauri::command]
pub fn get_recent_audits(db: State<DbState>, limit: i64) -> Result<Vec<AuditLog>, String> {
    let conn = db.conn.lock().map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare(
            "SELECT id, user_id, action, entity_type, entity_id, details, created_at
             FROM audit_logs
             ORDER BY created_at DESC
             LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;

    let rows = stmt
        .query_map([limit], |row| {
            Ok(AuditLog {
                id: row.get(0)?,
                user_id: row.get(1)?,
                action: row.get(2)?,
                entity_type: row.get(3)?,
                entity_id: row.get(4)?,
                details: row.get(5)?,
                created_at: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;

    let mut list = Vec::new();
    for r in rows {
        list.push(r.map_err(|e| e.to_string())?);
    }
    Ok(list)
}

#[tauri::command]
pub fn trigger_backup(db: State<DbState>, user_id: Option<String>) -> Result<String, String> {
    if db.is_shutting_down() {
        return Err("El sistema está en proceso de cierre controlado; no se permiten nuevos respaldos.".into());
    }
    let conn = db.conn.lock().map_err(|e| e.to_string())?;
    backup::create_sqlite_backup(&conn, &db.backup_dir, user_id.as_deref(), "manual")
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn check_backup_integrity(file_path: String) -> Result<bool, String> {
    backup::verify_backup_integrity(Path::new(&file_path)).map_err(|e| e.to_string())
}
