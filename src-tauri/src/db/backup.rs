use std::path::Path;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use uuid::Uuid;
use crate::error::{TemperaError, TemperaResult};

/// Realiza una copia de seguridad segura y atómica usando la API de Backup de SQLite
pub fn create_sqlite_backup(
    src_conn: &Connection,
    backup_dir: &Path,
    user_id: Option<&str>,
    backup_type: &str,
) -> TemperaResult<String> {
    if !backup_dir.exists() {
        std::fs::create_dir_all(backup_dir)?;
    }

    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let filename = format!("tempera_backup_{}_{}.db", backup_type, timestamp);
    let dest_path = backup_dir.join(&filename);

    log::info!("Iniciando copia de seguridad en {:?}", dest_path);

    // Abrir conexión destino y ejecutar online backup de SQLite
    {
        let mut dest_conn = Connection::open(&dest_path)?;
        let backup = rusqlite::backup::Backup::new(src_conn, &mut dest_conn)?;
        backup.run_to_completion(5, std::time::Duration::from_millis(100), None)?;
    }

    // Calcular tamaño y checksum SHA-256 para verificación de integridad
    let mut file = File::open(&dest_path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut total_bytes: i64 = 0;

    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total_bytes += count as i64;
        hasher.update(&buffer[..count]);
    }

    let checksum = format!("{:x}", hasher.finalize());
    let backup_id = format!("bck-{}", Uuid::new_v4());

    // Registrar en tabla correspondiente según la versión del esquema SQLite
    let has_backup_records: bool = src_conn
        .query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'backup_records'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if has_backup_records {
        let btype = match backup_type {
            "SNAPSHOT" => "SNAPSHOT",
            "PRE_RESTORATION" => "PRE_RESTORATION",
            _ => "FULL_ONLINE",
        };
        let page_count = (total_bytes / 4096).max(1);
        let now_utc = chrono::Utc::now().to_rfc3339();
        let fallback_user_id = user_id.unwrap_or("usr-admin-001");

        src_conn.execute(
            "INSERT INTO backup_records (id, backup_path, backup_type, sqlite_page_count, checksum_sha256, attachments_count, status, created_by_user_id, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'SUCCESS', ?6, ?7)",
            rusqlite::params![
                &backup_id,
                dest_path.to_string_lossy().to_string(),
                btype,
                page_count,
                &checksum,
                fallback_user_id,
                &now_utc,
            ],
        )?;
    } else {
        src_conn.execute(
            "INSERT INTO backup_history (id, file_path, file_size_bytes, checksum_sha256, backup_type, status, created_by_user_id)
             VALUES (?1, ?2, ?3, ?4, ?5, 'success', ?6)",
            (
                &backup_id,
                dest_path.to_string_lossy().to_string(),
                total_bytes,
                &checksum,
                backup_type,
                user_id,
            ),
        )?;
    }

    // Registrar en auditoría
    let has_audit_logs: bool = src_conn
        .query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'audit_logs'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if has_audit_logs {
        let _ = src_conn.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details)
             VALUES (?1, ?2, 'BACKUP_CREATED', 'backup', ?3, ?4)",
            (
                format!("aud-{}", Uuid::new_v4()),
                user_id,
                &backup_id,
                format!("Copia de seguridad completada con éxito. Checksum SHA256: {}", checksum),
            ),
        );
    }

    log::info!("Backup finalizado con éxito: {} ({} bytes)", filename, total_bytes);
    Ok(dest_path.to_string_lossy().to_string())
}

/// Verifica la integridad de un archivo de backup
pub fn verify_backup_integrity(backup_file_path: &Path) -> TemperaResult<bool> {
    if !backup_file_path.exists() {
        return Err(TemperaError::NotFound(format!(
            "Archivo de backup no existe: {:?}",
            backup_file_path
        )));
    }

    // Abrir como conexión SQLite de solo lectura y ejecutar PRAGMA integrity_check
    let conn = Connection::open_with_flags(
        backup_file_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;

    let integrity_result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;

    Ok(integrity_result == "ok")
}
