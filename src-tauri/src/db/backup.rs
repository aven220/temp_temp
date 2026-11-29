use std::path::Path;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use uuid::Uuid;
use crate::error::{TemperaError, TemperaResult};

/// Guard RAII para garantizar la limpieza atómica de archivos temporales de verificación
struct TempVerificationGuard {
    dir: std::path::PathBuf,
    file: std::path::PathBuf,
}

impl Drop for TempVerificationGuard {
    fn drop(&mut self) {
        if self.file.exists() {
            let _ = std::fs::remove_file(&self.file);
        }
        if self.dir.exists() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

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

/// Verifica la integridad de un archivo de backup mediante copia temporal privada y exclusiva,
/// mitigando sustitución de ruta (TOCTOU), symlinks y modificaciones concurrentes.
pub fn verify_backup_integrity(backup_file_path: &Path) -> TemperaResult<bool> {
    // 1. Validar metadatos inmediatos antes de procesar (rechazar symlinks y directorios)
    let sym_meta = std::fs::symlink_metadata(backup_file_path).map_err(|e| {
        TemperaError::NotFound(format!("Archivo de backup no accesible: {:?} ({})", backup_file_path, e))
    })?;

    if sym_meta.file_type().is_symlink() {
        return Err(TemperaError::Unauthorized(
            "Uso no autorizado de enlace simbólico como archivo de respaldo".into(),
        ));
    }

    if !sym_meta.is_file() {
        return Err(TemperaError::Validation(
            "El archivo de respaldo no es un archivo regular".into(),
        ));
    }

    // 2. Abrir primero el archivo a nivel OS para asegurar descriptor seguro
    let mut src_file = File::open(backup_file_path).map_err(|e| {
        TemperaError::NotFound(format!("No fue posible abrir el archivo de respaldo: {}", e))
    })?;

    let meta_before = src_file.metadata()?;
    if !meta_before.is_file() {
        return Err(TemperaError::Validation(
            "El descriptor abierto no corresponde a un archivo regular".into(),
        ));
    }
    let expected_len = meta_before.len();
    let modified_before = meta_before.modified().ok();

    // 3. Crear directorio temporal privado con permisos restrictivos (0o700)
    let temp_dir = std::env::temp_dir().join(format!("tempera_backup_verify_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o700));
    }

    // 4. Crear archivo temporal privado y exclusivo (0o600)
    let temp_file_path = temp_dir.join(format!("isolated_verify_{}.db", Uuid::new_v4()));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut temp_file = open_opts.open(&temp_file_path).map_err(|e| {
        TemperaError::Database(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
    })?;

    // Instanciar guard RAII para garantizar eliminación de archivos temporales ante cualquier retorno o pánico
    let _guard = TempVerificationGuard {
        dir: temp_dir,
        file: temp_file_path.clone(),
    };

    // 5. Copiar datos desde el descriptor de origen hacia la copia temporal
    let mut buffer = [0u8; 65536];
    let mut copied_bytes: u64 = 0;
    loop {
        let n = src_file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        temp_file.write_all(&buffer[..n])?;
        copied_bytes += n as u64;
    }
    temp_file.flush()?;
    temp_file.sync_data()?;

    // 6. Validar que la copia esté completa y que el origen no haya mutado concurrentemente
    if copied_bytes != expected_len {
        return Err(TemperaError::Validation(
            "La copia temporal difiere en tamaño del archivo de respaldo origen".into(),
        ));
    }

    let meta_after = src_file.metadata()?;
    if meta_after.len() != expected_len || meta_after.modified().ok() != modified_before {
        return Err(TemperaError::Conflict(
            "El archivo fuente de respaldo fue modificado concurrentemente durante la verificación".into(),
        ));
    }

    // Cerrar descriptores de escritura y origen antes de abrir SQLite
    drop(temp_file);
    drop(src_file);

    // 7. Abrir SQLite EXCLUSIVAMENTE sobre la copia temporal privada
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(&temp_file_path, flags)?;

    let integrity_result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;

    drop(conn);
    // _guard se destruye aquí o en caso de error previo, eliminando archivo y directorio temporal

    Ok(integrity_result == "ok")
}
