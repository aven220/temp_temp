// ==============================================================================
// TEMPERA — CONTROL DE INSTANCIA ÚNICA Y GOBERNANZA DE ARRANQUE
//
// Reglas institucionales (PROMPT 03B.3A Sección 3):
// - La aplicación debe garantizar instancia única a nivel de sistema operativo.
// - La invalidación de sesiones anteriores (limpieza de huérfanas) se ejecuta
//   ÚNICAMENTE después de adquirir con éxito el bloqueo exclusivo de instancia.
// - Si una segunda instancia intenta arrancar, debe ser rechazada inmediatamente
//   sin ejecutar invalidación de sesiones ni afectar las sesiones activas de la primera.
// - Al cerrarse la primera instancia (normal o por caída), el bloqueo es liberado
//   automáticamente por el kernel del sistema operativo.
// ==============================================================================

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

/// Errores asociados al control de instancia única.
#[derive(Debug, Error)]
pub enum SingleInstanceError {
    #[error("Ya existe otra instancia activa de TEMPERA en ejecución.")]
    AlreadyRunning,

    #[error("Error al gestionar el archivo de bloqueo de instancia: {0}")]
    System(String),
}

/// Concesión exclusiva de instancia única a nivel de proceso.
/// Mantiene un bloqueo exclusivo a nivel de kernel/SQLite mientras el objeto permanezca en memoria.
/// Al destruirse (Drop o término de proceso), el bloqueo se libera automáticamente.
pub struct SingleInstanceLock {
    _conn: Mutex<Connection>,
    lock_path: PathBuf,
}

impl SingleInstanceLock {
    /// Intenta adquirir de forma exclusiva el bloqueo de instancia en la ruta indicada.
    /// Retorna `Err(SingleInstanceError::AlreadyRunning)` inmediatamente si otra instancia ya posee el bloqueo.
    pub fn acquire(lock_path: impl AsRef<Path>) -> Result<Self, SingleInstanceError> {
        let lock_path = lock_path.as_ref().to_path_buf();

        if let Some(parent) = lock_path.parent() {
            if !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SingleInstanceError::System(format!("No se pudo crear directorio de bloqueo: {}", e))
                })?;
            }
        }

        // Abrir conexión dedicada con modo de creación si no existe
        let conn = Connection::open_with_flags(
            &lock_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        ).map_err(|e| SingleInstanceError::System(format!("Error al abrir archivo de bloqueo: {}", e)))?;

        // Configurar SQLite para bloqueo exclusivo inmediato a nivel de OS
        // busy_timeout = 0 garantiza retorno inmediato sin esperas si hay contención
        let init_res = conn.execute_batch(
            "PRAGMA busy_timeout = 0;
             PRAGMA journal_mode = DELETE;
             PRAGMA locking_mode = EXCLUSIVE;
             CREATE TABLE IF NOT EXISTS instance_lease (
                 pid INTEGER NOT NULL,
                 acquired_at TEXT NOT NULL
             );
             BEGIN EXCLUSIVE;",
        );

        if let Err(err) = init_res {
            match err {
                rusqlite::Error::SqliteFailure(sqlite_err, _)
                    if sqlite_err.code == rusqlite::ffi::ErrorCode::DatabaseBusy =>
                {
                    return Err(SingleInstanceError::AlreadyRunning);
                }
                other => {
                    return Err(SingleInstanceError::System(format!(
                        "Fallo al adquirir bloqueo exclusivo SQLite: {}", other
                    )));
                }
            }
        }

        // Registrar PID y marca temporal dentro de la concesión exclusiva retenida
        let pid = std::process::id();
        let now_utc = chrono::Utc::now().to_rfc3339();
        let _ = conn.execute(
            "DELETE FROM instance_lease;
             INSERT INTO instance_lease (pid, acquired_at) VALUES (?1, ?2);",
            rusqlite::params![pid, now_utc],
        );

        Ok(Self {
            _conn: Mutex::new(conn),
            lock_path,
        })
    }

    /// Retorna la ruta física del archivo de bloqueo.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}
