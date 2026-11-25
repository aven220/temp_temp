pub mod migrations;
pub mod backup;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use rusqlite::Connection;
use crate::error::{TemperaError, TemperaResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointResult {
    pub busy: i32,
    pub log_frames: i32,
    pub checkpointed_frames: i32,
}

pub struct DbState {
    pub conn: Mutex<Connection>,
    pub db_path: PathBuf,
    pub backup_dir: PathBuf,
    pub is_closing: AtomicBool,
}

impl DbState {
    pub fn new(app_data_dir: &Path) -> TemperaResult<Self> {
        let tempera_dir = app_data_dir.join("tempera");
        let backup_dir = tempera_dir.join("backups");

        if !tempera_dir.exists() {
            std::fs::create_dir_all(&tempera_dir)?;
        }
        if !backup_dir.exists() {
            std::fs::create_dir_all(&backup_dir)?;
        }

        let db_path = tempera_dir.join("tempera_data.db");
        log::info!("Inicializando base de datos SQLite en: {:?}", db_path);

        let mut conn = Connection::open(&db_path)?;

        // Configuración crítica de confiabilidad SQLite
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -64000; -- 64MB cache
             PRAGMA temp_store = MEMORY;",
        )?;

        // Ejecutar migraciones iniciales o pendientes
        migrations::run_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
            backup_dir,
            is_closing: AtomicBool::new(false),
        })
    }

    /// Método para inicializar base de datos en memoria para pruebas rápidas
    pub fn new_in_memory() -> TemperaResult<Self> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;",
        )?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: PathBuf::from(":memory:"),
            backup_dir: PathBuf::from("./target/test_backups"),
            is_closing: AtomicBool::new(false),
        })
    }

    /// Inicializar sobre un archivo específico en disco (usado para pruebas de ciclo de vida y persistencia)
    pub fn new_at_path(db_path: PathBuf, backup_dir: PathBuf) -> TemperaResult<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if !backup_dir.exists() {
            std::fs::create_dir_all(&backup_dir)?;
        }

        let mut conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrations::run_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
            backup_dir,
            is_closing: AtomicBool::new(false),
        })
    }

    /// Verifica si la base de datos está en fase de apagado/cierre
    pub fn is_shutting_down(&self) -> bool {
        self.is_closing.load(Ordering::SeqCst)
    }

    /// Cierre controlado y seguro:
    /// 1. Bloquea la aceptación de nuevas operaciones atómicamente.
    /// 2. Adquiere el mutex garantizando que ninguna transacción concurrente esté en curso.
    /// 3. Ejecuta PRAGMA wal_checkpoint(TRUNCATE) evaluando el resultado (busy, log, checkpointed).
    /// 4. Gestiona reintentos con espera activa si busy != 0.
    pub fn safe_shutdown(&self) -> TemperaResult<CheckpointResult> {
        // Bloquear nuevas operaciones
        self.is_closing.store(true, Ordering::SeqCst);

        let conn = self
            .conn
            .lock()
            .map_err(|_| TemperaError::System("Mutex de SQLite bloqueado o envenenado durante shutdown".into()))?;

        log::info!("Iniciando checkpoint WAL TRUNCATE de SQLite...");

        let mut attempts = 0;
        const MAX_ATTEMPTS: u32 = 5;

        loop {
            attempts += 1;
            let check_res: Result<(i32, i32, i32), rusqlite::Error> = conn.query_row(
                "PRAGMA wal_checkpoint(TRUNCATE)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            );

            match check_res {
                Ok((busy, log_frames, checkpointed_frames)) => {
                    log::info!(
                        "Resultado de checkpoint (intento {}/{}): busy={}, log_frames={}, checkpointed_frames={}",
                        attempts, MAX_ATTEMPTS, busy, log_frames, checkpointed_frames
                    );

                    if busy == 0 {
                        // Checkpoint exitoso sin bloqueos
                        return Ok(CheckpointResult {
                            busy,
                            log_frames,
                            checkpointed_frames,
                        });
                    }

                    if attempts >= MAX_ATTEMPTS {
                        log::warn!("Checkpoint completado pero estado busy={} tras {} intentos", busy, attempts);
                        return Ok(CheckpointResult {
                            busy,
                            log_frames,
                            checkpointed_frames,
                        });
                    }

                    // Esperar antes del siguiente intento si hay lectores concurrentes
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => {
                    log::error!("Fallo crítico al ejecutar PRAGMA wal_checkpoint(TRUNCATE): {:?}", e);
                    return Err(TemperaError::Database(e));
                }
            }
        }
    }
}
