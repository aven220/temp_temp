pub mod migrations;
pub mod backup;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use rusqlite::Connection;
use crate::error::TemperaResult;

pub struct DbState {
    pub conn: Mutex<Connection>,
    pub db_path: PathBuf,
    pub backup_dir: PathBuf,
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
        })
    }

    /// Método para inicializar base de datos en memoria para pruebas automáticas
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
        })
    }
}
