pub mod migrations;
pub mod backup;
#[cfg(test)]
mod migration_002_tests;
#[cfg(test)]
mod migration_003_tests;
#[cfg(test)]
mod migration_005_tests;
#[cfg(test)]
mod backup_concurrency_tests;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use rusqlite::Connection;
use crate::error::{TemperaError, TemperaResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownReport {
    Success {
        busy: i32,
        log_frames: i32,
        checkpointed_frames: i32,
    },
    BusyTimeout {
        busy: i32,
        log_frames: i32,
        checkpointed_frames: i32,
        attempts: u32,
    },
    DatabaseError(String),
}

pub struct DbState {
    pub conn: Mutex<Connection>,
    pub db_path: PathBuf,
    pub backup_dir: PathBuf,
    pub is_closing: AtomicBool,
    pub instance_lock: Option<crate::auth::instance::SingleInstanceLock>,
}

impl DbState {
    /// Inicializa la base de datos en el directorio local de la aplicación (%LOCALAPPDATA% en Windows),
    /// ejecutando una migración segura desde la ubicación previa en Roaming si existiese.
    /// Exige y retiene de forma exclusiva el bloqueo de instancia única antes de realizar cualquier
    /// operación de base de datos o invalidación de sesiones.
    pub fn new_with_migration(roaming_dir: Option<&Path>, local_dir: &Path) -> TemperaResult<Self> {
        let db_path = migrate_storage_if_needed(roaming_dir, local_dir)?;
        let backup_dir = local_dir.join("tempera").join("backups");
        let lock_path = local_dir.join("tempera").join("tempera_app.lock");

        // 1. Adquirir de forma estricta el control de instancia única ANTES de cualquier operación
        let instance_lock = match crate::auth::instance::SingleInstanceLock::acquire(&lock_path) {
            Ok(lock) => lock,
            Err(crate::auth::instance::SingleInstanceError::AlreadyRunning) => {
                log::warn!("Instancia secundaria detectada: ya existe un proceso TEMPERA activo con el bloqueo de instancia.");
                return Err(TemperaError::Conflict(
                    "Ya existe una instancia de TEMPERA en ejecución. Arranque cancelado para preservar instancia única.".into(),
                ));
            }
            Err(e) => {
                log::error!("Fallo al adquirir bloqueo de instancia única: {}", e);
                return Err(TemperaError::System(format!("Fallo de bloqueo de instancia: {}", e)));
            }
        };

        if !backup_dir.exists() {
            std::fs::create_dir_all(&backup_dir)?;
        }

        log::info!("Abriendo base de datos SQLite activa en: {:?}", db_path);

        let mut conn = Connection::open(&db_path)?;

        // Configuración crítica de confiabilidad y concurrencia SQLite en modo WAL
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -64000; -- 64MB cache
             PRAGMA temp_store = MEMORY;",
        )?;

        // Ejecutar migraciones estructurales incrementales
        migrations::run_migrations(&mut conn)?;

        // Invalidar de forma atómica las sesiones huérfanas de ejecuciones anteriores
        // (GARANTIZADO: Únicamente la instancia primaria que posee el bloqueo llega a este punto)
        if let Err(e) = crate::auth::session::invalidate_previous_sessions(&mut conn) {
            log::warn!("No se pudieron invalidar sesiones anteriores en el arranque: {}", e);
        }

        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
            backup_dir,
            is_closing: AtomicBool::new(false),
            instance_lock: Some(instance_lock),
        })
    }

    /// Inicialización rápida en memoria para tests unitarios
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
            instance_lock: None,
        })
    }

    /// Inicialización en una ruta de archivo física específica (para tests de ciclo de vida)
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
            instance_lock: None,
        })
    }

    /// Verifica si la base de datos está en fase de apagado/cierre
    pub fn is_shutting_down(&self) -> bool {
        self.is_closing.load(Ordering::SeqCst)
    }

    /// Guardián de operaciones de escritura:
    /// Adquiere el mutex de la conexión y verifica DENTRO de la sección crítica si el sistema está cerrándose.
    /// Esto elimina cualquier condición de carrera (TOCTOU).
    pub fn with_write_conn<F, R>(&self, f: F) -> Result<R, TemperaError>
    where
        F: FnOnce(&mut Connection) -> Result<R, TemperaError>,
    {
        let mut conn = self.conn.lock().map_err(|_| {
            TemperaError::System("Mutex de SQLite envenenado o bloqueado".into())
        })?;

        // Comprobación atómica dentro del candado: ninguna operación puede entrar si safe_shutdown activó is_closing
        if self.is_closing.load(Ordering::SeqCst) {
            return Err(TemperaError::System(
                "El sistema está en proceso de cierre controlado; no se permiten nuevas operaciones de escritura.".into(),
            ));
        }

        f(&mut conn)
    }

    /// Guardián de operaciones de lectura segura
    pub fn with_read_conn<F, R>(&self, f: F) -> Result<R, TemperaError>
    where
        F: FnOnce(&Connection) -> Result<R, TemperaError>,
    {
        let conn = self.conn.lock().map_err(|_| {
            TemperaError::System("Mutex de SQLite envenenado o bloqueado".into())
        })?;

        f(&conn)
    }

    /// Cierre controlado y seguro:
    /// 1. Activa is_closing atómicamente antes de adquirir el lock.
    /// 2. Adquiere el mutex garantizando que todas las escrituras en curso concluyan y no entren nuevas.
    /// 3. Ejecuta PRAGMA wal_checkpoint(TRUNCATE) con política de fallos y reintentos explícita.
    pub fn safe_shutdown(&self) -> ShutdownReport {
        // Paso 1: Activar bandera de cierre
        self.is_closing.store(true, Ordering::SeqCst);

        // Paso 2: Adquirir el lock. Al obtenerlo, ninguna escritura está en curso y with_write_conn rechazará nuevas.
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => {
                log::error!("Fallo crítico: Mutex de SQLite envenenado durante safe_shutdown");
                return ShutdownReport::DatabaseError("Mutex de SQLite envenenado".into());
            }
        };

        log::info!("Iniciando checkpoint WAL TRUNCATE en conexión protegida...");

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
                        "Resultado de wal_checkpoint(TRUNCATE) intento {}/{}: busy={}, log_frames={}, checkpointed_frames={}",
                        attempts, MAX_ATTEMPTS, busy, log_frames, checkpointed_frames
                    );

                    if busy == 0 {
                        return ShutdownReport::Success {
                            busy,
                            log_frames,
                            checkpointed_frames,
                        };
                    }

                    if attempts >= MAX_ATTEMPTS {
                        log::warn!(
                            "Agotados los {} reintentos de checkpoint con busy={}. Frames pendientes en log: {}",
                            MAX_ATTEMPTS, busy, log_frames
                        );
                        return ShutdownReport::BusyTimeout {
                            busy,
                            log_frames,
                            checkpointed_frames,
                            attempts,
                        };
                    }

                    // Espera activa antes del siguiente intento
                    std::thread::sleep(std::time::Duration::from_millis(60));
                }
                Err(e) => {
                    log::error!("Error de SQLite al ejecutar wal_checkpoint(TRUNCATE): {:?}", e);
                    return ShutdownReport::DatabaseError(format!("Error SQLite en checkpoint: {:?}", e));
                }
            }
        }
    }
}

/// Migración segura, verificable e idempotente de la base de datos:
/// Si existe una base en la ubicación previa de Roaming y NO existe en Local,
/// verifica su integridad, la copia a Local, verifica la nueva base y renombra la anterior como respaldo.
pub fn migrate_storage_if_needed(roaming_dir: Option<&Path>, local_dir: &Path) -> TemperaResult<PathBuf> {
    let local_tempera_dir = local_dir.join("tempera");
    if !local_tempera_dir.exists() {
        std::fs::create_dir_all(&local_tempera_dir)?;
    }

    let target_db = local_tempera_dir.join("tempera_data.db");

    // Caso 1: La base en destino local ya existe. Operación idempotente.
    if target_db.exists() {
        log::info!("Base de datos local activa detectada en: {:?}", target_db);
        return Ok(target_db);
    }

    // Caso 2: Comprobar si existe una base previa en Roaming para migrar
    if let Some(r_dir) = roaming_dir {
        let old_db = r_dir.join("tempera").join("tempera_data.db");
        if old_db.exists() {
            log::info!("Detectada base de datos previa en Roaming AppData: {:?}", old_db);
            log::info!("Iniciando protocolo de migración segura a Local AppData...");

            // 2.1 Verificar integridad de la base de origen antes de copiar
            if let Ok(conn_old) = Connection::open_with_flags(&old_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
                let integrity: Result<String, _> = conn_old.query_row("PRAGMA integrity_check", [], |r| r.get(0));
                if integrity.as_deref() != Ok("ok") {
                    log::error!("La base original en Roaming no superó el integrity_check. Se aborta la migración.");
                    return Err(TemperaError::Migration("Integridad de base de datos original inválida".into()));
                }
            } else {
                log::error!("No se pudo abrir la base original en modo de solo lectura.");
                return Err(TemperaError::Migration("Fallo al abrir base original en Roaming".into()));
            }

            // 2.2 Copiar archivo a la nueva ubicación en Local
            std::fs::copy(&old_db, &target_db)?;

            // 2.3 Verificar integridad de la base copiada en destino
            let copy_integrity_ok = if let Ok(conn_new) = Connection::open_with_flags(&target_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
                let integrity: Result<String, _> = conn_new.query_row("PRAGMA integrity_check", [], |r| r.get(0));
                integrity.as_deref() == Ok("ok")
            } else {
                false
            };

            if copy_integrity_ok {
                log::info!("Migración a Local AppData completada y verificada exitosamente.");
                // 2.4 Renombrar la base original en Roaming como respaldo histórico de seguridad
                let old_db_bak = r_dir.join("tempera").join("tempera_data.db.migrated_to_local.bak");
                let _ = std::fs::rename(&old_db, &old_db_bak);
                log::info!("Base previa en Roaming conservada de forma segura como: {:?}", old_db_bak);
            } else {
                log::error!("La base copiada en Local AppData falló la verificación de integridad. Revirtiendo...");
                let _ = std::fs::remove_file(&target_db);
                return Err(TemperaError::Migration("Fallo de integridad tras copiar base a Local AppData".into()));
            }
        }
    }

    Ok(target_db)
}
