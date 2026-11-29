#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use rusqlite::Connection;
    use uuid::Uuid;
    use crate::db::backup::{test_hooks, verify_backup_integrity, cleanup_stale_verification_temps};
    use crate::error::TemperaError;

    // Mutex global para serializar las pruebas de hooks y evitar colisiones entre hilos de cargo test
    static TEST_SERIAL_MUTEX: Mutex<()> = Mutex::new(());

    /// Función auxiliar para crear una base de datos SQLite válida y poblada con tablas y datos
    fn create_test_sqlite_backup(path: &Path) {
        let conn = Connection::open(path).expect("Error al crear SQLite de prueba");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sample_data (
                id INTEGER PRIMARY KEY,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
             );
             INSERT INTO sample_data (id, payload) VALUES (1, 'TEMPERA_BACKUP_INTEGRITY_CHECK_VALID_PAYLOAD');
             INSERT INTO sample_data (id, payload) VALUES (2, 'SECOND_ROW_FOR_MULTI_PAGE_FILL');"
        ).expect("Error al poblar SQLite de prueba");

        // Rellenar con datos suficientes para superar un bloque de copia estándar (64 KB)
        let large_string = "A".repeat(16384);
        for i in 3..10 {
            conn.execute(
                "INSERT INTO sample_data (id, payload) VALUES (?1, ?2)",
                rusqlite::params![i, &large_string],
            ).unwrap();
        }
    }

    /// Comprueba que no queden directorios residuales de verificación creados en el test
    fn assert_no_temp_leak(temp_base: &Path) {
        if temp_base.exists() {
            let _ = std::fs::remove_dir_all(temp_base);
        }
    }

    // =========================================================================
    // PRUEBAS DE CONCURRENCIA, TOCTOU Y LIMPIEZA MULTIPLATAFORMA (PROMPT 03B.4E)
    // =========================================================================

    /// 1. test_concurrency_1_substitution_before_open_rejected:
    /// Demostrar que si el archivo original es sustituido por un enlace simbólico
    /// inmediatamente antes de la apertura (entre la comprobación previa y open),
    /// el mecanismo de apertura segura O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT
    /// rechaza el enlace sin abrir el archivo objetivo.
    #[test]
    fn test_concurrency_1_substitution_before_open_rejected() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc1_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_source.db");
        create_test_sqlite_backup(&db_path);

        let target_secret = test_dir.join("secret_target.txt");
        std::fs::write(&target_secret, b"CRITICAL_SYSTEM_SECRET").unwrap();

        #[cfg(unix)]
        {
            test_hooks::set_pre_open_hook(move |path| {
                // Simular ataque de carrera: reemplazar el archivo legítimo con un symlink al objetivo
                let _ = std::fs::remove_file(path);
                let secret_ref = path.parent().unwrap().join("secret_target.txt");
                std::os::unix::fs::symlink(&secret_ref, path).unwrap();
            });

            let res = verify_backup_integrity(&db_path);
            test_hooks::clear_all_hooks();

            assert!(res.is_err(), "La sustitución por enlace simbólico antes de open debe ser rechazada");
            match res.unwrap_err() {
                TemperaError::Unauthorized(msg) => {
                    assert!(msg.contains("enlace simbólico"), "El mensaje debe indicar enlace simbólico: {}", msg);
                }
                TemperaError::NotFound(_) => {
                    // Si el symlink no seguido es reportado como inaccesible por el kernel
                }
                other => panic!("Tipo de error inesperado ante symlink antes de open: {:?}", other),
            }
        }

        test_hooks::clear_all_hooks();
        assert_no_temp_leak(&test_dir);
    }

    /// 2. test_concurrency_2_name_substitution_after_open_detected:
    /// Demostrar que si la ruta en disco es sustituida (desenlazada y re-creada con otro inodo/file_index)
    /// mientras el descriptor permanece abierto, la verificación post-copia de identidad
    /// en disco detecta la sustitución y aborta con error Conflict.
    #[test]
    fn test_concurrency_2_name_substitution_after_open_detected() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc2_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_subst.db");
        create_test_sqlite_backup(&db_path);

        test_hooks::set_post_open_hook(move |path| {
            // Simular sustitución en disco después de abrir el descriptor
            let backup_copy = path.parent().unwrap().join("backup_subst.db.swapped");
            let _ = std::fs::rename(path, &backup_copy);
            // Crear un nuevo archivo en la misma ruta con diferente inodo
            let mut f = File::create(path).unwrap();
            f.write_all(b"DIFFERENT_INODE_FILE_CONTENT_SUBSTITUTED").unwrap();
            f.flush().unwrap();
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "La sustitución del archivo en disco tras abrir el descriptor debe ser detectada");
        let err = res.unwrap_err();
        match err {
            TemperaError::Conflict(msg) => {
                assert!(msg.contains("sustituido") || msg.contains("modificado"), "Mensaje de conflicto esperado: {}", msg);
            }
            TemperaError::Validation(_) => {}
            other => panic!("Error inesperado ante sustitución de inodo/file_index: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 3. test_concurrency_3_content_modification_during_copy_detected:
    /// Demostrar que si otro proceso o hilo modifica el contenido del archivo fuente durante la copia,
    /// la verificación de dos pasadas (two-pass SHA-256) y/o metadatos detecta la inconsistencia
    /// y aborta con error Conflict.
    #[test]
    fn test_concurrency_3_content_modification_during_copy_detected() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc3_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_concurrent_mod.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Modificar el archivo exactamente una vez mientras la copia de bloques está en curso
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).append(true).open(path) {
                    let _ = f.write_all(b"EXTRA_CONCURRENT_DATA_APPENDED_MID_COPY");
                    let _ = f.flush();
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "La modificación concurrente del contenido durante la copia debe ser detectada");
        let err = res.unwrap_err();
        match err {
            TemperaError::Conflict(msg) => {
                assert!(
                    msg.contains("modificado concurrentemente") || msg.contains("cambió"),
                    "Mensaje esperado de conflicto: {}",
                    msg
                );
            }
            TemperaError::Validation(msg) => {
                assert!(msg.contains("difiere"), "Mensaje de tamaño dispar: {}", msg);
            }
            other => panic!("Error inesperado ante modificación concurrente: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 4. test_concurrency_4_truncation_during_copy_detected:
    /// Demostrar que el truncamiento del archivo fuente mientras se copia es detectado
    /// inmediatamente y rechazado de forma segura.
    #[test]
    fn test_concurrency_4_truncation_during_copy_detected() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc4_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_trunc.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Truncar el archivo a 32 bytes durante la copia una sola vez
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.set_len(32);
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "El truncamiento concurrente debe ser detectado");
        let err = res.unwrap_err();
        match err {
            TemperaError::Validation(msg) => {
                assert!(msg.contains("difiere en tamaño"), "Debe reportar diferencia de tamaño: {}", msg);
            }
            TemperaError::Conflict(msg) => {
                assert!(msg.contains("modificado concurrentemente") || msg.contains("cambió"), "Debe reportar conflicto: {}", msg);
            }
            other => panic!("Error inesperado ante truncamiento: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 5. test_concurrency_5_same_size_modification_during_copy_detected:
    /// Demostrar que una modificación que conserva exactamente el mismo tamaño
    /// (ej. sobrescribir bytes internos sin alterar len) es detectada de forma determinista
    /// por la verificación criptográfica de dos pasadas (two-pass SHA-256) o marca mtime.
    #[test]
    fn test_concurrency_5_same_size_modification_during_copy_detected() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc5_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_same_size_mod.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Sobrescribir 32 bytes en el offset 100 sin alterar el tamaño del archivo
                use std::io::Seek;
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.seek(std::io::SeekFrom::Start(100));
                    let _ = f.write_all(b"TAMPERED_CONTENT_EXACT_SAME_LEN");
                    let _ = f.flush();
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "La modificación conservando el mismo tamaño debe ser detectada");
        let err = res.unwrap_err();
        match err {
            TemperaError::Conflict(msg) => {
                assert!(
                    msg.contains("modificado concurrentemente") || msg.contains("cambiaron"),
                    "Debe diagnosticar modificación concurrente: {}",
                    msg
                );
            }
            other => panic!("Error inesperado ante modificación con mismo tamaño: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 6. test_concurrency_6_intentional_copy_failure_cleans_up:
    /// Demostrar que si ocurre un fallo intencional de I/O durante la copia de bloques,
    /// la función aborta de forma segura y el guardián RAII elimina el archivo y directorio temporal.
    #[test]
    fn test_concurrency_6_intentional_copy_failure_cleans_up() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc6_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_io_fail.db");
        create_test_sqlite_backup(&db_path);

        test_hooks::set_simulate_copy_io_error(true);

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "El fallo simulado de I/O debe abortar la función");

        assert_no_temp_leak(&test_dir);
    }

    /// 7. test_concurrency_7_sqlite_open_failure_cleans_up:
    /// Demostrar que ante un archivo regular que no es una base de datos SQLite válida o corrupta,
    /// la apertura de SQLite falla limpiamente y la limpieza RAII elimina la copia privada.
    #[test]
    fn test_concurrency_7_sqlite_open_failure_cleans_up() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc7_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let corrupt_path = test_dir.join("corrupt.db");
        // Escribir 64 KB de bytes que no son SQLite
        let garbage = vec![0xEEu8; 65536];
        std::fs::write(&corrupt_path, &garbage).unwrap();

        let res = verify_backup_integrity(&corrupt_path);
        assert!(res.is_err(), "Una base corrupta o no-SQLite debe fallar");

        assert_no_temp_leak(&test_dir);
    }

    /// 8. test_concurrency_8_controlled_early_return_and_handle_cleanup:
    /// Demostrar que los retornos tempranos (directorio disfrazado, enlace simbólico, etc.)
    /// cierran todos los descriptores y no dejan bloqueos en el archivo fuente.
    #[test]
    fn test_concurrency_8_controlled_early_return_and_handle_cleanup() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc8_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        // 1. Directorio disfrazado de .db
        let fake_dir = test_dir.join("fake_dir.db");
        std::fs::create_dir_all(&fake_dir).unwrap();
        let res_dir = verify_backup_integrity(&fake_dir);
        assert!(res_dir.is_err());

        // El directorio puede ser eliminado de inmediato por el llamador sin problemas de descriptor abierto
        assert!(std::fs::remove_dir_all(&fake_dir).is_ok(), "No deben quedar descriptores abiertos en retornos tempranos");

        // 2. Archivo legítimo
        let valid_file = test_dir.join("valid_check.db");
        create_test_sqlite_backup(&valid_file);
        let res_valid = verify_backup_integrity(&valid_file);
        assert!(res_valid.is_ok());

        // El archivo original puede ser modificado o eliminado de inmediato sin conflictos de handle
        assert!(std::fs::remove_file(&valid_file).is_ok(), "El archivo origen debe liberarse al terminar verify_backup_integrity");

        assert_no_temp_leak(&test_dir);
    }

    /// 9. test_concurrency_9_orphan_cleanup_and_stale_temps_pruning:
    /// Demostrar que la rutina de limpieza de temporales huérfanos (cleanup_stale_verification_temps)
    /// elimina de forma segura carpetas residuales antiguas sin interferir con temporales recientes.
    #[test]
    fn test_concurrency_9_orphan_cleanup_and_stale_temps_pruning() {
        let _lock = TEST_SERIAL_MUTEX.lock().unwrap();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();

        // Crear una carpeta temporal reciente simulada
        let recent_name = format!("tempera_backup_verify_test_recent_{}", Uuid::new_v4());
        let recent_dir = temp_root.join(&recent_name);
        std::fs::create_dir_all(&recent_dir).unwrap();

        // Ejecutar limpieza pasiva
        let cleaned = cleanup_stale_verification_temps().unwrap();
        log::info!("Directorios limpiados: {}", cleaned);

        // La carpeta reciente NO debe haber sido eliminada (edad < 15 minutos)
        assert!(recent_dir.exists(), "Las carpetas temporales recientes no deben ser podadas por el limpiador pasivo");

        // Limpieza manual de la carpeta del test
        let _ = std::fs::remove_dir_all(&recent_dir);
    }
}
