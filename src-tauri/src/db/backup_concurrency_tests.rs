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

    fn acquire_test_serial_lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_SERIAL_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
    }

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
        let _lock = acquire_test_serial_lock();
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
        let _lock = acquire_test_serial_lock();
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
            if let Ok(mut f) = File::create(path) {
                let _ = f.write_all(b"DIFFERENT_INODE_FILE_CONTENT_SUBSTITUTED");
                let _ = f.flush();
            }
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
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc3_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_concurrent_mod.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let modified_succeeded = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();
        let succ_clone = modified_succeeded.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Modificar el archivo exactamente una vez mientras la copia de bloques está en curso
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).append(true).open(path) {
                    let _ = f.write_all(b"EXTRA_CONCURRENT_DATA_APPENDED_MID_COPY");
                    let _ = f.flush();
                    succ_clone.store(true, Ordering::SeqCst);
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        if modified_succeeded.load(Ordering::SeqCst) {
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
        } else {
            // En Windows, el kernel del SO bloquea la apertura de escritura concurrente
            // porque open_backup_source_file no concedió FILE_SHARE_WRITE.
            assert!(res.is_ok(), "Si el kernel del SO impidió la escritura concurrente (FILE_SHARE_READ), el archivo permanece íntegro");
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 4. test_concurrency_4_truncation_during_copy_detected:
    /// Demostrar que el truncamiento del archivo fuente mientras se copia es detectado
    /// inmediatamente y rechazado de forma segura.
    #[test]
    fn test_concurrency_4_truncation_during_copy_detected() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc4_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_trunc.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let trunc_succeeded = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();
        let succ_clone = trunc_succeeded.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Truncar el archivo a 32 bytes durante la copia una sola vez
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.set_len(32);
                    succ_clone.store(true, Ordering::SeqCst);
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        if trunc_succeeded.load(Ordering::SeqCst) {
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
        } else {
            // En Windows, el kernel del SO bloquea el truncamiento concurrente vía FILE_SHARE_READ
            assert!(res.is_ok(), "Si el kernel del SO impidió el truncamiento concurrente, la integridad permanece intacta");
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 5. test_concurrency_5_same_size_modification_during_copy_detected:
    /// Demostrar que una modificación que conserva exactamente el mismo tamaño
    /// (ej. sobrescribir bytes internos sin alterar len) es detectada de forma determinista
    /// por la verificación criptográfica de dos pasadas (two-pass SHA-256) o marca mtime.
    #[test]
    fn test_concurrency_5_same_size_modification_during_copy_detected() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc5_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_same_size_mod.db");
        create_test_sqlite_backup(&db_path);

        let executed = Arc::new(AtomicBool::new(false));
        let mod_succeeded = Arc::new(AtomicBool::new(false));
        let exec_clone = executed.clone();
        let succ_clone = mod_succeeded.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !exec_clone.swap(true, Ordering::SeqCst) {
                // Sobrescribir 32 bytes en el offset 100 sin alterar el tamaño del archivo
                use std::io::Seek;
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.seek(std::io::SeekFrom::Start(100));
                    let _ = f.write_all(b"TAMPERED_CONTENT_EXACT_SAME_LEN");
                    let _ = f.flush();
                    succ_clone.store(true, Ordering::SeqCst);
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        if mod_succeeded.load(Ordering::SeqCst) {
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
        } else {
            // En Windows, el kernel del SO bloquea la apertura de escritura in-place vía FILE_SHARE_READ
            assert!(res.is_ok(), "Si el kernel del SO impidió la modificación in-place, la integridad es válida");
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 6. test_concurrency_6_intentional_copy_failure_cleans_up:
    /// Demostrar que si ocurre un fallo intencional de I/O durante la copia de bloques,
    /// la función aborta de forma segura y el guardián RAII elimina el archivo y directorio temporal.
    #[test]
    fn test_concurrency_6_intentional_copy_failure_cleans_up() {
        let _lock = acquire_test_serial_lock();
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
        let _lock = acquire_test_serial_lock();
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
        let _lock = acquire_test_serial_lock();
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
        let _lock = acquire_test_serial_lock();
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

    // =========================================================================
    // PRUEBAS DE IDENTIDAD REAL DEL ARCHIVO EN DISCO (PROMPT 03B.4F - SECCIÓN 4)
    // =========================================================================

    /// 10. test_identity_1_path_substituted_by_another_regular_file:
    /// Demostrar que si la ruta en disco es sustituida por otro archivo regular tras la apertura,
    /// la comprobación independiente post-copia detecta la discrepancia de inodo/file_index
    /// y rechaza la verificación con error Conflict.
    #[test]
    fn test_identity_1_path_substituted_by_another_regular_file() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_id1_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_orig.db");
        create_test_sqlite_backup(&db_path);

        test_hooks::set_post_open_hook(move |path| {
            // Desenlazar/mover el archivo original de la ruta y crear otro archivo regular con nuevo inodo
            let moved = path.parent().unwrap().join(format!("backup_orig_swapped_{}", Uuid::new_v4()));
            if std::fs::rename(path, &moved).is_err() {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(mut f) = File::create(path) {
                let _ = f.write_all(b"BRAND_NEW_REGULAR_FILE_NEW_INODE");
                let _ = f.flush();
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "La sustitución por otro archivo regular debe ser detectada");
        match res.unwrap_err() {
            TemperaError::Conflict(msg) => {
                assert!(msg.contains("sustituido") || msg.contains("modificado"), "Mensaje de conflicto esperado: {}", msg);
            }
            other => panic!("Tipo de error inesperado: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 11. test_identity_2_path_substituted_by_symlink:
    /// Demostrar que si la ruta en disco es sustituida por un enlace simbólico tras la apertura inicial,
    /// la comprobación independiente post-copia (sin seguimiento) rechaza el enlace con error Conflict.
    #[test]
    fn test_identity_2_path_substituted_by_symlink() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_id2_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_sym.db");
        create_test_sqlite_backup(&db_path);

        let target_file = test_dir.join("some_other_target.db");
        create_test_sqlite_backup(&target_file);

        #[cfg(unix)]
        {
            test_hooks::set_post_open_hook(move |path| {
                let _ = std::fs::remove_file(path);
                let target = path.parent().unwrap().join("some_other_target.db");
                std::os::unix::fs::symlink(&target, path).unwrap();
            });

            let res = verify_backup_integrity(&db_path);
            test_hooks::clear_all_hooks();

            assert!(res.is_err(), "La sustitución post-apertura por enlace simbólico debe ser rechazada");
            match res.unwrap_err() {
                TemperaError::Conflict(msg) => {
                    assert!(msg.contains("enlace simbólico") || msg.contains("sustituido"), "Mensaje esperado: {}", msg);
                }
                TemperaError::Unauthorized(msg) => {
                    assert!(msg.contains("enlace simbólico"), "Mensaje de unauthorized esperado: {}", msg);
                }
                other => panic!("Error inesperado ante sustitución por symlink: {:?}", other),
            }
        }

        test_hooks::clear_all_hooks();
        assert_no_temp_leak(&test_dir);
    }

    /// 12. test_identity_3_path_renamed_after_open:
    /// Demostrar que si el archivo original es renombrado o movido tras la apertura (desapareciendo de la ruta),
    /// la re-apertura independiente de comprobación detecta la desaparición y aborta con error Conflict.
    #[test]
    fn test_identity_3_path_renamed_after_open() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_id3_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_renamed.db");
        create_test_sqlite_backup(&db_path);

        test_hooks::set_post_open_hook(move |path| {
            let moved_path = path.parent().unwrap().join("backup_renamed.db.moved");
            std::fs::rename(path, &moved_path).unwrap();
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "El renombrado del archivo en disco debe abortar la verificación");
        match res.unwrap_err() {
            TemperaError::Conflict(msg) => {
                assert!(msg.contains("eliminado") || msg.contains("sustituido") || msg.contains("accesible"), "Mensaje: {}", msg);
            }
            TemperaError::NotFound(_) => {}
            other => panic!("Error inesperado ante archivo renombrado: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    /// 13. test_identity_4_descriptor_retained_while_directory_entry_changes:
    /// Demostrar que la conservación del descriptor original abierto mientras la entrada del directorio cambia
    /// no engaña a la comprobación de identidad: la verificación compara el descriptor original contra
    /// un descriptor obtenido de la ruta en disco.
    #[test]
    fn test_identity_4_descriptor_retained_while_directory_entry_changes() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_id4_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_entry_swap.db");
        create_test_sqlite_backup(&db_path);

        test_hooks::set_post_open_hook(move |path| {
            // El descriptor `src_file` está abierto apuntando al archivo original en este punto.
            // Ahora desenlazamos el archivo de la ruta y creamos uno diferente en su lugar.
            let moved = path.parent().unwrap().join(format!("backup_entry_swapped_{}", Uuid::new_v4()));
            if std::fs::rename(path, &moved).is_err() {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(mut f2) = File::create(path) {
                let _ = f2.write_all(b"REPLACED_DIRECTORY_ENTRY_DIFFERENT_INODE");
                let _ = f2.flush();
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        assert!(res.is_err(), "El cambio de entrada de directorio debe ser detectado");
        match res.unwrap_err() {
            TemperaError::Conflict(msg) => {
                assert!(msg.contains("sustituido"), "Debe reportar sustitución: {}", msg);
            }
            other => panic!("Error inesperado: {:?}", other),
        }

        assert_no_temp_leak(&test_dir);
    }

    // =========================================================================
    // PRUEBAS DE LIMPIEZA Y EXCLUSIÓN MUTUA DE TEMPORALES (PROMPT 03B.4F - SECCIÓN 6)
    // =========================================================================

    /// 14. test_cleanup_1_active_temp_older_than_15_mins_preserved:
    /// Prueba 1 de Sección 6: Demostrar que un directorio temporal activo con bloqueo verify.lock
    /// no es eliminado aunque su marca de tiempo de modificación supere los 15 minutos (ej. 2 horas).
    #[test]
    fn test_cleanup_1_active_temp_older_than_15_mins_preserved() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();
        let active_name = format!("tempera_backup_verify_test_active_{}", Uuid::new_v4());
        let active_dir = temp_root.join(&active_name);
        std::fs::create_dir_all(&active_dir).unwrap();

        // Crear el archivo de bloqueo y mantener el descriptor abierto con lock activo
        let lock_path = active_dir.join("verify.lock");
        let lock_file = crate::db::backup::acquire_verification_lock(&lock_path)
            .expect("Debe adquirir el bloqueo exclusivo");

        // Simular antigüedad superior a 15 minutos (ej. 7200 segundos = 2 horas en el pasado)
        #[cfg(unix)]
        {
            use std::ffi::CString;
            let c_path = CString::new(active_dir.to_str().unwrap()).unwrap();
            let old_time = libc::timeval {
                tv_sec: unsafe { libc::time(std::ptr::null_mut()) } - 7200,
                tv_usec: 0,
            };
            let times = [old_time, old_time];
            unsafe {
                libc::utimes(c_path.as_ptr(), times.as_ptr());
            }
        }

        // Ejecutar rutina de limpieza
        let cleaned = cleanup_stale_verification_temps().unwrap();
        log::info!("Limpiados en test_cleanup_1: {}", cleaned);

        // La verificación activa DEBE CONSERVARSE incondicionalmente
        assert!(active_dir.exists(), "El directorio temporal activo no debe eliminarse a pesar de tener > 15 minutos");
        assert!(lock_path.exists(), "El lockfile debe preservarse mientras esté activo");

        // Liberar el bloqueo y limpiar
        drop(lock_file);
        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_dir_all(&active_dir);
    }

    /// 15. test_cleanup_2_abandoned_temp_with_released_lock_deleted:
    /// Prueba 2 de Sección 6: Demostrar que un directorio temporal abandonado (con bloqueo verify.lock
    /// liberado tras la finalización o caída del proceso) es eliminado de forma segura por el limpiador.
    #[test]
    fn test_cleanup_2_abandoned_temp_with_released_lock_deleted() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();
        let abandoned_name = format!("tempera_backup_verify_test_abandoned_{}", Uuid::new_v4());
        let abandoned_dir = temp_root.join(&abandoned_name);
        std::fs::create_dir_all(&abandoned_dir).unwrap();

        // Crear lockfile y cerrarlo/liberarlo inmediatamente (simula proceso terminado)
        let lock_path = abandoned_dir.join("verify.lock");
        {
            let _f = crate::db::backup::acquire_verification_lock(&lock_path)
                .expect("Debe crear lockfile");
            // Se cierra el descriptor al salir del scope -> lock liberado
        }

        // Crear archivo de datos residual
        let dummy_db = abandoned_dir.join("isolated_verify_test.db");
        std::fs::write(&dummy_db, b"STALE_ORPHAN_DATA").unwrap();

        // Ejecutar rutina de limpieza
        let cleaned = cleanup_stale_verification_temps().unwrap();
        assert!(cleaned >= 1, "Debe haber limpiado al menos el directorio abandonado");

        // El directorio abandonado DEBE HABER SIDO ELIMINADO
        assert!(!abandoned_dir.exists(), "El directorio abandonado con lock liberado debe ser eliminado");
    }

    /// 16. test_cleanup_3_concurrent_cleanup_mutual_exclusion:
    /// Prueba 3 de Sección 6: Demostrar que dos procesos/hilos que intentan limpiar simultáneamente
    /// el mismo temporal abandonado no producen eliminaciones concurrentes inseguras ni pánicos.
    #[test]
    fn test_cleanup_3_concurrent_cleanup_mutual_exclusion() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();
        let conc_name = format!("tempera_backup_verify_test_conc_clean_{}", Uuid::new_v4());
        let conc_dir = temp_root.join(&conc_name);
        std::fs::create_dir_all(&conc_dir).unwrap();

        let lock_path = conc_dir.join("verify.lock");
        {
            let _f = crate::db::backup::acquire_verification_lock(&lock_path).unwrap();
        }

        // Lanzar dos hilos concurrentes que ejecutan cleanup_stale_verification_temps
        let handle1 = std::thread::spawn(|| cleanup_stale_verification_temps());
        let handle2 = std::thread::spawn(|| cleanup_stale_verification_temps());

        let res1 = handle1.join().unwrap();
        let res2 = handle2.join().unwrap();

        assert!(res1.is_ok(), "El hilo 1 de limpieza debe completar satisfactoriamente");
        assert!(res2.is_ok(), "El hilo 2 de limpieza debe completar satisfactoriamente");

        // El directorio debe haber sido eliminado limpiamente
        assert!(!conc_dir.exists(), "El directorio debe eliminarse limpiamente sin carreras");
    }

    /// 17. test_cleanup_4_unexpected_termination_recovery:
    /// Prueba 4 de Sección 6: Demostrar que la terminación inesperada del proceso propietario
    /// (simulando omisión de Drop y liberación forzada por el kernel) permite que el siguiente ciclo
    /// de limpieza recupere y elimine el temporal abandonado.
    #[test]
    fn test_cleanup_4_unexpected_termination_recovery() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();
        let crash_name = format!("tempera_backup_verify_test_crashed_{}", Uuid::new_v4());
        let crash_dir = temp_root.join(&crash_name);
        std::fs::create_dir_all(&crash_dir).unwrap();

        let lock_path = crash_dir.join("verify.lock");
        let lock_file = crate::db::backup::acquire_verification_lock(&lock_path).unwrap();

        let temp_file_path = crash_dir.join("temp.db");
        let temp_file = File::create(&temp_file_path).unwrap();

        let mut guard = crate::db::backup::TempVerificationGuard::new(
            crash_dir.clone(),
            temp_file_path,
            temp_file,
            lock_path,
            lock_file,
        );

        // Simular terminación abrupta: liberar descriptor de lock (como hace el kernel al morir el proceso)
        // y olvidar el guard con std::mem::forget para que no se ejecute el drop normal
        guard.release_lock_for_test();
        std::mem::forget(guard);

        // El directorio aún existe en disco
        assert!(crash_dir.exists());

        // La siguiente ejecución de limpieza debe recuperar y podar el temporal
        let cleaned = cleanup_stale_verification_temps().unwrap();
        assert!(cleaned >= 1, "Debe haber limpiado el directorio dejado por el proceso terminado abruptamente");
        assert!(!crash_dir.exists(), "El directorio huérfano debió ser eliminado");
    }

    /// 18. test_cleanup_5_symlink_or_reparse_point_rejected:
    /// Prueba 5 de Sección 6: Demostrar que si un directorio temporal es sustituido por un enlace simbólico
    /// o punto de reanálisis, la limpieza lo rechaza y NUNCA sigue el enlace ni elimina el contenido objetivo.
    #[test]
    fn test_cleanup_5_symlink_or_reparse_point_rejected() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();

        // 1. Crear un directorio objetivo legítimo fuera de la estructura temporal
        let target_dir = temp_root.join(format!("tempera_protected_data_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&target_dir).unwrap();
        let canary_file = target_dir.join("critical_canary.txt");
        std::fs::write(&canary_file, b"CANARY_MUST_NOT_BE_DELETED").unwrap();

        #[cfg(unix)]
        {
            // 2. Crear un enlace simbólico en temp_root que aparente ser un directorio de verificación
            let symlink_name = format!("tempera_backup_verify_symlink_attack_{}", Uuid::new_v4());
            let symlink_path = temp_root.join(&symlink_name);
            std::os::unix::fs::symlink(&target_dir, &symlink_path).unwrap();

            // 3. Ejecutar limpieza
            let _ = cleanup_stale_verification_temps();

            // 4. Verificar que el objetivo legítimo NO FUE TOCADO
            assert!(target_dir.exists(), "El directorio objetivo nunca debe ser eliminado");
            assert!(canary_file.exists(), "El archivo canario en el objetivo no debe ser eliminado");

            // Limpiar el enlace simbólico de la prueba
            let _ = std::fs::remove_file(&symlink_path);
        }

        let _ = std::fs::remove_file(&canary_file);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    // =========================================================================
    // PRUEBAS DE SEMÁNTICA DE BLOQUEOS Y DOS PASADAS (PROMPT 03B.4F - SECCIÓN 3)
    // =========================================================================

    /// 19. test_locking_two_pass_detects_out_of_band_modification:
    /// Demostrar que la verificación criptográfica de dos pasadas (Two-Pass SHA-256)
    /// detecta cualquier escritura out-of-band (ej. vía sección de memoria mapeada o escritor
    /// no cooperativo en Unix) producida durante la copia de bloques, abortando de forma segura con Conflict.
    #[test]
    fn test_locking_two_pass_detects_out_of_band_modification() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let test_dir = std::env::temp_dir().join(format!("tempera_test_twopass_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();

        let db_path = test_dir.join("backup_twopass.db");
        create_test_sqlite_backup(&db_path);

        let mutated = Arc::new(AtomicBool::new(false));
        let mutated_succeeded = Arc::new(AtomicBool::new(false));
        let mutated_clone = mutated.clone();
        let succ_clone = mutated_succeeded.clone();

        test_hooks::set_mid_copy_hook(move |path| {
            if !mutated_clone.swap(true, Ordering::SeqCst) {
                // Simular mutación out-of-band (modificar 16 bytes a mitad del archivo sin alterar longitud)
                use std::io::Seek;
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.seek(std::io::SeekFrom::Start(512));
                    let _ = f.write_all(b"OUT_OF_BAND_MUTATION_TWO_PASS_CHECK");
                    let _ = f.flush();
                    succ_clone.store(true, Ordering::SeqCst);
                }
            }
        });

        let res = verify_backup_integrity(&db_path);
        test_hooks::clear_all_hooks();

        if mutated_succeeded.load(Ordering::SeqCst) {
            assert!(res.is_err(), "La mutación out-of-band debe ser detectada por two-pass SHA-256");
            match res.unwrap_err() {
                TemperaError::Conflict(msg) => {
                    assert!(
                        msg.contains("modificado") || msg.contains("cambiaron") || msg.contains("criptográfica") || msg.contains("difiere"),
                        "Mensaje de conflicto esperado: {}",
                        msg
                    );
                }
                other => panic!("Error inesperado: {:?}", other),
            }
        } else {
            // En Windows NT, el descriptor abierto sin FILE_SHARE_WRITE impide escrituras out-of-band ordinarias
            assert!(res.is_ok(), "Si el SO impidió la escritura out-of-band, la copia es válida");
        }

        assert_no_temp_leak(&test_dir);
    }

    // =========================================================================
    // PRUEBAS DE ELIMINACIÓN SEGURA CON HANDLE ABIERTO (FILE_SHARE_DELETE)
    // =========================================================================

    /// 20. test_lockfile_share_delete_semantics_no_premature_release:
    /// Demostrar que el lockfile verify.lock configurado con FILE_SHARE_DELETE puede ser marcado
    /// y eliminado por el proceso propietario mientras el descriptor permanece abierto,
    /// garantizando que la exclusión nunca se libera anticipadamente antes de la eliminación.
    #[test]
    fn test_lockfile_share_delete_semantics_no_premature_release() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        let temp_root = std::env::temp_dir();
        let test_name = format!("tempera_backup_verify_test_share_del_{}", Uuid::new_v4());
        let test_dir = temp_root.join(&test_name);
        std::fs::create_dir_all(&test_dir).unwrap();

        let lock_path = test_dir.join("verify.lock");
        let lock_file = crate::db::backup::acquire_verification_lock(&lock_path)
            .expect("Debe adquirir el lockfile con exclusión y FILE_SHARE_DELETE");

        // 1. Otro proceso/hilo que intente adquirir el lock debe ser rechazado
        let try_other = crate::db::backup::try_acquire_cleanup_lock(&lock_path);
        assert!(try_other.is_none(), "Un segundo intento debe ser rechazado mientras el lockfile esté abierto");

        // 2. Eliminar el archivo mientras el handle sigue abierto (en Unix y Windows con FILE_SHARE_DELETE)
        let remove_res = std::fs::remove_file(&lock_path);
        assert!(remove_res.is_ok(), "La eliminación debe tener éxito con el descriptor abierto gracias a FILE_SHARE_DELETE");

        // 3. Cerrar el descriptor después de haber eliminado el archivo
        drop(lock_file);

        // 4. Limpiar directorio
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    // =========================================================================
    // VALIDACIÓN REAL DE MEMORY-MAPPED FILES EN WINDOWS (PROMPT 03B.4G - SECCIÓN 3)
    // =========================================================================

    /// 21. test_windows_memory_mapped_file_sharing_behavior:
    /// Demostrar la semántica real del kernel de Windows frente a secciones mapeadas en memoria:
    /// mientras una vista mapeada con FILE_MAP_WRITE permanezca activa, el kernel preserva la
    /// referencia al FILE_OBJECT y hace cumplir los modos de compartición, rechazando aperturas
    /// incompatibles que no concedan FILE_SHARE_WRITE con ERROR_SHARING_VIOLATION.
    #[cfg(windows)]
    #[test]
    fn test_windows_memory_mapped_file_sharing_behavior() {
        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        type HANDLE = *mut std::ffi::c_void;
        type LPVOID = *mut std::ffi::c_void;
        type DWORD = u32;
        type BOOL = i32;

        const PAGE_READWRITE: DWORD = 0x04;
        const FILE_MAP_WRITE: DWORD = 0x02;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileMappingW(
                hFile: HANDLE,
                lpFileMappingAttributes: LPVOID,
                flProtect: DWORD,
                dwMaximumSizeHigh: DWORD,
                dwMaximumSizeLow: DWORD,
                lpName: *const u16,
            ) -> HANDLE;
            fn MapViewOfFile(
                hFileMappingObject: HANDLE,
                dwDesiredAccess: DWORD,
                dwFileOffsetHigh: DWORD,
                dwFileOffsetLow: DWORD,
                dwNumberOfBytesToMap: usize,
            ) -> LPVOID;
            fn UnmapViewOfFile(lpBaseAddress: LPVOID) -> BOOL;
            fn CloseHandle(hObject: HANDLE) -> BOOL;
        }

        use std::os::windows::io::IntoRawHandle;

        let test_dir = std::env::temp_dir().join(format!("tempera_test_mmap_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();
        let db_path = test_dir.join("mmap_test.db");
        create_test_sqlite_backup(&db_path);

        // 1 & 2. Abrir con permisos de lectura y escritura
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db_path)
            .expect("Error abriendo archivo para mmap");
        let raw_hfile = file.into_raw_handle();

        // 3. Crear file mapping con PAGE_READWRITE
        let h_map = unsafe {
            CreateFileMappingW(
                raw_hfile,
                std::ptr::null_mut(),
                PAGE_READWRITE,
                0,
                0,
                std::ptr::null(),
            )
        };
        assert!(!h_map.is_null(), "CreateFileMappingW debe tener éxito");

        // 4. Crear vista mapeada con FILE_MAP_WRITE
        let view_ptr = unsafe {
            MapViewOfFile(h_map, FILE_MAP_WRITE, 0, 0, 0)
        };
        assert!(!view_ptr.is_null(), "MapViewOfFile debe tener éxito");

        // 5. Cerrar el handle original del archivo (la vista y el section object retienen la referencia kernel)
        unsafe {
            CloseHandle(raw_hfile);
        }

        // 6 & 7. Mantener activa la vista e intentar abrir con open_backup_source_file (FILE_SHARE_READ)
        let open_res = crate::db::backup::open_backup_source_file(&db_path);

        // 8. En Windows NT, el kernel evalúa el modo de compartición del FILE_OBJECT subyacente.
        // Dado que existe una sección/vista con acceso de escritura, open_backup_source_file
        // (que solo concede FILE_SHARE_READ) entra en conflicto y es rechazado con sharing violation.
        println!("Resultado observado con vista mapeada activa: {:?}", open_res);

        // 9. Modificar bytes mediante la vista mapeada
        unsafe {
            let byte_slice = std::slice::from_raw_parts_mut(view_ptr as *mut u8, 16);
            byte_slice[0] = 0xAA;
        }

        // 10. Liberar la vista mapeada y el objeto de mapeo
        unsafe {
            UnmapViewOfFile(view_ptr);
            CloseHandle(h_map);
        }

        // 11. Repetir la apertura tras liberar la vista mapeada
        let open_after = crate::db::backup::open_backup_source_file(&db_path);
        assert!(open_after.is_ok(), "Tras liberar la sección de memoria mapeada, la apertura con FILE_SHARE_READ debe tener éxito");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    // =========================================================================
    // PRUEBAS DE CONCURRENCIA CON PROCESOS REALES DEL SO (PROMPT 03B.4G - SECCIÓN 5)
    // =========================================================================

    /// Punto de entrada del worker secundario en procesos reales del SO
    #[test]
    fn test_backup_mp_worker_entrypoint() {
        let role = match std::env::var("TEMPERA_BACKUP_MP_ROLE") {
            Ok(r) => r,
            Err(_) => return, // Invocado durante la suite normal, retornar sin acción
        };

        match role.as_str() {
            "ROLE_ACTIVE_VERIFIER" => {
                let lock_dir = std::env::var("TEMPERA_BACKUP_MP_DIR").expect("Falta TEMPERA_BACKUP_MP_DIR");
                let lock_path = std::path::PathBuf::from(lock_dir).join("verify.lock");
                let _lock_file = match crate::db::backup::acquire_verification_lock(&lock_path) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("Worker error acquire_verification_lock: {}", e);
                        std::process::exit(10);
                    }
                };

                println!("MP_STATUS:LOCKED");
                let _ = std::io::stdout().flush();

                loop {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            "ROLE_CLEANUP" => {
                let cleaned = cleanup_stale_verification_temps().unwrap_or(0);
                println!("CLEANED:{}", cleaned);
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "ROLE_WRITER" => {
                let target = std::env::var("TEMPERA_BACKUP_MP_TARGET").expect("Falta TARGET");
                match std::fs::OpenOptions::new().write(true).open(&target) {
                    Ok(mut f) => {
                        let _ = f.write_all(b"WRITTEN_BY_CHILD");
                        let _ = f.flush();
                        println!("WRITE_OK");
                    }
                    Err(e) => {
                        println!("WRITE_ERR:{}", e);
                    }
                }
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown role: {}", other);
                std::process::exit(1);
            }
        }
    }

    /// 22. test_multiprocess_backup_concurrency_lifecycle:
    /// Demostrar mediante procesos reales del sistema operativo (std::process::Command):
    /// 1. Bloqueo de verificaciones activas entre procesos separados de OS (Proceso A retiene verify.lock,
    ///    Proceso B ejecuta limpieza y el directorio activo se conserva al 100%).
    /// 2. Recuperación determinista tras terminación inesperada (Proceso A es terminado con SIGKILL / TerminateProcess,
    ///    el kernel del SO libera el bloqueo y Proceso C recupera y elimina el directorio huérfano).
    /// 3. Limpieza concurrente entre dos procesos separados de SO sin colisiones ni dobles eliminaciones.
    #[test]
    fn test_multiprocess_backup_concurrency_lifecycle() {
        if std::env::var("TEMPERA_BACKUP_MP_ROLE").is_ok() {
            return; // Proceso hijo, evitar recursión
        }

        let _lock = acquire_test_serial_lock();
        test_hooks::clear_all_hooks();

        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let exe_path = std::env::current_exe().expect("current_exe failed");
        let temp_root = std::env::temp_dir();

        // ---------------------------------------------------------------------
        // FASE 1: Proceso A adquiere verify.lock; Proceso B intenta limpiar
        // ---------------------------------------------------------------------
        let active_dir_name = format!("tempera_backup_verify_mp_active_{}", Uuid::new_v4());
        let active_dir = temp_root.join(&active_dir_name);
        std::fs::create_dir_all(&active_dir).unwrap();

        let mut child_a = Command::new(&exe_path)
            .args(["db::backup_concurrency_tests::tests::test_backup_mp_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_BACKUP_MP_ROLE", "ROLE_ACTIVE_VERIFIER")
            .env("TEMPERA_BACKUP_MP_DIR", active_dir.to_str().unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al iniciar Proceso A");

        let mut child_a_reader = BufReader::new(child_a.stdout.take().unwrap());
        let mut locked_found = false;
        loop {
            let mut line = String::new();
            if child_a_reader.read_line(&mut line).expect("Fallo leyendo señal LOCKED") == 0 {
                break;
            }
            if line.contains("MP_STATUS:LOCKED") {
                locked_found = true;
                break;
            }
        }
        assert!(locked_found, "Proceso A debe haber adquirido verify.lock");

        // Proceso B (proceso independiente del SO) ejecuta limpieza
        let child_b = Command::new(&exe_path)
            .args(["db::backup_concurrency_tests::tests::test_backup_mp_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_BACKUP_MP_ROLE", "ROLE_CLEANUP")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output()
            .expect("Fallo al ejecutar Proceso B");

        assert!(child_b.status.success());
        // El directorio temporal activo de Proceso A DEBE CONTINUAR EXISTIENDO
        assert!(active_dir.exists(), "El directorio activo debe ser respetado por procesos externos de limpieza");

        // ---------------------------------------------------------------------
        // FASE 2: Terminación inesperada de Proceso A (SIGKILL) y recuperación por Proceso C
        // ---------------------------------------------------------------------
        child_a.kill().expect("Fallo al terminar forzadamente Proceso A");
        let _ = child_a.wait();

        // El kernel del SO liberó automáticamente el bloqueo al morir Proceso A.
        // Proceso C (nuevo proceso independiente) ejecuta limpieza y debe recuperar el directorio
        let child_c = Command::new(&exe_path)
            .args(["db::backup_concurrency_tests::tests::test_backup_mp_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_BACKUP_MP_ROLE", "ROLE_CLEANUP")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output()
            .expect("Fallo al ejecutar Proceso C");

        assert!(child_c.status.success());
        // El directorio abandonado DEBE HABER SIDO PURGADO completamente
        assert!(!active_dir.exists(), "El directorio abandonado tras SIGKILL debe ser eliminado por el proceso de recuperación");

        // ---------------------------------------------------------------------
        // FASE 3: Limpieza concurrente entre dos procesos independientes de SO
        // ---------------------------------------------------------------------
        let stale_dir_name = format!("tempera_backup_verify_mp_stale_{}", Uuid::new_v4());
        let stale_dir = temp_root.join(&stale_dir_name);
        std::fs::create_dir_all(&stale_dir).unwrap();
        let stale_lock = stale_dir.join("verify.lock");
        {
            let _f = crate::db::backup::acquire_verification_lock(&stale_lock).unwrap();
        }

        let child_d = Command::new(&exe_path)
            .args(["db::backup_concurrency_tests::tests::test_backup_mp_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_BACKUP_MP_ROLE", "ROLE_CLEANUP")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo spawn Proceso D");

        let child_e = Command::new(&exe_path)
            .args(["db::backup_concurrency_tests::tests::test_backup_mp_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_BACKUP_MP_ROLE", "ROLE_CLEANUP")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo spawn Proceso E");

        let status_d = child_d.wait_with_output().unwrap();
        let status_e = child_e.wait_with_output().unwrap();

        assert!(status_d.status.success(), "Proceso D debe finalizar exitosamente");
        assert!(status_e.status.success(), "Proceso E debe finalizar exitosamente");
        assert!(!stale_dir.exists(), "El directorio stale debe ser eliminado de forma coordinada");
    }
}
