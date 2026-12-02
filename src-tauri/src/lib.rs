pub mod auth;
pub mod commands;
pub mod db;
pub mod error;
pub mod models;

use tauri::Manager;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use db::{DbState, ShutdownReport};

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            // 1. Obtener ubicaciones de almacenamiento:
            // - Local AppData (%LOCALAPPDATA% en Windows): ubicación activa, local al equipo, sin sincronización por red
            // - Roaming AppData (%APPDATA% en Windows): ubicación previa, usada para migración segura e idempotente si existiese
            let app_local_dir = app
                .path()
                .app_local_data_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("./tempera_runtime_local"));

            let app_roaming_dir = app.path().app_data_dir().ok();

            log::info!("Directorio activo Local AppData: {:?}", app_local_dir);
            log::info!("Directorio de comprobación Roaming AppData: {:?}", app_roaming_dir);

            let db_state = match DbState::new_with_migration(app_roaming_dir.as_deref(), &app_local_dir) {
                Ok(state) => state,
                Err(crate::error::TemperaError::Conflict(msg)) => {
                    log::warn!("Instancia secundaria detectada: {}. Saliendo para preservar instancia única.", msg);
                    app.handle().exit(0);
                    return Ok(());
                }
                Err(e) => panic!("Fallo crítico al inicializar base de datos SQLite en Local AppData: {}", e),
            };

            app.manage(db_state);

            // 2. Configuración de la Bandeja del Sistema (System Tray para Windows)
            let show_item = MenuItemBuilder::with_id("show", "Abrir TEMPERA").build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Cerrar aplicación").build(app)?;
            let tray_menu = MenuBuilder::new(app)
                .items(&[&show_item, &quit_item])
                .build()?;

            let tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("TEMPERA — Control de Temperaturas")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        log::info!("Cierre controlado solicitado desde la bandeja del sistema.");
                        if let Some(db_state) = app.try_state::<DbState>() {
                            match db_state.safe_shutdown() {
                                ShutdownReport::Success { busy, log_frames, checkpointed_frames } => {
                                    log::info!(
                                        "Apagado limpio exitoso: busy={}, checkpointed={}/{}",
                                        busy, checkpointed_frames, log_frames
                                    );
                                    app.exit(0);
                                }
                                ShutdownReport::BusyTimeout { busy, log_frames, checkpointed_frames, attempts } => {
                                    log::warn!(
                                        "Apagado con advertencia: persisten lectores ocupados (busy={}) tras {} intentos. Frames en log WAL: {}, checkpointed: {}. El WAL mantendrá la integridad en la reapertura.",
                                        busy, attempts, log_frames, checkpointed_frames
                                    );
                                    app.exit(0);
                                }
                                ShutdownReport::DatabaseError(err) => {
                                    log::error!("Fallo crítico de SQLite durante el apagado: {}", err);
                                    app.exit(1);
                                }
                            }
                        } else {
                            app.exit(0);
                        }
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                    }
                });

            // Si hay icono de ventana disponible, asociarlo al tray
            if let Some(icon) = app.default_window_icon() {
                let _ = tray_builder.icon(icon.clone()).build(app)?;
            } else {
                let _ = tray_builder.build(app)?;
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            // Minimización controlada a la bandeja al presionar 'X'
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::temperature::record_temperature,
            commands::temperature::get_recent_records,
            commands::equipment::get_areas,
            commands::equipment::get_equipment_by_area,
            commands::equipment::get_thermometers,
            commands::system::get_system_stats,
            commands::system::get_recent_incidents,
            commands::system::get_recent_audits,
            commands::system::trigger_backup,
            commands::system::check_backup_integrity,
            commands::auth::get_bootstrap_status,
            commands::auth::execute_system_bootstrap,
            commands::auth::verify_credentials,
            commands::auth::login,
            commands::auth::validate_session,
            commands::auth::logout,
            commands::auth::change_password,
            commands::rbac::get_roles,
            commands::rbac::get_permissions_catalog,
            commands::rbac::get_user_authorization,
            commands::rbac::assign_user_role,
            commands::rbac::assign_user_scope,
            commands::rbac::revoke_user_scope,
            commands::rbac::get_authorization_history,
            commands::rbac::revoke_user_role,
            commands::rbac::update_role_permissions,
        ])
        .run(tauri::generate_context!())
        .expect("Error al ejecutar la aplicación TEMPERA");
}

#[cfg(test)]
mod tests {
    use super::*;
    use db::{migrate_storage_if_needed, ShutdownReport};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use uuid::Uuid;

    // 1. Escritura y cierre normal; 2. Reapertura de la base física y recuperación; 7. Integridad SQLite
    #[test]
    fn test_sqlite_lifecycle_write_checkpoint_reopen_and_integrity() {
        let test_dir = std::env::temp_dir().join(format!("tempera_test_lc_{}", Uuid::new_v4()));
        let db_file = test_dir.join("tempera_lifecycle.db");
        let backup_dir = test_dir.join("backups");

        // 1. Escritura inicial en disco con WAL activo (escribiendo en la tabla operativa measurement_readings del modelo 002)
        {
            let db = DbState::new_at_path(db_file.clone(), backup_dir.clone())
                .expect("Error al inicializar DbState en disco temporal");

            let res = db.with_write_conn(|conn| {
                conn.execute(
                    "INSERT INTO measurement_readings (
                        id, measurement_point_id, obligation_id, reading_origin, taken_at_utc,
                        raw_temperature, applied_offset, final_temperature, calibration_status,
                        thermal_evaluation, notes, taken_by_user_id
                    ) VALUES (
                        ?1, 'th-sensor-sup-01', NULL, 'EXTRAORDINARY', '2026-11-24T21:00:00Z',
                        4.8, 0.0, 4.8, 'UNDOCUMENTED',
                        'OPTIMAL', 'Registro Ciclo Normal', 'usr-admin-001'
                    )",
                    ["rec-test-normal-001"],
                )?;
                Ok(())
            });
            assert!(res.is_ok(), "La escritura en estado activo debe completarse: {:?}", res.err());

            // Cierre normal
            let shutdown_rep = db.safe_shutdown();
            match shutdown_rep {
                ShutdownReport::Success { busy, .. } => assert_eq!(busy, 0, "busy debe ser 0 en cierre normal"),
                _ => panic!("El cierre normal debe retornar ShutdownReport::Success"),
            }
        }

        // 2 y 7. Reapertura de base física e integridad
        {
            let db_reopened = DbState::new_at_path(db_file.clone(), backup_dir)
                .expect("Error al reabrir DbState desde el archivo de disco");

            db_reopened.with_read_conn(|conn| {
                let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
                assert_eq!(integrity, "ok", "PRAGMA integrity_check debe ser 'ok' tras reapertura");

                let (temp, notes): (f64, Option<String>) = conn.query_row(
                    "SELECT final_temperature, notes FROM measurement_readings WHERE id = 'rec-test-normal-001'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                assert_eq!(temp, 4.8);
                assert_eq!(notes.as_deref(), Some("Registro Ciclo Normal"));
                Ok(())
            }).expect("Error al verificar registros tras reapertura");
        }

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    // 3. Intento de escritura después de activar el cierre (debe ser rechazado atómicamente por with_write_conn)
    #[test]
    fn test_reject_write_after_shutdown_initiated() {
        let db = DbState::new_in_memory().expect("No se pudo iniciar SQLite in-memory");

        // Ejecutar shutdown
        let rep = db.safe_shutdown();
        assert!(matches!(rep, ShutdownReport::Success { .. }));
        assert!(db.is_shutting_down());

        // Intentar escribir después del cierre
        let write_res = db.with_write_conn(|conn| {
            conn.execute("INSERT INTO areas (id, name, code) VALUES ('a-test', 'Test', 'T-01')", [])?;
            Ok(())
        });

        assert!(write_res.is_err(), "Toda escritura posterior al shutdown debe ser rechazada");
        let err_msg = write_res.unwrap_err().to_string();
        assert!(err_msg.contains("cierre controlado"), "El mensaje de error debe indicar cierre controlado");
    }

    // 4. Concurrencia real: Operación de escritura en curso cuando comienza el apagado
    #[test]
    fn test_concurrent_write_in_progress_completes_before_shutdown_checkpoint() {
        let test_dir = std::env::temp_dir().join(format!("tempera_test_conc_{}", Uuid::new_v4()));
        let db_file = test_dir.join("tempera_conc.db");
        let backup_dir = test_dir.join("backups");

        let db = Arc::new(DbState::new_at_path(db_file.clone(), backup_dir.clone()).expect("Error init"));
        let db_writer = Arc::clone(&db);

        // Hilo de escritura que retiene la conexión brevemente simulando una transacción
        let writer_handle = thread::spawn(move || {
            db_writer.with_write_conn(|conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "INSERT INTO areas (id, name, code) VALUES ('area-conc-01', 'Área Concurrente', 'AR-CONC-01')",
                    [],
                )?;
                thread::sleep(Duration::from_millis(150));
                tx.commit()?;
                Ok("Escritura en curso completada")
            })
        });

        // Esperar brevemente para asegurar que el escritor ya adquirió el lock
        thread::sleep(Duration::from_millis(30));

        // El hilo principal inicia el shutdown mientras la transacción está activa
        let rep = db.safe_shutdown();
        assert!(matches!(rep, ShutdownReport::Success { .. }));

        // La escritura en curso debió haber completado exitosamente antes de que el checkpoint la consolidara
        let write_outcome = writer_handle.join().unwrap();
        assert!(write_outcome.is_ok());

        // Reapertura y verificación de que el área escrita concurrentemente existe
        let db_reopened = DbState::new_at_path(db_file, backup_dir).expect("Error reabrir");
        db_reopened.with_read_conn(|conn| {
            let count: i64 = conn.query_row("SELECT COUNT(1) FROM areas WHERE id = 'area-conc-01'", [], |r| r.get(0))?;
            assert_eq!(count, 1, "El registro escrito en la transacción concurrente debe estar guardado");
            Ok(())
        }).unwrap();

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    // 5 y 6. Checkpoint ocupado, reintentos y política de agotamiento BusyTimeout
    #[test]
    fn test_checkpoint_busy_retries_and_busy_timeout_outcome() {
        let test_dir = std::env::temp_dir().join(format!("tempera_test_busy_{}", Uuid::new_v4()));
        let db_file = test_dir.join("tempera_busy.db");
        let backup_dir = test_dir.join("backups");

        let db = DbState::new_at_path(db_file.clone(), backup_dir.clone()).expect("Error init");

        // Insertar registros para generar actividad WAL
        db.with_write_conn(|conn| {
            conn.execute(
                "INSERT INTO areas (id, name, code) VALUES ('a-busy', 'Área Busy', 'A-BUSY')",
                [],
            )?;
            Ok(())
        }).unwrap();

        // Abrir una conexión secundaria independiente que mantiene una transacción de lectura abierta bloqueando el truncate
        let reader_conn = rusqlite::Connection::open(&db_file).unwrap();
        reader_conn.execute("BEGIN DEFERRED", []).unwrap();
        let _: i64 = reader_conn.query_row("SELECT COUNT(1) FROM areas", [], |r| r.get(0)).unwrap();

        // Ahora invocar safe_shutdown() en la conexión principal.
        // Debido al reader bloqueando el WAL, wal_checkpoint(TRUNCATE) retornará busy=1 en todos sus intentos
        let rep = db.safe_shutdown();

        match rep {
            ShutdownReport::BusyTimeout { busy, attempts, .. } => {
                assert_eq!(busy, 1, "busy debe ser 1 debido a la transacción de lectura concurrente activa");
                assert_eq!(attempts, 5, "Debe agotar los 5 intentos configurados antes de reportar BusyTimeout");
            }
            _ => panic!("Se esperaba ShutdownReport::BusyTimeout"),
        }

        // Liberar el lector
        reader_conn.execute("COMMIT", []).unwrap();
        drop(reader_conn);

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    // 8 y 9. Migración de ubicación de la base y conservación de datos ante fallos
    #[test]
    fn test_storage_migration_success_and_failure_safety() {
        let test_root = std::env::temp_dir().join(format!("tempera_test_mig_{}", Uuid::new_v4()));
        let roaming_dir = test_root.join("RoamingAppData");
        let local_dir = test_root.join("LocalAppData");

        let old_tempera_dir = roaming_dir.join("tempera");
        std::fs::create_dir_all(&old_tempera_dir).unwrap();
        let old_db_file = old_tempera_dir.join("tempera_data.db");

        // Crear base previa en Roaming con datos
        {
            let conn = rusqlite::Connection::open(&old_db_file).unwrap();
            conn.execute("CREATE TABLE test_data (val TEXT)", []).unwrap();
            conn.execute("INSERT INTO test_data VALUES ('dato-roaming-previo')", []).unwrap();
        }

        // 8. Migración exitosa de Roaming a Local
        let migrated_path = migrate_storage_if_needed(Some(&roaming_dir), &local_dir)
            .expect("La migración a Local AppData debe completarse exitosamente");

        assert!(migrated_path.exists());
        assert!(migrated_path.starts_with(&local_dir));

        // Verificar que los datos migraron intactos
        {
            let conn = rusqlite::Connection::open(&migrated_path).unwrap();
            let val: String = conn.query_row("SELECT val FROM test_data", [], |r| r.get(0)).unwrap();
            assert_eq!(val, "dato-roaming-previo");
        }

        // Verificar que la base original en Roaming fue renombrada a .bak y no eliminada silenciosamente
        let backup_in_roaming = roaming_dir.join("tempera").join("tempera_data.db.migrated_to_local.bak");
        assert!(backup_in_roaming.exists(), "La base original en Roaming debe conservarse como .bak");
        assert!(!old_db_file.exists(), "El archivo activo original ya no debe existir con el nombre antiguo");

        // 9. Comprobar idempotencia: una segunda ejecución detecta que Local ya existe y no hace nada
        let second_run_path = migrate_storage_if_needed(Some(&roaming_dir), &local_dir).unwrap();
        assert_eq!(migrated_path, second_run_path);

        let _ = std::fs::remove_dir_all(&test_root);
    }
}
