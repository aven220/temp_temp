pub mod commands;
pub mod db;
pub mod error;
pub mod models;

use tauri::Manager;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use db::DbState;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            // 1. Directorio persistente de datos del usuario (fuera de la carpeta de instalación)
            let app_data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("./tempera_runtime_data"));

            log::info!("Directorio de datos persistentes TEMPERA: {:?}", app_data_dir);

            let db_state = DbState::new(&app_data_dir)
                .expect("Fallo crítico al inicializar base de datos SQLite");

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
                                Ok(cp) => {
                                    log::info!(
                                        "Checkpoint WAL TRUNCATE completado antes de salir: busy={}, frames={}/{}",
                                        cp.busy, cp.checkpointed_frames, cp.log_frames
                                    );
                                }
                                Err(e) => {
                                    log::error!("Error durante checkpoint de cierre seguro: {:?}", e);
                                }
                            }
                        }
                        app.exit(0);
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
        ])
        .run(tauri::generate_context!())
        .expect("Error al ejecutar la aplicación TEMPERA");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sqlite_in_memory_initialization_and_migrations() {
        let db = DbState::new_in_memory().expect("No se pudo iniciar SQLite in-memory");
        let conn = db.conn.lock().unwrap();

        let fk_enabled: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .expect("Fallo al leer PRAGMA foreign_keys");
        assert_eq!(fk_enabled, 1, "Foreign keys deben estar activadas");

        let migration_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM schema_migrations WHERE version = 1", [], |r| r.get(0))
            .expect("Fallo al consultar tabla de migraciones");
        assert_eq!(migration_count, 1, "La migración 1 debe estar aplicada");

        let areas_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM areas", [], |r| r.get(0))
            .unwrap();
        assert!(areas_count >= 1);
    }

    #[test]
    fn test_temperature_evaluation_logic() {
        let db = DbState::new_in_memory().expect("No se pudo iniciar SQLite");
        let conn = db.conn.lock().unwrap();

        let (_t_id, min_crit, max_crit): (String, f64, f64) = conn
            .query_row(
                "SELECT id, temp_min_critical, temp_max_critical FROM thermometers LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();

        assert_eq!(min_crit, 2.0);
        assert_eq!(max_crit, 8.0);
    }

    #[test]
    fn test_sqlite_write_checkpoint_truncate_reopen_cycle() {
        use uuid::Uuid;
        let test_dir = std::env::temp_dir().join(format!("tempera_test_{}", Uuid::new_v4()));
        let db_file = test_dir.join("tempera_persist_test.db");
        let backup_dir = test_dir.join("backups");

        // 1. Crear e inicializar instancia de base de datos en disco (modo WAL activo)
        {
            let db = DbState::new_at_path(db_file.clone(), backup_dir.clone())
                .expect("Error al inicializar DbState en disco temporal");

            // Verificar que no está cerrándose al inicio
            assert!(!db.is_shutting_down(), "El estado inicial no debe ser closing");

            // 2. Realizar escrituras de prueba dentro del WAL
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO temperature_records (
                    id, thermometer_id, user_id, measured_temperature, calibration_applied,
                    final_temperature, status, recorded_at, measurement_type, notes
                ) VALUES (?1, 'th-sensor-sup-01', 'usr-admin-001', 4.5, 0.0, 4.5, 'optimal', '2026-11-24T20:00:00Z', 'manual', 'Prueba Ciclo Cierre')",
                ["rec-test-shutdown-001"],
            ).expect("Error al escribir registro de prueba");
            drop(conn);

            // 3. Ejecutar safe_shutdown() con checkpoint TRUNCATE
            let cp_res = db.safe_shutdown().expect("Fallo durante safe_shutdown");
            assert_eq!(cp_res.busy, 0, "El checkpoint debe completarse sin bloqueo (busy == 0)");
            assert!(db.is_shutting_down(), "is_shutting_down debe retornar true tras safe_shutdown");
        } // Se descartan todas las referencias y conexione previa

        // 4. Reapertura de la base de datos con una nueva conexión independiente
        {
            let db_reopened = DbState::new_at_path(db_file.clone(), backup_dir)
                .expect("Error al reabrir DbState desde el archivo de disco");

            let conn_reopened = db_reopened.conn.lock().unwrap();

            // 5. Verificar integridad de SQLite
            let integrity: String = conn_reopened
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .expect("Error al ejecutar PRAGMA integrity_check");
            assert_eq!(integrity, "ok", "PRAGMA integrity_check debe responder 'ok'");

            // 6. Verificar que los datos escritos antes del cierre están intactos
            let (temp, notes): (f64, Option<String>) = conn_reopened
                .query_row(
                    "SELECT final_temperature, notes FROM temperature_records WHERE id = 'rec-test-shutdown-001'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("No se encontró el registro escrito antes del checkpoint");

            assert_eq!(temp, 4.5);
            assert_eq!(notes.as_deref(), Some("Prueba Ciclo Cierre"));
        }

        // Limpiar directorio temporal
        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
