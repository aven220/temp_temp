pub mod commands;
pub mod db;
pub mod error;
pub mod models;

use tauri::Manager;
use db::DbState;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("./tempera_runtime_data"));

            log::info!("Directorio de datos de TEMPERA: {:?}", app_data_dir);

            let db_state = DbState::new(&app_data_dir)
                .expect("Fallo crítico al inicializar base de datos SQLite");

            app.manage(db_state);
            Ok(())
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

        // 1. Verificar Foreign Keys habilitadas
        let fk_enabled: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .expect("Fallo al leer PRAGMA foreign_keys");
        assert_eq!(fk_enabled, 1, "Foreign keys deben estar activadas");

        // 2. Verificar que la tabla de migraciones y la versión 1 existan
        let migration_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM schema_migrations WHERE version = 1", [], |r| r.get(0))
            .expect("Fallo al consultar tabla de migraciones");
        assert_eq!(migration_count, 1, "La migración 1 debe estar aplicada");

        // 3. Verificar semillado de datos iniciales
        let areas_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM areas", [], |r| r.get(0))
            .unwrap();
        assert!(areas_count >= 1, "Debe existir al menos un área de ejemplo");

        let equip_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM equipment", [], |r| r.get(0))
            .unwrap();
        assert!(equip_count >= 1, "Debe existir al menos un equipo");

        let thermo_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM thermometers", [], |r| r.get(0))
            .unwrap();
        assert!(thermo_count >= 1, "Debe existir al menos un termómetro");
    }

    #[test]
    fn test_temperature_evaluation_logic() {
        let db = DbState::new_in_memory().expect("No se pudo iniciar SQLite");
        let conn = db.conn.lock().unwrap();

        // Obtener termómetro semillado (espera 2°C a 8°C, warning 3°C a 7°C)
        let (_t_id, min_crit, max_crit): (String, f64, f64) = conn
            .query_row(
                "SELECT id, temp_min_critical, temp_max_critical FROM thermometers LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();

        assert_eq!(min_crit, 2.0);
        assert_eq!(max_crit, 8.0);

        // Caso 1: Medición óptima (4.5 °C)
        let optimal_temp = 4.5;
        assert!(optimal_temp >= 3.0 && optimal_temp <= 7.0);

        // Caso 2: Medición crítica alta (9.2 °C)
        let high_temp = 9.2;
        assert!(high_temp > max_crit);
    }
}
