use rusqlite::Connection;
use crate::error::TemperaResult;

const MIGRATION_001_SQL: &str = include_str!("../../migrations/001_initial_schema.sql");

pub fn run_migrations(conn: &mut Connection) -> TemperaResult<()> {
    // 1. Asegurar tabla de control de migraciones
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            checksum TEXT NOT NULL
        )",
        [],
    )?;

    // 2. Comprobar si migración 1 ya fue aplicada
    let already_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !already_applied {
        log::info!("Aplicando migración inicial 001_initial_schema...");
        
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_001_SQL)?;

        // Registrar migración aplicada
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
            (1, "001_initial_schema", "initial_v1_sha256"),
        )?;

        // Semillado inicial seguro (Configuraciones iniciales y cuenta Superadmin por defecto)
        seed_initial_data(&tx)?;

        tx.commit()?;
        log::info!("Migración 001 aplicada con éxito.");
    }

    Ok(())
}

fn seed_initial_data(tx: &rusqlite::Transaction) -> TemperaResult<()> {
    // 1. Ajustes del sistema iniciales
    tx.execute(
        "INSERT OR IGNORE INTO system_settings (key, value, value_type, description, category) VALUES
        ('app_name', 'TEMPERA', 'string', 'Nombre del sistema de control', 'general'),
        ('temperature_unit', 'C', 'string', 'Unidad de temperatura por defecto (C/F)', 'general'),
        ('auto_backup_enabled', 'true', 'boolean', 'Habilitar copias de seguridad automáticas diarias', 'backup'),
        ('auto_backup_hour', '23:00', 'string', 'Hora de ejecución de backup automático', 'backup'),
        ('sound_alerts_enabled', 'true', 'boolean', 'Emitir alerta sonora en mediciones críticas', 'alerts')",
        [],
    )?;

    // 2. Usuario Superadmin inicial (password por defecto hash seguro para inicialización)
    // Hash SHA256 de "admin123" para inicio seguro inicial:
    let default_pass_hash = "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa82280f1a30e7906";
    let admin_id = "usr-admin-001";
    tx.execute(
        "INSERT OR IGNORE INTO users (id, username, full_name, email, password_hash, role) 
         VALUES (?1, 'superadmin', 'Administrador Principal TEMPERA', 'admin@tempera.local', ?2, 'superadmin')",
        (admin_id, default_pass_hash),
    )?;

    // 3. Área de ejemplo inicial: "Farmacia y Cadena de Frío"
    let area_id = "area-farmacia-01";
    tx.execute(
        "INSERT OR IGNORE INTO areas (id, name, code, description) 
         VALUES (?1, 'Cadena de Frío y Farmacia', 'AR-FARM-01', 'Área principal de conservación de biológicos y reactivos')",
        [area_id],
    )?;

    // 4. Equipo de ejemplo inicial: "Refrigerador de Biológicos #1"
    let equip_id = "eq-refri-bio-01";
    tx.execute(
        "INSERT OR IGNORE INTO equipment (id, area_id, name, code, brand, model, equipment_type) 
         VALUES (?1, ?2, 'Nevera de Biológicos 01', 'EQ-REF-01', 'ThermoScientific', 'TSX Series', 'refrigerator')",
        (equip_id, area_id),
    )?;

    // 5. Termómetro de ejemplo con rangos individuales configurados (2°C a 8°C norma OMS)
    let thermo_id = "th-sensor-sup-01";
    tx.execute(
        "INSERT OR IGNORE INTO thermometers (
            id, equipment_id, name, code, location_in_equipment,
            temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
            unit, calibration_offset
         ) VALUES (?1, ?2, 'Sensor Digital Bandeja Superior', 'TH-BIO-01', 'Bandeja Superior', 2.0, 3.0, 7.0, 8.0, 'C', 0.0)",
        (thermo_id, equip_id),
    )?;

    // 6. Horarios configurables de medición para este termómetro (ejemplo: 2 tomas diarias configuradas de forma editable)
    tx.execute(
        "INSERT OR IGNORE INTO measurement_schedules (id, thermometer_id, name, target_time, tolerance_minutes) 
         VALUES 
         ('sch-01', ?1, 'Toma Matutina', '08:00', 60),
         ('sch-02', ?1, 'Toma Vespertina', '16:00', 60)",
        [thermo_id],
    )?;

    // 7. Registro de auditoría del semillado
    tx.execute(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, details) 
         VALUES ('aud-seed-01', ?1, 'SYSTEM_INIT', 'database', 'Inicialización exitosa de base de datos TEMPERA v1')",
        [admin_id],
    )?;

    Ok(())
}
