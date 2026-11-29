use rusqlite::Connection;
use sha2::{Digest, Sha256};
use crate::error::{TemperaError, TemperaResult};

const MIGRATION_001_SQL: &str = include_str!("../../migrations/001_initial_schema.sql");
const MIGRATION_002_SQL: &str = include_str!("../../migrations/002_definitive_model.sql");
const MIGRATION_003_SQL: &str = include_str!("../../migrations/003_auth_security_subsystem.sql");
const MIGRATION_004_SQL: &str = include_str!("../../migrations/004_rbac_subsystem.sql");
const MIGRATION_005_SQL: &str = include_str!("../../migrations/005_location_history_temporal_integrity.sql");

pub fn run_migrations(conn: &mut Connection) -> TemperaResult<()> {
    // 1. Asegurar tabla de control de versiones de esquema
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
    let v1_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !v1_applied {
        log::info!("Aplicando migración inicial 001_initial_schema...");
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_001_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
            (1, "001_initial_schema", "initial_v1_sha256"),
        )?;
        seed_initial_data_v1(&tx)?;
        tx.commit()?;
        log::info!("Migración 001 aplicada con éxito.");
    }

    // 3. Comprobar si migración 2 ya fue aplicada
    let v2_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 2",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !v2_applied {
        log::info!("Aplicando migración definitiva 002_definitive_model...");
        apply_migration_002(conn)?;
        log::info!("Migración 002 aplicada y verificada con éxito.");
    }

    // 4. Comprobar si migración 3 ya fue aplicada
    let v3_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 3",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !v3_applied {
        log::info!("Aplicando migración de seguridad 003_auth_security_subsystem...");
        apply_migration_003(conn)?;
        log::info!("Migración 003 aplicada y verificada con éxito.");
    }

    // 5. Comprobar si migración 4 ya fue aplicada
    let v4_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 4",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !v4_applied {
        log::info!("Aplicando migración RBAC 004_rbac_subsystem...");
        apply_migration_004(conn)?;
        log::info!("Migración 004 aplicada y verificada con éxito.");
    }

    // 6. Comprobar si migración 5 ya fue aplicada
    let v5_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 5",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false);

    if !v5_applied {
        log::info!("Validando datos preexistentes y aplicando migración 005_location_history_temporal_integrity...");
        let tx = conn.transaction()?;
        validate_preexisting_location_history(&tx)?;
        tx.execute_batch(MIGRATION_005_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
            (5, "005_location_history_temporal_integrity", "v5_temporal_integrity_sha256"),
        )?;
        tx.commit()?;
        log::info!("Migración 005 aplicada y verificada con éxito.");
    }

    Ok(())
}

/// Valida la integridad estricta de todos los registros preexistentes en equipment_location_history
/// antes de aplicar la migración 005. Si existe algún registro incompatible (fechas invertidas,
/// fechas iguales, solapamientos, múltiples intervalos abiertos, valores nulos, formatos temporales
/// inconsistentes o relaciones rotas), la validación aborta con diagnóstico detallado e identificable.
pub fn validate_preexisting_location_history(tx: &rusqlite::Transaction) -> TemperaResult<()> {
    if !table_exists_tx(tx, "equipment_location_history")? {
        return Ok(());
    }

    // 1. Valores NULL o vacíos en campos obligatorios
    let null_counts: i64 = tx.query_row(
        "SELECT COUNT(1) FROM equipment_location_history 
         WHERE id IS NULL OR id = '' 
            OR equipment_id IS NULL OR equipment_id = '' 
            OR area_id IS NULL OR area_id = '' 
            OR assigned_from_utc IS NULL OR assigned_from_utc = ''",
        [],
        |r| r.get(0),
    )?;
    if null_counts > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron {} registros con valores NULL o vacíos en campos obligatorios",
            null_counts
        )));
    }

    // 2. Relaciones con equipos o áreas inexistentes
    let orphan_eq: i64 = tx.query_row(
        "SELECT COUNT(1) FROM equipment_location_history loc 
         LEFT JOIN equipment e ON loc.equipment_id = e.id 
         WHERE e.id IS NULL",
        [],
        |r| r.get(0),
    )?;
    if orphan_eq > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron {} registros con equipment_id inexistente en tabla equipment",
            orphan_eq
        )));
    }

    let orphan_area: i64 = tx.query_row(
        "SELECT COUNT(1) FROM equipment_location_history loc 
         LEFT JOIN areas a ON loc.area_id = a.id 
         WHERE a.id IS NULL",
        [],
        |r| r.get(0),
    )?;
    if orphan_area > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron {} registros con area_id inexistente en tabla areas",
            orphan_area
        )));
    }

    // 3. Fechas invertidas o iguales en SQL
    let inverted_count: i64 = tx.query_row(
        "SELECT COUNT(1) FROM equipment_location_history 
         WHERE assigned_to_utc IS NOT NULL AND assigned_to_utc <= assigned_from_utc",
        [],
        |r| r.get(0),
    )?;
    if inverted_count > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron {} registros con fechas invertidas o iguales (assigned_to_utc <= assigned_from_utc)",
            inverted_count
        )));
    }

    // 4. Múltiples intervalos abiertos simultáneos para un mismo equipo
    let multi_open: i64 = tx.query_row(
        "SELECT COUNT(1) FROM (
             SELECT equipment_id FROM equipment_location_history 
             WHERE assigned_to_utc IS NULL 
             GROUP BY equipment_id 
             HAVING COUNT(1) > 1
         )",
        [],
        |r| r.get(0),
    )?;
    if multi_open > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron {} equipos con múltiples intervalos abiertos simultáneos (assigned_to_utc IS NULL)",
            multi_open
        )));
    }

    // 5. Intervalos superpuestos para un mismo equipo en SQL
    let overlap_count: i64 = tx.query_row(
        "SELECT COUNT(1) FROM equipment_location_history a
         JOIN equipment_location_history b ON a.equipment_id = b.equipment_id AND a.id != b.id
         WHERE a.assigned_from_utc < COALESCE(b.assigned_to_utc, '9999-12-31T23:59:59Z')
           AND COALESCE(a.assigned_to_utc, '9999-12-31T23:59:59Z') > b.assigned_from_utc",
        [],
        |r| r.get(0),
    )?;
    if overlap_count > 0 {
        return Err(TemperaError::Validation(format!(
            "ERR_MIGRATION_005_PRECHECK: Se detectaron intervalos temporales superpuestos para un mismo equipo ({} colisiones)",
            overlap_count
        )));
    }

    // 6. Validación exhaustiva de formatos temporales y normalización UTC en Rust
    let mut stmt = tx.prepare(
        "SELECT id, equipment_id, assigned_from_utc, assigned_to_utc 
         FROM equipment_location_history 
         ORDER BY equipment_id, assigned_from_utc"
    )?;

    #[allow(dead_code)]
    struct RawInterval {
        id: String,
        equipment_id: String,
        from_str: String,
        to_str: Option<String>,
        from_dt: chrono::DateTime<chrono::Utc>,
        to_dt: Option<chrono::DateTime<chrono::Utc>>,
    }

    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;

    let mut intervals = Vec::new();
    for row_res in rows {
        let (id, eq_id, from_s, to_s) = row_res?;

        // Validar que assigned_from_utc cumpla formato canónico UTC terminado en 'Z'
        if !from_s.ends_with('Z') {
            return Err(TemperaError::Validation(format!(
                "ERR_MIGRATION_005_PRECHECK: assigned_from_utc en registro {} no cumple formato UTC canónico terminado en 'Z': '{}'",
                id, from_s
            )));
        }

        let from_dt = chrono::DateTime::parse_from_rfc3339(&from_s)
            .map_err(|e| TemperaError::Validation(format!(
                "ERR_MIGRATION_005_PRECHECK: Formato temporal inválido en assigned_from_utc del registro {}: {} ({})",
                id, from_s, e
            )))?
            .to_utc();

        let to_dt = if let Some(ref to_s_val) = to_s {
            if !to_s_val.ends_with('Z') {
                return Err(TemperaError::Validation(format!(
                    "ERR_MIGRATION_005_PRECHECK: assigned_to_utc en registro {} no cumple formato UTC canónico terminado en 'Z': '{}'",
                    id, to_s_val
                )));
            }
            let parsed = chrono::DateTime::parse_from_rfc3339(to_s_val)
                .map_err(|e| TemperaError::Validation(format!(
                    "ERR_MIGRATION_005_PRECHECK: Formato temporal inválido en assigned_to_utc del registro {}: {} ({})",
                    id, to_s_val, e
                )))?
                .to_utc();

            if parsed <= from_dt {
                return Err(TemperaError::Validation(format!(
                    "ERR_MIGRATION_005_PRECHECK: Intervalo temporal invertido o nulo en registro {}: {} <= {}",
                    id, to_s_val, from_s
                )));
            }
            Some(parsed)
        } else {
            None
        };

        intervals.push(RawInterval {
            id,
            equipment_id: eq_id,
            from_str: from_s,
            to_str: to_s,
            from_dt,
            to_dt,
        });
    }

    // 7. Agrupar por equipo y verificar ausencia de solapamientos a nivel de DateTime
    // Comprobando que los intervalos adyacentes válidos (prev.to_dt == curr.from_dt) sean respetados
    use std::collections::HashMap;
    let mut by_equipment: HashMap<String, Vec<&RawInterval>> = HashMap::new();
    for it in &intervals {
        by_equipment.entry(it.equipment_id.clone()).or_default().push(it);
    }

    for (eq, mut list) in by_equipment {
        list.sort_by_key(|a| a.from_dt);
        let mut open_seen = false;
        for i in 0..list.len() {
            let curr = list[i];
            if open_seen {
                return Err(TemperaError::Validation(format!(
                    "ERR_MIGRATION_005_PRECHECK: El equipo {} posee un intervalo posterior a un intervalo abierto no cerrado",
                    eq
                )));
            }
            if curr.to_dt.is_none() {
                open_seen = true;
            }
            if i + 1 < list.len() {
                let next = list[i + 1];
                if let Some(curr_to) = curr.to_dt {
                    if next.from_dt < curr_to {
                        return Err(TemperaError::Validation(format!(
                            "ERR_MIGRATION_005_PRECHECK: Solapamiento temporal detectado para equipo {}: [{:?}, {:?}) se solapa con [{:?}, {:?})",
                            eq, curr.from_str, curr.to_str, next.from_str, next.to_str
                        )));
                    }
                    // Si next.from_dt == curr_to, es un intervalo adyacente válido: permitido.
                }
            }
        }
    }

    Ok(())
}

fn seed_initial_data_v1(tx: &rusqlite::Transaction) -> TemperaResult<()> {
    tx.execute(
        "INSERT OR IGNORE INTO system_settings (key, value, value_type, description, category) VALUES
        ('app_name', 'TEMPERA', 'string', 'Nombre del sistema de control', 'general'),
        ('temperature_unit', 'C', 'string', 'Unidad de temperatura por defecto (C/F)', 'general'),
        ('auto_backup_enabled', 'true', 'boolean', 'Habilitar copias de seguridad automáticas diarias', 'backup'),
        ('auto_backup_hour', '23:00', 'string', 'Hora de ejecución de backup automático', 'backup'),
        ('sound_alerts_enabled', 'true', 'boolean', 'Emitir alerta sonora en mediciones críticas', 'alerts')",
        [],
    )?;

    let default_pass_hash = "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa82280f1a30e7906";
    let admin_id = "usr-admin-001";
    tx.execute(
        "INSERT OR IGNORE INTO users (id, username, full_name, email, password_hash, role) 
         VALUES (?1, 'superadmin', 'Administrador Principal TEMPERA', 'admin@tempera.local', ?2, 'superadmin')",
        (admin_id, default_pass_hash),
    )?;

    let area_id = "area-farmacia-01";
    tx.execute(
        "INSERT OR IGNORE INTO areas (id, name, code, description) 
         VALUES (?1, 'Cadena de Frío y Farmacia', 'AR-FARM-01', 'Área principal de conservación de biológicos y reactivos')",
        [area_id],
    )?;

    let equip_id = "eq-refri-bio-01";
    tx.execute(
        "INSERT OR IGNORE INTO equipment (id, area_id, name, code, brand, model, equipment_type) 
         VALUES (?1, ?2, 'Nevera de Biológicos 01', 'EQ-REF-01', 'ThermoScientific', 'TSX Series', 'refrigerator')",
        (equip_id, area_id),
    )?;

    let thermo_id = "th-sensor-sup-01";
    tx.execute(
        "INSERT OR IGNORE INTO thermometers (
            id, equipment_id, name, code, location_in_equipment,
            temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
            unit, calibration_offset
         ) VALUES (?1, ?2, 'Sensor Digital Bandeja Superior', 'TH-BIO-01', 'Bandeja Superior', 2.0, 3.0, 7.0, 8.0, 'C', 0.0)",
        (thermo_id, equip_id),
    )?;

    tx.execute(
        "INSERT OR IGNORE INTO measurement_schedules (id, thermometer_id, name, target_time, tolerance_minutes) 
         VALUES 
         ('sch-01', ?1, 'Toma Matutina', '08:00', 60),
         ('sch-02', ?1, 'Toma Vespertina', '16:00', 60)",
        [thermo_id],
    )?;

    tx.execute(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, details) 
         VALUES ('aud-seed-01', ?1, 'SYSTEM_INIT', 'database', 'Inicialización exitosa de base de datos TEMPERA v1')",
        [admin_id],
    )?;

    Ok(())
}

pub fn apply_migration_002(conn: &mut Connection) -> TemperaResult<()> {
    // Iniciar transacción atómica e inmediata para TODA la migración estructural y de datos (Hallazgo 03)
    let tx = conn.transaction()?;

    // 1. Si existe la tabla `incidents` de 001 con thermometer_id, renombrar a `legacy_incidents` dentro de la transacción
    if table_exists_tx(&tx, "incidents")? && column_exists_tx(&tx, "incidents", "thermometer_id")? {
        if !table_exists_tx(&tx, "legacy_incidents")? {
            tx.execute("ALTER TABLE incidents RENAME TO legacy_incidents", [])?;
        }
    }

    // 2. Modificaciones controladas de columnas en tablas compartidas (areas, equipment, users)
    if table_exists_tx(&tx, "areas")? {
        if !column_exists_tx(&tx, "areas", "facility_id")? {
            tx.execute("ALTER TABLE areas ADD COLUMN facility_id TEXT NOT NULL DEFAULT 'SEDE-PRINCIPAL'", [])?;
        }
        if !column_exists_tx(&tx, "areas", "floor_or_location")? {
            tx.execute("ALTER TABLE areas ADD COLUMN floor_or_location TEXT", [])?;
        }
    }

    if table_exists_tx(&tx, "equipment")? {
        if !column_exists_tx(&tx, "equipment", "facility_id")? {
            tx.execute("ALTER TABLE equipment ADD COLUMN facility_id TEXT NOT NULL DEFAULT 'SEDE-PRINCIPAL'", [])?;
        }
        if !column_exists_tx(&tx, "equipment", "criticality_level")? {
            tx.execute("ALTER TABLE equipment ADD COLUMN criticality_level TEXT NOT NULL DEFAULT 'STANDARD'", [])?;
        }
    }

    if table_exists_tx(&tx, "users")? {
        if !column_exists_tx(&tx, "users", "must_change_password")? {
            tx.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0", [])?;
        }
    }

    // 4. Ejecutar el DDL definitivo de las 24 tablas, vistas, índices y triggers
    tx.execute_batch(MIGRATION_002_SQL)?;

    // 5. Migración de Datos Históricos
    // 5.1. Actualizar facility_id en areas y equipment existentes
    tx.execute("UPDATE areas SET facility_id = 'SEDE-PRINCIPAL' WHERE facility_id IS NULL OR facility_id = ''", [])?;
    tx.execute("UPDATE equipment SET facility_id = 'SEDE-PRINCIPAL' WHERE facility_id IS NULL OR facility_id = ''", [])?;

    // 5.2. Asignar historial inicial de ubicación de equipos
    tx.execute(
        "INSERT OR IGNORE INTO equipment_location_history (
            id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
        )
        SELECT 
            'loc-' || id,
            id,
            area_id,
            strftime('%Y-%m-%dT%H:%M:%SZ', COALESCE(created_at, 'now')),
            NULL,
            'Ubicación inicial importada de migración 001',
            'usr-admin-001'
        FROM equipment",
        [],
    )?;

    // 5.3. Migrar thermometers a measurement_points
    if table_exists_tx(&tx, "thermometers")? {
        tx.execute(
            "INSERT OR IGNORE INTO measurement_points (
                id, equipment_id, code, name, position_type, is_active, created_at_utc
            )
            SELECT 
                id,
                equipment_id,
                code,
                name,
                CASE 
                    WHEN location_in_equipment LIKE '%superior%' THEN 'top_shelf'
                    WHEN location_in_equipment LIKE '%inferior%' THEN 'bottom_shelf'
                    WHEN location_in_equipment LIKE '%puerta%' THEN 'door'
                    WHEN location_in_equipment LIKE '%sonda%' THEN 'internal_logger'
                    ELSE 'middle_shelf'
                END,
                is_active,
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            FROM thermometers",
            [],
        )?;

        // 5.4. Extraer rangos de temperatura iniciales versión 1 desde thermometers con validación pendiente (Hallazgo 08)
        tx.execute(
            "INSERT OR IGNORE INTO temperature_ranges (
                id, measurement_point_id, version_number,
                min_critical_temp, min_warning_temp, max_warning_temp, max_critical_temp,
                valid_from_utc, valid_to_utc, change_reason, validation_status, created_by_user_id, created_at_utc
            )
            SELECT 
                'tr-init-' || id,
                id,
                1,
                temp_min_critical,
                temp_min_warning,
                temp_max_warning,
                temp_max_critical,
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                NULL,
                'Configuración histórica importada de termómetros 001 (pendiente de validación formal de protocolo clínico)',
                'PENDING_VALIDATION',
                'usr-admin-001',
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            FROM thermometers",
            [],
        )?;

        // 5.5. Extraer calibraciones documentadas reales (solo si last_calibrated_at y certificate no son nulos)
        tx.execute(
            "INSERT OR IGNORE INTO calibration_records (
                id, measurement_point_id, certificate_number, calibration_laboratory,
                calibrated_at_utc, valid_from_utc, valid_until_utc, applied_offset, expanded_uncertainty,
                is_currently_active, registered_by_user_id, created_at_utc
            )
            SELECT 
                'cal-init-' || id,
                id,
                calibration_certificate,
                'Laboratorio Metrológico Certificado (Importado 001)',
                last_calibrated_at,
                last_calibrated_at,
                strftime('%Y-%m-%dT%H:%M:%SZ', last_calibrated_at, '+1 year'),
                COALESCE(calibration_offset, 0.0),
                0.1,
                1,
                'usr-admin-001',
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            FROM thermometers
            WHERE last_calibrated_at IS NOT NULL AND calibration_certificate IS NOT NULL",
            [],
        )?;
    }

    // 5.6. Migrar measurement_schedules a schedule_templates
    if table_exists_tx(&tx, "measurement_schedules")? {
        tx.execute(
            "INSERT OR IGNORE INTO schedule_templates (
                id, measurement_point_id, name, time_start, time_end,
                grace_period_minutes, days_of_week_mask, applies_on_holidays, is_active,
                created_by_user_id, created_at_utc
            )
            SELECT 
                id,
                thermometer_id,
                name,
                target_time || ':00',
                strftime('%H:%M:%S', target_time || ':00', '+1 hour'),
                COALESCE(tolerance_minutes, 30),
                COALESCE(active_days_mask, 127),
                0,
                1,
                'usr-admin-001',
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            FROM measurement_schedules",
            [],
        )?;
    }

    // 5.7. Migrar temperature_records a measurement_readings (con procedencia y preservación de soft delete)
    if table_exists_tx(&tx, "temperature_records")? {
        tx.execute(
            "INSERT OR IGNORE INTO measurement_readings (
                id, measurement_point_id, obligation_id, reading_origin,
                taken_at_utc, raw_temperature, applied_offset, final_temperature,
                calibration_id, calibration_status, temperature_range_id, thermal_evaluation,
                notes, taken_by_user_id, created_at_utc,
                legacy_source_id, legacy_is_deleted, legacy_deleted_at_utc, legacy_deleted_by_user_id, legacy_deletion_reason
            )
            SELECT 
                tr.id,
                tr.thermometer_id,
                NULL,
                'LEGACY_IMPORT',
                tr.recorded_at,
                tr.measured_temperature,
                CASE WHEN cal.id IS NOT NULL THEN tr.calibration_applied ELSE NULL END,
                tr.final_temperature,
                cal.id,
                CASE WHEN cal.id IS NOT NULL THEN 'ACTIVE_VALID' ELSE 'UNDOCUMENTED' END,
                'tr-init-' || tr.thermometer_id,
                CASE 
                    WHEN tr.status = 'optimal' THEN 'OPTIMAL'
                    WHEN tr.status = 'warning' THEN 'WARNING_HIGH'
                    WHEN tr.status = 'critical' THEN 'CRITICAL_HIGH'
                    ELSE 'UNRATED'
                END,
                tr.notes,
                tr.user_id,
                tr.created_at,
                tr.id,
                COALESCE(tr.is_deleted, 0),
                tr.deleted_at,
                tr.deleted_by_user_id,
                tr.deletion_reason
            FROM temperature_records tr
            LEFT JOIN calibration_records cal ON cal.measurement_point_id = tr.thermometer_id AND cal.is_currently_active = 1",
            [],
        )?;
    }

    // 5.8. Migrar incidencias desde legacy_incidents y desdoblar acciones correctivas (Hallazgo 06)
    if table_exists_tx(&tx, "legacy_incidents")? {
        tx.execute(
            "INSERT OR IGNORE INTO incidents (
                id, measurement_point_id, reading_id, incident_type, severity, description,
                status, reported_by_user_id, reported_at_utc, closed_by_user_id, closed_at_utc, closure_summary
            )
            SELECT 
                id,
                thermometer_id,
                temperature_record_id,
                CASE 
                    WHEN severity = 'critical' THEN 'THERMAL_DEVIATION_CRITICAL'
                    ELSE 'THERMAL_DEVIATION_WARNING'
                END,
                CASE 
                    WHEN severity = 'critical' THEN 'CRITICAL'
                    ELSE 'HIGH'
                END,
                title || ': ' || description,
                CASE 
                    WHEN status = 'closed' THEN 'CLOSED_VERIFIED'
                    WHEN status = 'resolved' THEN 'RESOLVED'
                    WHEN status = 'in_progress' THEN 'INVESTIGATING'
                    ELSE 'OPEN'
                END,
                reported_by_user_id,
                detected_at,
                resolved_by_user_id,
                resolved_at,
                corrective_action
            FROM legacy_incidents",
            [],
        )?;

        // Desdoblamiento estructurado de acciones correctivas hacia corrective_actions (Tabla 15)
        // Preserva el contenido histórico LITERAL (espacios, saltos de línea, tabulaciones, unicode) sin trim en el valor (Prompt 02D)
        tx.execute(
            "INSERT OR IGNORE INTO corrective_actions (
                id, incident_id, action_type, description, executed_by_user_id, executed_at_utc,
                verified_by_user_id, verified_at_utc, is_effective, created_at_utc
            )
            SELECT 
                'ca-leg-' || id,
                id,
                'HISTORICAL_UNCLASSIFIED',
                corrective_action,
                COALESCE(resolved_by_user_id, reported_by_user_id),
                COALESCE(resolved_at, detected_at),
                NULL,
                NULL,
                CASE WHEN status IN ('resolved', 'closed') THEN 1 ELSE NULL END,
                COALESCE(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            FROM legacy_incidents
            WHERE corrective_action IS NOT NULL 
              AND length(trim(corrective_action, ' ' || char(9) || char(10) || char(13))) > 0",
            [],
        )?;
    }

    // 5.9. Cierres mensuales históricos (Hallazgo 02):
    // Preservados íntegramente en la tabla legacy `monthly_closures` sin CROSS JOIN artificial,
    // sin atribuir falsamente métricas institucionales acumuladas a puntos individuales
    // y sin inventar hashes de Merkle ni del PDF. La tabla legacy queda protegida en modo solo lectura.

    // 5.10. Migrar backup_history a backup_records
    if table_exists_tx(&tx, "backup_history")? {
        tx.execute(
            "INSERT OR IGNORE INTO backup_records (
                id, backup_path, backup_type, sqlite_page_count, checksum_sha256,
                attachments_count, status, created_by_user_id, created_at_utc
            )
            SELECT 
                id,
                file_path,
                CASE 
                    WHEN backup_type = 'scheduled' THEN 'SNAPSHOT'
                    WHEN backup_type = 'pre_upgrade' THEN 'PRE_RESTORATION'
                    ELSE 'FULL_ONLINE'
                END,
                CAST(file_size_bytes / 4096 AS INTEGER),
                checksum_sha256,
                0,
                status,
                COALESCE(created_by_user_id, 'usr-admin-001'),
                created_at
            FROM backup_history",
            [],
        )?;
    }

    // 5.11. Asignar alcances operativos iniciales en user_area_scopes con mínimo privilegio estricto (Hallazgo 05)
    tx.execute(
        "INSERT OR IGNORE INTO user_area_scopes (
            id, user_id, facility_id, area_id, can_measure, can_justify, can_audit
        )
        SELECT 
            'scope-' || id,
            id,
            'SEDE-PRINCIPAL',
            NULL,
            CASE WHEN role IN ('operator', 'supervisor', 'superadmin') THEN 1 ELSE 0 END,
            CASE WHEN role IN ('supervisor', 'superadmin') THEN 1 ELSE 0 END,
            CASE WHEN role IN ('superadmin', 'auditor') THEN 1 ELSE 0 END
        FROM users",
        [],
    )?;

    // 5.12. Migrar audit_logs a audit_trail con encadenamiento criptográfico progresivo
    migrate_audit_logs_with_chaining(&tx)?;

    // 5.13. Semillar configuraciones de almacenamiento predeterminadas
    tx.execute(
        "INSERT OR REPLACE INTO system_settings (key, value, value_type, description, category, updated_at) VALUES
        ('storage.attachments_dir', '%LOCALAPPDATA%\\com.tempera.control\\tempera\\attachments\\', 'string', 'Directorio de almacenamiento de archivos adjuntos', 'storage', CURRENT_TIMESTAMP),
        ('storage.backups_dir', '%LOCALAPPDATA%\\com.tempera.control\\tempera\\backups\\', 'string', 'Directorio de almacenamiento de copias de seguridad', 'storage', CURRENT_TIMESTAMP)",
        [],
    )?;

    // 6. Bloqueo operativo de tablas legadas para impedir escrituras accidentales
    lock_legacy_tables_against_writes(&tx)?;

    // 7. Verificaciones de integridad y claves foráneas antes de asentar
    let fk_violations: i64 = tx.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
    if fk_violations > 0 {
        return Err(TemperaError::Migration(
            "Fallo crítico: Violación de claves foráneas detectada durante migración 002".into(),
        ));
    }

    let integrity_check: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity_check != "ok" {
        return Err(TemperaError::Migration(format!(
            "Fallo de integridad SQLite tras migración 002: {}",
            integrity_check
        )));
    }

    // 8. Registrar versión 2 aplicada formalmente
    tx.execute(
        "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
        (2, "002_definitive_model", "definitive_v2_sha256"),
    )?;

    // 9. Confirmación atómica de la transacción
    tx.commit()?;

    Ok(())
}

pub fn apply_migration_003(conn: &mut Connection) -> TemperaResult<()> {
    // 1. Validar que la migración 2 esté aplicada y la 3 no esté aplicada aún (idempotencia y orden)
    let v2_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 2",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if !v2_applied {
        return Err(TemperaError::Migration(
            "Fallo de precondición: La migración 002 debe estar aplicada antes de ejecutar la migración 003.".into(),
        ));
    }

    let v3_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 3",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if v3_applied {
        return Err(TemperaError::Migration(
            "La migración 003 ya ha sido aplicada previamente (idempotencia estricta).".into(),
        ));
    }

    // 2. Ejecución atómica y transaccional
    let tx = conn.transaction()?;

    // 3. Crear las nuevas tablas e índices desde MIGRATION_003_SQL
    // (system_configuration, historical_unresolved_accounts, user_sessions, v_session_history)
    tx.execute_batch(MIGRATION_003_SQL)?;

    // 4. Incorporar columnas en users con comprobación condicional de existencia
    if !column_exists_tx(&tx, "users", "failed_login_attempts")? {
        tx.execute(
            "ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;",
            [],
        )?;
    }

    if !column_exists_tx(&tx, "users", "locked_until_utc")? {
        tx.execute(
            "ALTER TABLE users ADD COLUMN locked_until_utc TEXT DEFAULT NULL;",
            [],
        )?;
    }

    if !column_exists_tx(&tx, "users", "password_changed_at_utc")? {
        tx.execute(
            "ALTER TABLE users ADD COLUMN password_changed_at_utc TEXT DEFAULT NULL;",
            [],
        )?;
    }

    // 5. Registrar trazabilidad literal de transformaciones de roles en user_role_history_log
    // 5.1. Registrar cuentas que entran en cuarentena (roles desconocidos, nulos o vacíos)
    tx.execute(
        "INSERT OR IGNORE INTO user_role_history_log (
            id, user_id, original_role_value, canonical_role_assigned, migration_version, transformation_status, details
         )
         SELECT 
            'role-log-' || id,
            id,
            role,
            'HISTORICAL_UNKNOWN_ROLE',
            '003_auth_security_subsystem',
            'QUARANTINED',
            'Cuenta con rol no reconocido o nulo aislada en cuarentena administrativa'
         FROM users
         WHERE role NOT IN ('superadmin', 'supervisor', 'operator', 'auditor', 'SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR')
            OR role IS NULL 
            OR length(trim(COALESCE(role, ''))) = 0;",
        [],
    )?;

    // 5.2. Registrar cuentas conocidas antes de homologar preservando el valor histórico literal exacto
    tx.execute(
        "INSERT OR IGNORE INTO user_role_history_log (
            id, user_id, original_role_value, canonical_role_assigned, migration_version, transformation_status, details
         )
         SELECT 
            'role-log-' || id,
            id,
            role,
            CASE 
                WHEN role IN ('superadmin', 'SUPERADMIN') THEN 'SUPERADMIN'
                WHEN role IN ('supervisor', 'ADMINISTRATOR') THEN 'ADMINISTRATOR'
                WHEN role IN ('operator', 'OPERATOR_IN_CHARGE') THEN 'OPERATOR_IN_CHARGE'
                WHEN role IN ('auditor', 'AUDITOR') THEN 'AUDITOR'
            END,
            '003_auth_security_subsystem',
            'HOMOLOGATED',
            'Homologación determinista de rol histórico a rol institucional canónico'
         FROM users
         WHERE role IN ('superadmin', 'supervisor', 'operator', 'auditor', 'SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR');",
        [],
    )?;

    // 5.3. Aislamiento preventivo de cuentas con roles desconocidos, nulos o vacíos en historical_unresolved_accounts
    tx.execute(
        "INSERT OR IGNORE INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason)
         SELECT id, role, 'Rol no reconocido durante la migración 003'
         FROM users
         WHERE role NOT IN ('superadmin', 'supervisor', 'operator', 'auditor', 'SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR')
            OR role IS NULL 
            OR length(trim(COALESCE(role, ''))) = 0;",
        [],
    )?;

    // 5.4. Desactivar obligatoriamente y marcar cambio de contraseña a las cuentas en cuarentena
    tx.execute(
        "UPDATE users 
         SET role = 'HISTORICAL_UNKNOWN_ROLE', is_active = 0, must_change_password = 1
         WHERE id IN (SELECT user_id FROM historical_unresolved_accounts);",
        [],
    )?;

    // 6. Homologación determinista de roles canónicos reconocidos en users
    tx.execute(
        "UPDATE users SET role = 'SUPERADMIN' WHERE role IN ('superadmin', 'SUPERADMIN');",
        [],
    )?;
    tx.execute(
        "UPDATE users SET role = 'ADMINISTRATOR' WHERE role IN ('supervisor', 'ADMINISTRATOR');",
        [],
    )?;
    tx.execute(
        "UPDATE users SET role = 'OPERATOR_IN_CHARGE' WHERE role IN ('operator', 'OPERATOR_IN_CHARGE');",
        [],
    )?;
    tx.execute(
        "UPDATE users SET role = 'AUDITOR' WHERE role IN ('auditor', 'AUDITOR');",
        [],
    )?;

    // 7. Verificación de integridad SQLite y claves foráneas dentro de la transacción
    let fk_violations: i64 = tx.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
    if fk_violations > 0 {
        return Err(TemperaError::Migration(
            "Fallo crítico: Violación de claves foráneas detectada durante migración 003".into(),
        ));
    }

    let integrity_check: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity_check != "ok" {
        return Err(TemperaError::Migration(format!(
            "Fallo de integridad SQLite tras migración 003: {}",
            integrity_check
        )));
    }

    // 8. Registrar versión 3 aplicada formalmente
    tx.execute(
        "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
        (3, "003_auth_security_subsystem", "auth_security_v3_sha256"),
    )?;

    // 9. Confirmación atómica
    tx.commit()?;

    Ok(())
}

pub fn apply_migration_004(conn: &mut Connection) -> TemperaResult<()> {
    // 1. Validar que la migración 3 esté aplicada y la 4 no esté aplicada aún (idempotencia y orden)
    let v3_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 3",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if !v3_applied {
        return Err(TemperaError::Migration(
            "Fallo de precondición: La migración 003 debe estar aplicada antes de ejecutar la migración 004.".into(),
        ));
    }

    let v4_applied: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 4",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if v4_applied {
        return Err(TemperaError::Migration(
            "La migración 004 ya ha sido aplicada previamente (idempotencia estricta).".into(),
        ));
    }

    // 2. Ejecución atómica y transaccional
    let tx = conn.transaction()?;

    // 3. Crear las nuevas tablas e índices desde MIGRATION_004_SQL
    // (permissions, roles, role_permissions, user_authorization_scopes, user_authorization_history)
    tx.execute_batch(MIGRATION_004_SQL)?;

    // 4. Incorporar columna authorization_version en users si no existe
    if !column_exists_tx(&tx, "users", "authorization_version")? {
        tx.execute(
            "ALTER TABLE users ADD COLUMN authorization_version INTEGER NOT NULL DEFAULT 1;",
            [],
        )?;
    }

    // 5. Sembrar roles canónicos del sistema
    let now_utc = chrono::Utc::now().to_rfc3339();
    for role in crate::auth::rbac::catalog::Role::all() {
        let desc = match role {
            crate::auth::rbac::catalog::Role::Superadmin => "Control integral y global de la plataforma",
            crate::auth::rbac::catalog::Role::Administrator => "Administración operativa de la organización en ámbitos autorizados",
            crate::auth::rbac::catalog::Role::OperatorInCharge => "Registro y gestión operativa de mediciones en ámbitos asignados",
            crate::auth::rbac::catalog::Role::Auditor => "Consulta y revisión forense de información (Solo Lectura)",
        };
        tx.execute(
            "INSERT OR IGNORE INTO roles (name, description, hierarchy_level, is_system, created_at_utc)
             VALUES (?1, ?2, ?3, 1, ?4)",
            rusqlite::params![role.as_str(), desc, role.hierarchy_rank(), now_utc],
        )?;
    }

    // 6. Sembrar catálogo de permisos tipados
    for perm in crate::auth::rbac::catalog::PERMISSIONS_CATALOG {
        tx.execute(
            "INSERT OR IGNORE INTO permissions (id, domain, resource, action, description, is_active, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            rusqlite::params![perm.id, perm.domain, perm.resource, perm.action, perm.description, now_utc],
        )?;
    }

    // 7. Sembrar matriz de autorización (role_permissions)
    for role in crate::auth::rbac::catalog::Role::all() {
        let default_perms = crate::auth::rbac::catalog::get_default_permissions_for_role(*role);
        for perm_id in default_perms {
            tx.execute(
                "INSERT OR IGNORE INTO role_permissions (role_name, permission_id, granted_at_utc)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![role.as_str(), perm_id, now_utc],
            )?;
        }
    }

    // 8. Asignar alcance GLOBAL inicial a los superadmins existentes
    let superadmin_ids: Vec<String> = {
        let mut stmt = tx.prepare("SELECT id FROM users WHERE role IN ('superadmin', 'SUPERADMIN')")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    for sa_id in superadmin_ids {
        let scope_id = format!("scp-global-{}", sa_id);
        tx.execute(
            "INSERT OR IGNORE INTO user_authorization_scopes (
                id, user_id, scope_type, is_active, assigned_by_user_id, assigned_at_utc
             ) VALUES (?1, ?2, 'GLOBAL', 1, ?2, ?3)",
            rusqlite::params![scope_id, sa_id, now_utc],
        )?;
    }

    // 9. Verificación de integridad SQLite y claves foráneas dentro de la transacción
    let fk_violations: i64 = tx.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
    if fk_violations > 0 {
        return Err(TemperaError::Migration(
            "Fallo crítico: Violación de claves foráneas detectada durante migración 004".into(),
        ));
    }

    let integrity_check: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity_check != "ok" {
        return Err(TemperaError::Migration(format!(
            "Fallo de integridad SQLite tras migración 004: {}",
            integrity_check
        )));
    }

    // 10. Registrar versión 4 aplicada formalmente
    tx.execute(
        "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
        (4, "004_rbac_subsystem", "rbac_v4_sha256"),
    )?;

    // 11. Confirmación atómica
    tx.commit()?;

    Ok(())
}

pub const GENESIS_AUDIT_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CanonicalAuditRecord<'a> {
    pub sequence_number: i64,
    pub id: &'a str,
    pub timestamp_utc: &'a str,
    pub user_id: Option<&'a str>,
    pub action: &'a str,
    pub entity_type: &'a str,
    pub entity_id: &'a str,
    pub previous_state_json: Option<&'a str>,
    pub new_state_json: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub ip_address: Option<&'a str>,
    pub client_context_json: Option<&'a str>,
    pub event_origin: &'a str,
    pub previous_record_hash: &'a str,
}

pub fn compute_canonical_audit_hash(record: &CanonicalAuditRecord) -> TemperaResult<String> {
    let canonical_json = serde_json::to_string(record)?;
    let mut hasher = Sha256::new();
    hasher.update(canonical_json.as_bytes());
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainValidationReport {
    pub total_records: usize,
    pub is_valid: bool,
    pub broken_index: Option<usize>,
    pub broken_record_id: Option<String>,
    pub error_details: Option<String>,
}

pub fn validate_audit_chain(conn: &Connection) -> TemperaResult<AuditChainValidationReport> {
    let mut stmt = conn.prepare(
        "SELECT sequence_number, id, timestamp_utc, user_id, action, entity_type, entity_id,
                previous_state_json, new_state_json, reason, ip_address, client_context_json,
                event_origin, previous_record_hash, current_record_hash
         FROM audit_trail
         ORDER BY sequence_number ASC"
    )?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, Option<String>>(8)?,
            row.get::<_, Option<String>>(9)?,
            row.get::<_, Option<String>>(10)?,
            row.get::<_, Option<String>>(11)?,
            row.get::<_, String>(12)?,
            row.get::<_, String>(13)?,
            row.get::<_, String>(14)?,
        ))
    })?;

    let mut expected_prev_hash = GENESIS_AUDIT_HASH.to_string();
    let mut total = 0;

    for (idx, row_res) in rows.enumerate() {
        let (seq, id, ts, user_id, action, entity_type, entity_id,
             prev_state, new_state, reason, ip, client_ctx,
             origin, prev_hash, stored_curr_hash) = row_res?;
        total += 1;

        // 1. Verificar secuencia estrictamente monótona (1, 2, 3...)
        let expected_sequence = (idx + 1) as i64;
        if seq != expected_sequence {
            return Ok(AuditChainValidationReport {
                total_records: total,
                is_valid: false,
                broken_index: Some(idx),
                broken_record_id: Some(id.clone()),
                error_details: Some(format!(
                    "Discontinuidad en sequence_number en registro {} (id: {}): almacenado '{}', esperado '{}'",
                    idx, id, seq, expected_sequence
                )),
            });
        }

        // 2. Verificar enlace con previous_hash
        if prev_hash != expected_prev_hash {
            return Ok(AuditChainValidationReport {
                total_records: total,
                is_valid: false,
                broken_index: Some(idx),
                broken_record_id: Some(id.clone()),
                error_details: Some(format!(
                    "Discontinuidad en previous_record_hash en registro seq {} (id: {}): almacenado '{}', esperado '{}'",
                    seq, id, prev_hash, expected_prev_hash
                )),
            });
        }

        // 3. Recalcular hash canónico sobre TODOS los campos, incluyendo sequence_number
        let record = CanonicalAuditRecord {
            sequence_number: seq,
            id: &id,
            timestamp_utc: &ts,
            user_id: user_id.as_deref(),
            action: &action,
            entity_type: &entity_type,
            entity_id: &entity_id,
            previous_state_json: prev_state.as_deref(),
            new_state_json: new_state.as_deref(),
            reason: reason.as_deref(),
            ip_address: ip.as_deref(),
            client_context_json: client_ctx.as_deref(),
            event_origin: &origin,
            previous_record_hash: &prev_hash,
        };

        let computed_hash = compute_canonical_audit_hash(&record)?;
        if computed_hash != stored_curr_hash {
            return Ok(AuditChainValidationReport {
                total_records: total,
                is_valid: false,
                broken_index: Some(idx),
                broken_record_id: Some(id.clone()),
                error_details: Some(format!(
                    "Discrepancia de hash en registro seq {} (id: {}): almacenado '{}', recalculado '{}'",
                    seq, id, stored_curr_hash, computed_hash
                )),
            });
        }

        expected_prev_hash = stored_curr_hash;
    }

    Ok(AuditChainValidationReport {
        total_records: total,
        is_valid: true,
        broken_index: None,
        broken_record_id: None,
        error_details: None,
    })
}

fn migrate_audit_logs_with_chaining(tx: &rusqlite::Transaction) -> TemperaResult<()> {
    if !table_exists_tx(tx, "audit_logs")? {
        return Ok(());
    }

    struct LegacyAuditLog {
        id: String,
        user_id: Option<String>,
        action: String,
        entity_type: String,
        entity_id: Option<String>,
        old_values: Option<String>,
        new_values: Option<String>,
        details: Option<String>,
        ip_or_machine: Option<String>,
        created_at: String,
    }

    let mut stmt = tx.prepare(
        "SELECT id, user_id, action, entity_type, entity_id, old_values, new_values, details, ip_or_machine, created_at
         FROM audit_logs ORDER BY created_at ASC, id ASC"
    )?;

    let logs: Vec<LegacyAuditLog> = stmt
        .query_map([], |row| {
            Ok(LegacyAuditLog {
                id: row.get(0)?,
                user_id: row.get(1)?,
                action: row.get(2)?,
                entity_type: row.get(3)?,
                entity_id: row.get(4)?,
                old_values: row.get(5)?,
                new_values: row.get(6)?,
                details: row.get(7)?,
                ip_or_machine: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();

    let mut prev_hash = GENESIS_AUDIT_HASH.to_string();
    let mut current_seq: i64 = 1;

    for log in logs {
        let client_context = "{\"migrated_from\":\"audit_logs_v1\"}";
        let entity_id = log.entity_id.unwrap_or_default();
        let record = CanonicalAuditRecord {
            sequence_number: current_seq,
            id: &log.id,
            timestamp_utc: &log.created_at,
            user_id: log.user_id.as_deref(),
            action: &log.action,
            entity_type: &log.entity_type,
            entity_id: &entity_id,
            previous_state_json: log.old_values.as_deref(),
            new_state_json: log.new_values.as_deref(),
            reason: log.details.as_deref(),
            ip_address: log.ip_or_machine.as_deref(),
            client_context_json: Some(client_context),
            event_origin: "LEGACY_IMPORT",
            previous_record_hash: &prev_hash,
        };

        let current_hash = compute_canonical_audit_hash(&record)?;

        tx.execute(
            "INSERT INTO audit_trail (
                sequence_number, id, timestamp_utc, user_id, action, entity_type, entity_id,
                previous_state_json, new_state_json, reason, ip_address, client_context_json,
                previous_record_hash, current_record_hash, event_origin
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'LEGACY_IMPORT')",
            rusqlite::params![
                current_seq,
                log.id,
                log.created_at,
                log.user_id,
                log.action,
                log.entity_type,
                entity_id,
                log.old_values,
                log.new_values,
                log.details,
                log.ip_or_machine,
                client_context,
                prev_hash,
                current_hash,
            ],
        )?;

        prev_hash = current_hash;
        current_seq += 1;
    }

    // Registrar evento nativo de culminación de migración 002
    let migration_event_id = format!("aud-mig002-{}", uuid::Uuid::new_v4());
    let now_utc = chrono::Utc::now().to_rfc3339();
    let prev_state = "{\"schema_version\":1}";
    let new_state = "{\"schema_version\":2}";
    let reason = "Aplicación formal del modelo de datos definitivo de 24 tablas (Prompt 02C)";
    let ip = "127.0.0.1";
    let client_ctx = "{\"app_version\":\"2.0.0\",\"migrator\":\"tempera_engine\"}";

    let migration_record = CanonicalAuditRecord {
        sequence_number: current_seq,
        id: &migration_event_id,
        timestamp_utc: &now_utc,
        user_id: Some("usr-admin-001"),
        action: "MIGRATION_002_EXECUTED",
        entity_type: "schema_migrations",
        entity_id: "v2",
        previous_state_json: Some(prev_state),
        new_state_json: Some(new_state),
        reason: Some(reason),
        ip_address: Some(ip),
        client_context_json: Some(client_ctx),
        event_origin: "SYSTEM_GENERATED_V2",
        previous_record_hash: &prev_hash,
    };

    let migration_hash = compute_canonical_audit_hash(&migration_record)?;

    tx.execute(
        "INSERT INTO audit_trail (
            sequence_number, id, timestamp_utc, user_id, action, entity_type, entity_id,
            previous_state_json, new_state_json, reason, ip_address, client_context_json,
            previous_record_hash, current_record_hash, event_origin
        ) VALUES (?1, ?2, ?3, 'usr-admin-001', 'MIGRATION_002_EXECUTED', 'schema_migrations', 'v2',
            ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'SYSTEM_GENERATED_V2')",
        rusqlite::params![
            current_seq,
            migration_event_id,
            now_utc,
            prev_state,
            new_state,
            reason,
            ip,
            client_ctx,
            prev_hash,
            migration_hash
        ],
    )?;

    Ok(())
}

fn lock_legacy_tables_against_writes(tx: &rusqlite::Transaction) -> TemperaResult<()> {
    if table_exists_tx(tx, "temperature_records")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_temperature_records
             BEFORE INSERT ON temperature_records
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: temperature_records is read-only after migration 002. Use measurement_readings.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_temperature_records
             BEFORE UPDATE ON temperature_records
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: temperature_records is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_temperature_records
             BEFORE DELETE ON temperature_records
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: temperature_records is read-only after migration 002.');
             END;",
        )?;
    }

    if table_exists_tx(tx, "thermometers")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_thermometers
             BEFORE INSERT ON thermometers
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: thermometers is read-only after migration 002. Use measurement_points.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_thermometers
             BEFORE UPDATE ON thermometers
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: thermometers is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_thermometers
             BEFORE DELETE ON thermometers
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: thermometers is read-only after migration 002.');
             END;",
        )?;
    }

    if table_exists_tx(tx, "measurement_schedules")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_schedules
             BEFORE INSERT ON measurement_schedules
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: measurement_schedules is read-only after migration 002. Use schedule_templates.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_schedules
             BEFORE UPDATE ON measurement_schedules
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: measurement_schedules is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_schedules
             BEFORE DELETE ON measurement_schedules
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: measurement_schedules is read-only after migration 002.');
             END;",
        )?;
    }

    if table_exists_tx(tx, "monthly_closures")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_closures
             BEFORE INSERT ON monthly_closures
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: monthly_closures is read-only after migration 002. Use monthly_closure_periods.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_closures
             BEFORE UPDATE ON monthly_closures
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: monthly_closures is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_closures
             BEFORE DELETE ON monthly_closures
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: monthly_closures is read-only after migration 002.');
             END;",
        )?;
    }

    if table_exists_tx(tx, "backup_history")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_backup_history
             BEFORE INSERT ON backup_history
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: backup_history is read-only after migration 002. Use backup_records.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_backup_history
             BEFORE UPDATE ON backup_history
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: backup_history is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_backup_history
             BEFORE DELETE ON backup_history
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: backup_history is read-only after migration 002.');
             END;",
        )?;
    }

    if table_exists_tx(tx, "legacy_incidents")? {
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_insert_legacy_incidents
             BEFORE INSERT ON legacy_incidents
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: legacy_incidents is read-only after migration 002. Use incidents.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_update_legacy_incidents
             BEFORE UPDATE ON legacy_incidents
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: legacy_incidents is read-only after migration 002.');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_legacy_lock_delete_legacy_incidents
             BEFORE DELETE ON legacy_incidents
             BEGIN
                 SELECT RAISE(ABORT, 'ERR_LEGACY_READONLY: legacy_incidents is read-only after migration 002.');
             END;",
        )?;
    }

    Ok(())
}

#[allow(dead_code)]
fn table_exists(conn: &Connection, table_name: &str) -> TemperaResult<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table_name],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

fn table_exists_tx(tx: &rusqlite::Transaction, table_name: &str) -> TemperaResult<bool> {
    let count: i64 = tx.query_row(
        "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table_name],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

#[allow(dead_code)]
fn column_exists(conn: &Connection, table_name: &str, column_name: &str) -> TemperaResult<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", table_name))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col: String = row.get(1)?;
        if col.eq_ignore_ascii_case(column_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn column_exists_tx(tx: &rusqlite::Transaction, table_name: &str, column_name: &str) -> TemperaResult<bool> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({})", table_name))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col: String = row.get(1)?;
        if col.eq_ignore_ascii_case(column_name) {
            return Ok(true);
        }
    }
    Ok(false)
}
