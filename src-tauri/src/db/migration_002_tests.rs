#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use crate::db::migrations::{self, validate_audit_chain};

    const SCHEMA_001_SQL: &str = include_str!("../../migrations/001_initial_schema.sql");

    fn create_populated_001_db(conn: &mut Connection) {
        conn.execute_batch(SCHEMA_001_SQL).expect("Error al aplicar 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // 1. Usuarios con 4 roles representativos (operator, supervisor, superadmin, auditor)
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-sup-001', 'supervisor1', 'Sara Supervisora', 'sara@tempera.local', 'hash_sup', 'supervisor'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op1', 'operator'),
             ('usr-aud-001', 'auditor1', 'Andres Auditor', 'andres@tempera.local', 'hash_aud', 'auditor')",
            [],
        ).unwrap();

        // 2. Áreas
        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES 
             ('area-01', 'Vacunación Central', 'AR-VAC-01', 'Área de vacunas PAI'),
             ('area-02', 'Laboratorio Clínico', 'AR-LAB-01', 'Área de reactivos')",
            [],
        ).unwrap();

        // 3. Equipos
        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, serial_number, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera PAI 1', 'EQ-NEV-01', 'Bolaris', 'MedCool', 'SN-BOL-001', 'refrigerator'),
             ('eq-02', 'area-02', 'Congelador Plasma', 'EQ-CONG-01', 'Thermo', 'Cryo300', 'SN-TH-999', 'freezer')",
            [],
        ).unwrap();

        // 4. Termómetros (uno con calibración documentada y otro sin calibración)
        conn.execute(
            "INSERT INTO thermometers (
                id, equipment_id, name, code, location_in_equipment,
                temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
                unit, calibration_offset, last_calibrated_at, calibration_certificate
             ) VALUES 
             ('th-cal-01', 'eq-01', 'Sonda Digital Superior', 'TH-DIG-01', 'bandeja_superior', 2.0, 3.0, 7.0, 8.0, 'C', 0.2, '2026-01-10T10:00:00Z', 'CERT-MET-2026-01'),
             ('th-uncal-02', 'eq-02', 'Sonda Sin Certificado', 'TH-DIG-02', 'puerta', -25.0, -22.0, -18.0, -15.0, 'C', 0.0, NULL, NULL)",
            [],
        ).unwrap();

        // 5. Horarios
        conn.execute(
            "INSERT INTO measurement_schedules (id, thermometer_id, name, target_time, tolerance_minutes, active_days_mask) VALUES 
             ('sch-01', 'th-cal-01', 'Toma Mañana', '08:00', 45, 127),
             ('sch-02', 'th-uncal-02', 'Toma Tarde', '16:00', 30, 31)",
            [],
        ).unwrap();

        // 6. Registros de temperatura (normales, eliminados lógicamente, offset cero, etc.)
        conn.execute(
            "INSERT INTO temperature_records (
                id, thermometer_id, schedule_id, user_id, measured_temperature, calibration_applied, final_temperature, status, recorded_at, notes, is_deleted, deletion_reason, deleted_by_user_id, deleted_at
             ) VALUES 
             ('rec-norm-01', 'th-cal-01', 'sch-01', 'usr-op-001', 4.5, 0.2, 4.7, 'optimal', '2026-11-20T08:10:00Z', 'Lectura rutinaria normal', 0, NULL, NULL, NULL),
             ('rec-del-02', 'th-cal-01', 'sch-01', 'usr-op-001', 12.0, 0.2, 12.2, 'critical', '2026-11-20T08:12:00Z', 'Error de tipeo', 1, 'Valor digitado por error teclado numérico', 'usr-admin-001', '2026-11-20T08:20:00Z'),
             ('rec-uncal-03', 'th-uncal-02', 'sch-02', 'usr-op-001', -20.0, 0.0, -20.0, 'optimal', '2026-11-20T16:05:00Z', 'Lectura de congelador sin calibrar', 0, NULL, NULL, NULL)",
            [],
        ).unwrap();

        // 7. Incidencias con diversos casos de acción correctiva (texto normal, texto corto, espacios, saltos de línea, tabs, unicode, vacío, solo espacios, whitespace, NULL)
        conn.execute(
            "INSERT INTO incidents (
                id, thermometer_id, temperature_record_id, severity, title, description, detected_at, reported_by_user_id, status, corrective_action, resolved_by_user_id, resolved_at
             ) VALUES 
             ('inc-01', 'th-cal-01', 'rec-del-02', 'critical', 'Excursión Térmica Reportada', 'Temperatura crítica registrada inicialmente', '2026-11-20T08:15:00Z', 'usr-op-001', 'resolved', 'Verificación de sensor', 'usr-admin-001', '2026-11-20T08:25:00Z'),
             ('inc-02-short', 'th-cal-01', 'rec-norm-01', 'warning', 'Desviación Menor', 'Ligera oscilación', '2026-11-20T09:00:00Z', 'usr-op-001', 'resolved', 'Ajuste', 'usr-sup-001', '2026-11-20T09:10:00Z'),
             ('inc-03-spaces', 'th-cal-01', 'rec-norm-01', 'warning', 'Acción con espacios', 'Espacios extremos', '2026-11-20T09:12:00Z', 'usr-op-001', 'resolved', '  Ajuste del sensor  ', 'usr-admin-001', '2026-11-20T09:14:00Z'),
             ('inc-04-newline', 'th-cal-01', 'rec-norm-01', 'warning', 'Acción multilínea', 'Salto de línea', '2026-11-20T09:16:00Z', 'usr-op-001', 'resolved', 'Ajuste\npendiente', 'usr-admin-001', '2026-11-20T09:18:00Z'),
             ('inc-05-tab', 'th-cal-01', 'rec-norm-01', 'warning', 'Acción con tab', 'Tabulación', '2026-11-20T09:20:00Z', 'usr-op-001', 'resolved', 'Ajuste\tpendiente', 'usr-admin-001', '2026-11-20T09:22:00Z'),
             ('inc-06-unicode', 'th-cal-01', 'rec-norm-01', 'warning', 'Acción con unicode', 'Símbolos unicode', '2026-11-20T09:24:00Z', 'usr-op-001', 'resolved', 'Calibración óptica: ±0.1 °C ✓', 'usr-admin-001', '2026-11-20T09:26:00Z'),
             ('inc-07-empty', 'th-cal-01', 'rec-norm-01', 'warning', 'Alerta sin texto', 'Sin acción', '2026-11-20T09:28:00Z', 'usr-op-001', 'open', '', NULL, NULL),
             ('inc-08-only-spaces', 'th-cal-01', 'rec-norm-01', 'warning', 'Alerta con solo espacios', 'Espacios', '2026-11-20T09:30:00Z', 'usr-op-001', 'open', '   ', NULL, NULL),
             ('inc-09-whitespace', 'th-cal-01', 'rec-norm-01', 'warning', 'Alerta con tabs y newlines', 'Whitespace', '2026-11-20T09:32:00Z', 'usr-op-001', 'open', ' \t \n \r ', NULL, NULL),
             ('inc-10-null', 'th-cal-01', 'rec-norm-01', 'warning', 'Alerta NULL', 'Null action', '2026-11-20T09:34:00Z', 'usr-op-001', 'open', NULL, NULL, NULL)",
            [],
        ).unwrap();

        // 8. Cierre mensual global institucional
        conn.execute(
            "INSERT INTO monthly_closures (id, year, month, total_records, total_incidents, closed_by_user_id, closed_at, notes, status) VALUES 
             ('close-2026-10', 2026, 10, 60, 1, 'usr-admin-001', '2026-10-31T23:59:00Z', 'Cierre oficial institucional de Octubre', 'locked')",
            [],
        ).unwrap();

        // 9. Historial de backups
        conn.execute(
            "INSERT INTO backup_history (id, file_path, file_size_bytes, checksum_sha256, backup_type, status, created_by_user_id) VALUES 
             ('bak-001', 'C:\\backups\\backup_20261031.db', 163840, 'sha256_mock_hash_1234567890', 'manual', 'success', 'usr-admin-001')",
            [],
        ).unwrap();

        // 10. Auditoría v1
        conn.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, old_values, new_values, details, created_at) VALUES 
             ('aud-001', 'usr-admin-001', 'CREATE', 'equipment', 'eq-01', NULL, '{\"name\":\"Nevera PAI 1\"}', 'Creación de equipo inicial', '2026-10-01T08:00:00Z'),
             ('aud-002', 'usr-op-001', 'INSERT', 'temperature_record', 'rec-norm-01', NULL, '{\"temp\":4.5}', 'Toma matutina registrada', '2026-11-20T08:10:00Z')",
            [],
        ).unwrap();
    }

    // =========================================================================
    // TEST A: Migración desde 001 y presencia de las 24 tablas
    // =========================================================================
    #[test]
    fn test_a_migration_001_to_002_creates_24_tables_without_record_loss() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);

        migrations::apply_migration_002(&mut conn).expect("Fallo al aplicar migración 002");

        let expected_tables = [
            "facilities", "areas", "equipment", "equipment_location_history",
            "measurement_points", "temperature_ranges", "calibration_records",
            "schedule_templates", "calendar_exceptions", "scheduled_obligations",
            "measurement_readings", "measurement_corrections", "omission_justifications",
            "incidents", "corrective_actions", "monthly_closure_periods",
            "monthly_closure_versions", "closure_reopenings", "users",
            "user_area_scopes", "audit_trail", "file_attachments",
            "backup_records", "restoration_records"
        ];

        for table in expected_tables {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1, "La tabla {} debe existir tras migración 002", table);
        }

        let legacy_tables = ["thermometers", "temperature_records", "measurement_schedules", "monthly_closures", "legacy_incidents", "backup_history", "audit_logs"];
        for legacy in legacy_tables {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [legacy],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1, "La tabla legada {} debe conservarse físicamente", legacy);
        }
    }

    // =========================================================================
    // TEST B: Preservación histórica fiel y separación de vistas
    // =========================================================================
    #[test]
    fn test_b_historical_preservation_and_views() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let total_migrated: i64 = conn.query_row(
            "SELECT COUNT(1) FROM measurement_readings WHERE reading_origin = 'LEGACY_IMPORT'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(total_migrated, 3, "Deben haberse migrado exactamente 3 registros históricos");

        let active_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM v_current_measurement_readings",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(active_count, 2, "La vista operativa debe contener exactamente 2 lecturas activas");

        let deleted_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM v_historical_deleted_readings",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(deleted_count, 1, "La vista de auditoría debe contener exactamente 1 lectura eliminada");

        let (del_reason, del_by): (String, String) = conn.query_row(
            "SELECT legacy_deletion_reason, legacy_deleted_by_user_id FROM v_historical_deleted_readings WHERE id = 'rec-del-02'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(del_reason, "Valor digitado por error teclado numérico");
        assert_eq!(del_by, "usr-admin-001");
    }

    // =========================================================================
    // TEST C: Integridad estricta y foreign keys en SQLite
    // =========================================================================
    #[test]
    fn test_c_sqlite_integrity_and_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "PRAGMA integrity_check debe retornar 'ok'");

        let fk_violations: i64 = conn.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
        assert_eq!(fk_violations, 0, "No deben existir violaciones de claves foráneas");
    }

    // =========================================================================
    // TEST D: Inmutabilidad de mediciones y correcciones formales
    // =========================================================================
    #[test]
    fn test_d_readings_immutability_and_correction_flow() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let update_res = conn.execute("UPDATE measurement_readings SET final_temperature = 99.9 WHERE id = 'rec-norm-01'", []);
        assert!(update_res.is_err(), "UPDATE directo sobre measurement_readings debe ser abortado por trigger");

        let delete_res = conn.execute("DELETE FROM measurement_readings WHERE id = 'rec-norm-01'", []);
        assert!(delete_res.is_err(), "DELETE sobre measurement_readings debe ser abortado por trigger");

        conn.execute(
            "INSERT INTO measurement_corrections (
                id, reading_id, correction_sequence, previous_final_temp, corrected_final_temp,
                reason, status, requested_by_user_id, approved_by_user_id
            ) VALUES ('corr-01', 'rec-norm-01', 1, 4.7, 4.9, 'Ajuste por verificación física del sensor', 'APPROVED', 'usr-op-001', 'usr-admin-001')",
            [],
        ).unwrap();

        let (eff_temp, is_corr): (f64, i64) = conn.query_row(
            "SELECT effective_final_temperature, is_corrected FROM v_current_measurement_readings WHERE id = 'rec-norm-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(eff_temp, 4.9);
        assert_eq!(is_corr, 1);
    }

    // =========================================================================
    // TEST E: Exclusividad mutua en obligaciones
    // =========================================================================
    #[test]
    fn test_e_obligations_mutual_exclusivity_and_rollback() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        conn.execute(
            "INSERT INTO scheduled_obligations (
                id, measurement_point_id, schedule_template_id, scheduled_date,
                window_start_utc, window_end_utc, grace_end_utc, status, reading_id, justification_id
            ) VALUES ('obl-test-01', 'th-cal-01', 'sch-01', '2026-11-25', '2026-11-25T07:15:00Z', '2026-11-25T08:45:00Z', '2026-11-25T09:15:00Z', 'pending', NULL, NULL)",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO omission_justifications (id, obligation_id, omission_reason_type, reason, justified_by_user_id)
             VALUES ('just-01', 'obl-test-01', 'POWER_OUTAGE', 'Corte general del fluido eléctrico en la sede', 'usr-admin-001')",
            [],
        ).unwrap();

        conn.execute("UPDATE scheduled_obligations SET justification_id = 'just-01' WHERE id = 'obl-test-01'", []).unwrap();

        let conflict_res = conn.execute(
            "UPDATE scheduled_obligations SET reading_id = 'rec-norm-01' WHERE id = 'obl-test-01'",
            [],
        );
        assert!(conflict_res.is_err(), "chk_exclusive_resolution debe abortar si reading_id y justification_id son no-nulos simultáneamente");
    }

    // =========================================================================
    // TEST F: Metrología y offset nulo en calibraciones indocumentadas
    // =========================================================================
    #[test]
    fn test_f_metrology_calibration_status_and_null_offset() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let (cal_status, offset): (String, Option<f64>) = conn.query_row(
            "SELECT calibration_status, applied_offset FROM measurement_readings WHERE id = 'rec-uncal-03'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(cal_status, "UNDOCUMENTED");
        assert_eq!(offset, None, "Una lectura no calibrada debe tener applied_offset = NULL");

        let (cal_status_doc, offset_doc): (String, Option<f64>) = conn.query_row(
            "SELECT calibration_status, applied_offset FROM measurement_readings WHERE id = 'rec-norm-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(cal_status_doc, "ACTIVE_VALID");
        assert_eq!(offset_doc, Some(0.2));
    }

    // =========================================================================
    // TEST G: Auditoría forense íntegra y validación de cadena
    // =========================================================================
    #[test]
    fn test_g_audit_trail_crypto_chaining_and_immutability() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let val_report = validate_audit_chain(&conn).expect("Error validando cadena de auditoría");
        assert!(val_report.is_valid, "La cadena recién migrada debe ser 100% válida: {:?}", val_report);
        assert_eq!(val_report.total_records, 3, "2 eventos históricos + 1 evento de culminación de migración");

        let update_res = conn.execute("UPDATE audit_trail SET action = 'HACKED' WHERE sequence_number = 1", []);
        assert!(update_res.is_err(), "UPDATE en audit_trail debe ser abortado por trigger");

        let del_res = conn.execute("DELETE FROM audit_trail WHERE sequence_number = 1", []);
        assert!(del_res.is_err(), "DELETE en audit_trail debe ser abortado por trigger");
    }

    // =========================================================================
    // TEST H: Atomicidad real con fallo inyectado en apply_migration_002 (Hallazgos 03 y 04)
    // =========================================================================
    #[test]
    fn test_h_real_migration_rollback_on_injected_error() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);

        // Inyectar un registro inválido que provocará un error de clave foránea durante la migración de datos
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO thermometers (id, equipment_id, name, code, temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical)
             VALUES ('th-broken-01', 'eq-NON-EXISTENT', 'Sensor Roto', 'TH-BROK-01', 2.0, 3.0, 7.0, 8.0)",
            [],
        ).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

        // Invocamos directamente el pipeline real de migración 002
        let mig_res = migrations::apply_migration_002(&mut conn);
        assert!(mig_res.is_err(), "La migración debe fallar y retornar Err por violación de clave foránea");

        // 1. Verificar que incidents sigue existiendo con su nombre original y NO quedó renombrada a legacy_incidents
        let incidents_exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'incidents'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(incidents_exists, 1, "La tabla incidents debe continuar existiendo intacta tras el rollback");

        let legacy_incidents_exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'legacy_incidents'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(legacy_incidents_exists, 0, "legacy_incidents no debe existir tras el rollback");

        // 2. Verificar que no quedaron tablas creadas a medias
        let facilities_exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'facilities'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(facilities_exists, 0, "No deben existir tablas parciales del modelo 002 tras rollback");

        // 3. Versión de esquema permanece en 1
        let schema_ver: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).unwrap();
        assert_eq!(schema_ver, 1, "La versión de esquema debe permanecer en 1");

        // 4. Limpiamos la fila corrupta y re-ejecutamos: la migración debe concluir exitosamente
        conn.execute("DELETE FROM thermometers WHERE id = 'th-broken-01'", []).unwrap();
        let retry_res = migrations::apply_migration_002(&mut conn);
        assert!(retry_res.is_ok(), "La migración re-ejecutada tras subsanar el error debe concluir con éxito");

        let schema_ver_2: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).unwrap();
        assert_eq!(schema_ver_2, 2, "La versión debe ser 2 tras la ejecución exitosa");
    }

    // =========================================================================
    // TEST I: Idempotencia estricta de run_migrations
    // =========================================================================
    #[test]
    fn test_i_migration_idempotence() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

        migrations::run_migrations(&mut conn).expect("Primera ejecución debe ser exitosa");
        let count_pts_1: i64 = conn.query_row("SELECT COUNT(1) FROM measurement_points", [], |r| r.get(0)).unwrap();

        migrations::run_migrations(&mut conn).expect("Segunda ejecución debe ser no-op e idempotente");
        let count_pts_2: i64 = conn.query_row("SELECT COUNT(1) FROM measurement_points", [], |r| r.get(0)).unwrap();
        assert_eq!(count_pts_1, count_pts_2, "Los conteos no deben alterarse en reejecución");
    }

    // =========================================================================
    // TEST J: Protección estricta de tablas legadas
    // =========================================================================
    #[test]
    fn test_j_legacy_tables_read_only_protection() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let insert_res = conn.execute(
            "INSERT INTO temperature_records (id, thermometer_id, user_id, measured_temperature, calibration_applied, final_temperature, status)
             VALUES ('rec-forbidden', 'th-cal-01', 'usr-op-001', 5.0, 0.0, 5.0, 'optimal')",
            [],
        );
        assert!(insert_res.is_err(), "INSERT en tabla legacy debe ser rechazado por trigger");
    }

    // =========================================================================
    // TEST K: Detección exhaustiva de alteración de campos en auditoría (Prompt 02C Sec 2)
    // =========================================================================
    #[test]
    fn test_k_audit_tampering_detection_field_by_field() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let initial_check = validate_audit_chain(&conn).unwrap();
        assert!(initial_check.is_valid, "La cadena inicial debe ser válida");

        // Helper para clonar la base temporal, deshabilitar triggers y forzar una mutación en campo específico
        let fields_to_test = [
            ("sequence_number", "UPDATE audit_trail SET sequence_number = 999 WHERE sequence_number = 2"),
            ("user_id", "UPDATE audit_trail SET user_id = 'usr-op-001' WHERE sequence_number = 1"),
            ("previous_state_json", "UPDATE audit_trail SET previous_state_json = '{\"tampered\":true}' WHERE sequence_number = 1"),
            ("new_state_json", "UPDATE audit_trail SET new_state_json = '{\"name\":\"Hacked Name\"}' WHERE sequence_number = 1"),
            ("reason", "UPDATE audit_trail SET reason = 'Razón falsificada' WHERE sequence_number = 1"),
            ("ip_address", "UPDATE audit_trail SET ip_address = '192.168.1.99' WHERE sequence_number = 1"),
            ("client_context_json", "UPDATE audit_trail SET client_context_json = '{\"forged\":true}' WHERE sequence_number = 1"),
            ("action", "UPDATE audit_trail SET action = 'DESTROY' WHERE sequence_number = 1"),
            ("entity_type", "UPDATE audit_trail SET entity_type = 'forbidden_entity' WHERE sequence_number = 1"),
            ("timestamp_utc", "UPDATE audit_trail SET timestamp_utc = '2020-01-01T00:00:00Z' WHERE sequence_number = 1"),
            ("previous_record_hash", "UPDATE audit_trail SET previous_record_hash = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' WHERE sequence_number = 2"),
        ];

        for (field_name, sql_mutation) in fields_to_test {
            let mut test_conn = Connection::open_in_memory().unwrap();
            test_conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            create_populated_001_db(&mut test_conn);
            migrations::apply_migration_002(&mut test_conn).unwrap();

            test_conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            test_conn.execute("DROP TRIGGER trg_audit_trail_no_update", []).unwrap();
            test_conn.execute(sql_mutation, []).unwrap();
            test_conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

            let report = validate_audit_chain(&test_conn).unwrap();
            assert!(!report.is_valid, "La alteración forzada en el campo '{}' DEBE ser detectada por validate_audit_chain", field_name);
        }

        // Prueba específica de alteración exclusiva de sequence_number de un registro intermedio (Prompt 02C Sec 2)
        {
            let mut test_conn = Connection::open_in_memory().unwrap();
            test_conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            create_populated_001_db(&mut test_conn);
            migrations::apply_migration_002(&mut test_conn).unwrap();

            test_conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            test_conn.execute("DROP TRIGGER trg_audit_trail_no_update", []).unwrap();
            // Modificamos exclusivamente sequence_number del registro intermedio 2
            test_conn.execute("UPDATE audit_trail SET sequence_number = 42 WHERE sequence_number = 2", []).unwrap();
            test_conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

            let report = validate_audit_chain(&test_conn).unwrap();
            assert!(!report.is_valid, "Modificar exclusivamente sequence_number de un registro intermedio debe invalidar la cadena");
        }

        // Probar eliminación de un registro intermedio
        {
            let mut test_conn = Connection::open_in_memory().unwrap();
            test_conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            create_populated_001_db(&mut test_conn);
            migrations::apply_migration_002(&mut test_conn).unwrap();

            test_conn.execute("DROP TRIGGER trg_audit_trail_no_delete", []).unwrap();
            test_conn.execute("DELETE FROM audit_trail WHERE sequence_number = 2", []).unwrap();

            let report = validate_audit_chain(&test_conn).unwrap();
            assert!(!report.is_valid, "La eliminación de un registro intermedio debe romper la cadena");
        }
    }

    // =========================================================================
    // TEST L: Cierres mensuales sin multiplicación ni hashes falsos (Hallazgo 02)
    // =========================================================================
    #[test]
    fn test_l_monthly_closures_no_multiplication_no_fake_hashes() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // 1. Cierre global de octubre permanece intacto en tabla legacy
        let legacy_closure_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM monthly_closures WHERE id = 'close-2026-10'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(legacy_closure_count, 1, "Debe existir exactamente el único cierre original en monthly_closures");

        let (total_rec, total_inc): (i64, i64) = conn.query_row(
            "SELECT total_records, total_incidents FROM monthly_closures WHERE id = 'close-2026-10'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(total_rec, 60, "Las métricas originales de 60 registros deben preservarse intactas");
        assert_eq!(total_inc, 1, "El incidente original debe preservarse intacto");

        // 2. monthly_closure_periods y monthly_closure_versions no deben tener datos duplicados inventados
        let periods_count: i64 = conn.query_row("SELECT COUNT(1) FROM monthly_closure_periods", [], |r| r.get(0)).unwrap();
        assert_eq!(periods_count, 0, "No deben crearse períodos por punto inventados para el cierre global de 001");

        let versions_count: i64 = conn.query_row("SELECT COUNT(1) FROM monthly_closure_versions", [], |r| r.get(0)).unwrap();
        assert_eq!(versions_count, 0, "No deben crearse actas por punto inventadas con hashes falsos");
    }

    // =========================================================================
    // TEST M: Alcances y mínimo privilegio por rol (Prompt 02C Sec 5)
    // =========================================================================
    #[test]
    fn test_m_permissions_minimum_privilege_by_role() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // Operador: can_measure=1, can_justify=0, can_audit=0
        let (op_m, op_j, op_a): (i64, i64, i64) = conn.query_row(
            "SELECT can_measure, can_justify, can_audit FROM user_area_scopes WHERE user_id = 'usr-op-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((op_m, op_j, op_a), (1, 0, 0), "El operador solo puede registrar mediciones");

        // Supervisor: can_measure=1, can_justify=1, can_audit=0
        let (sup_m, sup_j, sup_a): (i64, i64, i64) = conn.query_row(
            "SELECT can_measure, can_justify, can_audit FROM user_area_scopes WHERE user_id = 'usr-sup-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((sup_m, sup_j, sup_a), (1, 1, 0), "El supervisor puede medir y justificar");

        // Superadmin: can_measure=1, can_justify=1, can_audit=1
        let (adm_m, adm_j, adm_a): (i64, i64, i64) = conn.query_row(
            "SELECT can_measure, can_justify, can_audit FROM user_area_scopes WHERE user_id = 'usr-admin-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((adm_m, adm_j, adm_a), (1, 1, 1), "El superadministrador conserva facultades completas");

        // Auditor: can_measure=0, can_justify=0, can_audit=1
        let (aud_m, aud_j, aud_a): (i64, i64, i64) = conn.query_row(
            "SELECT can_measure, can_justify, can_audit FROM user_area_scopes WHERE user_id = 'usr-aud-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((aud_m, aud_j, aud_a), (0, 0, 1), "El auditor solo tiene facultades de consulta de auditoría");

        // Comprobar que can_audit=1 NO otorga permisos de UPDATE o DELETE en audit_trail
        let upd_audit = conn.execute("UPDATE audit_trail SET reason = 'Alterado por auditor' WHERE sequence_number = 1", []);
        assert!(upd_audit.is_err(), "can_audit=1 NO permite modificar audit_trail (protegido por trigger incondicional)");

        let del_audit = conn.execute("DELETE FROM audit_trail WHERE sequence_number = 1", []);
        assert!(del_audit.is_err(), "can_audit=1 NO permite eliminar registros de audit_trail");
    }

    // =========================================================================
    // TEST N: Preservación exacta y literal de acciones correctivas históricas (Prompt 02D)
    // =========================================================================
    #[test]
    fn test_n_corrective_actions_structured_migration() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // 1. Caso 'Verificación de sensor' (texto normal >= 10 chars)
        let (inc1_id, inc1_type, inc1_desc, inc1_exec, inc1_verif): (String, String, String, String, Option<String>) = conn.query_row(
            "SELECT incident_id, action_type, description, executed_by_user_id, verified_by_user_id FROM corrective_actions WHERE incident_id = 'inc-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        ).unwrap();
        assert_eq!(inc1_id, "inc-01");
        assert_eq!(inc1_type, "HISTORICAL_UNCLASSIFIED");
        assert_eq!(inc1_desc, "Verificación de sensor");
        assert_eq!(inc1_exec, "usr-admin-001");
        assert_eq!(inc1_verif, None, "No deben inventarse verificadores");

        // 2. Caso 'Ajuste' (texto corto < 10 chars, literal exacto sin sufijos)
        let inc2_desc: String = conn.query_row(
            "SELECT description FROM corrective_actions WHERE incident_id = 'inc-02-short'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc2_desc, "Ajuste", "El texto corto debe ser preservado exactamente como 'Ajuste'");

        // 3. Caso '  Ajuste del sensor  ' (literal exacto con espacios iniciales y finales intactos)
        let inc3_desc: String = conn.query_row(
            "SELECT description FROM corrective_actions WHERE incident_id = 'inc-03-spaces'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc3_desc, "  Ajuste del sensor  ", "Deben preservarse literalmente los espacios iniciales y finales");

        // 4. Caso 'Ajuste\npendiente' (literal exacto con salto de línea)
        let inc4_desc: String = conn.query_row(
            "SELECT description FROM corrective_actions WHERE incident_id = 'inc-04-newline'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc4_desc, "Ajuste\npendiente", "Debe preservarse literalmente el salto de línea");

        // 5. Caso 'Ajuste\tpendiente' (literal exacto con tabulación)
        let inc5_desc: String = conn.query_row(
            "SELECT description FROM corrective_actions WHERE incident_id = 'inc-05-tab'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc5_desc, "Ajuste\tpendiente", "Debe preservarse literalmente la tabulación");

        // 6. Caso 'Calibración óptica: ±0.1 °C ✓' (literal exacto con caracteres Unicode)
        let inc6_desc: String = conn.query_row(
            "SELECT description FROM corrective_actions WHERE incident_id = 'inc-06-unicode'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc6_desc, "Calibración óptica: ±0.1 °C ✓", "Deben preservarse literalmente los caracteres Unicode");

        // 7. Casos vacío (''), solo espacios ('   '), whitespace (' \t \n \r ') y NULL: NO deben generar filas en corrective_actions
        let empty_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM corrective_actions WHERE incident_id IN ('inc-07-empty', 'inc-08-only-spaces', 'inc-09-whitespace', 'inc-10-null')",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(empty_count, 0, "Incidentes con acción vacía, solo espacios, solo whitespace o NULL no deben generar registros en corrective_actions");

        // Total de acciones correctivas migradas debe ser exactamente 6 (las 6 con contenido no vacío)
        let total_ca: i64 = conn.query_row("SELECT COUNT(1) FROM corrective_actions", [], |r| r.get(0)).unwrap();
        assert_eq!(total_ca, 6, "Deben haberse creado exactamente 6 acciones correctivas correspondientes a las documentadas no vacías");
    }

    // =========================================================================
    // TEST O: Inmutabilidad estricta de versiones y reaperturas (Hallazgo 07)
    // =========================================================================
    #[test]
    fn test_o_closure_versions_and_reopenings_immutability() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // 1. Crear período y versión legítima
        conn.execute(
            "INSERT INTO monthly_closure_periods (id, measurement_point_id, year, month, status, current_version_number)
             VALUES ('per-nov-2026', 'th-cal-01', 2026, 11, 'CLOSED', 1)",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO monthly_closure_versions (
                id, period_id, version_number, total_obligations, total_fulfilled_ontime, total_fulfilled_late,
                total_omitted, total_justified, compliance_percentage, total_thermal_deviations, open_incidents_count,
                readings_merkle_root_hash, pdf_report_sha256, closed_by_user_id
            ) VALUES ('ver-nov-01', 'per-nov-2026', 1, 30, 28, 2, 0, 0, 93.3, 0, 0, 'merkle_hash_123', 'pdf_sha_123', 'usr-admin-001')",
            [],
        ).unwrap();

        let upd_ver = conn.execute("UPDATE monthly_closure_versions SET compliance_percentage = 100.0 WHERE id = 'ver-nov-01'", []);
        assert!(upd_ver.is_err(), "UPDATE en monthly_closure_versions debe ser abortado por trigger ERR_IMMUTABLE");

        let del_ver = conn.execute("DELETE FROM monthly_closure_versions WHERE id = 'ver-nov-01'", []);
        assert!(del_ver.is_err(), "DELETE en monthly_closure_versions debe ser abortado por trigger ERR_IMMUTABLE");

        // 2. Crear reapertura
        conn.execute(
            "INSERT INTO closure_reopenings (id, period_id, previous_version_id, justification, authorized_by_user_id)
             VALUES ('reop-01', 'per-nov-2026', 'ver-nov-01', 'Reapertura autorizada por auditoría técnica para subsanación', 'usr-admin-001')",
            [],
        ).unwrap();

        let upd_reop = conn.execute("UPDATE closure_reopenings SET justification = 'otra justificación' WHERE id = 'reop-01'", []);
        assert!(upd_reop.is_err(), "UPDATE en closure_reopenings debe ser abortado por trigger ERR_IMMUTABLE");

        let del_reop = conn.execute("DELETE FROM closure_reopenings WHERE id = 'reop-01'", []);
        assert!(del_reop.is_err(), "DELETE en closure_reopenings debe ser abortado por trigger ERR_IMMUTABLE");
    }

    // =========================================================================
    // TEST P: Rangos térmicos con estado PENDING_VALIDATION (Hallazgo 08)
    // =========================================================================
    #[test]
    fn test_p_historical_temperature_ranges_pending_validation() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        let (val_status, min_c, max_c): (String, f64, f64) = conn.query_row(
            "SELECT validation_status, min_critical_temp, max_critical_temp FROM temperature_ranges WHERE measurement_point_id = 'th-cal-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();

        assert_eq!(val_status, "PENDING_VALIDATION", "Los rangos importados de 001 deben quedar con validación pendiente");
        assert_eq!(min_c, 2.0);
        assert_eq!(max_c, 8.0);
    }

    // =========================================================================
    // TEST Q: Integridad referencial de adjuntos para lecturas y reaperturas (Prompt 02C Sec 3)
    // =========================================================================
    #[test]
    fn test_q_reading_and_reopening_file_attachments_integrity() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // ---------------------------------------------------------------------
        // 1. Pruebas con measurement_reading
        // ---------------------------------------------------------------------
        // 1.1 Inserción con lectura existente (éxito)
        let valid_att_reading = conn.execute(
            "INSERT INTO file_attachments (
                id, entity_type, entity_id, file_name, mime_type, file_size_bytes, sha256_checksum, relative_storage_path, uploaded_by_user_id
            ) VALUES ('att-read-01', 'measurement_reading', 'rec-norm-01', 'foto_sensor.jpg', 'image/jpeg', 102400, 'hash_jpg_123', 'readings/rec-norm-01.jpg', 'usr-op-001')",
            [],
        );
        assert!(valid_att_reading.is_ok(), "Debe permitirse asociar adjuntos a measurement_readings existentes");

        // 1.2 Inserción con lectura inexistente (rechazado por trigger)
        let invalid_att_reading = conn.execute(
            "INSERT INTO file_attachments (
                id, entity_type, entity_id, file_name, mime_type, file_size_bytes, sha256_checksum, relative_storage_path, uploaded_by_user_id
            ) VALUES ('att-read-02', 'measurement_reading', 'rec-NO-EXISTE', 'foto2.jpg', 'image/jpeg', 102400, 'hash_jpg_456', 'readings/none.jpg', 'usr-op-001')",
            [],
        );
        assert!(invalid_att_reading.is_err(), "Inserción con lectura inexistente debe ser abortada por trg_file_attachments_reading_fk_insert");

        // 1.3 Actualización de entity_id hacia lectura inexistente (rechazado)
        let upd_invalid_reading = conn.execute(
            "UPDATE file_attachments SET entity_id = 'rec-INEXISTENTE' WHERE id = 'att-read-01'",
            [],
        );
        assert!(upd_invalid_reading.is_err(), "Actualización a lectura inexistente debe ser abortada por trg_file_attachments_reading_fk_update");

        // 1.4 Actualización válida hacia otra lectura existente (éxito)
        let upd_valid_reading = conn.execute(
            "UPDATE file_attachments SET entity_id = 'rec-uncal-03' WHERE id = 'att-read-01'",
            [],
        );
        assert!(upd_valid_reading.is_ok(), "Actualización a otra lectura existente debe completarse con éxito");

        // 1.5 Comportamiento al eliminar la lectura relacionada (rechazado por trigger de inmutabilidad)
        let del_reading = conn.execute("DELETE FROM measurement_readings WHERE id = 'rec-uncal-03'", []);
        assert!(del_reading.is_err(), "Eliminación de la lectura relacionada debe ser rechazada");

        // ---------------------------------------------------------------------
        // 2. Pruebas con closure_reopening
        // ---------------------------------------------------------------------
        // Crear primero período, versión y reapertura legítima
        conn.execute(
            "INSERT INTO monthly_closure_periods (id, measurement_point_id, year, month, status, current_version_number)
             VALUES ('per-adj-test', 'th-cal-01', 2026, 12, 'CLOSED', 1)",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO monthly_closure_versions (
                id, period_id, version_number, total_obligations, total_fulfilled_ontime, total_fulfilled_late,
                total_omitted, total_justified, compliance_percentage, total_thermal_deviations, open_incidents_count,
                readings_merkle_root_hash, pdf_report_sha256, closed_by_user_id
            ) VALUES ('ver-adj-test', 'per-adj-test', 1, 10, 10, 0, 0, 0, 100.0, 0, 0, 'm1', 'p1', 'usr-admin-001')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO closure_reopenings (id, period_id, previous_version_id, justification, authorized_by_user_id)
             VALUES ('reop-test-01', 'per-adj-test', 'ver-adj-test', 'Justificación documentada para adjunto de reapertura', 'usr-admin-001')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO closure_reopenings (id, period_id, previous_version_id, justification, authorized_by_user_id)
             VALUES ('reop-test-02', 'per-adj-test', 'ver-adj-test', 'Segunda reapertura documentada para prueba', 'usr-admin-001')",
            [],
        ).unwrap();

        // 2.1 Inserción con reapertura existente (éxito)
        let valid_att_reop = conn.execute(
            "INSERT INTO file_attachments (
                id, entity_type, entity_id, file_name, mime_type, file_size_bytes, sha256_checksum, relative_storage_path, uploaded_by_user_id
            ) VALUES ('att-reop-01', 'closure_reopening', 'reop-test-01', 'acta_reapertura.pdf', 'application/pdf', 204800, 'hash_pdf_789', 'reopenings/reop-01.pdf', 'usr-admin-001')",
            [],
        );
        assert!(valid_att_reop.is_ok(), "Debe permitirse asociar adjuntos a closure_reopenings existentes");

        // 2.2 Inserción con reapertura inexistente (rechazado por trigger)
        let invalid_att_reop = conn.execute(
            "INSERT INTO file_attachments (
                id, entity_type, entity_id, file_name, mime_type, file_size_bytes, sha256_checksum, relative_storage_path, uploaded_by_user_id
            ) VALUES ('att-reop-02', 'closure_reopening', 'reop-NO-EXISTE', 'acta2.pdf', 'application/pdf', 204800, 'hash_pdf_999', 'reopenings/none.pdf', 'usr-admin-001')",
            [],
        );
        assert!(invalid_att_reop.is_err(), "Inserción con reapertura inexistente debe ser abortada por trg_file_attachments_reopening_fk_insert");

        // 2.3 Actualización de entity_id hacia reapertura inexistente (rechazado)
        let upd_invalid_reop = conn.execute(
            "UPDATE file_attachments SET entity_id = 'reop-INEXISTENTE' WHERE id = 'att-reop-01'",
            [],
        );
        assert!(upd_invalid_reop.is_err(), "Actualización a reapertura inexistente debe ser abortada por trg_file_attachments_reopening_fk_update");

        // 2.4 Actualización válida hacia otra reapertura existente (éxito)
        let upd_valid_reop = conn.execute(
            "UPDATE file_attachments SET entity_id = 'reop-test-02' WHERE id = 'att-reop-01'",
            [],
        );
        assert!(upd_valid_reop.is_ok(), "Actualización a otra reapertura existente debe completarse con éxito");

        // 2.5 Comportamiento al eliminar la reapertura relacionada (rechazado por trigger de inmutabilidad)
        let del_reop = conn.execute("DELETE FROM closure_reopenings WHERE id = 'reop-test-02'", []);
        assert!(del_reop.is_err(), "Eliminación de la reapertura relacionada debe ser rechazada");
    }
}
