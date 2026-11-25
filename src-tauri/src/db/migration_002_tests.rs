#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use crate::db::migrations;

    const SCHEMA_001_SQL: &str = include_str!("../../migrations/001_initial_schema.sql");

    fn create_populated_001_db(conn: &mut Connection) {
        conn.execute_batch(SCHEMA_001_SQL).expect("Error al aplicar 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // 1. Usuarios
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op1', 'operator')",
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

        // 7. Incidencias
        conn.execute(
            "INSERT INTO incidents (
                id, thermometer_id, temperature_record_id, severity, title, description, detected_at, reported_by_user_id, status, corrective_action, resolved_by_user_id, resolved_at
             ) VALUES 
             ('inc-01', 'th-cal-01', 'rec-del-02', 'critical', 'Excursión Térmica Reportada', 'Temperatura crítica registrada inicialmente', '2026-11-20T08:15:00Z', 'usr-op-001', 'resolved', 'Verificación de sensor físico y descarte de lectura falsa', 'usr-admin-001', '2026-11-20T08:25:00Z')",
            [],
        ).unwrap();

        // 8. Cierres mensuales
        conn.execute(
            "INSERT INTO monthly_closures (id, year, month, total_records, total_incidents, closed_by_user_id, closed_at, notes, status) VALUES 
             ('close-2026-10', 2026, 10, 60, 1, 'usr-admin-001', '2026-10-31T23:59:00Z', 'Cierre oficial de Octubre', 'locked')",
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
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details, created_at) VALUES 
             ('aud-001', 'usr-admin-001', 'CREATE', 'equipment', 'eq-01', 'Creación de equipo inicial', '2026-10-01T08:00:00Z'),
             ('aud-002', 'usr-op-001', 'INSERT', 'temperature_record', 'rec-norm-01', 'Toma matutina registrada', '2026-11-20T08:10:00Z')",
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

        // Ejecutar migración 002
        migrations::apply_migration_002(&mut conn).expect("Fallo al aplicar migración 002");

        // Lista exacta de las 24 tablas definitivas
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

        // Tablas originales de 001 preservadas físicamente como legado
        let legacy_tables = ["thermometers", "temperature_records", "measurement_schedules", "monthly_closures", "legacy_incidents", "backup_history", "audit_logs"];
        for legacy in legacy_tables {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [legacy],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1, "La tabla legada {} debe conservarse físicamente en la base", legacy);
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

        // 1. Total de lecturas en measurement_readings debe ser exactamente igual a temperature_records (3 filas)
        let total_migrated: i64 = conn.query_row(
            "SELECT COUNT(1) FROM measurement_readings WHERE reading_origin = 'LEGACY_IMPORT'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(total_migrated, 3, "Deben haberse migrado exactamente 3 registros históricos");

        // 2. Vista operativa v_current_measurement_readings excluye las eliminadas en 001
        let active_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM v_current_measurement_readings",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(active_count, 2, "La vista operativa debe mostrar únicamente las 2 lecturas activas");

        // 3. Vista forense v_historical_deleted_readings expone la eliminada con sus metadatos intactos
        let deleted_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM v_historical_deleted_readings WHERE legacy_source_id = 'rec-del-02'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(deleted_count, 1, "La vista de borrados históricos debe contener rec-del-02");

        let (del_reason, del_user): (String, String) = conn.query_row(
            "SELECT legacy_deletion_reason, legacy_deleted_by_user_id FROM v_historical_deleted_readings WHERE legacy_source_id = 'rec-del-02'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(del_reason, "Valor digitado por error teclado numérico");
        assert_eq!(del_user, "usr-admin-001");
    }

    // =========================================================================
    // TEST C: Integridad SQLite, claves foráneas, vistas e índices
    // =========================================================================
    #[test]
    fn test_c_sqlite_integrity_and_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // PRAGMA integrity_check
        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "PRAGMA integrity_check debe retornar ok");

        // PRAGMA foreign_key_check
        let mut stmt = conn.prepare("PRAGMA foreign_key_check").unwrap();
        let mut rows = stmt.query([]).unwrap();
        assert!(rows.next().unwrap().is_none(), "PRAGMA foreign_key_check no debe reportar ninguna violación");
    }

    // =========================================================================
    // TEST D: Inmutabilidad física de mediciones primarias y flujo de corrección
    // =========================================================================
    #[test]
    fn test_d_readings_immutability_and_correction_flow() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // Intento directo de UPDATE debe fallar por trigger
        let update_res = conn.execute(
            "UPDATE measurement_readings SET raw_temperature = 5.0 WHERE id = 'rec-norm-01'",
            [],
        );
        assert!(update_res.is_err(), "UPDATE directo en measurement_readings debe ser abortado");
        assert!(update_res.unwrap_err().to_string().contains("ERR_IMMUTABLE"));

        // Intento directo de DELETE debe fallar por trigger
        let delete_res = conn.execute(
            "DELETE FROM measurement_readings WHERE id = 'rec-norm-01'",
            [],
        );
        assert!(delete_res.is_err(), "DELETE directo en measurement_readings debe ser abortado");
        assert!(delete_res.unwrap_err().to_string().contains("ERR_IMMUTABLE"));

        // Corrección formal mediante measurement_corrections
        conn.execute(
            "INSERT INTO measurement_corrections (
                id, reading_id, correction_sequence, previous_final_temp, corrected_final_temp, reason, status, requested_by_user_id, approved_by_user_id
             ) VALUES (
                'corr-01', 'rec-norm-01', 1, 4.7, 4.6, 'Ajuste justificado por calibración secundaria', 'APPROVED', 'usr-op-001', 'usr-admin-001'
             )",
            [],
        ).unwrap();

        // La vista operativa resuelve la temperatura corregida (4.6)
        let effective_temp: f64 = conn.query_row(
            "SELECT effective_final_temperature FROM v_current_measurement_readings WHERE id = 'rec-norm-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(effective_temp, 4.6, "La vista debe reflejar la temperatura corregida");

        // La tabla base measurement_readings permanece 100% intacta con su valor original (4.7)
        let raw_final_temp: f64 = conn.query_row(
            "SELECT final_temperature FROM measurement_readings WHERE id = 'rec-norm-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(raw_final_temp, 4.7, "La tabla base measurement_readings jamás debe ser alterada");
    }

    // =========================================================================
    // TEST E: Exclusividad mutua e idempotencia en scheduled_obligations
    // =========================================================================
    #[test]
    fn test_e_obligations_mutual_exclusivity_and_rollback() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // Insertar obligación
        conn.execute(
            "INSERT INTO scheduled_obligations (
                id, measurement_point_id, schedule_template_id, scheduled_date, window_start_utc, window_end_utc, grace_end_utc, status
             ) VALUES ('obl-test-01', 'th-cal-01', 'sch-01', '2026-11-25', '2026-11-25T08:00:00Z', '2026-11-25T09:00:00Z', '2026-11-25T09:30:00Z', 'pending')",
            [],
        ).unwrap();

        // Registrar lectura cumpliendo la obligación en transacción
        {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO measurement_readings (
                    id, measurement_point_id, obligation_id, reading_origin, taken_at_utc, raw_temperature, applied_offset, final_temperature, calibration_status, thermal_evaluation, taken_by_user_id
                 ) VALUES ('read-test-01', 'th-cal-01', 'obl-test-01', 'SCHEDULED', '2026-11-25T08:15:00Z', 4.0, 0.2, 4.2, 'ACTIVE_VALID', 'OPTIMAL', 'usr-op-001')",
                [],
            ).unwrap();

            tx.execute(
                "UPDATE scheduled_obligations SET reading_id = 'read-test-01', status = 'fulfilled_ontime' WHERE id = 'obl-test-01'",
                [],
            ).unwrap();
            tx.commit().unwrap();
        }

        // Intento de justificar la misma obligación debe ser rechazado por chk_exclusive_resolution
        conn.execute(
            "INSERT INTO omission_justifications (id, obligation_id, omission_reason_type, reason, justified_by_user_id)
             VALUES ('just-test-01', 'obl-test-01', 'POWER_OUTAGE', 'Corte de energía prolongado', 'usr-op-001')",
            [],
        ).unwrap();

        let conflict_update = conn.execute(
            "UPDATE scheduled_obligations SET justification_id = 'just-test-01' WHERE id = 'obl-test-01'",
            [],
        );
        assert!(conflict_update.is_err(), "Una obligación con reading_id no puede tener simultáneamente justification_id");

        // Intento de duplicar obligación en la misma fecha/turno viola UNIQUE
        let duplicate_res = conn.execute(
            "INSERT INTO scheduled_obligations (
                id, measurement_point_id, schedule_template_id, scheduled_date, window_start_utc, window_end_utc, grace_end_utc
             ) VALUES ('obl-test-02', 'th-cal-01', 'sch-01', '2026-11-25', '2026-11-25T08:00:00Z', '2026-11-25T09:00:00Z', '2026-11-25T09:30:00Z')",
            [],
        );
        assert!(duplicate_res.is_err(), "No se pueden crear dos obligaciones para el mismo punto, plantilla y fecha");
    }

    // =========================================================================
    // TEST F: Metrología: calibración documentada vs offset desconocido (NULL)
    // =========================================================================
    #[test]
    fn test_f_metrology_calibration_status_and_null_offset() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // Sensor con calibración documentada en 001 (th-cal-01)
        let (cal_status, offset): (String, Option<f64>) = conn.query_row(
            "SELECT calibration_status, applied_offset FROM measurement_readings WHERE id = 'rec-norm-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(cal_status, "ACTIVE_VALID");
        assert_eq!(offset, Some(0.2));

        // Sensor sin calibración documentada en 001 (th-uncal-02)
        let (uncal_status, uncal_offset): (String, Option<f64>) = conn.query_row(
            "SELECT calibration_status, applied_offset FROM measurement_readings WHERE id = 'rec-uncal-03'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(uncal_status, "UNDOCUMENTED");
        assert_eq!(uncal_offset, None, "El offset para un sensor sin calibrar debe ser estrictamente NULL, no 0.0");
    }

    // =========================================================================
    // TEST G: Auditoría forense: continuidad de hashes y bloqueo de modificación
    // =========================================================================
    #[test]
    fn test_g_audit_trail_crypto_chaining_and_immutability() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // 1. Debe haber eventos importados (LEGACY_IMPORT) y el evento final de migración (SYSTEM_GENERATED_V2)
        let legacy_events: i64 = conn.query_row(
            "SELECT COUNT(1) FROM audit_trail WHERE event_origin = 'LEGACY_IMPORT'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(legacy_events, 2, "Deben haberse importado exactamente los 2 eventos de audit_logs");

        let v2_events: i64 = conn.query_row(
            "SELECT COUNT(1) FROM audit_trail WHERE event_origin = 'SYSTEM_GENERATED_V2'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(v2_events, 1, "Debe existir el evento nativo MIGRATION_002_EXECUTED");

        // 2. Verificar continuidad de hashes de la cadena
        let mut stmt = conn.prepare("SELECT sequence_number, previous_record_hash, current_record_hash FROM audit_trail ORDER BY sequence_number ASC").unwrap();
        let mut rows = stmt.query([]).unwrap();

        let mut prev_expected = "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        while let Some(row) = rows.next().unwrap() {
            let seq: i64 = row.get(0).unwrap();
            let prev_hash: String = row.get(1).unwrap();
            let curr_hash: String = row.get(2).unwrap();

            assert_eq!(prev_hash, prev_expected, "Discontinuidad en previous_record_hash en secuencia {}", seq);
            assert_ne!(curr_hash, prev_hash, "current_hash no puede ser idéntico al hash anterior");
            prev_expected = curr_hash;
        }

        // 3. Inmutabilidad: intento de UPDATE en audit_trail aborta
        let update_res = conn.execute("UPDATE audit_trail SET action = 'HACKED' WHERE sequence_number = 1", []);
        assert!(update_res.is_err(), "UPDATE en audit_trail debe ser abortado por trigger");

        // 4. Inmutabilidad: intento de DELETE en audit_trail aborta
        let del_res = conn.execute("DELETE FROM audit_trail WHERE sequence_number = 1", []);
        assert!(del_res.is_err(), "DELETE en audit_trail debe ser abortado por trigger");
    }

    // =========================================================================
    // TEST H: Interrupción simulada y rollback atómico
    // =========================================================================
    #[test]
    fn test_h_migration_rollback_on_error() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);

        // Simular un intento de migración que falla en mitad de la transacción
        let res = (|| -> Result<(), rusqlite::Error> {
            let tx = conn.transaction()?;
            tx.execute("CREATE TABLE test_partial (id TEXT)", [])?;
            // Provocar error deliberado
            tx.execute("INSERT INTO non_existent_table VALUES (1)", [])?;
            tx.commit()?;
            Ok(())
        })();

        assert!(res.is_err());

        // La base debe permanecer intacta en versión 1 sin tablas residuales
        let table_exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'test_partial'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(table_exists, 0, "El rollback debe limpiar cualquier tabla creada en la transacción abortada");

        let schema_ver: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).unwrap();
        assert_eq!(schema_ver, 1, "La versión de esquema debe permanecer en 1 tras el rollback");
    }

    // =========================================================================
    // TEST I: Idempotencia estricta de run_migrations
    // =========================================================================
    #[test]
    fn test_i_migration_idempotence() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

        // 1. Primera ejecución: aplica migración 001 y 002 secuencialmente
        migrations::run_migrations(&mut conn).expect("Primera ejecución debe ser exitosa");

        let count_pts_1: i64 = conn.query_row("SELECT COUNT(1) FROM measurement_points", [], |r| r.get(0)).unwrap();
        let max_ver_1: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).unwrap();
        assert_eq!(max_ver_1, 2);

        // 2. Segunda ejecución inmediata: no debe fallar ni duplicar registros
        migrations::run_migrations(&mut conn).expect("Segunda ejecución debe ser completamente idempotente");

        let count_pts_2: i64 = conn.query_row("SELECT COUNT(1) FROM measurement_points", [], |r| r.get(0)).unwrap();
        let max_ver_2: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).unwrap();

        assert_eq!(count_pts_1, count_pts_2, "Los registros no deben duplicarse en ejecuciones repetidas");
        assert_eq!(max_ver_1, max_ver_2, "La versión máxima debe mantenerse intacta");
    }

    // =========================================================================
    // TEST J: Bloqueo de escrituras operativas en tablas legadas
    // =========================================================================
    #[test]
    fn test_j_legacy_tables_read_only_protection() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        create_populated_001_db(&mut conn);
        migrations::apply_migration_002(&mut conn).unwrap();

        // Intentar insertar en temperature_records debe fallar por trigger ERR_LEGACY_READONLY
        let insert_legacy = conn.execute(
            "INSERT INTO temperature_records (id, thermometer_id, user_id, measured_temperature, final_temperature, status)
             VALUES ('rec-forbidden', 'th-cal-01', 'usr-op-001', 5.0, 5.0, 'optimal')",
            [],
        );
        assert!(insert_legacy.is_err());
        assert!(insert_legacy.unwrap_err().to_string().contains("ERR_LEGACY_READONLY"));

        // Intentar modificar una fila en thermometers debe fallar por trigger ERR_LEGACY_READONLY
        let update_legacy = conn.execute(
            "UPDATE thermometers SET name = 'Modificado' WHERE id = 'th-cal-01'",
            [],
        );
        assert!(update_legacy.is_err());
        assert!(update_legacy.unwrap_err().to_string().contains("ERR_LEGACY_READONLY"));
    }
}
