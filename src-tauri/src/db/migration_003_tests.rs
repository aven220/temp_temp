#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use crate::db::migrations;

    /// Función auxiliar que crea y puebla una base de datos 001 completa y aplica la migración 002.
    /// Incorpora además cuentas con roles anómalos para validar el subsistema de seguridad 003.
    fn create_populated_002_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // 1. Usuarios con roles representativos y roles anómalos
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-sup-001', 'supervisor1', 'Sara Supervisora', 'sara@tempera.local', 'hash_sup', 'supervisor'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op1', 'operator'),
             ('usr-aud-001', 'auditor1', 'Andres Auditor', 'andres@tempera.local', 'hash_aud', 'auditor'),
             ('usr-unk-01', 'tecnico_externo', 'Técnico Contratista', 'tec@externo.local', 'hash_unk', 'tecnico_externo'),
             ('usr-empty-01', 'usuario_rol_espacios', 'Usuario Rol Espacios', 'espacios@tempera.local', 'hash_empty', '   '),
             ('usr-empty-str-01', 'usuario_cadena_vacia', 'Usuario Cadena Vacía', 'vacia@tempera.local', 'hash_empty_str', '')",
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

        // 6. Registros de temperatura
        conn.execute(
            "INSERT INTO temperature_records (
                id, thermometer_id, schedule_id, user_id, measured_temperature, calibration_applied, final_temperature, status, recorded_at, notes, is_deleted
             ) VALUES 
             ('rec-norm-01', 'th-cal-01', 'sch-01', 'usr-op-001', 4.5, 0.2, 4.7, 'optimal', '2026-11-20T08:10:00Z', 'Lectura rutinaria normal', 0),
             ('rec-unk-02', 'th-cal-01', 'sch-01', 'usr-unk-01', 4.8, 0.2, 5.0, 'optimal', '2026-11-20T08:20:00Z', 'Toma contratista', 0)",
            [],
        ).unwrap();

        // 7. Incidencias
        conn.execute(
            "INSERT INTO incidents (
                id, thermometer_id, temperature_record_id, severity, title, description, detected_at, reported_by_user_id, status, corrective_action, resolved_by_user_id, resolved_at
             ) VALUES 
             ('inc-01', 'th-cal-01', 'rec-norm-01', 'warning', 'Desviación Menor', 'Ligera oscilación', '2026-11-20T09:00:00Z', 'usr-op-001', 'resolved', 'Ajuste', 'usr-sup-001', '2026-11-20T09:10:00Z')",
            [],
        ).unwrap();

        // 8. Cierre mensual global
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

        // Aplicar migración 002
        migrations::apply_migration_002(&mut conn).expect("Fallo al aplicar migración 002 previa a 003");

        conn
    }

    // =========================================================================
    // PRUEBA 1 & 2: Migración desde esquema 002 y creación de nuevas tablas
    // =========================================================================
    #[test]
    fn test_01_and_02_migration_003_creates_new_tables_and_view() {
        let mut conn = create_populated_002_db();

        migrations::apply_migration_003(&mut conn).expect("Fallo al aplicar migración 003");

        // Validar presencia de las 4 nuevas tablas
        let tables = ["system_configuration", "historical_unresolved_accounts", "user_sessions", "user_role_history_log"];
        for t in tables {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [t],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1, "La tabla {} debe existir tras migración 003", t);
        }

        // Validar presencia de la vista v_session_history
        let view_exists: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'view' AND name = 'v_session_history'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(view_exists, 1, "La vista v_session_history debe existir tras migración 003");
    }

    // =========================================================================
    // PRUEBA 3: Incorporación de las columnas de usuarios
    // =========================================================================
    #[test]
    fn test_03_users_table_new_columns_incorporated() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // Verificar que las columnas failed_login_attempts, locked_until_utc y password_changed_at_utc existan
        let (attempts, locked, pwd_changed): (i64, Option<String>, Option<String>) = conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc, password_changed_at_utc FROM users WHERE id = 'usr-admin-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();

        assert_eq!(attempts, 0, "El valor inicial de failed_login_attempts debe ser 0");
        assert_eq!(locked, None, "El valor inicial de locked_until_utc debe ser NULL");
        assert_eq!(pwd_changed, None, "El valor inicial de password_changed_at_utc debe ser NULL");
    }

    // =========================================================================
    // PRUEBA 4 & 5: Preservación de usuarios y homologación de roles conocidos
    // =========================================================================
    #[test]
    fn test_04_and_05_known_roles_homologated_and_users_preserved() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // Total de usuarios debe mantenerse exactamente en 7
        let total_users: i64 = conn.query_row("SELECT COUNT(1) FROM users", [], |r| r.get(0)).unwrap();
        assert_eq!(total_users, 7, "Todos los usuarios deben preservarse sin supresión");

        // Validar homologación de roles conocidos
        let admin_role: String = conn.query_row("SELECT role FROM users WHERE id = 'usr-admin-001'", [], |r| r.get(0)).unwrap();
        assert_eq!(admin_role, "SUPERADMIN");

        let sup_role: String = conn.query_row("SELECT role FROM users WHERE id = 'usr-sup-001'", [], |r| r.get(0)).unwrap();
        assert_eq!(sup_role, "ADMINISTRATOR");

        let op_role: String = conn.query_row("SELECT role FROM users WHERE id = 'usr-op-001'", [], |r| r.get(0)).unwrap();
        assert_eq!(op_role, "OPERATOR_IN_CHARGE");

        let aud_role: String = conn.query_row("SELECT role FROM users WHERE id = 'usr-aud-001'", [], |r| r.get(0)).unwrap();
        assert_eq!(aud_role, "AUDITOR");
    }

    // =========================================================================
    // PRUEBA 6, 7 & 8: Aislamiento y preservación literal de roles desconocidos, nulos y vacíos
    // =========================================================================
    #[test]
    fn test_06_07_08_unresolved_accounts_quarantine_and_literal_preservation() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // Las cuentas usr-unk-01, usr-empty-01 y usr-empty-str-01 deben estar en historical_unresolved_accounts
        let quarantined_count: i64 = conn.query_row("SELECT COUNT(1) FROM historical_unresolved_accounts", [], |r| r.get(0)).unwrap();
        assert_eq!(quarantined_count, 3, "Deben aislarse exactamente 3 cuentas con roles anómalos");

        // 1. Rol desconocido ('tecnico_externo')
        let (orig_role_unk, q_reason_unk): (Option<String>, String) = conn.query_row(
            "SELECT original_role_value, quarantine_reason FROM historical_unresolved_accounts WHERE user_id = 'usr-unk-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(orig_role_unk, Some("tecnico_externo".into()), "Debe preservarse literalmente el rol histórico original");
        assert!(!q_reason_unk.is_empty());

        // En users debe figurar desactivado y con role HISTORICAL_UNKNOWN_ROLE
        let (role_unk, active_unk, must_change_unk): (String, i64, i64) = conn.query_row(
            "SELECT role, is_active, must_change_password FROM users WHERE id = 'usr-unk-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(role_unk, "HISTORICAL_UNKNOWN_ROLE");
        assert_eq!(active_unk, 0, "Las cuentas en cuarentena deben quedar desactivadas (is_active = 0)");
        assert_eq!(must_change_unk, 1, "Debe requerir cambio obligatorio de contraseña");

        // 2. Rol con cadena vacía exacta ('')
        let orig_role_empty_str: Option<String> = conn.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-empty-str-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_role_empty_str, Some("".into()), "Debe conservarse la cadena vacía exacta original");

        let active_empty_str: i64 = conn.query_row("SELECT is_active FROM users WHERE id = 'usr-empty-str-01'", [], |r| r.get(0)).unwrap();
        assert_eq!(active_empty_str, 0);

        // 3. Rol vacío ('   ')
        let orig_role_empty: Option<String> = conn.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-empty-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_role_empty, Some("   ".into()), "Debe conservarse la cadena de espacios original");

        let active_empty: i64 = conn.query_row("SELECT is_active FROM users WHERE id = 'usr-empty-01'", [], |r| r.get(0)).unwrap();
        assert_eq!(active_empty, 0);
    }

    // =========================================================================
    // PRUEBA 9: Integridad de claves foráneas en nuevas tablas
    // =========================================================================
    #[test]
    fn test_09_foreign_keys_integrity_in_new_tables() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // 1. Insertar sesión con usuario legítimo -> OK
        let insert_sess_ok = conn.execute(
            "INSERT INTO user_sessions (
                id, user_id, session_token_hash, expires_at_utc, idle_expires_at_utc
             ) VALUES ('sess-01', 'usr-admin-001', 'hash_sha256_token_123', '2026-11-25T18:00:00Z', '2026-11-25T10:15:00Z')",
            [],
        );
        assert!(insert_sess_ok.is_ok(), "Debe permitir registrar sesión para usuario existente");

        // 2. Insertar sesión con usuario inexistente -> Violación FK aborta
        let insert_sess_err = conn.execute(
            "INSERT INTO user_sessions (
                id, user_id, session_token_hash, expires_at_utc, idle_expires_at_utc
             ) VALUES ('sess-err', 'usr-fantasma-999', 'hash_token_err', '2026-11-25T18:00:00Z', '2026-11-25T10:15:00Z')",
            [],
        );
        assert!(insert_sess_err.is_err(), "Debe abortar si el usuario no existe (FK referencial activa)");

        // 3. Comprobar ON DELETE RESTRICT: Intentar eliminar físicamente un usuario con sesiones debe fallar
        let del_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-admin-001'", []);
        assert!(del_user_err.is_err(), "ON DELETE RESTRICT debe impedir eliminar físicamente usuarios con sesiones asociadas");

        // 4. Intentar eliminar usuario referenciado en historical_unresolved_accounts -> Debe fallar por RESTRICT
        let del_quarantine_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-unk-01'", []);
        assert!(del_quarantine_user_err.is_err(), "ON DELETE RESTRICT debe impedir eliminar usuarios en cuarentena");

        // 5. Intentar eliminar usuario referenciado en user_role_history_log -> Debe fallar por RESTRICT
        let del_log_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-sup-001'", []);
        assert!(del_log_user_err.is_err(), "ON DELETE RESTRICT debe impedir eliminar usuarios con historial de rol");

        // 6. Foreign key check general
        let fk_violations: i64 = conn.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
        assert_eq!(fk_violations, 0, "No deben existir violaciones de FK tras la migración");
    }

    // =========================================================================
    // PRUEBA 10 & 11: Protección de system_configuration y claves bloqueadas
    // =========================================================================
    #[test]
    fn test_10_and_11_system_configuration_locked_keys_protection() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // 1. Insertar clave no bloqueada -> Permite UPDATE y DELETE
        conn.execute(
            "INSERT INTO system_configuration (key, value, is_locked) VALUES ('theme', 'dark', 0)",
            [],
        ).unwrap();

        let update_unlocked = conn.execute("UPDATE system_configuration SET value = 'light' WHERE key = 'theme'", []);
        assert!(update_unlocked.is_ok(), "Debe permitir actualizar clave no bloqueada");

        // 2. Insertar clave bloqueada (simulando bootstrap completado)
        conn.execute(
            "INSERT INTO system_configuration (key, value, is_locked) VALUES ('system_bootstrap_completed', '1', 1)",
            [],
        ).unwrap();

        // 3. Intentar UPDATE sobre clave bloqueada -> Abortado por trigger
        let update_locked = conn.execute("UPDATE system_configuration SET value = '0' WHERE key = 'system_bootstrap_completed'", []);
        assert!(update_locked.is_err(), "Trigger debe impedir modificar clave con is_locked = 1");

        // 4. Intentar DELETE sobre clave bloqueada -> Abortado por trigger
        let delete_locked = conn.execute("DELETE FROM system_configuration WHERE key = 'system_bootstrap_completed'", []);
        assert!(delete_locked.is_err(), "Trigger debe impedir eliminar clave con is_locked = 1");
    }

    // =========================================================================
    // PRUEBA 12: Preservación absoluta de la cadena de auditoría SHA-256
    // =========================================================================
    #[test]
    fn test_12_audit_trail_chain_preserved_and_valid() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // Validar la cadena completa de auditoría
        let report = migrations::validate_audit_chain(&conn).expect("Fallo al validar cadena de auditoría");
        assert!(report.is_valid, "La cadena de auditoría SHA-256 debe ser 100% válida tras migración 003: {:?}", report.error_details);
        assert!(report.total_records > 0, "Deben existir registros de auditoría preservados");
    }

    // =========================================================================
    // PRUEBA 13: Rechazo de una segunda aplicación de la migración (Idempotencia)
    // =========================================================================
    #[test]
    fn test_13_reapplication_rejected_strictly() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).expect("Primera aplicación debe tener éxito");

        // Intentar aplicar la migración 003 por segunda vez
        let reapply_res = migrations::apply_migration_003(&mut conn);
        assert!(reapply_res.is_err(), "Una segunda aplicación de la migración 003 debe ser rechazada de inmediato");
    }

    // =========================================================================
    // PRUEBA 14 & 15: Rollback atómico ante fallo inducido
    // =========================================================================
    #[test]
    fn test_14_and_15_atomic_rollback_on_injected_error() {
        let mut conn = create_populated_002_db();

        // Crear una tabla conflictiva 'user_sessions' con esquema erróneo para inducir error en el execute_batch
        conn.execute("CREATE TABLE user_sessions (id INTEGER PRIMARY KEY)", []).unwrap();

        // Intentar aplicar la migración 003 -> Debe fallar
        let res = migrations::apply_migration_003(&mut conn);
        assert!(res.is_err(), "La migración debe fallar por colisión");

        // Verificar que no quedó registrada en schema_migrations
        let v3_registered: i64 = conn.query_row("SELECT COUNT(1) FROM schema_migrations WHERE version = 3", [], |r| r.get(0)).unwrap();
        assert_eq!(v3_registered, 0, "No debe haberse registrado la versión 3 en schema_migrations");

        // Verificar que la base sigue en un estado coherente
        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "La base de datos debe permanecer íntegra tras el rollback");
    }

    // =========================================================================
    // PRUEBA 16: Preservación de las 24 tablas previas y registros históricos
    // =========================================================================
    #[test]
    fn test_16_preservation_of_all_previous_tables_and_records() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        let expected_previous_tables = [
            "facilities", "areas", "equipment", "equipment_location_history",
            "measurement_points", "temperature_ranges", "calibration_records",
            "schedule_templates", "calendar_exceptions", "scheduled_obligations",
            "measurement_readings", "measurement_corrections", "omission_justifications",
            "incidents", "corrective_actions", "monthly_closure_periods",
            "monthly_closure_versions", "closure_reopenings", "users",
            "user_area_scopes", "audit_trail", "file_attachments",
            "backup_records", "restoration_records"
        ];

        for table in expected_previous_tables {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1, "La tabla previa {} debe seguir existiendo intacta", table);
        }

        // Total de lecturas históricas intacto
        let readings_count: i64 = conn.query_row("SELECT COUNT(1) FROM measurement_readings", [], |r| r.get(0)).unwrap();
        assert_eq!(readings_count, 2, "Las 2 lecturas migradas deben permanecer intactas");
    }

    // =========================================================================
    // PRUEBA 17: Trazabilidad completa y reconstrucción de roles en user_role_history_log (Prompt 03B.1A)
    // =========================================================================
    #[test]
    fn test_17_user_role_history_log_traceability_and_preservation() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // Verificar cantidad de registros en user_role_history_log (los 7 usuarios deben estar auditados)
        let total_logged: i64 = conn.query_row("SELECT COUNT(1) FROM user_role_history_log", [], |r| r.get(0)).unwrap();
        assert_eq!(total_logged, 7, "Todos los usuarios (conocidos y anómalos) deben tener trazabilidad en user_role_history_log");

        // 1. superadmin -> SUPERADMIN (literal 'superadmin')
        let (orig_adm, canon_adm, stat_adm): (String, String, String) = conn.query_row(
            "SELECT original_role_value, canonical_role_assigned, transformation_status FROM user_role_history_log WHERE user_id = 'usr-admin-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(orig_adm, "superadmin", "Debe conservarse el valor literal original exacto");
        assert_eq!(canon_adm, "SUPERADMIN");
        assert_eq!(stat_adm, "HOMOLOGATED");

        // 2. supervisor -> ADMINISTRATOR (literal 'supervisor')
        let (orig_sup, canon_sup, stat_sup): (String, String, String) = conn.query_row(
            "SELECT original_role_value, canonical_role_assigned, transformation_status FROM user_role_history_log WHERE user_id = 'usr-sup-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(orig_sup, "supervisor", "Debe conservarse el valor literal 'supervisor'");
        assert_eq!(canon_sup, "ADMINISTRATOR");
        assert_eq!(stat_sup, "HOMOLOGATED");

        // 3. operator -> OPERATOR_IN_CHARGE (literal 'operator')
        let (orig_op, canon_op, stat_op): (String, String, String) = conn.query_row(
            "SELECT original_role_value, canonical_role_assigned, transformation_status FROM user_role_history_log WHERE user_id = 'usr-op-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(orig_op, "operator", "Debe conservarse el valor literal 'operator'");
        assert_eq!(canon_op, "OPERATOR_IN_CHARGE");
        assert_eq!(stat_op, "HOMOLOGATED");

        // 4. auditor -> AUDITOR (literal 'auditor')
        let (orig_aud, canon_aud, stat_aud): (String, String, String) = conn.query_row(
            "SELECT original_role_value, canonical_role_assigned, transformation_status FROM user_role_history_log WHERE user_id = 'usr-aud-001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(orig_aud, "auditor", "Debe conservarse el valor literal 'auditor'");
        assert_eq!(canon_aud, "AUDITOR");
        assert_eq!(stat_aud, "HOMOLOGATED");

        // 5. Cuentas en cuarentena (QUARANTINED)
        let quarantined_logged: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_role_history_log WHERE transformation_status = 'QUARANTINED'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(quarantined_logged, 3, "Deben figurar 3 cuentas en estado QUARANTINED");

        // 6. Preservación de sesiones tras desactivar usuario (is_active = 0 no borra sesiones)
        conn.execute(
            "INSERT INTO user_sessions (id, user_id, session_token_hash, expires_at_utc, idle_expires_at_utc)
             VALUES ('sess-pres-01', 'usr-op-001', 'hash_sha256_op_001', '2026-11-25T18:00:00Z', '2026-11-25T10:15:00Z')",
            [],
        ).unwrap();

        // Desactivar el usuario normalmente
        conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-op-001'", []).unwrap();

        let sess_count_after_deact: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_sessions WHERE user_id = 'usr-op-001'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(sess_count_after_deact, 1, "La desactivación lógica de usuario conserva intactos sus registros de sesiones");
    }

    // =========================================================================
    // PRUEBA 18: Inmutabilidad estricta de user_role_history_log mediante triggers (Prompt 03B.1B)
    // =========================================================================
    #[test]
    fn test_18_user_role_history_log_immutability_triggers() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // 1. Verificar que los triggers existen físicamente en sqlite_master
        let trg_update_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_prevent_update_user_role_history_log'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(trg_update_count, 1, "El trigger trg_prevent_update_user_role_history_log debe existir");

        let trg_delete_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_prevent_delete_user_role_history_log'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(trg_delete_count, 1, "El trigger trg_prevent_delete_user_role_history_log debe existir");

        // 2. Verificar que SELECT funciona normalmente
        let log_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_role_history_log",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(log_count > 0, "Debe ser posible leer user_role_history_log");

        // 3. Intento de UPDATE sobre original_role_value -> Abortado por trigger
        let update_orig_err = conn.execute(
            "UPDATE user_role_history_log SET original_role_value = 'forged_role' WHERE user_id = 'usr-admin-001'",
            [],
        );
        assert!(update_orig_err.is_err(), "UPDATE sobre original_role_value debe ser rechazado incondicionalmente");
        let err_msg = update_orig_err.unwrap_err().to_string();
        assert!(err_msg.contains("ERR_ROLE_HISTORY_IMMUTABLE"), "Mensaje de error debe indicar inmutabilidad: {}", err_msg);

        // 4. Intento de UPDATE sobre canonical_role_assigned -> Abortado por trigger
        let update_canon_err = conn.execute(
            "UPDATE user_role_history_log SET canonical_role_assigned = 'SUPERADMIN' WHERE user_id = 'usr-unk-01'",
            [],
        );
        assert!(update_canon_err.is_err(), "UPDATE sobre canonical_role_assigned debe ser rechazado incondicionalmente");
        let err_msg = update_canon_err.unwrap_err().to_string();
        assert!(err_msg.contains("ERR_ROLE_HISTORY_IMMUTABLE"), "Mensaje de error debe indicar inmutabilidad: {}", err_msg);

        // 5. Intento de UPDATE sobre transformation_status -> Abortado por trigger
        let update_stat_err = conn.execute(
            "UPDATE user_role_history_log SET transformation_status = 'HOMOLOGATED' WHERE user_id = 'usr-unk-01'",
            [],
        );
        assert!(update_stat_err.is_err(), "UPDATE sobre transformation_status debe ser rechazado incondicionalmente");
        let err_msg = update_stat_err.unwrap_err().to_string();
        assert!(err_msg.contains("ERR_ROLE_HISTORY_IMMUTABLE"), "Mensaje de error debe indicar inmutabilidad: {}", err_msg);

        // 6. Intento de DELETE de un registro individual -> Abortado por trigger
        let delete_single_err = conn.execute(
            "DELETE FROM user_role_history_log WHERE user_id = 'usr-admin-001'",
            [],
        );
        assert!(delete_single_err.is_err(), "DELETE individual en user_role_history_log debe ser rechazado incondicionalmente");
        let err_msg = delete_single_err.unwrap_err().to_string();
        assert!(err_msg.contains("ERR_ROLE_HISTORY_IMMUTABLE"), "Mensaje de error debe indicar inmutabilidad: {}", err_msg);

        // 7. Intento de DELETE masivo -> Abortado por trigger
        let delete_all_err = conn.execute(
            "DELETE FROM user_role_history_log",
            [],
        );
        assert!(delete_all_err.is_err(), "DELETE masivo en user_role_history_log debe ser rechazado incondicionalmente");
        let err_msg = delete_all_err.unwrap_err().to_string();
        assert!(err_msg.contains("ERR_ROLE_HISTORY_IMMUTABLE"), "Mensaje de error debe indicar inmutabilidad: {}", err_msg);

        // 8. Confirmar que los datos siguen 100% íntegros e inalterados
        let post_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_role_history_log",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(post_count, log_count, "El conteo de registros en user_role_history_log debe permanecer intacto");
    }

    // =========================================================================
    // PRUEBA 19: Preservación explícita de roles SQL NULL, vacíos y con espacios (Prompt 03B.1B)
    // =========================================================================
    #[test]
    fn test_19_distinct_null_empty_and_spaces_preservation() {
        // Parte A: Verificación en base de datos estándar poblada
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // 1. Rol con espacios '   ' (usr-empty-01)
        let orig_spaces_quarantine: Option<String> = conn.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-empty-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_spaces_quarantine, Some("   ".into()), "Debe preservarse literalmente la cadena de espacios en historical_unresolved_accounts");

        let orig_spaces_log: Option<String> = conn.query_row(
            "SELECT original_role_value FROM user_role_history_log WHERE user_id = 'usr-empty-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_spaces_log, Some("   ".into()), "Debe preservarse literalmente la cadena de espacios en user_role_history_log");

        // 2. Rol con cadena vacía exacta '' (usr-empty-str-01)
        let orig_empty_quarantine: Option<String> = conn.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-empty-str-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_empty_quarantine, Some("".into()), "Debe preservarse exactamente la cadena vacía '' en historical_unresolved_accounts");

        let orig_empty_log: Option<String> = conn.query_row(
            "SELECT original_role_value FROM user_role_history_log WHERE user_id = 'usr-empty-str-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_empty_log, Some("".into()), "Debe preservarse exactamente la cadena vacía '' en user_role_history_log");

        // 3. Rol desconocido 'tecnico_externo' (usr-unk-01)
        let orig_unk_quarantine: Option<String> = conn.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-unk-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_unk_quarantine, Some("tecnico_externo".into()), "Debe preservarse el rol desconocido exacto en historical_unresolved_accounts");

        let orig_unk_log: Option<String> = conn.query_row(
            "SELECT original_role_value FROM user_role_history_log WHERE user_id = 'usr-unk-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(orig_unk_log, Some("tecnico_externo".into()), "Debe preservarse el rol desconocido exacto en user_role_history_log");

        // Parte B: Simulación de caso con rol SQL NULL literal
        let mut conn_null = Connection::open_in_memory().unwrap();
        // Creamos la tabla users previamente con columna role nullable (simulando anomalía o tabla sin NOT NULL)
        conn_null.execute_batch("
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                email TEXT,
                password_hash TEXT NOT NULL,
                role TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                updated_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            );
        ").unwrap();

        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        conn_null.execute_batch(m1_sql).unwrap();
        conn_null.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')", []).unwrap();

        // Insertar usr-admin-001 para satisfacer FK de migración 002 y el usuario con role NULL
        conn_null.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Admin Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-literal-null-01', 'usuario_null_literal', 'Usuario Con Rol Null', 'null@tempera.local', 'hash_null', NULL)",
            [],
        ).unwrap();

        migrations::apply_migration_002(&mut conn_null).unwrap();

        // Aplicamos la migración 003
        migrations::apply_migration_003(&mut conn_null).expect("Migración 003 debe aplicar con éxito incluso con rol SQL NULL");

        // En historical_unresolved_accounts se debe guardar None (SQL NULL)
        let null_quarantine: Option<String> = conn_null.query_row(
            "SELECT original_role_value FROM historical_unresolved_accounts WHERE user_id = 'usr-literal-null-01'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(null_quarantine, None, "Un rol SQL NULL debe almacenarse como NULL (None) en historical_unresolved_accounts");

        // En user_role_history_log se debe guardar None (SQL NULL)
        let (null_log, canon_assigned, trans_status): (Option<String>, String, String) = conn_null.query_row(
            "SELECT original_role_value, canonical_role_assigned, transformation_status FROM user_role_history_log WHERE user_id = 'usr-literal-null-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(null_log, None, "Un rol SQL NULL debe almacenarse como NULL (None) en user_role_history_log");
        assert_eq!(canon_assigned, "HISTORICAL_UNKNOWN_ROLE");
        assert_eq!(trans_status, "QUARANTINED");

        // En users debe figurar en cuarentena, desactivado y con cambio forzoso de clave
        let (role_users, active_users, must_change_users): (String, i64, i64) = conn_null.query_row(
            "SELECT role, is_active, must_change_password FROM users WHERE id = 'usr-literal-null-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(role_users, "HISTORICAL_UNKNOWN_ROLE");
        assert_eq!(active_users, 0, "Cuenta con rol NULL debe quedar desactivada");
        assert_eq!(must_change_users, 1, "Cuenta con rol NULL debe exigir cambio de clave");
    }

    // =========================================================================
    // PRUEBA 20: Claves foráneas ON DELETE RESTRICT y seguridad ante desactivación lógica (Prompt 03B.1B)
    // =========================================================================
    #[test]
    fn test_20_referential_integrity_and_deactivation_safety() {
        let mut conn = create_populated_002_db();
        migrations::apply_migration_003(&mut conn).unwrap();

        // 1. Probar FK: user_sessions.user_id -> users(id) ON DELETE RESTRICT
        conn.execute(
            "INSERT INTO user_sessions (id, user_id, session_token_hash, expires_at_utc, idle_expires_at_utc)
             VALUES ('sess-test-20', 'usr-admin-001', 'token_hash_20_admin', '2026-11-25T18:00:00Z', '2026-11-25T10:15:00Z')",
            [],
        ).unwrap();

        let del_sess_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-admin-001'", []);
        assert!(del_sess_user_err.is_err(), "ON DELETE RESTRICT en user_sessions debe impedir borrar usuario");

        // 2. Probar FK: historical_unresolved_accounts.user_id -> users(id) ON DELETE RESTRICT
        let del_quar_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-unk-01'", []);
        assert!(del_quar_user_err.is_err(), "ON DELETE RESTRICT en historical_unresolved_accounts debe impedir borrar usuario en cuarentena");

        // 3. Probar FK: historical_unresolved_accounts.resolved_by_user_id -> users(id) ON DELETE RESTRICT
        conn.execute(
            "UPDATE historical_unresolved_accounts 
             SET resolved_by_user_id = 'usr-sup-001', resolved_at_utc = '2026-11-25T11:00:00Z', resolution_notes = 'Resuelto para auditoría'
             WHERE user_id = 'usr-unk-01'",
            [],
        ).unwrap();

        let del_resolv_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-sup-001'", []);
        assert!(del_resolv_user_err.is_err(), "ON DELETE RESTRICT en resolved_by_user_id debe impedir borrar usuario resolutor");

        // 4. Probar FK: user_role_history_log.user_id -> users(id) ON DELETE RESTRICT
        let del_log_user_err = conn.execute("DELETE FROM users WHERE id = 'usr-aud-001'", []);
        assert!(del_log_user_err.is_err(), "ON DELETE RESTRICT en user_role_history_log debe impedir borrar usuario con registro histórico");

        // 5. Verificar que la desactivación lógica (is_active = 0) funciona sin violación de FK y preserva los datos
        let deactivate_res = conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-admin-001'", []);
        assert!(deactivate_res.is_ok(), "La desactivación lógica de usuario debe permitirse sin error");

        // Verificar que la sesión sigue existiendo
        let sess_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_sessions WHERE user_id = 'usr-admin-001'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(sess_count, 1, "La sesión debe conservarse intacta tras desactivar al usuario");

        // Verificar que el log de roles sigue intacto
        let log_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_role_history_log WHERE user_id = 'usr-admin-001'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(log_count, 1, "El log histórico de rol debe conservarse intacto tras desactivar al usuario");

        // 6. PRAGMA foreign_key_check final
        let fk_check: i64 = conn.query_row("PRAGMA foreign_key_check", [], |_| Ok(1)).unwrap_or(0);
        assert_eq!(fk_check, 0, "No deben existir violaciones de claves foráneas");
    }
}
