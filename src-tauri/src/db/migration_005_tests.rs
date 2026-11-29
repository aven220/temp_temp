#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use crate::db::migrations;

    /// Función auxiliar que crea y puebla una base de datos con migraciones 001 a 004 aplicadas,
    /// dejando la base de datos exactamente en versión 4, lista para probar la migración 005.
    fn create_test_v4_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();

        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar migración 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // Usuarios base para auditoría de migración 002
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin1', 'Super Administrador', 'super@tempera.local', 'hash_super', 'superadmin')",
            [],
        ).unwrap();

        // Áreas base
        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES 
             ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área de almacenamiento farmacéutico'),
             ('area-02', 'Laboratorio Clínico', 'AR-LAB-01', 'Área de análisis y pruebas')",
            [],
        ).unwrap();

        // Equipos base
        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, serial_number, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera Vacunas A', 'EQ-NEV-01', 'Bolaris', 'MedCool', 'SN-001', 'refrigerator'),
             ('eq-02', 'area-02', 'Ultracongelador B', 'EQ-ULTRA-02', 'Thermo', 'Cryo', 'SN-002', 'freezer')",
            [],
        ).unwrap();

        // Aplicar migraciones 002, 003 y 004
        migrations::apply_migration_002(&mut conn).expect("Error al aplicar migración 002");
        migrations::apply_migration_003(&mut conn).expect("Error al aplicar migración 003");
        migrations::apply_migration_004(&mut conn).expect("Error al aplicar migración 004");

        // Limpiar registros iniciales automáticos de historial de ubicación para permitir
        // que cada caso de prueba configure su escenario exacto
        conn.execute_batch("DELETE FROM equipment_location_history;").unwrap();

        // Confirmar que la versión actual es exactamente 4
        let current_version: i64 = conn.query_row(
            "SELECT MAX(version) FROM schema_migrations",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(current_version, 4, "La base de datos debe encontrarse en versión 4 antes de migración 005");

        conn
    }

    /// Comprueba que no existan triggers de la migración 005 en la base de datos
    fn assert_no_migration_005_triggers(conn: &Connection) {
        let trigger_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'trg_equipment_location_%'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(trigger_count, 0, "No debe existir ningún trigger de migración 005 tras rollback");
    }

    /// Comprueba que la base de datos permanezca estrictamente en versión 4
    fn assert_remains_at_version_4(conn: &Connection) {
        let max_version: i64 = conn.query_row(
            "SELECT MAX(version) FROM schema_migrations",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(max_version, 4, "La base de datos debe permanecer en versión 4");

        let v5_exists: bool = conn.query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 5",
            [],
            |r| r.get::<_, i64>(0),
        ).map(|c| c > 0).unwrap();
        assert!(!v5_exists, "La versión 5 no debe estar registrada en schema_migrations");
    }

    // =========================================================================
    // PRUEBAS OBLIGATORIAS (PROMPT 03B.4D - SECCIÓN 4.4)
    // =========================================================================

    /// A. test_005_precheck_valid_consecutive_intervals_succeeds:
    /// Demostrar que una base con intervalos continuos y válidos pasa la verificación
    /// y completa la migración a versión 5 con triggers operativos.
    #[test]
    fn test_005_precheck_valid_consecutive_intervals_succeeds() {
        let mut conn = create_test_v4_db();

        // Insertar historial válido:
        // eq-01 en area-01 del 2026-01-01 al 2026-06-01, y luego en area-02 desde 2026-06-01 abierto (NULL)
        // eq-02 en area-02 del 2026-02-01 al 2026-05-01
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES 
             ('loc-01', 'eq-01', 'area-01', '2026-01-01T00:00:00Z', '2026-06-01T00:00:00Z', 'usr-admin-001', 'Instalación inicial'),
             ('loc-02', 'eq-01', 'area-02', '2026-06-01T00:00:00Z', NULL, 'usr-admin-001', 'Traslado a laboratorio'),
             ('loc-03', 'eq-02', 'area-02', '2026-02-01T10:00:00Z', '2026-05-01T10:00:00Z', 'usr-admin-001', 'Ubicación temporal')",
            [],
        ).unwrap();

        // Ejecutar migración 005
        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_ok(), "La migración 005 debe completarse exitosamente con datos válidos: {:?}", result.err());

        // Comprobar que schema_migrations avanzó a versión 5
        let current_version: i64 = conn.query_row(
            "SELECT MAX(version) FROM schema_migrations",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(current_version, 5, "La base de datos debe encontrarse en versión 5");

        // Comprobar que los triggers están activos intentando insertar intervalo solapado
        let trigger_reject = conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-fail', 'eq-01', 'area-01', '2026-03-01T00:00:00Z', '2026-04-01T00:00:00Z', 'usr-admin-001', 'Intento de colisión')",
            [],
        );
        assert!(trigger_reject.is_err(), "Los triggers de migración 005 deben rechazar superposiciones");
    }

    /// B. test_005_precheck_inverted_dates_fails_and_rolls_back:
    /// Demostrar que fechas invertidas (assigned_to_utc < assigned_from_utc) abortan la migración
    /// con diagnóstico claro y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_inverted_dates_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Registro con fecha final anterior a fecha inicial
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-inv-01', 'eq-01', 'area-01', '2026-06-01T10:00:00Z', '2026-01-01T10:00:00Z', 'usr-admin-001', 'Registro invertido')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante fechas invertidas");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && err_msg.contains("fechas invertidas"),
            "El mensaje de error debe indicar fechas invertidas: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// C. test_005_precheck_equal_dates_fails_and_rolls_back:
    /// Demostrar que fechas iguales (assigned_to_utc == assigned_from_utc) abortan la migración
    /// y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_equal_dates_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Registro con fecha final igual a fecha inicial
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-eq-01', 'eq-01', 'area-01', '2026-05-10T12:00:00Z', '2026-05-10T12:00:00Z', 'usr-admin-001', 'Registro con fechas idénticas')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante fechas iguales");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && (err_msg.contains("fechas invertidas o iguales") || err_msg.contains("<=")),
            "El mensaje debe diagnosticar fechas iguales: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// D. test_005_precheck_overlapping_intervals_fails_and_rolls_back:
    /// Demostrar que intervalos superpuestos para el mismo equipo abortan la migración
    /// y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_overlapping_intervals_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Dos intervalos superpuestos para eq-01:
        // [2026-01-01, 2026-05-01) y [2026-04-01, 2026-08-01)
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES 
             ('loc-ov-01', 'eq-01', 'area-01', '2026-01-01T00:00:00Z', '2026-05-01T00:00:00Z', 'usr-admin-001', 'Tramo inicial'),
             ('loc-ov-02', 'eq-01', 'area-02', '2026-04-01T00:00:00Z', '2026-08-01T00:00:00Z', 'usr-admin-001', 'Tramo superpuesto')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante intervalos superpuestos");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && err_msg.contains("superpuestos"),
            "El mensaje debe reportar superposiciones: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// E. test_005_precheck_multiple_open_intervals_fails_and_rolls_back:
    /// Demostrar que múltiples intervalos abiertos para el mismo equipo abortan la migración
    /// y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_multiple_open_intervals_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Para simular datos históricos corruptos que contengan múltiples registros abiertos
        // (por ejemplo, importados antes de la creación del índice parcial o desde base legacy),
        // deshabilitamos temporalmente el índice uq_current_equipment_location.
        conn.execute_batch("DROP INDEX IF EXISTS uq_current_equipment_location;").unwrap();

        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES 
             ('loc-op-01', 'eq-01', 'area-01', '2026-01-01T00:00:00Z', NULL, 'usr-admin-001', 'Primer abierto'),
             ('loc-op-02', 'eq-01', 'area-02', '2026-06-01T00:00:00Z', NULL, 'usr-admin-001', 'Segundo abierto corrupto')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante múltiples intervalos abiertos");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && (err_msg.contains("múltiples intervalos abiertos") || err_msg.contains("intervalo posterior a un intervalo abierto")),
            "El mensaje debe reportar múltiples intervalos abiertos: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// F. test_005_precheck_incompatible_null_values_fails_and_rolls_back:
    /// Demostrar que valores NULL o vacíos en campos obligatorios abortan la migración
    /// y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_incompatible_null_values_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Registro con assigned_from_utc vacío
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-null-01', 'eq-01', 'area-01', '', '2026-05-01T00:00:00Z', 'usr-admin-001', 'Fecha vacía')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante valores nulos o vacíos obligatorios");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && err_msg.contains("campos obligatorios"),
            "El mensaje debe indicar campos obligatorios con valores nulos o vacíos: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// G. test_005_precheck_inconsistent_temporal_format_fails_and_rolls_back:
    /// Demostrar que fechas no RFC3339 o con formatos dispares (sin 'Z', con offset local, etc.)
    /// abortan la migración y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_inconsistent_temporal_format_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Registro con fecha sin terminación UTC canónica 'Z' (formato no canónico o sin 'Z')
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-fmt-01', 'eq-01', 'area-01', '2026-01-01 00:00:00', '2026-05-01 00:00:00', 'usr-admin-001', 'Formato sin Z')",
            [],
        ).unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante formatos de fecha no conformes a RFC3339 UTC ('Z')");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && err_msg.contains("formato UTC canónico"),
            "El mensaje debe indicar formato temporal inválido: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// H. test_005_precheck_orphan_foreign_keys_fails_and_rolls_back:
    /// Demostrar que referencias a equipos o áreas inexistentes abortan la migración
    /// y la base permanece en versión 4.
    #[test]
    fn test_005_precheck_orphan_foreign_keys_fails_and_rolls_back() {
        let mut conn = create_test_v4_db();

        // Deshabilitar temporalmente FKs para sembrar datos corruptos preexistentes (simulando base heredada)
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-orph-01', 'eq-inexistente-999', 'area-01', '2026-01-01T00:00:00Z', '2026-05-01T00:00:00Z', 'usr-admin-001', 'Equipo inexistente')",
            [],
        ).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

        let result = migrations::run_migrations(&mut conn);
        assert!(result.is_err(), "La migración debe fallar ante foreign keys huérfanas preexistentes");

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("ERR_MIGRATION_005_PRECHECK") && err_msg.contains("equipment_id inexistente"),
            "El mensaje debe reportar equipment_id inexistente: {}",
            err_msg
        );

        assert_remains_at_version_4(&conn);
        assert_no_migration_005_triggers(&conn);
    }

    /// I. test_005_precheck_atomic_rollback_on_injected_error:
    /// Demostrar que ante cualquier fallo de validación, la transacción completa hace rollback,
    /// no se crea ningún trigger ni tabla de la 005 y schema_migrations no registra la versión 5.
    #[test]
    fn test_005_precheck_atomic_rollback_on_injected_error() {
        let mut conn = create_test_v4_db();

        // Inyectar datos inconsistentes
        conn.execute(
            "INSERT INTO equipment_location_history 
             (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, moved_by_user_id, reason)
             VALUES ('loc-atomic-fail', 'eq-01', 'area-01', '2026-08-01T00:00:00Z', '2026-02-01T00:00:00Z', 'usr-admin-001', 'Inversión de fechas')",
            [],
        ).unwrap();

        // Comprobar estado previo
        let pre_v5_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 5",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(pre_v5_count, 0);

        let res = migrations::run_migrations(&mut conn);
        assert!(res.is_err(), "Debe fallar por validación previa");

        // Atomicidad: versión 5 no debe estar registrada
        let post_v5_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM schema_migrations WHERE version = 5",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(post_v5_count, 0, "No debe haberse registrado la versión 5");

        // Atomicidad: ningún trigger de migración 005 debe existir
        assert_no_migration_005_triggers(&conn);

        // La base de datos sigue siendo plenamente operativa para consultas
        let hist_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM equipment_location_history WHERE id = 'loc-atomic-fail'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(hist_count, 1, "La tabla debe conservar su estado previo sin corrupción");
    }
}
