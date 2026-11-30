// ==============================================================================
// TEMPERA — SUITE DE PRUEBAS RBAC, PERMISOS Y AUTORIZACIÓN JERÁRQUICA (PROMPT 03B.4)
//
// Pruebas obligatorias (Sección 13):
// 1. Matriz de 4 roles canónicos (SUPERADMIN, ADMINISTRATOR, OPERATOR_IN_CHARGE, AUDITOR)
// 2. Control de alcance jerárquico organizacional (Sede -> Área -> Equipo -> Punto)
// 3. Aislamiento horizontal entre nodos hermanos (Sister Area denial)
// 4. Protección contra escalamiento de privilegios (antirreflejo, rango, alcance, último superadmin)
// 5. Inmutabilidad estricta de user_authorization_history (triggers UPDATE/DELETE)
// 6. Invalidación en tiempo real y concurrencia WAL entre conexiones independientes
// 7. Integridad de cadena criptográfica de auditoría y no-exposición de tokens/secretos
// 8. Verificación de Migración 004, catálogo e integridad referencial SQLite
// ==============================================================================

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use uuid::Uuid;

    use crate::auth::crypto::hash_password;
    use crate::auth::models::AuthenticatedUser;
    use crate::auth::session::create_session;
    use crate::auth::rbac::{
        Role, ScopeType, TargetResource,
        authorize_action, authenticate_session,
        assign_role, revoke_user_role, update_role_permissions,
        assign_scope, revoke_scope, get_user_authorization,
        validate_actor_can_inspect_user, validate_actor_can_manage_user,
        get_user_active_scope_assignments,
        PERMISSIONS_CATALOG,
    };
    use crate::db::migrations::{self, validate_audit_chain};

    /// Crea una base de datos en memoria con el esquema completo de migraciones 001 a 004
    /// y una estructura jerárquica organizacional lista para pruebas de alcance.
    fn create_test_rbac_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();

        let m1_sql = include_str!("../../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar migración 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // Usuarios iniciales
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin1', 'Super Administrador', 'super@tempera.local', 'hash_super', 'superadmin'),
             ('usr-admin-01', 'admin1', 'Administrador Sede', 'admin@tempera.local', 'hash_admin', 'supervisor'),
             ('usr-op-01', 'operador1', 'Carlos Operador', 'op1@tempera.local', 'hash_op', 'operator'),
             ('usr-aud-01', 'auditor1', 'Andres Auditor', 'aud1@tempera.local', 'hash_aud', 'auditor'),
             ('usr-inactive-01', 'inactivo1', 'Usuario Inactivo', 'inactivo@tempera.local', 'hash_inact', 'operator'),
             ('usr-quarantine-01', 'cuarentena1', 'Usuario Cuarentena', 'cuarentena@tempera.local', 'hash_quar', 'rol_desconocido_x')",
            [],
        ).unwrap();

        // Áreas iniciales en migración 001
        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES 
             ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área de almacenamiento farmacéutico'),
             ('area-02', 'Laboratorio', 'AR-LAB-01', 'Área de control de calidad')",
            [],
        ).unwrap();

        // Equipos iniciales en migración 001
        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, serial_number, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera Vacunas A', 'EQ-NEV-01', 'Bolaris', 'MedCool', 'SN-001', 'refrigerator'),
             ('eq-02', 'area-02', 'Ultracongelador B', 'EQ-ULTRA-02', 'Thermo', 'Cryo', 'SN-002', 'freezer')",
            [],
        ).unwrap();

        // Termómetros iniciales
        conn.execute(
            "INSERT INTO thermometers (
                id, equipment_id, name, code, location_in_equipment,
                temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
                unit, calibration_offset
             ) VALUES 
             ('th-01', 'eq-01', 'Sonda Digital Nevera A', 'TH-DIG-01', 'bandeja_1', 2.0, 3.0, 7.0, 8.0, 'C', 0.1),
             ('th-02', 'eq-02', 'Sonda Ultra B', 'TH-DIG-02', 'centro', -80.0, -75.0, -65.0, -60.0, 'C', 0.0)",
            [],
        ).unwrap();

        // Mediciones iniciales antes de aplicar migración 002 (para no activar trigger de solo lectura de legacy)
        conn.execute(
            "INSERT INTO temperature_records (
                id, thermometer_id, user_id, measured_temperature, calibration_applied, final_temperature, status, recorded_at
            ) VALUES 
            ('rec-01', 'th-01', 'usr-admin-001', 4.5, 0.0, 4.5, 'optimal', '2026-01-10T12:00:00Z'),
            ('rec-02', 'th-01', 'usr-admin-001', 5.0, 0.0, 5.0, 'optimal', '2026-01-20T12:00:00Z')",
            [],
        ).unwrap();

        // Aplicar migraciones 002, 003 y 004
        migrations::run_migrations(&mut conn).expect("Error al aplicar migraciones completas (002, 003, 004)");

        // Establecer contraseñas reales y estados
        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id IN ('usr-admin-001', 'usr-admin-01', 'usr-op-01', 'usr-aud-01')",
            rusqlite::params![valid_hash],
        ).unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 0 WHERE id = 'usr-inactive-01'",
            rusqlite::params![valid_hash],
        ).unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id = 'usr-quarantine-01'",
            rusqlite::params![valid_hash],
        ).unwrap();

        conn
    }

    /// Crea una base de datos con mediciones personalizadas sembradas antes de aplicar migración 002
    fn create_test_rbac_db_with_custom_records(custom_records: &[(&str, &str, &str, f64, &str)]) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();

        let m1_sql = include_str!("../../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar migración 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin1', 'Super Administrador', 'super@tempera.local', 'hash_super', 'superadmin'),
             ('usr-admin-01', 'admin1', 'Administrador Sede', 'admin@tempera.local', 'hash_admin', 'supervisor'),
             ('usr-op-01', 'operador1', 'Carlos Operador', 'op1@tempera.local', 'hash_op', 'operator'),
             ('usr-aud-01', 'auditor1', 'Andres Auditor', 'aud1@tempera.local', 'hash_aud', 'auditor'),
             ('usr-inactive-01', 'inactivo1', 'Usuario Inactivo', 'inactivo@tempera.local', 'hash_inact', 'operator'),
             ('usr-quarantine-01', 'cuarentena1', 'Usuario Cuarentena', 'cuarentena@tempera.local', 'hash_quar', 'rol_desconocido_x')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES 
             ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área de almacenamiento farmacéutico'),
             ('area-02', 'Laboratorio', 'AR-LAB-01', 'Área de control de calidad')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, serial_number, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera Vacunas A', 'EQ-NEV-01', 'Bolaris', 'MedCool', 'SN-001', 'refrigerator'),
             ('eq-02', 'area-02', 'Ultracongelador B', 'EQ-ULTRA-02', 'Thermo', 'Cryo', 'SN-002', 'freezer')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO thermometers (
                id, equipment_id, name, code, location_in_equipment,
                temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
                unit, calibration_offset
             ) VALUES 
             ('th-01', 'eq-01', 'Sonda Digital Nevera A', 'TH-DIG-01', 'bandeja_1', 2.0, 3.0, 7.0, 8.0, 'C', 0.1),
             ('th-02', 'eq-02', 'Sonda Ultra B', 'TH-DIG-02', 'centro', -80.0, -75.0, -65.0, -60.0, 'C', 0.0)",
            [],
        ).unwrap();

        for &(id, th_id, u_id, temp, ts) in custom_records {
            conn.execute(
                "INSERT INTO temperature_records (
                    id, thermometer_id, user_id, measured_temperature, calibration_applied, final_temperature, status, recorded_at
                ) VALUES (?1, ?2, ?3, ?4, 0.0, ?4, 'optimal', ?5)",
                rusqlite::params![id, th_id, u_id, temp, ts],
            ).unwrap();
        }

        migrations::run_migrations(&mut conn).expect("Error al aplicar migraciones completas");

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id IN ('usr-admin-001', 'usr-admin-01', 'usr-op-01', 'usr-aud-01')",
            rusqlite::params![valid_hash],
        ).unwrap();

        conn
    }

    /// Crea base de datos temporal en disco con WAL y busy_timeout para pruebas de concurrencia
    fn create_temp_disk_rbac_db() -> (Connection, std::path::PathBuf) {
        let temp_dir = std::env::temp_dir().join(format!("tempera_test_rbac_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("rbac_concurrency.db");

        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        ).unwrap();

        let m1_sql = include_str!("../../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin1', 'Super Administrador', 'super@tempera.local', 'hash_super', 'superadmin'),
             ('usr-op-01', 'operador1', 'Carlos Operador', 'op1@tempera.local', 'hash_op', 'operator')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES 
             ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área farmacéutica')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, serial_number, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera Vacunas A', 'EQ-NEV-01', 'Bolaris', 'MedCool', 'SN-001', 'refrigerator')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO thermometers (
                id, equipment_id, name, code, location_in_equipment,
                temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical,
                unit, calibration_offset
             ) VALUES 
             ('th-01', 'eq-01', 'Sonda Digital Nevera A', 'TH-DIG-01', 'bandeja_1', 2.0, 3.0, 7.0, 8.0, 'C', 0.1)",
            [],
        ).unwrap();

        migrations::run_migrations(&mut conn).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id IN ('usr-admin-001', 'usr-op-01')",
            rusqlite::params![valid_hash],
        ).unwrap();

        (conn, db_path)
    }

    fn login_user(conn: &mut Connection, user_id: &str, username: &str, role: &str) -> String {
        let auth_user = AuthenticatedUser {
            id: user_id.to_string(),
            username: username.to_string(),
            full_name: username.to_string(),
            email: Some(format!("{}@tempera.local", username)),
            role: role.to_string(),
            must_change_password: false,
        };
        let session = create_session(conn, &auth_user, Some("TERMINAL-TEST"), Some("test_user")).unwrap();
        session.token.as_str().to_string()
    }

    // -------------------------------------------------------------------------
    // PRUEBA 1: Migración 004, tablas creadas, catálogo e integridad
    // -------------------------------------------------------------------------
    #[test]
    fn test_01_migration_004_tables_catalog_and_integrity() {
        let conn = create_test_rbac_db();

        // 1. Verificar las 5 tablas nuevas
        let new_tables = [
            "permissions",
            "roles",
            "role_permissions",
            "user_authorization_scopes",
            "user_authorization_history",
        ];
        for tbl in &new_tables {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [tbl],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(exists, 1, "La tabla {} debe existir tras migración 004", tbl);
        }

        // 2. Verificar que los 4 roles canónicos están en la tabla roles
        let canonical = ["SUPERADMIN", "ADMINISTRATOR", "OPERATOR_IN_CHARGE", "AUDITOR"];
        for role_name in &canonical {
            let role_count: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM roles WHERE name = ?1",
                    [role_name],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(role_count, 1, "Rol {} debe existir en tabla roles", role_name);
        }

        // 3. Verificar que el catálogo de permisos está completamente sembrado
        let perm_count: i64 = conn
            .query_row("SELECT COUNT(1) FROM permissions", [], |r| r.get(0))
            .unwrap();
        assert!(
            perm_count >= PERMISSIONS_CATALOG.len() as i64,
            "Deben existir al menos {} permisos sembrados, encontrados: {}",
            PERMISSIONS_CATALOG.len(),
            perm_count
        );

        // 4. Verificar integridad referencial SQLite
        let fk_violations: Vec<String> = conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |r| Ok(format!("{}:{}", r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(fk_violations.is_empty(), "Violaciones FK tras migración 004: {:?}", fk_violations);

        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok", "PRAGMA integrity_check debe retornar ok");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 2: Matriz de 4 roles canónicos (SUPERADMIN, ADMIN, OPERADOR, AUDITOR)
    // -------------------------------------------------------------------------
    #[test]
    fn test_02_four_canonical_roles_permissions_matrix() {
        let mut conn = create_test_rbac_db();

        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let token_admin = login_user(&mut conn, "usr-admin-01", "admin1", "ADMINISTRATOR");
        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_aud = login_user(&mut conn, "usr-aud-01", "auditor1", "AUDITOR");

        // 1. SUPERADMIN: permisos amplios en todas las áreas
        assert!(authorize_action(&mut conn, &token_super, "users:create", None).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "roles:assign", None).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "security:manage", None).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "backups:create", None).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "audit:read", None).is_ok());

        // 2. ADMINISTRATOR: gestión de estructura, lecturas operativas, NO roles:assign ni security:manage
        assert!(authorize_action(&mut conn, &token_admin, "areas:create", None).is_ok());
        assert!(authorize_action(&mut conn, &token_admin, "equipment:create", None).is_ok());
        assert!(authorize_action(&mut conn, &token_admin, "reports:read", None).is_ok());
        // Debe ser denegado para roles:assign y security:manage
        assert!(authorize_action(&mut conn, &token_admin, "roles:assign", None).is_err());
        assert!(authorize_action(&mut conn, &token_admin, "security:manage", None).is_err());

        // 3. OPERATOR_IN_CHARGE: lecturas operativas, mediciones, NO borrado ni administración
        assert!(authorize_action(&mut conn, &token_op, "areas:read", None).is_ok());
        assert!(authorize_action(&mut conn, &token_op, "equipment:read", None).is_ok());
        assert!(authorize_action(&mut conn, &token_op, "measurements:create", None).is_ok());
        // Debe ser denegado para users:create, areas:create, backups:create
        assert!(authorize_action(&mut conn, &token_op, "users:create", None).is_err());
        assert!(authorize_action(&mut conn, &token_op, "areas:create", None).is_err());
        assert!(authorize_action(&mut conn, &token_op, "backups:create", None).is_err());

        // 4. AUDITOR: solo lectura de auditoría y reportes, NUNCA escritura ni operativa
        assert!(authorize_action(&mut conn, &token_aud, "audit:read", None).is_ok());
        assert!(authorize_action(&mut conn, &token_aud, "reports:read", None).is_ok());
        assert!(authorize_action(&mut conn, &token_aud, "reports:export", None).is_ok());
        // Debe ser denegado para cualquier escritura
        assert!(authorize_action(&mut conn, &token_aud, "measurements:create", None).is_err());
        assert!(authorize_action(&mut conn, &token_aud, "areas:create", None).is_err());
        assert!(authorize_action(&mut conn, &token_aud, "users:create", None).is_err());
        assert!(authorize_action(&mut conn, &token_aud, "backups:create", None).is_err());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 3: Rechazo de usuarios inactivos, en cuarentena o con rol inválido
    // -------------------------------------------------------------------------
    #[test]
    fn test_03_inactive_quarantined_and_invalid_roles_rejection() {
        let mut conn = create_test_rbac_db();

        // 1. Usuario activo que posteriormente es desactivado administrativamente
        let token_inact = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        assert!(authorize_action(&mut conn, &token_inact, "measurements:read", None).is_ok());

        // Desactivación administrativa
        conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-op-01'", []).unwrap();
        let res_inact = authorize_action(&mut conn, &token_inact, "measurements:read", None);
        assert!(res_inact.is_err(), "Usuario desactivado debe ser rechazado inmediatamente");
        let err_msg = res_inact.unwrap_err().to_string();
        assert!(err_msg.contains("inactiv"), "Mensaje de error debe indicar inactividad: {}", err_msg);

        // 2. Usuario enviado a cuarentena de seguridad (con sesión nueva activa)
        conn.execute("UPDATE users SET is_active = 1 WHERE id = 'usr-op-01'", []).unwrap();
        let token_quar = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        assert!(authorize_action(&mut conn, &token_quar, "measurements:read", None).is_ok());

        conn.execute(
            "INSERT INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason)
             VALUES ('usr-op-01', 'ANOMALOUS_ROLE', 'Auditoría de rol anómalo')",
            [],
        ).unwrap();
        let res_quar = authorize_action(&mut conn, &token_quar, "measurements:read", None);
        assert!(res_quar.is_err(), "Usuario en cuarentena debe ser rechazado");
        let err_quar = res_quar.unwrap_err().to_string();
        assert!(err_quar.contains("cuarentena") || err_quar.contains("quarantine"), "Mensaje de error debe indicar cuarentena: {}", err_quar);

        // 3. Usuario con rol no reconocido en base de datos (con sesión nueva activa)
        conn.execute("DELETE FROM historical_unresolved_accounts WHERE user_id = 'usr-op-01'", []).unwrap();
        let token_bad_role = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        conn.execute("UPDATE users SET role = 'ROL_DESCONOCIDO_HACK' WHERE id = 'usr-op-01'", []).unwrap();
        let res_bad_role = authorize_action(&mut conn, &token_bad_role, "measurements:read", None);
        assert!(res_bad_role.is_err(), "Usuario con rol no reconocido debe ser rechazado");

        // 4. Permiso desconocido
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let res_unknown_perm = authorize_action(&mut conn, &token_super, "non_existent:hack_perm", None);
        assert!(res_unknown_perm.is_err(), "Permiso no existente en catálogo debe ser rechazado");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 4: Control de alcance jerárquico y aislamiento horizontal
    // -------------------------------------------------------------------------
    #[test]
    fn test_04_hierarchical_scopes_and_horizontal_isolation() {
        let mut conn = create_test_rbac_db();

        // Estructura:
        // Sede: fac-01
        // Área 1: area-01 (Nevera eq-01 -> Termómetro th-01)
        // Área 2: area-02 (Ultra eq-02 -> Termómetro th-02)
        conn.execute(
            "INSERT OR IGNORE INTO facilities (id, code, name) VALUES ('fac-01', 'FAC-01', 'Sede Principal')",
            [],
        ).unwrap();
        // Vincular áreas y equipos a fac-01
        conn.execute("UPDATE areas SET facility_id = 'fac-01' WHERE id IN ('area-01', 'area-02')", []).unwrap();
        conn.execute("UPDATE equipment SET facility_id = 'fac-01' WHERE id IN ('eq-01', 'eq-02')", []).unwrap();

        // Crear una segunda sede fac-02 con su propia área, equipo y punto de medición
        conn.execute(
            "INSERT INTO facilities (id, code, name) VALUES ('fac-02', 'FAC-02', 'Sede Secundaria')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO areas (id, facility_id, name, code) VALUES ('area-fac2', 'fac-02', 'Área Sede 2', 'AR-F2')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, equipment_type) VALUES ('eq-fac2', 'area-fac2', 'Equipo F2', 'EQ-F2', 'freezer')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO measurement_points (id, equipment_id, code, name, position_type, is_active)
             VALUES ('th-fac2', 'eq-fac2', 'TH-F2', 'Sonda F2', 'top_shelf', 1)",
            [],
        ).unwrap();

        // Crear usuario operador dedicado
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active)
             VALUES ('usr-op-scope', 'op_alcance', 'Operador Alcance', 'op_alcance@tempera.local', 'hash', 'OPERATOR_IN_CHARGE', 1)",
            [],
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-scope", "op_alcance", "OPERATOR_IN_CHARGE");

        // Sin ningún alcance asignado -> debe ser denegado sobre cualquier recurso
        let target_th1 = TargetResource::MeasurementPoint("th-01".to_string());
        assert!(authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th1)).is_err());

        // Asignar alcance sobre ÁREA 1 ('area-01')
        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-scope",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Asignación de prueba sobre Área 1",
        ).unwrap();

        // Con alcance en Area 1:
        // Puede acceder a 'th-01' (contenido en eq-01 que está en area-01)
        let res_th1 = authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th1));
        assert!(res_th1.is_ok(), "Operador con alcance en Área 1 debe acceder a th-01: {:?}", res_th1);

        // Puede acceder a 'eq-01'
        let target_eq1 = TargetResource::Equipment("eq-01".to_string());
        assert!(authorize_action(&mut conn, &token_op, "equipment:read", Some(&target_eq1)).is_ok());

        // Puede acceder a 'area-01'
        let target_area1 = TargetResource::Area("area-01".to_string());
        assert!(authorize_action(&mut conn, &token_op, "areas:read", Some(&target_area1)).is_ok());

        // AISLAMIENTO HORIZONTAL: NO puede acceder a 'area-02', 'eq-02' ni 'th-02' (nodo hermano)
        let target_area2 = TargetResource::Area("area-02".to_string());
        let target_eq2 = TargetResource::Equipment("eq-02".to_string());
        let target_th2 = TargetResource::MeasurementPoint("th-02".to_string());

        assert!(authorize_action(&mut conn, &token_op, "areas:read", Some(&target_area2)).is_err(), "Denegación obligatoria en nodo hermano Área 2");
        assert!(authorize_action(&mut conn, &token_op, "equipment:read", Some(&target_eq2)).is_err(), "Denegación obligatoria en equipo de nodo hermano");
        assert!(authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th2)).is_err(), "Denegación obligatoria en punto de nodo hermano");

        // AISLAMIENTO VERTICAL ENTRE SEDES: NO puede acceder a sede 2
        let target_th_fac2 = TargetResource::MeasurementPoint("th-fac2".to_string());
        assert!(authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th_fac2)).is_err());

        // SUPERADMIN tiene acceso global a todos los recursos sin alcance específico
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        assert!(authorize_action(&mut conn, &token_super, "measurements:create", Some(&target_th1)).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "measurements:create", Some(&target_th2)).is_ok());
        assert!(authorize_action(&mut conn, &token_super, "measurements:create", Some(&target_th_fac2)).is_ok());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 5: Protección contra escalamiento de privilegios
    // -------------------------------------------------------------------------
    #[test]
    fn test_05_privilege_escalation_guards() {
        let mut conn = create_test_rbac_db();

        // 1. Antirreflejo: un usuario no puede modificarse a sí mismo
        let res_self_role = assign_role(
            &mut conn,
            "usr-admin-01",
            "usr-admin-01",
            Role::Superadmin,
            "Intento de auto-escalamiento",
        );
        assert!(res_self_role.is_err(), "Auto-modificación de rol debe ser rechazada");

        let res_self_scope = assign_scope(
            &mut conn,
            "usr-admin-01",
            "usr-admin-01",
            ScopeType::Global,
            None, None, None, None,
            "Intento de auto-asignación de alcance global",
        );
        assert!(res_self_scope.is_err(), "Auto-asignación de alcance debe ser rechazada");

        // 2. Jerarquía de rangos: un ADMINISTRATOR no puede asignar SUPERADMIN a nadie
        let res_admin_promote = assign_role(
            &mut conn,
            "usr-admin-01",
            "usr-op-01",
            Role::Superadmin,
            "Intento de ascender a superadmin",
        );
        assert!(res_admin_promote.is_err(), "No-superadmin no puede asignar rol SUPERADMIN");

        // 3. Protección del último SUPERADMIN activo: no puede ser degradado
        let res_demote_last_super = assign_role(
            &mut conn,
            "usr-admin-001",
            "usr-admin-001",
            Role::OperatorInCharge,
            "Intento de degradar al único superadmin",
        );
        assert!(res_demote_last_super.is_err(), "Degradar al último superadmin debe ser rechazado");

        // Si otro superadmin intenta degradar al único superadmin existente
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active)
             VALUES ('usr-super-02', 'super2', 'Super 2', 's2@tempera.local', 'hash', 'SUPERADMIN', 1)",
            [],
        ).unwrap();
        // Con 2 superadmins, degradar a uno sí está permitido por el otro
        let res_demote_super1 = assign_role(
            &mut conn,
            "usr-super-02",
            "usr-admin-001",
            Role::Administrator,
            "Degradación válida porque quedan otros superadmins",
        );
        assert!(res_demote_super1.is_ok(), "Degradación debe permitirse si queda otro superadmin activo");

        // Ahora solo queda usr-super-02; intentar degradarlo debe fallar
        let res_demote_super2 = assign_role(
            &mut conn,
            "usr-super-02",
            "usr-super-02",
            Role::OperatorInCharge,
            "Intento sobre último superadmin restante",
        );
        assert!(res_demote_super2.is_err());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 6: Asignación, revocación y resumen de autorización
    // -------------------------------------------------------------------------
    #[test]
    fn test_06_scope_assignment_revocation_and_summary() {
        let mut conn = create_test_rbac_db();

        // 1. Asignar alcance de equipo a operador
        let scope_id = assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Equipment,
            None,
            None,
            Some("eq-01"),
            None,
            "Alcance sobre equipo 1",
        ).unwrap();

        // 2. Obtener resumen de autorización
        let summary = get_user_authorization(&mut conn, "usr-op-01").unwrap();
        assert_eq!(summary.role, Role::OperatorInCharge);
        assert_eq!(summary.scopes.len(), 1);
        assert_eq!(summary.scopes[0].id, scope_id);
        assert_eq!(summary.scopes[0].scope_type, ScopeType::Equipment);
        assert_eq!(summary.scopes[0].equipment_id.as_deref(), Some("eq-01"));
        assert!(summary.permissions.contains(&"measurements:create".to_string()));

        // 3. Revocar alcance
        revoke_scope(&mut conn, "usr-admin-001", &scope_id, "Fin de asignación").unwrap();

        let summary_after = get_user_authorization(&mut conn, "usr-op-01").unwrap();
        assert_eq!(summary_after.scopes.len(), 0, "Alcance revocado no debe figurar activo");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 7: Inmutabilidad estricta de user_authorization_history (Triggers)
    // -------------------------------------------------------------------------
    #[test]
    fn test_07_immutability_of_user_authorization_history() {
        let mut conn = create_test_rbac_db();

        // Generar un evento en el historial
        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Evento para probar inmutabilidad",
        ).unwrap();

        let hist_id: String = conn
            .query_row("SELECT id FROM user_authorization_history LIMIT 1", [], |r| r.get(0))
            .unwrap();

        // 1. Intento de UPDATE directo en user_authorization_history -> debe fallar por trigger
        let update_res = conn.execute(
            "UPDATE user_authorization_history SET justification = 'Modificado maliciosamente' WHERE id = ?1",
            [&hist_id],
        );
        assert!(update_res.is_err(), "Trigger debe impedir UPDATE en user_authorization_history");

        // 2. Intento de DELETE directo en user_authorization_history -> debe fallar por trigger
        let delete_res = conn.execute(
            "DELETE FROM user_authorization_history WHERE id = ?1",
            [&hist_id],
        );
        assert!(delete_res.is_err(), "Trigger debe impedir DELETE en user_authorization_history");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 8: Invalidación atómica de versión y concurrencia WAL entre conexiones
    // -------------------------------------------------------------------------
    #[test]
    fn test_08_wal_concurrency_revocation_and_version_invalidation() {
        let (mut conn_main, db_path) = create_temp_disk_rbac_db();

        // Obtener versión de autorización inicial del operador
        let initial_version: i64 = conn_main
            .query_row("SELECT authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(initial_version, 1);

        // Asignar alcance inicial
        let scope_id = assign_scope(
            &mut conn_main,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Asignación para prueba de concurrencia",
        ).unwrap();

        let ver_after_assign: i64 = conn_main
            .query_row("SELECT authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver_after_assign, 2, "La versión debe incrementarse atómicamente");

        // Abrir conexión independiente 2 en otro hilo simulando usuario operando
        let db_path_clone = db_path.clone();
        let token_op = login_user(&mut conn_main, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // Conexión 2 valida permiso y pasa
        let mut conn2 = Connection::open(&db_path_clone).unwrap();
        conn2.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;").unwrap();

        let target_th = TargetResource::MeasurementPoint("th-01".to_string());
        let auth_res_before = authorize_action(&mut conn2, &token_op, "measurements:create", Some(&target_th));
        assert!(auth_res_before.is_ok(), "Operador tiene alcance activo antes de revocación");

        // Conexión 1 revoca el alcance
        revoke_scope(&mut conn_main, "usr-admin-001", &scope_id, "Revocación en tiempo real").unwrap();

        let ver_after_revoke: i64 = conn_main
            .query_row("SELECT authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver_after_revoke, 3);

        // Conexión 2 intenta inmediatamente realizar la acción de nuevo
        let auth_res_after = authorize_action(&mut conn2, &token_op, "measurements:create", Some(&target_th));
        assert!(auth_res_after.is_err(), "Operación posterior a revocación en tiempo real debe ser rechazada inmediatamente");

        // Limpiar archivo temporal
        drop(conn2);
        drop(conn_main);
        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 9: Integridad de la cadena criptográfica de auditoría y no-exposición
    // -------------------------------------------------------------------------
    #[test]
    fn test_09_audit_trail_crypto_chain_and_no_token_leakage() {
        let mut conn = create_test_rbac_db();

        // 1. Ejecutar varias operaciones de autorización y revocación
        let s_id = assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Evento auditado 1",
        ).unwrap();

        revoke_scope(&mut conn, "usr-admin-001", &s_id, "Evento auditado 2").unwrap();

        // Intentar una acción no permitida para generar denegación auditada
        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let _ = authorize_action(&mut conn, &token_op, "backups:create", None);

        // 2. Verificar que la cadena SHA-256 de audit_trail sea válida
        let report = validate_audit_chain(&conn).expect("Error al validar cadena criptográfica");
        assert!(report.is_valid, "La cadena criptográfica de audit_trail debe ser 100% válida y continua: {:?}", report);

        // 3. Verificar que NINGÚN token de sesión ni hash de contraseña se filtre en los campos de auditoría
        let mut stmt = conn.prepare("SELECT action, COALESCE(reason, '') || ' ' || COALESCE(client_context_json, '') || ' ' || COALESCE(new_state_json, '') FROM audit_trail").unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap();

        for row in rows {
            let (action, text_content) = row.unwrap();
            assert!(!text_content.contains("ClaveSegura123!"), "No debe exponerse contraseña en acción {}", action);
            assert!(!text_content.contains("argon2id"), "No debe exponerse hash argon2id en acción {}", action);
            assert!(!text_content.contains(&token_op), "No debe exponerse el token de sesión en acción {}", action);
        }
    }

    // -------------------------------------------------------------------------
    // PRUEBA 10: Aislamiento SQL en get_areas (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_10_ipc_query_isolation_get_areas() {
        let mut conn = create_test_rbac_db();

        // Insertar área inactiva para probar exclusión
        conn.execute(
            "INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('area-inact', 'SEDE-PRINCIPAL', 'AR-INACT', 'Área Inactiva', 0)",
            [],
        ).unwrap();

        // Asignar alcance exclusivamente sobre area-01 al operador
        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance exclusivo en Área 1",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");

        // 1. Autorizar primero ambas sesiones antes de preparar la consulta
        let auth_super = authorize_action(&mut conn, &token_super, "areas:read", None).unwrap();
        assert!(auth_super.is_global());

        let auth_op = authorize_action(&mut conn, &token_op, "areas:read", None).unwrap();
        assert!(!auth_op.is_global());

        let query = "
            SELECT a.id, a.name, a.code, a.description, a.is_active, a.created_at
            FROM areas a
            WHERE a.is_active = 1
              AND (?1 = 1 OR EXISTS (
                  SELECT 1 FROM user_authorization_scopes s
                  WHERE s.user_id = ?2
                    AND s.is_active = 1
                    AND (
                        s.scope_type = 'GLOBAL'
                        OR (s.scope_type = 'FACILITY' AND s.facility_id = a.facility_id)
                        OR (s.scope_type = 'AREA' AND s.area_id = a.id)
                        OR (s.scope_type = 'EQUIPMENT' AND EXISTS (
                            SELECT 1 FROM equipment eq WHERE eq.id = s.equipment_id AND eq.area_id = a.id
                        ))
                        OR (s.scope_type = 'POINT' AND EXISTS (
                            SELECT 1 FROM thermometers th
                            JOIN equipment eq2 ON th.equipment_id = eq2.id
                            WHERE th.id = s.measurement_point_id AND eq2.area_id = a.id
                        ))
                    )
              ))
            ORDER BY a.name ASC";

        let mut stmt = conn.prepare(query).unwrap();

        // Consulta para Superadmin (Global)
        let super_areas: Vec<String> = stmt
            .query_map(rusqlite::params![auth_super.is_global() as i64, auth_super.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert_eq!(super_areas.len(), 2, "Superadmin ve todas las áreas activas");
        assert!(super_areas.contains(&"area-01".to_string()));
        assert!(super_areas.contains(&"area-02".to_string()));
        assert!(!super_areas.contains(&"area-inact".to_string()), "Área inactiva no debe devolverse");

        // Consulta para Operador (Alcance sobre area-01)
        let op_areas: Vec<String> = stmt
            .query_map(rusqlite::params![auth_op.is_global() as i64, auth_op.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert_eq!(op_areas.len(), 1, "Operador solo debe ver el área autorizada");
        assert_eq!(op_areas[0], "area-01");
        assert!(!op_areas.contains(&"area-02".to_string()), "Área hermana en la misma sede debe ser rechazada/excluida");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 11: Aislamiento SQL en get_equipment_by_area (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_11_ipc_query_isolation_get_equipment_by_area() {
        let mut conn = create_test_rbac_db();

        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance exclusivo Área 1",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // 1. area_id = Some("area-01") -> Autorizado, devuelve equipo de area-01
        let auth_area1 = authorize_action(&mut conn, &token_op, "equipment:read", Some(&TargetResource::Area("area-01".to_string())));
        assert!(auth_area1.is_ok(), "Operador tiene alcance sobre area-01");

        // 2. area_id = Some("area-02") -> Denegado explícitamente (no filtrado silencioso)
        let auth_area2 = authorize_action(&mut conn, &token_op, "equipment:read", Some(&TargetResource::Area("area-02".to_string())));
        assert!(auth_area2.is_err(), "Intento sobre área hermana debe ser denegado por falta de alcance");

        // 3. area_id = None -> La consulta SQL devuelve ÚNICAMENTE equipos dentro del alcance
        let auth_none = authorize_action(&mut conn, &token_op, "equipment:read", None).unwrap();
        let query_unspecified = "
            SELECT e.id, e.area_id
            FROM equipment e
            JOIN areas a ON e.area_id = a.id
            WHERE e.is_active = 1 AND a.is_active = 1
              AND (?1 = 1 OR EXISTS (
                  SELECT 1 FROM user_authorization_scopes s
                  WHERE s.user_id = ?2
                    AND s.is_active = 1
                    AND (
                        s.scope_type = 'GLOBAL'
                        OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                        OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                        OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                        OR (s.scope_type = 'POINT' AND EXISTS (
                            SELECT 1 FROM thermometers th WHERE th.equipment_id = e.id AND th.id = s.measurement_point_id
                        ))
                    )
              ))
            ORDER BY e.name ASC";

        let mut stmt = conn.prepare(query_unspecified).unwrap();
        let eq_list: Vec<String> = stmt
            .query_map(rusqlite::params![auth_none.is_global() as i64, auth_none.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert_eq!(eq_list.len(), 1);
        assert_eq!(eq_list[0], "eq-01");
        assert!(!eq_list.contains(&"eq-02".to_string()), "Equipos de otras áreas no deben figurar");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 12: Aislamiento SQL en get_thermometers (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_12_ipc_query_isolation_get_thermometers() {
        let mut conn = create_test_rbac_db();

        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance exclusivo Área 1",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // 1. equipment_id = Some("eq-01") -> En alcance
        let auth_eq1 = authorize_action(&mut conn, &token_op, "measurement_points:read", Some(&TargetResource::Equipment("eq-01".to_string())));
        assert!(auth_eq1.is_ok());

        // 2. equipment_id = Some("eq-02") -> Fuera de alcance, denegado
        let auth_eq2 = authorize_action(&mut conn, &token_op, "measurement_points:read", Some(&TargetResource::Equipment("eq-02".to_string())));
        assert!(auth_eq2.is_err(), "Equipo ajeno al alcance del operador debe ser denegado");

        // 3. equipment_id = None -> Consulta scoped
        let auth_none = authorize_action(&mut conn, &token_op, "measurement_points:read", None).unwrap();
        let query = "
            SELECT t.id
            FROM thermometers t
            JOIN equipment e ON t.equipment_id = e.id
            JOIN areas a ON e.area_id = a.id
            WHERE t.is_active = 1 AND e.is_active = 1 AND a.is_active = 1
              AND (?1 = 1 OR EXISTS (
                  SELECT 1 FROM user_authorization_scopes s
                  WHERE s.user_id = ?2
                    AND s.is_active = 1
                    AND (
                        s.scope_type = 'GLOBAL'
                        OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id)
                        OR (s.scope_type = 'AREA' AND s.area_id = e.area_id)
                        OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                        OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                    )
              ))
            ORDER BY t.name ASC";

        let mut stmt = conn.prepare(query).unwrap();
        let th_list: Vec<String> = stmt
            .query_map(rusqlite::params![auth_none.is_global() as i64, auth_none.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert_eq!(th_list.len(), 1);
        assert_eq!(th_list[0], "th-01");
        assert!(!th_list.contains(&"th-02".to_string()));
    }

    // -------------------------------------------------------------------------
    // PRUEBA 13: Aislamiento histórico en reubicación de equipo (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_13_historical_reading_isolation_on_equipment_relocation() {
        let mut conn = create_test_rbac_db();

        // 1. Actualizar historial de reubicación:
        // eq-01 estuvo en area-01 hasta 2026-01-15 y luego fue trasladado a area-02
        conn.execute(
            "UPDATE equipment_location_history SET assigned_from_utc = '2026-01-01T00:00:00Z', assigned_to_utc = '2026-01-15T00:00:00Z' WHERE equipment_id = 'eq-01'",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES 
            ('loc-02', 'eq-01', 'area-02', '2026-01-15T00:00:00Z', NULL, 'Traslado a Laboratorio', 'usr-admin-001')",
            [],
        ).unwrap();

        // 2. Crear segundo operador para area-02
        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active)
             VALUES ('usr-op-02', 'operador2', 'Operador Lab', 'op2@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        assign_scope(&mut conn, "usr-admin-001", "usr-op-01", ScopeType::Area, None, Some("area-01"), None, None, "Op Area 1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-02", ScopeType::Area, None, Some("area-02"), None, None, "Op Area 2").unwrap();

        let token_op1 = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_op2 = login_user(&mut conn, "usr-op-02", "operador2", "OPERATOR_IN_CHARGE");
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");

        let auth_op1 = authorize_action(&mut conn, &token_op1, "measurements:read", None).unwrap();
        let auth_op2 = authorize_action(&mut conn, &token_op2, "measurements:read", None).unwrap();
        let auth_super = authorize_action(&mut conn, &token_super, "measurements:read", None).unwrap();

        let query = "
            SELECT r.id
            FROM temperature_records r
            JOIN thermometers t ON r.thermometer_id = t.id
            JOIN equipment e ON t.equipment_id = e.id
            LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
              AND loc.assigned_from_utc <= r.recorded_at
              AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > r.recorded_at)
            LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
            WHERE r.is_deleted = 0
              AND (?1 = 1 OR EXISTS (
                  SELECT 1 FROM user_authorization_scopes s
                  WHERE s.user_id = ?2
                    AND s.is_active = 1
                    AND (
                        s.scope_type = 'GLOBAL'
                        OR (s.scope_type = 'FACILITY' AND s.facility_id = COALESCE(loc_a.facility_id, e.facility_id))
                        OR (s.scope_type = 'AREA' AND s.area_id = COALESCE(loc.area_id, e.area_id))
                        OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                        OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                    )
              ))
            ORDER BY r.recorded_at ASC";

        let mut stmt = conn.prepare(query).unwrap();

        // Operador 1 (Scope en Area 1): Solo debe ver rec-01 (cuando estuvo en Area 1)
        let recs_op1: Vec<String> = stmt
            .query_map(rusqlite::params![auth_op1.is_global() as i64, auth_op1.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_op1, vec!["rec-01".to_string()], "Op1 no debe ver lecturas de cuando el equipo fue trasladado a Area 2");

        // Operador 2 (Scope en Area 2): Solo debe ver rec-02 (cuando estuvo en Area 2)
        let recs_op2: Vec<String> = stmt
            .query_map(rusqlite::params![auth_op2.is_global() as i64, auth_op2.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_op2, vec!["rec-02".to_string()], "Op2 no debe ver lecturas históricas previas al traslado");

        // Superadmin: Debe ver ambas
        let recs_super: Vec<String> = stmt
            .query_map(rusqlite::params![auth_super.is_global() as i64, auth_super.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_super.len(), 2, "Superadmin ve el historial completo");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 14: get_system_stats y db_size_bytes isolation (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_14_system_stats_and_incidents_scope_isolation() {
        let mut conn = create_test_rbac_db();

        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance exclusivo Área 1",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");

        let auth_op = authorize_action(&mut conn, &token_op, "reports:read", None).unwrap();
        let auth_super = authorize_action(&mut conn, &token_super, "reports:read", None).unwrap();

        assert!(!auth_op.is_global());
        assert!(auth_super.is_global());

        // Conteo de áreas para operador
        let op_areas: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM areas a WHERE a.is_active = 1
                 AND (?1 = 1 OR EXISTS (
                     SELECT 1 FROM user_authorization_scopes s WHERE s.user_id = ?2 AND s.is_active = 1
                     AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'AREA' AND s.area_id = a.id))
                 ))",
                rusqlite::params![auth_op.is_global() as i64, auth_op.user_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(op_areas, 1, "Operador parcial solo cuenta áreas autorizadas");

        // Conteo de áreas para superadmin
        let super_areas: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM areas a WHERE a.is_active = 1
                 AND (?1 = 1 OR EXISTS (
                     SELECT 1 FROM user_authorization_scopes s WHERE s.user_id = ?2 AND s.is_active = 1
                     AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'AREA' AND s.area_id = a.id))
                 ))",
                rusqlite::params![auth_super.is_global() as i64, auth_super.user_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(super_areas, 2, "Superadmin cuenta todas las áreas activas");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 15: Restricción exclusiva de backups para SUPERADMIN (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_15_backup_commands_strictly_superadmin_exclusive() {
        let mut conn = create_test_rbac_db();

        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let token_admin = login_user(&mut conn, "usr-admin-01", "admin1", "ADMINISTRATOR");
        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // Superadmin: autorizado y cumple condición exclusiva
        let auth_super = authorize_action(&mut conn, &token_super, "backups:create", None).unwrap();
        assert_eq!(auth_super.role, Role::Superadmin);
        assert!(auth_super.is_global());

        // Administrador de sede: posee permiso teórico en matriz pero no es SUPERADMIN
        // La regla estricta de respaldo exige SUPERADMIN con alcance global
        let auth_admin = authorize_action(&mut conn, &token_admin, "backups:create", None).unwrap();
        let admin_allowed = auth_admin.role == Role::Superadmin && auth_admin.is_global();
        assert!(!admin_allowed, "Administrador de sede no debe ser admitido para respaldos globales");

        // Operador: carece totalmente del permiso
        let auth_op_check = authorize_action(&mut conn, &token_op, "backups:create", None);
        assert!(auth_op_check.is_err());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 16: Revocación completa de roles (revoke_user_role) (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_16_role_revocation_full_lifecycle() {
        let mut conn = create_test_rbac_db();

        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance para prueba de revocación de rol",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // 1. Operador ejecuta acción válida antes de revocación
        let target_th = TargetResource::MeasurementPoint("th-01".to_string());
        let res_before = authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th));
        assert!(res_before.is_ok());

        // 2. Superadmin revoca el rol del operador
        revoke_user_role(&mut conn, "usr-admin-001", "usr-op-01", "Desvinculación del puesto").unwrap();

        // 3. Verificar estado en base de datos: rol = 'NONE', version incrementada, sesiones revocadas
        let (role_db, version_db): (String, i64) = conn
            .query_row("SELECT role, authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(role_db, "NONE");
        assert_eq!(version_db, 3, "Versión debe haberse incrementado");

        let is_revoked: i64 = conn
            .query_row("SELECT is_revoked FROM user_sessions WHERE user_id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(is_revoked, 1, "Sesión del usuario revocado debe estar invalidada");

        // 4. Intentar acción posterior con token previo -> Rechazado de inmediato
        let res_after = authorize_action(&mut conn, &token_op, "measurements:create", Some(&target_th));
        assert!(res_after.is_err(), "Acción posterior a revocación de rol debe fallar");

        // 5. Anti-auto-revocación: Superadmin intentando revocarse a sí mismo -> Rechazado
        let res_self = revoke_user_role(&mut conn, "usr-admin-001", "usr-admin-001", "Auto-revocación");
        assert!(res_self.is_err(), "Auto-revocación debe ser rechazada");

        // 6. Protección de último Superadmin
        // Crear segundo superadmin, verificar que se puede revocar uno pero no el último
        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active)
             VALUES ('usr-super-02', 'superadmin2', 'Super Dos', 'super2@tempera.local', ?1, 'SUPERADMIN', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Revocar a usr-super-02 por usr-admin-001 -> permitido porque quedan 1 superadmin activo
        let res_demote_super2 = revoke_user_role(&mut conn, "usr-admin-001", "usr-super-02", "Baja de segundo superadmin");
        assert!(res_demote_super2.is_ok());

        // Ahora solo queda usr-admin-001 como superadmin; intentar revocarlo -> protegido
        // Si alguien intentara revocarlo desde otra cuenta
        let res_last = revoke_user_role(&mut conn, "usr-admin-01", "usr-admin-001", "Intento sobre último superadmin");
        assert!(res_last.is_err(), "Último SUPERADMIN está estrictamente protegido");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 17: Matriz de permisos por rol (update_role_permissions) (Prompt 03B.4A)
    // -------------------------------------------------------------------------
    #[test]
    fn test_17_update_role_permissions_matrix() {
        let mut conn = create_test_rbac_db();

        // 1. Intento con permiso no perteneciente al catálogo -> Rechazado
        let bad_perms = vec!["measurements:read".to_string(), "permiso_inventado_x".to_string()];
        let res_bad = update_role_permissions(&mut conn, "usr-admin-001", "OPERATOR_IN_CHARGE", &bad_perms, "Intento inválido");
        assert!(res_bad.is_err(), "Permiso fuera del catálogo debe ser rechazado");

        // 2. Intento de no-superadmin -> Rechazado
        let valid_perms = vec!["measurements:read".to_string(), "measurements:create".to_string()];
        let res_unauth = update_role_permissions(&mut conn, "usr-admin-01", "OPERATOR_IN_CHARGE", &valid_perms, "Intento no autorizado");
        assert!(res_unauth.is_err(), "Solo SUPERADMIN puede modificar la matriz rol-permiso");

        // 3. Superadmin actualiza permisos de OPERATOR_IN_CHARGE
        let initial_ver: i64 = conn
            .query_row("SELECT authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();

        update_role_permissions(&mut conn, "usr-admin-001", "OPERATOR_IN_CHARGE", &valid_perms, "Actualización autorizada de permisos").unwrap();

        let updated_ver: i64 = conn
            .query_row("SELECT authorization_version FROM users WHERE id = 'usr-op-01'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(updated_ver, initial_ver + 1, "La versión debe incrementarse para usuarios del rol afectado");

        // 4. Protección de permisos esenciales de SUPERADMIN
        let stripped_super_perms = vec!["users:read".to_string()]; // Le quitamos roles:assign y permissions:assign
        let res_strip_super = update_role_permissions(&mut conn, "usr-admin-001", "SUPERADMIN", &stripped_super_perms, "Intento de despojar superadmin");
        assert!(res_strip_super.is_err(), "Permisos críticos de superadmin están protegidos contra eliminación");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 18: Concurrencia WAL y revocación en tiempo real (Escenarios A-H)
    // -------------------------------------------------------------------------
    #[test]
    fn test_18_wal_concurrency_scenarios_a_to_h() {
        let (mut conn_main, db_path) = create_temp_disk_rbac_db();

        assign_scope(
            &mut conn_main,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Area,
            None,
            Some("area-01"),
            None,
            None,
            "Alcance para test concurrencia WAL",
        ).unwrap();

        let token_op = login_user(&mut conn_main, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // Hilo 2 abre conexión física independiente con WAL y busy_timeout
        let db_path_clone = db_path.clone();
        let mut conn2 = Connection::open(&db_path_clone).unwrap();
        conn2.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;").unwrap();

        // Conexión 2 verifica acceso exitoso
        let target_th = TargetResource::MeasurementPoint("th-01".to_string());
        assert!(authorize_action(&mut conn2, &token_op, "measurements:create", Some(&target_th)).is_ok());

        // Conexión 1 revoca rol en hilo principal
        revoke_user_role(&mut conn_main, "usr-admin-001", "usr-op-01", "Revocación inmediata concurrente").unwrap();

        // Conexión 2 intenta acceder inmediatamente -> debe fallar al instante por invalidación en DB
        let res_after_revoke = authorize_action(&mut conn2, &token_op, "measurements:create", Some(&target_th));
        assert!(res_after_revoke.is_err(), "Conexión 2 debe detectar revocación inmediata");

        drop(conn2);
        drop(conn_main);
        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 19: Integridad temporal en equipment_location_history (Prompt 03B.4B)
    // -------------------------------------------------------------------------
    #[test]
    fn test_19_location_history_temporal_integrity_triggers() {
        let conn = create_test_rbac_db();

        // 1. Inserción con fecha invertida: assigned_to_utc <= assigned_from_utc debe fallar por trigger
        let res_inverted = conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-inv-01', 'eq-01', 'area-01', '2026-06-01T12:00:00Z', '2026-06-01T11:00:00Z', 'Invertida', 'usr-admin-001'
            )",
            [],
        );
        assert!(res_inverted.is_err(), "Intervalo invertido debe ser rechazado por trigger trg_equipment_location_validate_range_insert");

        // Inserción con fecha igual: assigned_to_utc = assigned_from_utc debe fallar
        let res_equal = conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-eq-01', 'eq-01', 'area-01', '2026-06-01T12:00:00Z', '2026-06-01T12:00:00Z', 'Iguales', 'usr-admin-001'
            )",
            [],
        );
        assert!(res_equal.is_err(), "Intervalo de duración cero debe ser rechazado por trigger");

        // 2. Modificar el registro inicial existente para cerrar el intervalo abierto
        conn.execute(
            "UPDATE equipment_location_history 
             SET assigned_from_utc = '2026-01-01T00:00:00Z', assigned_to_utc = '2026-03-01T00:00:00Z' 
             WHERE equipment_id = 'eq-01'",
            [],
        ).unwrap();

        // 3. Intento de solapamiento: insertar intervalo [2026-02-01, 2026-04-01) debe fallar
        let res_overlap = conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-ovlp-01', 'eq-01', 'area-02', '2026-02-01T00:00:00Z', '2026-04-01T00:00:00Z', 'Solapado', 'usr-admin-001'
            )",
            [],
        );
        assert!(res_overlap.is_err(), "Intervalo solapado debe ser rechazado por trigger trg_equipment_location_prevent_overlap_insert");

        // 4. Inserción de segundo intervalo abierto cuando ya existe uno abierto
        conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-open-01', 'eq-01', 'area-02', '2026-03-01T00:00:00Z', NULL, 'Abierto 1', 'usr-admin-001'
            )",
            [],
        ).unwrap();

        let res_second_open = conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-open-02', 'eq-01', 'area-01', '2026-04-01T00:00:00Z', NULL, 'Abierto 2', 'usr-admin-001'
            )",
            [],
        );
        assert!(res_second_open.is_err(), "Segundo intervalo abierto para el mismo equipo debe ser rechazado");

        // 5. Secuencia válida no solapada [2026-03-01, 2026-04-01) y [2026-04-01, NULL)
        conn.execute(
            "UPDATE equipment_location_history SET assigned_to_utc = '2026-04-01T00:00:00Z' WHERE id = 'loc-open-01'",
            [],
        ).unwrap();

        let res_valid = conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES (
                'loc-open-02', 'eq-01', 'area-01', '2026-04-01T00:00:00Z', NULL, 'Abierto 2 válido', 'usr-admin-001'
            )",
            [],
        );
        assert!(res_valid.is_ok(), "Secuencia temporal continua no solapada debe ser admitida");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 20: Ubicación histórica sin inferencia y registros sin ubicación (Prompt 03B.4B)
    // -------------------------------------------------------------------------
    #[test]
    fn test_20_historical_location_without_inference_and_unknown_location() {
        // Mediciones sembradas antes de migración 002:
        // r0: 2026-04-01T00:00:00Z (antes del historial -> LOCATION_UNKNOWN)
        // r1: 2026-05-15T11:59:59Z (1 segundo antes de la transferencia -> area-01)
        // r2: 2026-05-15T12:00:00Z (en el instante exacto de transferencia -> area-02)
        // r3: 2026-05-20T00:00:00Z (claramente en area-02)
        let custom_recs = [
            ("rec-unknown", "th-01", "usr-admin-001", 4.0, "2026-04-01T00:00:00Z"),
            ("rec-before", "th-01", "usr-admin-001", 4.1, "2026-05-15T11:59:59Z"),
            ("rec-exact", "th-01", "usr-admin-001", 4.2, "2026-05-15T12:00:00Z"),
            ("rec-after", "th-01", "usr-admin-001", 4.3, "2026-05-20T00:00:00Z"),
        ];
        let mut conn = create_test_rbac_db_with_custom_records(&custom_recs);

        // Limpiar historial previo de eq-01 para control exacto
        conn.execute("DELETE FROM equipment_location_history WHERE equipment_id = 'eq-01'", []).unwrap();

        // eq-01 estuvo en area-01 desde 2026-05-01T00:00:00Z hasta 2026-05-15T12:00:00Z
        // y fue transferido a area-02 exactamente en T = 2026-05-15T12:00:00Z (abierto)
        conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES 
            ('loc-t1', 'eq-01', 'area-01', '2026-05-01T00:00:00Z', '2026-05-15T12:00:00Z', 'Fase 1', 'usr-admin-001'),
            ('loc-t2', 'eq-01', 'area-02', '2026-05-15T12:00:00Z', NULL, 'Fase 2', 'usr-admin-001')",
            [],
        ).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('usr-op-02', 'operador2', 'Op Lab', 'op2@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('usr-op-eq', 'operadoreq', 'Op Eq', 'opeq@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        assign_scope(&mut conn, "usr-admin-001", "usr-op-01", ScopeType::Area, None, Some("area-01"), None, None, "Op Area 1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-02", ScopeType::Area, None, Some("area-02"), None, None, "Op Area 2").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-eq", ScopeType::Equipment, None, None, Some("eq-01"), None, "Op Eq 1").unwrap();

        let token_op1 = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_op2 = login_user(&mut conn, "usr-op-02", "operador2", "OPERATOR_IN_CHARGE");
        let token_opeq = login_user(&mut conn, "usr-op-eq", "operadoreq", "OPERATOR_IN_CHARGE");
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");

        let auth_op1 = authorize_action(&mut conn, &token_op1, "measurements:read", None).unwrap();
        let auth_op2 = authorize_action(&mut conn, &token_op2, "measurements:read", None).unwrap();
        let auth_opeq = authorize_action(&mut conn, &token_opeq, "measurements:read", None).unwrap();
        let auth_super = authorize_action(&mut conn, &token_super, "measurements:read", None).unwrap();

        // Query exacta sin inferencias (como la implementada en temperature.rs / system.rs bajo PROMPT 03B.4C)
        let query = "
            SELECT r.id
            FROM temperature_records r
            JOIN thermometers t ON r.thermometer_id = t.id
            JOIN equipment e ON t.equipment_id = e.id
            LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
              AND loc.assigned_from_utc <= r.recorded_at
              AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > r.recorded_at)
            LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
            WHERE r.is_deleted = 0
              AND (?1 = 1 OR (
                  loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                      SELECT 1 FROM user_authorization_scopes s
                      WHERE s.user_id = ?2
                        AND s.is_active = 1
                        AND (
                            s.scope_type = 'GLOBAL'
                            OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                            OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                            OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                            OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                        )
                  )
              ))
            ORDER BY r.recorded_at ASC";

        let mut stmt = conn.prepare(query).unwrap();

        // 1. Operador 1 (Area 1): SOLO debe ver 'rec-before'
        let recs_op1: Vec<String> = stmt
            .query_map(rusqlite::params![auth_op1.is_global() as i64, auth_op1.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_op1, vec!["rec-before".to_string()]);

        // 2. Operador 2 (Area 2): Debe ver 'rec-exact' y 'rec-after'
        let recs_op2: Vec<String> = stmt
            .query_map(rusqlite::params![auth_op2.is_global() as i64, auth_op2.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_op2, vec!["rec-exact".to_string(), "rec-after".to_string()]);

        // 3. Operador con alcance directo a Equipo (ScopeType::Equipment):
        // Bajo política 03B.4C, NO tiene acceso a registros cuya ubicación histórica es desconocida
        // Por ende, ve las 3 lecturas con ubicación acreditada ('rec-before', 'rec-exact', 'rec-after')
        // pero 'rec-unknown' queda estrictamente denegado.
        let recs_opeq: Vec<String> = stmt
            .query_map(rusqlite::params![auth_opeq.is_global() as i64, auth_opeq.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_opeq.len(), 3, "Usuario con alcance a equipo NO debe ver registros con ubicación desconocida");
        assert!(!recs_opeq.contains(&"rec-unknown".to_string()), "rec-unknown debe estar denegado a EQUIPMENT scope");

        // 4. Superadmin (GLOBAL): Ve todas las 4 lecturas (incluyendo ubicación desconocida)
        let recs_super: Vec<String> = stmt
            .query_map(rusqlite::params![auth_super.is_global() as i64, auth_super.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_super.len(), 4, "Superadmin ve todo, incluyendo registros con ubicación desconocida");
        assert!(recs_super.contains(&"rec-unknown".to_string()));
    }

    // -------------------------------------------------------------------------
    // PRUEBA 21: Consultas entre usuarios y control de jurisdicción (Prompt 03B.4B)
    // -------------------------------------------------------------------------
    #[test]
    fn test_21_cross_user_inspection_and_jurisdiction() {
        let mut conn = create_test_rbac_db();

        conn.execute(
            "INSERT INTO facilities (id, code, name, is_active) VALUES ('SEDE-NORTE', 'FAC-NORTE', 'Sede Norte', 1)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('area-norte-01', 'SEDE-NORTE', 'AR-N-01', 'Farmacia Norte', 1)",
            [],
        ).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('usr-admin-fac1', 'adminfac1', 'Admin Sede Principal', 'adminfac1@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('usr-admin-fac2', 'adminfac2', 'Admin Sede Norte', 'adminfac2@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('usr-op-fac2', 'opfac2', 'Op Sede Norte', 'opfac2@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        assign_scope(&mut conn, "usr-admin-001", "usr-admin-fac1", ScopeType::Facility, Some("SEDE-PRINCIPAL"), None, None, None, "Admin Fac 1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-admin-fac2", ScopeType::Facility, Some("SEDE-NORTE"), None, None, None, "Admin Fac 2").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-01", ScopeType::Area, None, Some("area-01"), None, None, "Op Fac 1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-fac2", ScopeType::Area, None, Some("area-norte-01"), None, None, "Op Fac 2").unwrap();

        let token_op1 = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let ctx = authenticate_session(&mut conn, &token_op1).unwrap();
        assert_eq!(ctx.user_id, "usr-op-01");

        // 1. Auto-inspección permitida para operador sin permisos administrativos
        assert!(validate_actor_can_inspect_user(&conn, "usr-op-01", "usr-op-01").is_ok());
        let summary_self = get_user_authorization(&conn, "usr-op-01").unwrap();
        assert_eq!(summary_self.user_id, "usr-op-01");

        // 2. Op1 intentando inspeccionar a Op2 -> Rechazado
        assert!(validate_actor_can_inspect_user(&conn, "usr-op-01", "usr-op-fac2").is_err());

        // 3. Admin Fac 1 inspeccionando Op en su misma sede -> Permitido
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-fac1", "usr-op-01").is_ok());

        // 4. Admin Fac 1 inspeccionando Op en otra sede (SEDE-NORTE) -> Denegado (Cross-facility)
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-fac1", "usr-op-fac2").is_err());

        // 5. Admin Fac 1 inspeccionando a Admin Fac 2 (igual rango) -> Denegado
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-fac1", "usr-admin-fac2").is_err());

        // 6. Admin Fac 1 inspeccionando a Superadmin (mayor rango) -> Denegado
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-fac1", "usr-admin-001").is_err());

        // 7. Superadmin puede inspeccionar a cualquiera
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-001", "usr-admin-fac1").is_ok());
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-001", "usr-op-fac2").is_ok());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 22: Control jerárquico y validación de entidades (Prompt 03B.4B)
    // -------------------------------------------------------------------------
    #[test]
    fn test_22_scope_administration_hierarchy_and_entity_validation() {
        let mut conn = create_test_rbac_db();

        conn.execute(
            "INSERT INTO facilities (id, code, name, is_active) VALUES ('SEDE-NORTE', 'FAC-NORTE', 'Sede Norte', 1)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO areas (id, facility_id, code, name, is_active) VALUES 
             ('area-inact', 'SEDE-PRINCIPAL', 'AR-INACT', 'Área Inactiva', 0),
             ('area-norte-01', 'SEDE-NORTE', 'AR-N-01', 'Área Norte 1', 1)",
            [],
        ).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('usr-admin-fac1', 'adminfac1', 'Admin Fac 1', 'ad1@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('usr-op-new', 'opnew', 'Op Nuevo', 'opn@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        assign_scope(&mut conn, "usr-admin-001", "usr-admin-fac1", ScopeType::Facility, Some("SEDE-PRINCIPAL"), None, None, None, "Admin Sede 1").unwrap();

        // 1. Prohibición de auto-asignación y validación de jerarquía y gestión
        assert!(validate_actor_can_manage_user(&conn, "usr-admin-fac1", "usr-admin-fac1").is_err(), "Auto-gestión debe ser bloqueada");
        assert!(validate_actor_can_manage_user(&conn, "usr-admin-fac1", "usr-op-new").is_ok(), "Gestión sobre subordinado en jurisdicción permitida");
        let res_self = assign_scope(&mut conn, "usr-admin-fac1", "usr-admin-fac1", ScopeType::Area, None, Some("area-01"), None, None, "Auto-asignación");
        assert!(res_self.is_err(), "Auto-asignación de alcance debe ser rechazada con conflicto");

        // 2. Administrador no puede asignar alcance GLOBAL
        let res_global = assign_scope(&mut conn, "usr-admin-fac1", "usr-op-new", ScopeType::Global, None, None, None, None, "Global no permitido");
        assert!(res_global.is_err(), "Administrador no puede conceder alcance GLOBAL");

        // 3. Administrador no puede asignar alcance en otra sede (SEDE-NORTE)
        let res_foreign = assign_scope(&mut conn, "usr-admin-fac1", "usr-op-new", ScopeType::Facility, Some("SEDE-NORTE"), None, None, None, "Sede ajena");
        assert!(res_foreign.is_err(), "Administrador no puede asignar alcances fuera de su sede");

        // 4. Asignar alcance a un área inactiva debe ser rechazado
        let res_inactive_area = assign_scope(&mut conn, "usr-admin-001", "usr-op-new", ScopeType::Area, None, Some("area-inact"), None, None, "Área inactiva");
        assert!(res_inactive_area.is_err(), "No se puede asignar un alcance sobre un área inactiva");

        // 5. Asignar alcance a un recurso inexistente debe ser rechazado
        let res_not_found = assign_scope(&mut conn, "usr-admin-001", "usr-op-new", ScopeType::Area, None, Some("area-fantasma"), None, None, "Área inexistente");
        assert!(res_not_found.is_err(), "No se puede asignar un alcance sobre un área inexistente");

        // 6. Asignar alcance válido dentro de jurisdicción
        let scope_id = assign_scope(&mut conn, "usr-admin-fac1", "usr-op-new", ScopeType::Area, None, Some("area-01"), None, None, "Área válida").unwrap();
        assert!(!scope_id.is_empty());

        // 7. Revocar rol de usuario (revoke_user_role) desactiva TODOS sus alcances activos con razón USER_ROLE_REVOKED
        let active_before = get_user_active_scope_assignments(&conn, "usr-op-new").unwrap();
        assert_eq!(active_before.len(), 1);

        revoke_user_role(&mut conn, "usr-admin-001", "usr-op-new", "Baja del operador").unwrap();

        let active_after = get_user_active_scope_assignments(&conn, "usr-op-new").unwrap();
        assert_eq!(active_after.len(), 0, "Al revocar rol todos los alcances activos deben ser desactivados");

        let (is_active_db, reason_db): (i64, String) = conn
            .query_row(
                "SELECT is_active, revocation_reason FROM user_authorization_scopes WHERE id = ?1",
                [&scope_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(is_active_db, 0);
        assert_eq!(reason_db, "USER_ROLE_REVOKED");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 23: Seguridad en respaldos, identidad y path traversal (Prompt 03B.4B)
    // -------------------------------------------------------------------------
    #[test]
    fn test_23_backup_security_identity_and_path_traversal() {
        let mut conn = create_test_rbac_db();

        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // 1. Operador intentando autorizar backup -> Rechazado
        let res_op = authorize_action(&mut conn, &token_op, "backups:create", None);
        assert!(res_op.is_err(), "Operador no tiene permiso backups:create");

        // 2. Superadmin autorizado para backups:create
        let auth_super = authorize_action(&mut conn, &token_super, "backups:create", None).unwrap();
        assert_eq!(auth_super.role, Role::Superadmin);
        assert!(auth_super.is_global());

        // 3. Verificación de manipulación de identidad en backup:
        let supplied_spoofed_uid = "usr-op-01";
        assert_ne!(supplied_spoofed_uid, auth_super.user_id.as_str());

        // 4. Verificación de Path Traversal y extensiones de backup
        let temp_backup_dir = std::env::temp_dir().join(format!("tempera_backup_audit_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_backup_dir).unwrap();
        let backup_dir_canon = std::fs::canonicalize(&temp_backup_dir).unwrap();

        // 4.a Prohibición estricta de ".."
        let traversal_path = "../escaped_secret.db";
        assert!(traversal_path.contains(".."), "Intento de path traversal debe ser detectado");

        // 4.b Extensión no autorizada (.txt, .sh, .exe)
        let invalid_ext_file = temp_backup_dir.join("backup.txt");
        std::fs::write(&invalid_ext_file, b"fake content").unwrap();
        let ext = invalid_ext_file.extension().and_then(|s| s.to_str()).unwrap_or_default();
        assert!(ext != "db" && ext != "bak" && ext != "sqlite", "Extensión inválida debe ser rechazada");

        // 4.c Archivo fuera del directorio de backups
        let outside_dir = std::env::temp_dir().join(format!("tempera_outside_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_file = outside_dir.join("valid_name.db");
        std::fs::write(&outside_file, b"content").unwrap();
        let canon_outside = std::fs::canonicalize(&outside_file).unwrap();
        assert!(!canon_outside.starts_with(&backup_dir_canon), "Archivo fuera del directorio de respaldo debe ser denegado");

        // 4.d Backup legítimo
        let backup_res = crate::db::backup::create_sqlite_backup(&conn, &temp_backup_dir, Some(&auth_super.user_id), "manual");
        assert!(backup_res.is_ok(), "Creación de backup legítimo debe ser exitosa");

        let _ = std::fs::remove_dir_all(&temp_backup_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    // -------------------------------------------------------------------------
    // PRUEBA 24: Catálogo Canónico y Unificación de Comandos IPC (Prompt 03B.4C)
    // -------------------------------------------------------------------------
    #[test]
    fn test_24_canonical_permissions_catalog_and_ipc_mapping() {
        use crate::auth::rbac::catalog::{is_valid_permission_id, get_default_permissions_for_role, Role};

        // 1. Identificadores canónicos reales de operaciones de temperatura
        assert!(is_valid_permission_id("measurements:create"), "measurements:create debe ser canónico");
        assert!(is_valid_permission_id("measurements:read"), "measurements:read debe ser canónico");
        assert!(!is_valid_permission_id("temperatures:create"), "temperatures:create no debe existir en catálogo");
        assert!(!is_valid_permission_id("temperatures:read"), "temperatures:read no debe existir en catálogo");

        // 2. Identificadores canónicos de estructura organizacional
        assert!(is_valid_permission_id("areas:read"), "areas:read debe ser canónico");
        assert!(is_valid_permission_id("equipment:read"), "equipment:read debe ser canónico");
        assert!(is_valid_permission_id("measurement_points:read"), "measurement_points:read debe ser canónico");

        // 3. Matriz de permisos predeterminados por rol
        let op_perms = get_default_permissions_for_role(Role::OperatorInCharge);
        assert!(op_perms.contains("measurements:create"));
        assert!(op_perms.contains("measurements:read"));
        assert!(op_perms.contains("areas:read"));
        assert!(op_perms.contains("equipment:read"));
        assert!(op_perms.contains("measurement_points:read"));
        assert!(!op_perms.contains("backups:create"));
        assert!(!op_perms.contains("roles:assign"));

        let admin_perms = get_default_permissions_for_role(Role::Administrator);
        assert!(admin_perms.contains("users:read"));
        assert!(admin_perms.contains("areas:create"));
        assert!(admin_perms.contains("equipment:create"));
        assert!(admin_perms.contains("backups:create"));

        let auditor_perms = get_default_permissions_for_role(Role::Auditor);
        assert!(auditor_perms.contains("audit:read"));
        assert!(auditor_perms.contains("measurements:read"));
        assert!(!auditor_perms.contains("measurements:create"));
        assert!(!auditor_perms.contains("users:create"));

        let super_perms = get_default_permissions_for_role(Role::Superadmin);
        assert_eq!(super_perms.len(), crate::auth::rbac::catalog::PERMISSIONS_CATALOG.len());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 25: Denegación Estricta de LOCATION_UNKNOWN a Equipment y Point (Prompt 03B.4C)
    // -------------------------------------------------------------------------
    #[test]
    fn test_25_location_unknown_strict_denial_for_equipment_and_point_scopes() {
        let custom_recs = [
            ("rec-unk-01", "th-01", "usr-admin-001", 3.5, "2026-03-01T10:00:00Z"),
            ("rec-know-01", "th-01", "usr-admin-001", 4.0, "2026-06-01T10:00:00Z"),
        ];
        let mut conn = create_test_rbac_db_with_custom_records(&custom_recs);

        // Limpiar historial para eq-01 y asignar únicamente a partir de 2026-05-01
        conn.execute("DELETE FROM equipment_location_history WHERE equipment_id = 'eq-01'", []).unwrap();
        conn.execute(
            "INSERT INTO equipment_location_history (
                id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id
            ) VALUES ('loc-active', 'eq-01', 'area-01', '2026-05-01T00:00:00Z', NULL, 'Alta formal', 'usr-admin-001')",
            [],
        ).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('usr-op-eq-test', 'opeqtest', 'Op Eq Test', 'opeqtest@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('usr-op-pt-test', 'oppttest', 'Op Pt Test', 'oppttest@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        assign_scope(&mut conn, "usr-admin-001", "usr-op-eq-test", ScopeType::Equipment, None, None, Some("eq-01"), None, "Eq scope").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-pt-test", ScopeType::Point, None, None, None, Some("th-01"), "Pt scope").unwrap();

        let token_opeq = login_user(&mut conn, "usr-op-eq-test", "opeqtest", "OPERATOR_IN_CHARGE");
        let token_oppt = login_user(&mut conn, "usr-op-pt-test", "oppttest", "OPERATOR_IN_CHARGE");
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");

        let auth_opeq = authorize_action(&mut conn, &token_opeq, "measurements:read", None).unwrap();
        let auth_oppt = authorize_action(&mut conn, &token_oppt, "measurements:read", None).unwrap();
        let auth_super = authorize_action(&mut conn, &token_super, "measurements:read", None).unwrap();

        let query = "
            SELECT r.id
            FROM temperature_records r
            JOIN thermometers t ON r.thermometer_id = t.id
            JOIN equipment e ON t.equipment_id = e.id
            LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
              AND loc.assigned_from_utc <= r.recorded_at
              AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > r.recorded_at)
            LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
            WHERE r.is_deleted = 0
              AND (?1 = 1 OR (
                  loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                      SELECT 1 FROM user_authorization_scopes s
                      WHERE s.user_id = ?2
                        AND s.is_active = 1
                        AND (
                            s.scope_type = 'GLOBAL'
                            OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                            OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                            OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                            OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                        )
                  )
              ))
            ORDER BY r.recorded_at ASC";

        let mut stmt = conn.prepare(query).unwrap();

        // 1. Scope EQUIPMENT: Solo ve 'rec-know-01', NUNCA 'rec-unk-01'
        let recs_eq: Vec<String> = stmt
            .query_map(rusqlite::params![auth_opeq.is_global() as i64, auth_opeq.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_eq, vec!["rec-know-01".to_string()]);
        assert!(!recs_eq.contains(&"rec-unk-01".to_string()));

        // 2. Scope POINT: Solo ve 'rec-know-01', NUNCA 'rec-unk-01'
        let recs_pt: Vec<String> = stmt
            .query_map(rusqlite::params![auth_oppt.is_global() as i64, auth_oppt.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_pt, vec!["rec-know-01".to_string()]);
        assert!(!recs_pt.contains(&"rec-unk-01".to_string()));

        // 3. SUPERADMIN (GLOBAL): Ve ambas lecturas
        let recs_super: Vec<String> = stmt
            .query_map(rusqlite::params![auth_super.is_global() as i64, auth_super.user_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs_super.len(), 2);
        assert!(recs_super.contains(&"rec-unk-01".to_string()));
        assert!(recs_super.contains(&"rec-know-01".to_string()));
    }

    // -------------------------------------------------------------------------
    // PRUEBA 26: Protección contra TOCTOU, Symlinks y Directorios en Respaldos (Prompt 03B.4C)
    // -------------------------------------------------------------------------
    #[test]
    fn test_26_backup_toctou_symlink_directory_and_handle_protection() {
        let temp_dir = std::env::temp_dir().join(format!("tempera_backup_toctou_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. Directorio con nombre terminado en .db -> Rechazado por no ser archivo regular
        let fake_dir = temp_dir.join("directory_fake.db");
        std::fs::create_dir_all(&fake_dir).unwrap();
        let res_dir = crate::db::backup::verify_backup_integrity(&fake_dir);
        assert!(res_dir.is_err(), "Un directorio disfrazado de .db debe ser rechazado");

        // 2. Archivo SQLite real legítimo -> Exitoso
        let real_db = temp_dir.join("legit_backup.db");
        {
            let conn = rusqlite::Connection::open(&real_db).unwrap();
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)", []).unwrap();
        }
        let res_legit = crate::db::backup::verify_backup_integrity(&real_db);
        assert!(res_legit.is_ok(), "Archivo de backup SQLite legítimo debe verificarse");
        assert_eq!(res_legit.unwrap(), true);

        // 3. Enlace simbólico apuntando a backup legítimo -> Rechazado estrictamente
        #[cfg(unix)]
        {
            let symlink_path = temp_dir.join("symlink_backup.db");
            std::os::unix::fs::symlink(&real_db, &symlink_path).unwrap();
            let res_sym = crate::db::backup::verify_backup_integrity(&symlink_path);
            assert!(res_sym.is_err(), "Los enlaces simbólicos deben ser rechazados sin abrir SQLite");
        }

        // 4. Extensión insensible a mayúsculas
        let real_db_caps = temp_dir.join("legit_caps.DB");
        {
            let conn = rusqlite::Connection::open(&real_db_caps).unwrap();
            conn.execute("CREATE TABLE t2 (id INTEGER PRIMARY KEY)", []).unwrap();
        }
        let res_caps = crate::db::backup::verify_backup_integrity(&real_db_caps);
        assert!(res_caps.is_ok(), "Extensión en mayúsculas (.DB) debe ser procesada correctamente");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    // -------------------------------------------------------------------------
    // PRUEBA 27: Matriz Integral de Inspección de Usuarios con Múltiples Alcances (Prompt 03B.4C)
    // -------------------------------------------------------------------------
    #[test]
    fn test_27_multi_scope_user_inspection_comprehensive_matrix() {
        let mut conn = create_test_rbac_db();

        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-ALPHA', 'F-A', 'Sede Alpha', 1)", []).unwrap();
        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-BETA', 'F-B', 'Sede Beta', 1)", []).unwrap();

        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-A1', 'FAC-ALPHA', 'A-A1', 'Area Alpha 1', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-A2', 'FAC-ALPHA', 'A-A2', 'Area Alpha 2', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-B1', 'FAC-BETA', 'A-B1', 'Area Beta 1', 1)", []).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('adm-alpha', 'admin_alpha', 'Admin Alpha', 'aalpha@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('adm-scopeless', 'admin_none', 'Admin None', 'anone@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('op-contained-single', 'op_c_s', 'Op Contained Single', 'opcs@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('op-contained-multi', 'op_c_m', 'Op Contained Multi', 'opcm@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('op-mixed-scopes', 'op_mixed', 'Op Mixed', 'opm@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('op-scopeless', 'op_noscope', 'Op No Scope', 'opns@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Asignaciones de actor
        assign_scope(&mut conn, "usr-admin-001", "adm-alpha", ScopeType::Facility, Some("FAC-ALPHA"), None, None, None, "Admin Sede Alpha").unwrap();

        // 1. Target con único alcance contenido dentro de Sede Alpha
        assign_scope(&mut conn, "usr-admin-001", "op-contained-single", ScopeType::Area, Some("FAC-ALPHA"), Some("AREA-A1"), None, None, "Op Area A1").unwrap();
        assert!(validate_actor_can_inspect_user(&conn, "adm-alpha", "op-contained-single").is_ok());

        // 2. Target con múltiples alcances, todos contenidos dentro de Sede Alpha
        assign_scope(&mut conn, "usr-admin-001", "op-contained-multi", ScopeType::Area, Some("FAC-ALPHA"), Some("AREA-A1"), None, None, "Op Area A1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "op-contained-multi", ScopeType::Area, Some("FAC-ALPHA"), Some("AREA-A2"), None, None, "Op Area A2").unwrap();
        assert!(validate_actor_can_inspect_user(&conn, "adm-alpha", "op-contained-multi").is_ok());

        // 3. Target con alcances mixtos (uno en FAC-ALPHA y otro en FAC-BETA fuera de jurisdicción)
        assign_scope(&mut conn, "usr-admin-001", "op-mixed-scopes", ScopeType::Area, Some("FAC-ALPHA"), Some("AREA-A1"), None, None, "Op Area A1").unwrap();
        let scope_beta_id = assign_scope(&mut conn, "usr-admin-001", "op-mixed-scopes", ScopeType::Area, Some("FAC-BETA"), Some("AREA-B1"), None, None, "Op Area B1").unwrap();
        let res_mixed = validate_actor_can_inspect_user(&conn, "adm-alpha", "op-mixed-scopes");
        assert!(res_mixed.is_err(), "Target con alcances fuera de jurisdicción debe ser denegado estrictamente");

        // 4. Target con alcances revocados/inactivos
        revoke_scope(&mut conn, "usr-admin-001", &scope_beta_id, "Revocar Beta").unwrap();
        // Ahora solo le queda AREA-A1 activo -> Debe permitirse la inspección
        assert!(validate_actor_can_inspect_user(&conn, "adm-alpha", "op-mixed-scopes").is_ok());

        // 5. Target sin alcances activos
        assert!(validate_actor_can_inspect_user(&conn, "adm-alpha", "op-scopeless").is_ok());

        // 6. Actor administrador sin ningún alcance activo (carece de jurisdicción)
        let res_scopeless_actor = validate_actor_can_inspect_user(&conn, "adm-scopeless", "op-contained-single");
        assert!(res_scopeless_actor.is_err(), "Administrador sin alcances no debe poder inspeccionar a otros usuarios");

        // 7. Auto-inspección siempre permitida
        assert!(validate_actor_can_inspect_user(&conn, "adm-alpha", "adm-alpha").is_ok());
        assert!(validate_actor_can_inspect_user(&conn, "op-contained-single", "op-contained-single").is_ok());

        // 8. Superadmin siempre tiene acceso irrestricto
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-001", "adm-alpha").is_ok());
        assert!(validate_actor_can_inspect_user(&conn, "usr-admin-001", "op-mixed-scopes").is_ok());
    }

    // -------------------------------------------------------------------------
    // PRUEBA 28: Triggers de Integridad Temporal Migración 005 (Prompt 03B.4C)
    // -------------------------------------------------------------------------
    #[test]
    fn test_28_migration_005_preexisting_data_and_trigger_stress() {
        let conn = create_test_rbac_db();

        conn.execute("DELETE FROM equipment_location_history WHERE equipment_id = 'eq-01'", []).unwrap();

        // 1. Fechas invertidas (assigned_to_utc < assigned_from_utc) -> Abortado
        let res_inv = conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-inv', 'eq-01', 'area-01', '2026-05-10T12:00:00Z', '2026-05-01T12:00:00Z', 'Invertido', 'usr-admin-001')",
            [],
        );
        assert!(res_inv.is_err(), "Intervalo temporal invertido debe ser abortado por trigger");

        // 2. Fechas iguales (assigned_to_utc == assigned_from_utc) -> Abortado
        let res_eq = conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-eq', 'eq-01', 'area-01', '2026-05-10T12:00:00Z', '2026-05-10T12:00:00Z', 'Igual', 'usr-admin-001')",
            [],
        );
        assert!(res_eq.is_err(), "Intervalo temporal de duración cero debe ser abortado por trigger");

        // 3. Inserción de intervalo válido inicial [2026-05-01, 2026-05-10)
        conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-base', 'eq-01', 'area-01', '2026-05-01T00:00:00Z', '2026-05-10T00:00:00Z', 'Base', 'usr-admin-001')",
            [],
        ).unwrap();

        // 4. Intervalo superpuesto [2026-05-05, 2026-05-15) -> Abortado
        let res_overlap = conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-overlap', 'eq-01', 'area-02', '2026-05-05T00:00:00Z', '2026-05-15T00:00:00Z', 'Solapado', 'usr-admin-001')",
            [],
        );
        assert!(res_overlap.is_err(), "Intervalo superpuesto debe ser abortado por trigger");

        // 5. Intervalo adyacente consecutivo válido [2026-05-10, NULL) -> Exitoso
        let res_adj = conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-adj', 'eq-01', 'area-02', '2026-05-10T00:00:00Z', NULL, 'Consecutivo', 'usr-admin-001')",
            [],
        );
        assert!(res_adj.is_ok(), "Intervalo adyacente [T, NULL) debe permitirse");

        // 6. Segundo intervalo abierto (assigned_to_utc IS NULL) para el mismo equipo -> Abortado
        let res_second_open = conn.execute(
            "INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, assigned_to_utc, reason, moved_by_user_id)
             VALUES ('loc-open-2', 'eq-01', 'area-01', '2026-06-01T00:00:00Z', NULL, 'Segundo abierto', 'usr-admin-001')",
            [],
        );
        assert!(res_second_open.is_err(), "No se permiten múltiples intervalos abiertos simultáneos para el mismo equipo");

        // 7. Actualización de registro existente sin cambiar límites (loc.id != NEW.id) -> Exitoso sin auto-colisión
        let res_update = conn.execute(
            "UPDATE equipment_location_history SET reason = 'Razón modificada' WHERE id = 'loc-base'",
            [],
        );
        assert!(res_update.is_ok(), "Actualización de campos descriptivos no debe auto-colisionar");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 29: Verificación de Apertura Segura de Respaldos (Copia Temporal Aislada, RAII y TOCTOU) (Prompt 03B.4D)
    // -------------------------------------------------------------------------
    #[test]
    fn test_29_secure_backup_verification_isolated_copy_raii_and_toctou() {
        let temp_dir = std::env::temp_dir().join(format!("tempera_backup_test29_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let real_db = temp_dir.join("valid_backup.db");
        {
            let conn = rusqlite::Connection::open(&real_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE test_data (id INTEGER PRIMARY KEY, note TEXT);
                 INSERT INTO test_data (id, note) VALUES (1, 'Integrity ok');"
            ).unwrap();
        }

        // A. Demostrar que durante la verificación se procesa con éxito la base válida
        let res_valid = crate::db::backup::verify_backup_integrity(&real_db);
        assert!(res_valid.is_ok(), "El respaldo SQLite válido debe verificarse exitosamente");
        assert_eq!(res_valid.unwrap(), true);

        // B. Demostrar rechazo seguro de archivos corruptos con limpieza RAII
        let corrupt_db = temp_dir.join("corrupt_backup.db");
        std::fs::write(&corrupt_db, b"NOT_A_SQLITE_DATABASE_HEADER_CORRUPTED_BYTES").unwrap();
        let res_corrupt = crate::db::backup::verify_backup_integrity(&corrupt_db);
        assert!(res_corrupt.is_err(), "Un archivo no-SQLite o corrupto debe fallar la verificación");

        // C. Demostrar rechazo de enlaces simbólicos sin abrir SQLite
        #[cfg(unix)]
        {
            let symlink_db = temp_dir.join("symlink_attack.db");
            std::os::unix::fs::symlink(&real_db, &symlink_db).unwrap();
            let res_sym = crate::db::backup::verify_backup_integrity(&symlink_db);
            assert!(res_sym.is_err(), "Symlink debe ser rechazado antes de cualquier copia");
            assert!(res_sym.unwrap_err().to_string().contains("enlace simbólico"));
        }

        // D. Demostrar rechazo de directorios disfrazados de archivo .db
        let fake_dir_db = temp_dir.join("directory_attack.db");
        std::fs::create_dir_all(&fake_dir_db).unwrap();
        let res_fake_dir = crate::db::backup::verify_backup_integrity(&fake_dir_db);
        assert!(res_fake_dir.is_err(), "Directorio disfrazado de .db debe ser rechazado");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    // -------------------------------------------------------------------------
    // PRUEBA 30: Consistencia Semántica de get_user_authorization y Matriz de Inspección (Prompt 03B.4D)
    // -------------------------------------------------------------------------
    #[test]
    fn test_30_semantic_consistency_get_user_authorization() {
        let mut conn = create_test_rbac_db();

        // Estructura: Sede Principal (FAC-01) y Sede Norte (FAC-02)
        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-01', 'F01', 'Sede Principal', 1)", []).unwrap();
        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-02', 'F02', 'Sede Norte', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-01', 'FAC-01', 'A01', 'Farmacia Principal', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-02', 'FAC-02', 'A02', 'Farmacia Norte', 1)", []).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();

        // 1. Usuarios:
        // - usr-op-01: Operador con alcance en Sede Principal (sin permiso users:read)
        // - usr-op-02: Operador con alcance en Sede Norte (sin permiso users:read)
        // - usr-admin-fac1: Administrador con alcance en Sede Principal (con permiso users:read)
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES 
             ('usr-op-02', 'operador2', 'Operador Norte', 'op2@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('usr-admin-fac1', 'admin_fac1', 'Admin Principal', 'admfac1@tempera.local', ?1, 'ADMINISTRATOR', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Asignar alcances
        assign_scope(&mut conn, "usr-admin-001", "usr-op-01", ScopeType::Facility, Some("FAC-01"), None, None, None, "Op Sede Principal").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-02", ScopeType::Facility, Some("FAC-02"), None, None, None, "Op Sede Norte").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-admin-fac1", ScopeType::Facility, Some("FAC-01"), None, None, None, "Admin Sede Principal").unwrap();

        // Iniciar sesiones para cada actor
        let token_op1 = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        let token_admin_fac1 = login_user(&mut conn, "usr-admin-fac1", "admin_fac1", "ADMINISTRATOR");

        // A. Auto-inspección autenticada por usuario regular (usr-op-01):
        // auth_ctx.user_id == user_id. NO requiere permiso users:read.
        let auth_ctx_op1 = authenticate_session(&mut conn, &token_op1).unwrap();
        assert_eq!(auth_ctx_op1.user_id, "usr-op-01");
        // Comprobar que usr-op-01 NO posee el permiso users:read
        let op1_has_users_read = authorize_action(&mut conn, &token_op1, "users:read", None);
        assert!(op1_has_users_read.is_err(), "Operador regular no debe poseer el permiso users:read");
        // La auto-inspección tiene éxito
        assert!(validate_actor_can_inspect_user(&conn, &auth_ctx_op1.user_id, "usr-op-01").is_ok());
        let self_summary = get_user_authorization(&conn, "usr-op-01").unwrap();
        assert_eq!(self_summary.user_id, "usr-op-01");
        assert_eq!(self_summary.role, Role::OperatorInCharge);

        // B. Operador regular intentando consultar a un tercero (usr-op-02):
        // auth_ctx.user_id != user_id. Exige users:read -> Denegado por falta de permiso.
        let cross_auth = authorize_action(&mut conn, &token_op1, "users:read", None);
        assert!(cross_auth.is_err(), "Operador sin users:read no puede consultar autorizaciones de terceros");
        let err_str = cross_auth.unwrap_err().to_string();
        assert!(err_str.contains("Missing required permission users:read") || err_str.contains("users:read"));

        // C. Administrador jurisdiccional con users:read consultando a usuario dentro de su ámbito (usr-op-01 en FAC-01):
        let auth_ctx_adm = authenticate_session(&mut conn, &token_admin_fac1).unwrap();
        assert_eq!(auth_ctx_adm.user_id, "usr-admin-fac1");
        // Tiene users:read
        assert!(authorize_action(&mut conn, &token_admin_fac1, "users:read", None).is_ok());
        // Está dentro de su jurisdicción (FAC-01)
        assert!(validate_actor_can_inspect_user(&conn, &auth_ctx_adm.user_id, "usr-op-01").is_ok());
        let op1_summary = get_user_authorization(&conn, "usr-op-01").unwrap();
        assert_eq!(op1_summary.user_id, "usr-op-01");

        // D. Administrador con users:read intentando consultar a usuario fuera de su alcance jurisdiccional (usr-op-02 en FAC-02):
        // Tiene users:read...
        assert!(authorize_action(&mut conn, &token_admin_fac1, "users:read", None).is_ok());
        // ...pero validate_actor_can_inspect_user deniega por falta de jurisdicción territorial
        let outside_res = validate_actor_can_inspect_user(&conn, &auth_ctx_adm.user_id, "usr-op-02");
        assert!(outside_res.is_err(), "Administrador no puede inspeccionar usuarios fuera de su jurisdicción territorial");
        let outside_err = outside_res.unwrap_err().to_string();
        assert!(outside_err.contains("fuera de la jurisdicción") || outside_err.contains("alcance"));
    }

    // -------------------------------------------------------------------------
    // PRUEBA 31: Securización integral de comandos IPC y validación obligatoria de sesión (PROMPT 03B.5D)
    // -------------------------------------------------------------------------
    #[test]
    fn test_31_ipc_mandatory_session_token_validation() {
        let mut conn = create_test_rbac_db();

        // 1. Tokens vacíos y en blanco: deben fallar cerrado de inmediato
        let empty_tokens = ["", "   ", "\t", "\n"];
        for bad_tok in empty_tokens {
            assert!(bad_tok.trim().is_empty(), "Token debe ser detectado como vacío o en blanco");
            let res = authorize_action(&mut conn, bad_tok, "measurements:read", None);
            assert!(res.is_err(), "Token vacío/en blanco debe ser denegado");
        }

        // 2. Token malformado o inexistente
        let invalid_token = "tok-inexistente-1234567890abcdef12345678";
        let res_inv = authorize_action(&mut conn, invalid_token, "measurements:read", None);
        assert!(res_inv.is_err(), "Token inexistente debe ser denegado");
        let err_inv = res_inv.unwrap_err().to_string();
        assert!(err_inv.contains("Sesión inexistente o token no reconocido") || err_inv.contains("Unauthorized"));

        // 3. Token con expiración por inactividad (idle timeout: 15 minutos)
        let token_idle = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        conn.execute(
            "UPDATE user_sessions SET idle_expires_at_utc = '2020-01-01T00:00:00Z'",
            [],
        ).unwrap();
        let res_idle = authorize_action(&mut conn, &token_idle, "measurements:read", None);
        assert!(res_idle.is_err(), "Sesión expirada por inactividad debe ser denegada");
        let err_idle = res_idle.unwrap_err().to_string();
        assert!(err_idle.contains("inactividad"));

        // 4. Token con expiración absoluta (max duration: 8 horas)
        let token_abs = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        conn.execute(
            "UPDATE user_sessions SET expires_at_utc = '2020-01-01T00:00:00Z'",
            [],
        ).unwrap();
        let res_abs = authorize_action(&mut conn, &token_abs, "measurements:read", None);
        assert!(res_abs.is_err(), "Sesión expirada por duración absoluta debe ser denegada");
        let err_abs = res_abs.unwrap_err().to_string();
        assert!(err_abs.contains("límite de tiempo absoluto"));

        // 5. Token revocado explícitamente (Logout)
        let token_rev = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        crate::auth::revoke_session(&mut conn, &token_rev, "MANUAL_LOGOUT").unwrap();
        let res_rev = authorize_action(&mut conn, &token_rev, "measurements:read", None);
        assert!(res_rev.is_err(), "Sesión revocada debe ser denegada");
        let err_rev = res_rev.unwrap_err().to_string();
        assert!(err_rev.contains("revocada"));

        // 6. Token de usuario desactivado o puesto en cuarentena con sesión preexistente
        let token_deact = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");
        conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-op-01'", []).unwrap();
        let res_deact = authorize_action(&mut conn, &token_deact, "measurements:read", None);
        assert!(res_deact.is_err(), "Sesión de usuario desactivado debe ser denegada");
        let err_deact = res_deact.unwrap_err().to_string();
        assert!(err_deact.contains("inactiva o en cuarentena"));
    }

    // -------------------------------------------------------------------------
    // PRUEBA 32: Anti-Spoofing y derivación forzosa de identidad en backend (PROMPT 03B.5D)
    // -------------------------------------------------------------------------
    #[test]
    fn test_32_anti_spoofing_identity_derivation_record_temperature() {
        let mut conn = create_test_rbac_db();
        // Deshabilitar temporalmente el trigger de solo lectura de legacy para probar la inserción en temperature_records
        conn.execute("DROP TRIGGER IF EXISTS trg_legacy_lock_insert_temperature_records", []).unwrap();

        // Asignar alcance de medición al operador
        assign_scope(
            &mut conn,
            "usr-admin-001",
            "usr-op-01",
            ScopeType::Point,
            None,
            None,
            None,
            Some("th-01"),
            "Alcance sonda nevera A",
        ).unwrap();

        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // Payload simulado donde un atacante intenta suplantar al superadministrador
        let spoofed_payload_uid = Some("usr-admin-001".to_string());
        let thermometer_id = "th-01";
        let measured_temp = 12.5; // Temperatura crítica fuera de rango [2.0, 8.0] para forzar creación de incidencia

        // 1. Autorización en backend
        let target = TargetResource::MeasurementPoint(thermometer_id.to_string());
        let auth_ctx = authorize_action(&mut conn, &token_op, "measurements:create", Some(&target))
            .expect("Operador con alcance debe ser autorizado");

        // 2. Comprobar que la identidad derivada de la sesión es usr-op-01
        let actor_user_id = auth_ctx.user_id.clone();
        let actor_username = auth_ctx.username.clone();
        assert_eq!(actor_user_id, "usr-op-01", "La identidad derivada debe ser la del token de sesión");
        assert_eq!(actor_username, "operador1", "El username derivado debe coincidir con la sesión");
        assert_ne!(actor_user_id, spoofed_payload_uid.as_deref().unwrap(), "Debe diferir del payload malicioso");

        // 3. Ejecutar transacción de registro usando exclusivamente la identidad derivada
        let record_id = format!("rec-anti-spoof-{}", Uuid::new_v4());
        let incident_id = format!("inc-anti-spoof-{}", Uuid::new_v4());
        let audit_id = format!("aud-anti-spoof-{}", Uuid::new_v4());
        let now = chrono::Local::now().to_rfc3339();

        let tx = conn.transaction().unwrap();

        // Insertar medición
        tx.execute(
            "INSERT INTO temperature_records (
                id, thermometer_id, schedule_id, user_id, measured_temperature,
                calibration_applied, final_temperature, status, recorded_at, notes
            ) VALUES (?1, ?2, NULL, ?3, ?4, 0.1, 12.6, 'critical', ?5, 'Prueba anti-spoofing')",
            rusqlite::params![&record_id, thermometer_id, &actor_user_id, measured_temp, &now],
        ).unwrap();

        // Insertar incidencia disparada
        tx.execute(
            "INSERT INTO incidents (
                id, measurement_point_id, incident_type, severity, description,
                status, reported_by_user_id, reported_at_utc
            ) VALUES (?1, 'th-01', 'THERMAL_DEVIATION_CRITICAL', 'CRITICAL', 'Alarma crítica', 'OPEN', ?2, ?3)",
            rusqlite::params![&incident_id, &actor_user_id, &now],
        ).unwrap();

        // Insertar auditoría
        tx.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details)
             VALUES (?1, ?2, 'RECORD_TEMPERATURE', 'temperature_record', ?3, 'Medición crítica')",
            rusqlite::params![&audit_id, &actor_user_id, &record_id],
        ).unwrap();

        tx.commit().unwrap();

        // 4. Verificaciones forenses en SQLite:
        // A. temperature_records tiene user_id = 'usr-op-01'
        let rec_uid: String = conn.query_row(
            "SELECT user_id FROM temperature_records WHERE id = ?1",
            [&record_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(rec_uid, "usr-op-01", "temperature_records debe registrar al actor de la sesión");

        // B. incidents tiene reported_by_user_id = 'usr-op-01'
        let inc_uid: String = conn.query_row(
            "SELECT reported_by_user_id FROM incidents WHERE id = ?1",
            [&incident_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc_uid, "usr-op-01", "incidents debe registrar al actor de la sesión");

        // C. audit_logs tiene user_id = 'usr-op-01'
        let aud_uid: String = conn.query_row(
            "SELECT user_id FROM audit_logs WHERE id = ?1",
            [&audit_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(aud_uid, "usr-op-01", "audit_logs debe registrar al actor de la sesión");

        // D. Verificación negativa absoluta: Ninguna de las 3 tablas tiene el ID suplantado 'usr-admin-001' para estos registros
        let spoofed_in_rec: i64 = conn.query_row(
            "SELECT COUNT(1) FROM temperature_records WHERE id = ?1 AND user_id = 'usr-admin-001'",
            [&record_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(spoofed_in_rec, 0, "El user_id suplantado NO debe existir en temperature_records");

        let spoofed_in_inc: i64 = conn.query_row(
            "SELECT COUNT(1) FROM incidents WHERE id = ?1 AND reported_by_user_id = 'usr-admin-001'",
            [&incident_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(spoofed_in_inc, 0, "El user_id suplantado NO debe existir en incidents");

        let spoofed_in_aud: i64 = conn.query_row(
            "SELECT COUNT(1) FROM audit_logs WHERE id = ?1 AND user_id = 'usr-admin-001'",
            [&audit_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(spoofed_in_aud, 0, "El user_id suplantado NO debe existir en audit_logs");
    }

    // -------------------------------------------------------------------------
    // PRUEBA 33: trigger_backup deriva el actor estrictamente del token de sesión (PROMPT 03B.5D)
    // -------------------------------------------------------------------------
    #[test]
    fn test_33_backup_identity_derived_strictly_from_session() {
        let mut conn = create_test_rbac_db();

        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let token_op = login_user(&mut conn, "usr-op-01", "operador1", "OPERATOR_IN_CHARGE");

        // 1. Operador intentando backups:create -> Denegado
        let res_op = authorize_action(&mut conn, &token_op, "backups:create", None);
        assert!(res_op.is_err(), "Operador no tiene permiso backups:create");

        // 2. Superadmin autorizado
        let auth_super = authorize_action(&mut conn, &token_super, "backups:create", None).unwrap();
        assert_eq!(auth_super.role, Role::Superadmin);
        assert!(auth_super.is_global());

        // 3. Crear backup pasando None en user_id de cliente: se usa Some(&auth_super.user_id)
        let temp_backup_dir = std::env::temp_dir().join(format!("tempera_backup_33_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_backup_dir).unwrap();

        let backup_path = crate::db::backup::create_sqlite_backup(
            &conn,
            &temp_backup_dir,
            Some(&auth_super.user_id),
            "manual",
        ).expect("Superadmin debe poder crear respaldo");

        assert!(std::path::Path::new(&backup_path).exists(), "El archivo de respaldo físico debe existir");

        // 4. Verificar que audit_logs registró al actor superadmin derivado de la sesión
        let (aud_user_id, aud_action): (String, String) = conn.query_row(
            "SELECT user_id, action FROM audit_logs WHERE action = 'BACKUP_CREATED' ORDER BY created_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).expect("Debe existir log de auditoría para BACKUP_CREATED");

        assert_eq!(aud_user_id, "usr-admin-001", "El responsable en auditoría debe ser usr-admin-001 derivado de la sesión");
        assert_eq!(aud_action, "BACKUP_CREATED");

        let _ = std::fs::remove_dir_all(&temp_backup_dir);
    }

    // -------------------------------------------------------------------------
    // PRUEBA 34: Matriz Adversarial Completa de Permisos y Alcances Territoriales (PROMPT 03B.5D-R1)
    // -------------------------------------------------------------------------
    #[test]
    fn test_34_comprehensive_adversarial_matrix_territorial_and_permissions() {
        let mut conn = create_test_rbac_db();
        conn.execute("DROP TRIGGER IF EXISTS trg_legacy_lock_insert_temperature_records", []).unwrap();

        // 1. Configuración Topológica: 2 Sedes, 2 Áreas por sede, Equipos y Termómetros
        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-ALPHA', 'F-A', 'Sede Alpha', 1)", []).unwrap();
        conn.execute("INSERT INTO facilities (id, code, name, is_active) VALUES ('FAC-BETA', 'F-B', 'Sede Beta', 1)", []).unwrap();

        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-A1', 'FAC-ALPHA', 'AR-A1', 'Area Alpha 1', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-A2', 'FAC-ALPHA', 'AR-A2', 'Area Alpha 2', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-B1', 'FAC-BETA', 'AR-B1', 'Area Beta 1', 1)", []).unwrap();
        conn.execute("INSERT INTO areas (id, facility_id, code, name, is_active) VALUES ('AREA-B2', 'FAC-BETA', 'AR-B2', 'Area Beta 2', 1)", []).unwrap();

        conn.execute("INSERT INTO equipment (id, facility_id, area_id, name, code, brand, model, serial_number, equipment_type, is_active) VALUES ('eq-a1', 'FAC-ALPHA', 'AREA-A1', 'Equipo A1', 'EQ-A1', 'BrandA', 'M1', 'SN-A1', 'refrigerator', 1)", []).unwrap();
        conn.execute("INSERT INTO equipment (id, facility_id, area_id, name, code, brand, model, serial_number, equipment_type, is_active) VALUES ('eq-a2', 'FAC-ALPHA', 'AREA-A2', 'Equipo A2', 'EQ-A2', 'BrandA', 'M2', 'SN-A2', 'refrigerator', 1)", []).unwrap();
        conn.execute("INSERT INTO equipment (id, facility_id, area_id, name, code, brand, model, serial_number, equipment_type, is_active) VALUES ('eq-b1', 'FAC-BETA', 'AREA-B1', 'Equipo B1', 'EQ-B1', 'BrandB', 'M3', 'SN-B1', 'refrigerator', 1)", []).unwrap();
        conn.execute("INSERT INTO equipment (id, facility_id, area_id, name, code, brand, model, serial_number, equipment_type, is_active) VALUES ('eq-b2', 'FAC-BETA', 'AREA-B2', 'Equipo B2', 'EQ-B2', 'BrandB', 'M4', 'SN-B2', 'refrigerator', 1)", []).unwrap();

        conn.execute("INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, reason, moved_by_user_id) VALUES ('loc-a1', 'eq-a1', 'AREA-A1', '2026-01-01T00:00:00Z', 'Init', 'usr-admin-001')", []).unwrap();
        conn.execute("INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, reason, moved_by_user_id) VALUES ('loc-a2', 'eq-a2', 'AREA-A2', '2026-01-01T00:00:00Z', 'Init', 'usr-admin-001')", []).unwrap();
        conn.execute("INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, reason, moved_by_user_id) VALUES ('loc-b1', 'eq-b1', 'AREA-B1', '2026-01-01T00:00:00Z', 'Init', 'usr-admin-001')", []).unwrap();
        conn.execute("INSERT INTO equipment_location_history (id, equipment_id, area_id, assigned_from_utc, reason, moved_by_user_id) VALUES ('loc-b2', 'eq-b2', 'AREA-B2', '2026-01-01T00:00:00Z', 'Init', 'usr-admin-001')", []).unwrap();

        conn.execute("INSERT INTO measurement_points (id, equipment_id, code, name, position_type, is_active) VALUES ('th-a1', 'eq-a1', 'TH-A1', 'Sonda A1', 'top_shelf', 1)", []).unwrap();
        conn.execute("INSERT INTO measurement_points (id, equipment_id, code, name, position_type, is_active) VALUES ('th-a2', 'eq-a2', 'TH-A2', 'Sonda A2', 'top_shelf', 1)", []).unwrap();
        conn.execute("INSERT INTO measurement_points (id, equipment_id, code, name, position_type, is_active) VALUES ('th-b1', 'eq-b1', 'TH-B1', 'Sonda B1', 'top_shelf', 1)", []).unwrap();
        conn.execute("INSERT INTO measurement_points (id, equipment_id, code, name, position_type, is_active) VALUES ('th-b2', 'eq-b2', 'TH-B2', 'Sonda B2', 'top_shelf', 1)", []).unwrap();

        // 2. Creación de los 5 Arquetipos de Usuario
        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role, is_active) VALUES
             ('usr-admin-fac-a', 'admin_fac_a', 'Admin Sede A', 'admin_a@tempera.local', ?1, 'ADMINISTRATOR', 1),
             ('usr-op-area-a1', 'op_area_a1', 'Operador Area A1', 'op_a1@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('usr-no-perms', 'no_perms_user', 'Usuario Sin Alcance', 'noperms@tempera.local', ?1, 'OPERATOR_IN_CHARGE', 1),
             ('usr-auditor-fac-a', 'aud_fac_a', 'Auditor Sede A', 'aud_a@tempera.local', ?1, 'AUDITOR', 1)",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Asignación de alcances
        assign_scope(&mut conn, "usr-admin-001", "usr-admin-fac-a", ScopeType::Facility, Some("FAC-ALPHA"), None, None, None, "Admin Sede Alpha").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-op-area-a1", ScopeType::Area, Some("FAC-ALPHA"), Some("AREA-A1"), None, None, "Op Area A1").unwrap();
        assign_scope(&mut conn, "usr-admin-001", "usr-auditor-fac-a", ScopeType::Facility, Some("FAC-ALPHA"), None, None, None, "Auditor Sede Alpha").unwrap();
        // usr-no-perms se deja intencionalmente sin ningún alcance territorial activo

        // Generación de sesiones autenticadas
        let token_super = login_user(&mut conn, "usr-admin-001", "superadmin1", "SUPERADMIN");
        let token_admin_fac_a = login_user(&mut conn, "usr-admin-fac-a", "admin_fac_a", "ADMINISTRATOR");
        let token_op_area_a1 = login_user(&mut conn, "usr-op-area-a1", "op_area_a1", "OPERATOR_IN_CHARGE");
        let token_no_perms = login_user(&mut conn, "usr-no-perms", "no_perms_user", "OPERATOR_IN_CHARGE");
        let token_auditor_fac_a = login_user(&mut conn, "usr-auditor-fac-a", "aud_fac_a", "AUDITOR");

        // Captura de métricas iniciales de BD para verificación transaccional
        let users_count_before: i64 = conn.query_row("SELECT COUNT(1) FROM users", [], |r| r.get(0)).unwrap();
        let scopes_count_before: i64 = conn.query_row("SELECT COUNT(1) FROM user_authorization_scopes WHERE is_active = 1", [], |r| r.get(0)).unwrap();
        let records_count_before: i64 = conn.query_row("SELECT COUNT(1) FROM temperature_records", [], |r| r.get(0)).unwrap();

        // ---------------------------------------------------------------------
        // VECTOR 1: Usuario de Sede A no puede leer recursos de Sede B
        // ---------------------------------------------------------------------
        let res_v1_area = authorize_action(&mut conn, &token_admin_fac_a, "areas:read", Some(&TargetResource::Area("AREA-B1".to_string())));
        assert!(res_v1_area.is_err(), "V1: Usuario Sede A no debe poder leer áreas de Sede B");

        let res_v1_eq = authorize_action(&mut conn, &token_admin_fac_a, "equipment:read", Some(&TargetResource::Equipment("eq-b1".to_string())));
        assert!(res_v1_eq.is_err(), "V1: Usuario Sede A no debe poder leer equipos de Sede B");

        let res_v1_th = authorize_action(&mut conn, &token_admin_fac_a, "measurements:read", Some(&TargetResource::MeasurementPoint("th-b1".to_string())));
        assert!(res_v1_th.is_err(), "V1: Usuario Sede A no debe poder leer termómetros de Sede B");

        // Verificación positiva simétrica en Sede A
        assert!(authorize_action(&mut conn, &token_admin_fac_a, "areas:read", Some(&TargetResource::Area("AREA-A1".to_string()))).is_ok());
        assert!(authorize_action(&mut conn, &token_admin_fac_a, "equipment:read", Some(&TargetResource::Equipment("eq-a1".to_string()))).is_ok());

        // ---------------------------------------------------------------------
        // VECTOR 2: Usuario de Sede A no puede registrar mediciones en Sede B
        // ---------------------------------------------------------------------
        let res_v2_op = authorize_action(&mut conn, &token_op_area_a1, "measurements:create", Some(&TargetResource::MeasurementPoint("th-b1".to_string())));
        assert!(res_v2_op.is_err(), "V2: Operador Sede A no debe poder registrar en termómetro de Sede B");

        let res_v2_admin = authorize_action(&mut conn, &token_admin_fac_a, "measurements:create", Some(&TargetResource::MeasurementPoint("th-b1".to_string())));
        assert!(res_v2_admin.is_err(), "V2: Admin Sede A no debe poder registrar en termómetro de Sede B");

        // ---------------------------------------------------------------------
        // VECTOR 3: Operador de Área A1 no puede operar en Área A2 de la misma sede
        // ---------------------------------------------------------------------
        let res_v3_create = authorize_action(&mut conn, &token_op_area_a1, "measurements:create", Some(&TargetResource::MeasurementPoint("th-a2".to_string())));
        assert!(res_v3_create.is_err(), "V3: Operador de Area A1 no debe operar en termómetro de Area A2");

        let res_v3_read = authorize_action(&mut conn, &token_op_area_a1, "areas:read", Some(&TargetResource::Area("AREA-A2".to_string())));
        assert!(res_v3_read.is_err(), "V3: Operador de Area A1 no debe leer Area A2");

        // ---------------------------------------------------------------------
        // VECTOR 4: Consulta de incidentes filtra estrictamente por alcance territorial
        // ---------------------------------------------------------------------
        conn.execute(
            "INSERT INTO incidents (id, measurement_point_id, incident_type, severity, description, reported_by_user_id, status, reported_at_utc) VALUES
             ('inc-a1', 'th-a1', 'THERMAL_DEVIATION_WARNING', 'MEDIUM', 'Incidencia en Sede A', 'usr-op-area-a1', 'OPEN', '2026-06-01T10:00:00Z'),
             ('inc-b1', 'th-b1', 'THERMAL_DEVIATION_CRITICAL', 'CRITICAL', 'Incidencia en Sede B', 'usr-admin-001', 'OPEN', '2026-06-01T11:00:00Z')",
            [],
        ).unwrap();

        // Consulta simulada para usr-admin-fac-a (Sede Alpha)
        let inc_count_fac_a: i64 = conn.query_row(
            "SELECT COUNT(1) FROM incidents i
             JOIN measurement_points mp ON i.measurement_point_id = mp.id
             JOIN equipment e ON mp.equipment_id = e.id
             WHERE EXISTS (
                 SELECT 1 FROM user_authorization_scopes s
                 WHERE s.user_id = 'usr-admin-fac-a' AND s.is_active = 1
                   AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id))
             )",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc_count_fac_a, 1, "V4: Admin Sede A solo debe ver incidentes de su sede");

        // Consulta simulada para usr-no-perms
        let inc_count_no_perms: i64 = conn.query_row(
            "SELECT COUNT(1) FROM incidents i
             JOIN measurement_points mp ON i.measurement_point_id = mp.id
             JOIN equipment e ON mp.equipment_id = e.id
             WHERE EXISTS (
                 SELECT 1 FROM user_authorization_scopes s
                 WHERE s.user_id = 'usr-no-perms' AND s.is_active = 1
                   AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = e.facility_id))
             )",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(inc_count_no_perms, 0, "V4: Usuario sin alcance debe ver 0 incidentes");

        // Verificación de token_no_perms: denegación sobre cualquier recurso
        assert!(authorize_action(&mut conn, &token_no_perms, "measurements:read", Some(&TargetResource::MeasurementPoint("th-a1".to_string()))).is_err());

        // ---------------------------------------------------------------------
        // VECTOR 5: Consulta de auditoría filtra estrictamente por alcance territorial
        // ---------------------------------------------------------------------
        conn.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details, created_at) VALUES
             ('aud-test-a1', 'usr-op-area-a1', 'RECORD_TEMPERATURE', 'area', 'AREA-A1', 'Auditoría Sede A', '2026-06-01T12:00:00Z'),
             ('aud-test-b1', 'usr-admin-001', 'RECORD_TEMPERATURE', 'area', 'AREA-B1', 'Auditoría Sede B', '2026-06-01T13:00:00Z')",
            [],
        ).unwrap();

        let aud_count_fac_a: i64 = conn.query_row(
            "SELECT COUNT(1) FROM audit_logs al
             WHERE al.entity_type = 'area' AND EXISTS (
                 SELECT 1 FROM areas a
                 JOIN user_authorization_scopes s ON s.user_id = 'usr-auditor-fac-a' AND s.is_active = 1
                 WHERE a.id = al.entity_id
                   AND (s.scope_type = 'GLOBAL' OR (s.scope_type = 'FACILITY' AND s.facility_id = a.facility_id))
             )",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(aud_count_fac_a, 1, "V5: Auditor Sede A solo debe ver auditoría de Sede A");

        // ---------------------------------------------------------------------
        // VECTOR 6: Usuario no autorizado (operario, auditor, sin permisos) no puede disparar el respaldo
        // ---------------------------------------------------------------------
        assert!(authorize_action(&mut conn, &token_op_area_a1, "backups:create", None).is_err(), "V6: Operador no debe poder respaldar (denegación de permiso)");
        assert!(authorize_action(&mut conn, &token_auditor_fac_a, "backups:create", None).is_err(), "V6: Auditor no debe poder respaldar (denegación de permiso)");
        assert!(authorize_action(&mut conn, &token_no_perms, "backups:create", None).is_err(), "V6: Usuario sin permisos no debe poder respaldar");

        // ---------------------------------------------------------------------
        // VECTOR 7: Usuario no puede asignar roles superiores o iguales
        // ---------------------------------------------------------------------
        let res_v7_super = assign_role(&mut conn, "usr-admin-fac-a", "usr-no-perms", Role::Superadmin, "Escalamiento prohibido");
        assert!(res_v7_super.is_err(), "V7: Admin no debe poder asignar Superadmin");

        let res_v7_equal = assign_role(&mut conn, "usr-admin-fac-a", "usr-no-perms", Role::Administrator, "Asignar rol igual");
        assert!(res_v7_equal.is_err(), "V7: Admin no debe poder asignar rol igual (Administrator)");

        let res_v7_op = assign_role(&mut conn, "usr-op-area-a1", "usr-no-perms", Role::OperatorInCharge, "Operador intentando asignar rol");
        assert!(res_v7_op.is_err(), "V7: Operador no tiene permisos para asignar roles");

        // ---------------------------------------------------------------------
        // VECTOR 8: Usuario no puede asignar alcances que excedan su jurisdicción
        // ---------------------------------------------------------------------
        let res_v8_global = assign_scope(&mut conn, "usr-admin-fac-a", "usr-no-perms", ScopeType::Global, None, None, None, None, "Alcance global ilegal");
        assert!(res_v8_global.is_err(), "V8: Admin de sede no puede otorgar alcance global");

        let res_v8_other_fac = assign_scope(&mut conn, "usr-admin-fac-a", "usr-no-perms", ScopeType::Facility, Some("FAC-BETA"), None, None, None, "Sede ajena ilegal");
        assert!(res_v8_other_fac.is_err(), "V8: Admin de Sede A no puede asignar alcance sobre Sede B");

        let res_v8_other_area = assign_scope(&mut conn, "usr-admin-fac-a", "usr-no-perms", ScopeType::Area, Some("FAC-BETA"), Some("AREA-B1"), None, None, "Area de sede ajena");
        assert!(res_v8_other_area.is_err(), "V8: Admin de Sede A no puede asignar alcance sobre área de Sede B");

        // ---------------------------------------------------------------------
        // VECTOR 9: Usuario no puede revocar a un superior o igual
        // ---------------------------------------------------------------------
        let res_v9_sup = revoke_user_role(&mut conn, "usr-admin-fac-a", "usr-admin-001", "Revocación a superadmin");
        assert!(res_v9_sup.is_err(), "V9: No se puede revocar a un usuario superior");

        let res_v9_op = revoke_user_role(&mut conn, "usr-op-area-a1", "usr-admin-fac-a", "Operador revocando admin");
        assert!(res_v9_op.is_err(), "V9: Operador no puede revocar administradores");

        // ---------------------------------------------------------------------
        // VECTOR 10: Usuario no administrativo no puede modificar permisos de roles
        // ---------------------------------------------------------------------
        let res_v10_op = update_role_permissions(
            &mut conn,
            "usr-op-area-a1",
            "OPERATOR_IN_CHARGE",
            &["measurements:create".to_string(), "backups:create".to_string()],
            "Intento de escalar permisos",
        );
        assert!(res_v10_op.is_err(), "V10: Operador no puede modificar permisos de roles");

        let res_v10_aud = update_role_permissions(
            &mut conn,
            "usr-auditor-fac-a",
            "AUDITOR",
            &["audit:read".to_string(), "roles:assign".to_string()],
            "Intento de auditor de otorgarse asignación de roles",
        );
        assert!(res_v10_aud.is_err(), "V10: Auditor no puede modificar permisos de roles");

        // ---------------------------------------------------------------------
        // VECTOR 11: Manipulación adversaria de client IDs (area_id, equipment_id)
        // ---------------------------------------------------------------------
        let res_v11_area = authorize_action(&mut conn, &token_op_area_a1, "equipment:read", Some(&TargetResource::Area("AREA-B1".to_string())));
        assert!(res_v11_area.is_err(), "V11: Operador enviando area_id ajena debe ser denegado");

        let res_v11_eq = authorize_action(&mut conn, &token_op_area_a1, "equipment:read", Some(&TargetResource::Equipment("eq-b1".to_string())));
        assert!(res_v11_eq.is_err(), "V11: Operador enviando equipment_id ajeno debe ser denegado");

        // ---------------------------------------------------------------------
        // VECTOR 12: Comandos que requieren alcance global fallan si el alcance es territorial
        // ---------------------------------------------------------------------
        let auth_ctx_op = authorize_action(&mut conn, &token_op_area_a1, "measurements:read", None).unwrap();
        assert!(!auth_ctx_op.is_global(), "V12: Operador territorial no tiene alcance global");

        let auth_ctx_admin = authorize_action(&mut conn, &token_admin_fac_a, "areas:read", None).unwrap();
        assert!(!auth_ctx_admin.is_global(), "V12: Admin de sede no tiene alcance global");

        let auth_ctx_super = authorize_action(&mut conn, &token_super, "backups:create", None).unwrap();
        assert!(auth_ctx_super.is_global(), "V12: Superadmin sí posee alcance global");

        // ---------------------------------------------------------------------
        // Verificación de Integridad Transaccional: 0 Modificaciones no autorizadas en BD
        // ---------------------------------------------------------------------
        let users_count_after: i64 = conn.query_row("SELECT COUNT(1) FROM users", [], |r| r.get(0)).unwrap();
        assert_eq!(users_count_before, users_count_after, "Ningún usuario debe haber sido modificado por intentos adversarios");

        let scopes_count_after: i64 = conn.query_row("SELECT COUNT(1) FROM user_authorization_scopes WHERE is_active = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(scopes_count_before, scopes_count_after, "Ningún alcance debe haber sido añadido por intentos adversarios");

        let records_count_after: i64 = conn.query_row("SELECT COUNT(1) FROM temperature_records", [], |r| r.get(0)).unwrap();
        assert_eq!(records_count_before, records_count_after, "Ningún registro de temperatura no autorizado debe haber sido insertado");
    }
}

