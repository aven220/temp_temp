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
        authorize_action,
        assign_role, assign_scope, revoke_scope, get_user_authorization,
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
}
