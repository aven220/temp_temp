// ==============================================================================
// TEMPERA — SUITE DE PRUEBAS DEL BOOTSTRAP IRREVERSIBLE DEL PRIMER SUPERADMINISTRADOR
//
// Cobertura obligatoria (PROMPT 03B.5F Secciones 7, 8 y 9):
// 1. Escenario A: Instalación limpia (migraciones 001–005 completas) sin bootstrap.
// 2. Estado inicial pendiente (`bootstrap_required = true`, `bootstrap_completed = false`).
// 3. Creación correcta del primer Superadministrador.
// 4. Hash Argon2id válido (m=65536, t=3, p=2).
// 5. Autenticación completa y autorización RBAC con las credenciales creadas.
// 6. Rol `SUPERADMIN` y campos de seguridad inicializados (`is_active=1`, `must_change_password=0`).
// 7. Alcance `GLOBAL` e historial RBAC (`ROLE_ASSIGNED`, `SCOPE_ASSIGNED`).
// 8. Marcador irreversible `system_bootstrap_completed = 1` (`is_locked = 1`) protegido por triggers.
// 9. Segundo bootstrap rechazado estrictamente.
// 10. Bootstrap rechazado si ya existe un Superadministrador activo con hash Argon2id válido.
// 11. Cuenta heredada `usr-admin-001` con hash SHA-256 no impide el bootstrap.
// 12. Desactivación segura (otro username) y reutilización segura (`superadmin`) de cuenta heredada.
// 13. Preservación de referencias de auditoría e historial (`aud-seed-01`, `user_role_history_log`, lecturas).
// 14. Username duplicado rechazado.
// 15. Contraseña inválida rechazada (vacía, espacios, < 8 caracteres).
// 16. Username o nombre completo inválido/incompleto rechazado.
// 17. Rollback atómico ante error en asignación de rol / historial RBAC.
// 18. Rollback atómico ante error en asignación de alcance (`user_authorization_scopes`).
// 19. Rollback atómico ante error de auditoría (`audit_logs` / `audit_trail`) o marcador, y reintento posterior exitoso.
// 20. Concurrencia real WAL (dos hilos simultáneos ejecutando bootstrap): solo 1 tiene éxito.
// 21. Ausencia total de contraseñas o hashes en bitácoras de auditoría.
// 22. Rechazo de login mientras bootstrap está incompleto y Escenario B completo con base heredada.
// ==============================================================================

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;
    use uuid::Uuid;

    use crate::auth::{
        bootstrap::{
            execute_system_bootstrap, get_bootstrap_status, BOOTSTRAP_COMPLETED_KEY,
        },
        crypto::{self, RawPassword, ARGON2_ITERATIONS, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM},
        models::{AuthenticationFailureReason, AuthenticationResult},
        rbac::{authorize_action, scope::ScopeType, Role, TargetResource},
        service::verify_user_credentials,
        session::create_session,
    };
    use crate::db::{
        migrations::{self, validate_audit_chain},
        DbState,
    };
    use crate::error::TemperaError;

    /// Crea una base de datos limpia pasando por todo el pipeline real de migraciones 001–005.
    fn create_clean_migrated_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        migrations::run_migrations(&mut conn).expect("Fallo al ejecutar migraciones 001-005");
        conn
    }

    // =========================================================================
    // PRUEBAS 1, 2, 11 y 22A: Instalación limpia, estado inicial pendiente y
    // rechazo de login heredado mientras el bootstrap está incompleto
    // =========================================================================
    #[test]
    fn test_01_02_11_clean_install_pending_bootstrap_and_legacy_sha256_not_valid() {
        let mut conn = create_clean_migrated_db();

        // 1. Verificar que migración 001 creó usr-admin-001 con hash SHA-256 heredado
        let (legacy_hash, legacy_role): (String, String) = conn
            .query_row(
                "SELECT password_hash, role FROM users WHERE id = 'usr-admin-001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(!legacy_hash.starts_with("$argon2id$"));
        assert_eq!(legacy_role, "SUPERADMIN");

        // 2. Estado de bootstrap debe ser pendiente (la cuenta SHA-256 heredada no cuenta)
        let status = get_bootstrap_status(&conn).unwrap();
        assert!(!status.bootstrap_completed);
        assert!(status.bootstrap_required);

        // 3. Intentar login con `superadmin` antes del bootstrap falla de forma segura
        let login_res = verify_user_credentials(
            &mut conn,
            "superadmin",
            &RawPassword::new("admin123".to_string()),
        )
        .unwrap();
        assert!(matches!(
            login_res,
            AuthenticationResult::Failure(AuthenticationFailureReason::UninitializedPassword)
        ));
    }

    // =========================================================================
    // PRUEBAS 3, 4, 5, 6, 7, 8, 9 y 21: Flujo completo de bootstrap exitoso,
    // Argon2id, login, RBAC GLOBAL, marcador irreversible y cero secretos
    // =========================================================================
    #[test]
    fn test_03_to_09_and_21_complete_bootstrap_lifecycle_and_irreversible_lock() {
        let mut conn = create_clean_migrated_db();
        let secret_pw = "ClaveSuperSegura2026!";

        // Ejecutar bootstrap con username personalizado
        execute_system_bootstrap(
            &mut conn,
            "  admin_jgarcia  ",
            "  Juan Garcia  ",
            &RawPassword::new(secret_pw.to_string()),
        )
        .expect("Bootstrap inicial debe tener éxito");

        // 1. Estado de bootstrap ahora completado
        let status = get_bootstrap_status(&conn).unwrap();
        assert!(status.bootstrap_completed);
        assert!(!status.bootstrap_required);

        // 2. Usuario creado con hash Argon2id canónico y campos de seguridad limpios
        let (user_id, full_name, stored_hash, role, is_active, must_change, failed_attempts): (
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
        ) = conn
            .query_row(
                "SELECT id, full_name, password_hash, role, is_active, must_change_password, failed_login_attempts
                 FROM users WHERE username = 'admin_jgarcia'",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .unwrap();

        assert_eq!(full_name, "Juan Garcia");
        assert_eq!(role, "SUPERADMIN");
        assert_eq!(is_active, 1);
        assert_eq!(must_change, 0);
        assert_eq!(failed_attempts, 0);
        assert!(stored_hash.starts_with(&format!(
            "$argon2id$v=19$m={},t={},p={}$",
            ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM
        )));
        assert!(crypto::verify_password(secret_pw, &stored_hash).unwrap());

        // 3. Cuenta heredada usr-admin-001 fue desactivada preservando su registro
        let (legacy_active, legacy_scopes): (i64, i64) = conn
            .query_row(
                "SELECT u.is_active,
                        (SELECT COUNT(1) FROM user_authorization_scopes s WHERE s.user_id = u.id AND s.is_active = 1)
                 FROM users u WHERE u.id = 'usr-admin-001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(legacy_active, 0, "La cuenta heredada debe quedar desactivada");
        assert_eq!(legacy_scopes, 0, "Sus alcances previos deben quedar revocados");

        // 4. Alcance GLOBAL asignado e historial RBAC registrado
        let scope_type: String = conn
            .query_row(
                "SELECT scope_type FROM user_authorization_scopes WHERE user_id = ?1 AND is_active = 1",
                [&user_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(scope_type, ScopeType::Global.as_str());

        let rbac_hist_count: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM user_authorization_history WHERE user_id = ?1 AND action_type IN ('ROLE_ASSIGNED', 'SCOPE_ASSIGNED')",
                [&user_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rbac_hist_count, 2);

        // 5. Marcador irreversible bloqueado en system_configuration
        let (marker_val, is_locked): (String, i64) = conn
            .query_row(
                "SELECT value, is_locked FROM system_configuration WHERE key = ?1",
                [BOOTSTRAP_COMPLETED_KEY],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(marker_val, "1");
        assert_eq!(is_locked, 1);

        // Triggers físicos protegen contra UPDATE y DELETE
        let upd_err = conn.execute(
            "UPDATE system_configuration SET value = '0' WHERE key = ?1",
            [BOOTSTRAP_COMPLETED_KEY],
        );
        assert!(upd_err.is_err());
        let del_err = conn.execute(
            "DELETE FROM system_configuration WHERE key = ?1",
            [BOOTSTRAP_COMPLETED_KEY],
        );
        assert!(del_err.is_err());

        // 6. Autenticación y autorización RBAC GLOBAL completas
        let auth_res = verify_user_credentials(
            &mut conn,
            "admin_jgarcia",
            &RawPassword::new(secret_pw.to_string()),
        )
        .unwrap();
        let auth_user = match auth_res {
            AuthenticationResult::Success(u) => u,
            AuthenticationResult::Failure(r) => panic!("Login debió ser exitoso: {:?}", r),
        };
        let session = create_session(&mut conn, &auth_user, None, None).unwrap();
        let ctx = authorize_action(
            &mut conn,
            session.token.as_str(),
            "backups:create",
            Some(&TargetResource::Global),
        )
        .expect("Superadmin recién creado debe poder autorizar backup GLOBAL");
        assert_eq!(ctx.role, Role::Superadmin);

        // 7. Segundo intento de bootstrap rechazado con Conflict
        let second_res = execute_system_bootstrap(
            &mut conn,
            "otro_admin",
            "Otro Admin",
            &RawPassword::new("OtraClaveSegura2026!".to_string()),
        );
        assert!(matches!(second_res, Err(TemperaError::Conflict(_))));

        // 8. Cero secretos en audit_logs, audit_trail y user_authorization_history + cadena válida
        let audit_details: String = conn
            .query_row(
                "SELECT details FROM audit_logs WHERE action = 'SYSTEM_BOOTSTRAP_SUPERADMIN'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!audit_details.contains(secret_pw));
        assert!(!audit_details.contains(&stored_hash));

        let mut stmt = conn
            .prepare("SELECT previous_state_json, new_state_json, reason FROM audit_trail")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for idx in 0..3 {
                let v: Option<String> = r.get(idx).unwrap();
                if let Some(s) = v {
                    assert!(!s.contains(secret_pw));
                    assert!(!s.contains(&stored_hash));
                }
            }
        }
        let chain_report = validate_audit_chain(&conn).unwrap();
        assert!(chain_report.is_valid, "La cadena audit_trail debe ser válida: {:?}", chain_report.error_details);
    }

    // =========================================================================
    // PRUEBA 10: Bootstrap rechazado si ya existe un Superadmin activo con Argon2id
    // (incluso sin marcador en system_configuration)
    // =========================================================================
    #[test]
    fn test_10_bootstrap_rejected_when_valid_argon2id_superadmin_already_exists() {
        let mut conn = create_clean_migrated_db();

        // Actualizar usr-admin-001 a un hash Argon2id válido (sin insertar marcador)
        let valid_hash = crypto::hash_password("AdminExistente2026!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id = 'usr-admin-001'",
            [valid_hash],
        )
        .unwrap();

        let status = get_bootstrap_status(&conn).unwrap();
        assert!(status.bootstrap_completed);
        assert!(!status.bootstrap_required);

        let res = execute_system_bootstrap(
            &mut conn,
            "nuevo_super",
            "Nuevo Super",
            &RawPassword::new("OtraClave2026!".to_string()),
        );
        assert!(matches!(res, Err(TemperaError::Conflict(_))));
    }

    // =========================================================================
    // PRUEBAS 12 y 13: Reutilización segura de `usr-admin-001` al elegir `superadmin`
    // y preservación íntegra de referencias históricas
    // =========================================================================
    #[test]
    fn test_12_13_reuse_legacy_usr_admin_001_preserving_audit_references() {
        let mut conn = create_clean_migrated_db();
        let chosen_pw = "ClaveSuperadmin2026!";

        execute_system_bootstrap(
            &mut conn,
            "superadmin",
            "Administrador Principal",
            &RawPassword::new(chosen_pw.to_string()),
        )
        .expect("Reutilización de cuenta heredada debe ser exitosa");

        // Debe haber reutilizado `usr-admin-001` sin duplicar fila ni perder referencias
        let count_super: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM users WHERE role = 'SUPERADMIN' AND is_active = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count_super, 1);

        let reused_id: String = conn
            .query_row("SELECT id FROM users WHERE username = 'superadmin'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(reused_id, "usr-admin-001");

        // La auditoría histórica `aud-seed-01` y `user_role_history_log` siguen intactas
        let seed_audit_exists: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM audit_logs WHERE id = 'aud-seed-01' AND user_id = 'usr-admin-001'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(seed_audit_exists, 1);

        let role_log_exists: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM user_role_history_log WHERE user_id = 'usr-admin-001'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(role_log_exists, 1);

        // Puede iniciar sesión con la contraseña elegida
        let auth_res = verify_user_credentials(
            &mut conn,
            "superadmin",
            &RawPassword::new(chosen_pw.to_string()),
        )
        .unwrap();
        assert!(matches!(auth_res, AuthenticationResult::Success(_)));
    }

    // =========================================================================
    // PRUEBAS 14, 15 y 16: Username duplicado, contraseña inválida, entradas incompletas
    // =========================================================================
    #[test]
    fn test_14_15_16_input_validations_and_duplicate_username() {
        let mut conn = create_clean_migrated_db();

        // Insertar un operador preexistente
        let op_hash = crypto::hash_password("Operador2026!").unwrap();
        conn.execute(
            "INSERT INTO users (id, username, full_name, password_hash, role, is_active)
             VALUES ('usr-op-99', 'operador_existente', 'Operador Base', ?1, 'OPERATOR_IN_CHARGE', 1)",
            [op_hash],
        )
        .unwrap();

        // 14. Username duplicado contra cuenta existente
        let dup_res = execute_system_bootstrap(
            &mut conn,
            "OPERADOR_EXISTENTE",
            "Intento Colision",
            &RawPassword::new("ClaveValida2026!".to_string()),
        );
        assert!(matches!(dup_res, Err(TemperaError::Conflict(_))));

        // 15. Contraseña vacía, solo espacios, o menor a 8 caracteres
        for bad_pw in ["", "        ", "1234567"] {
            let res = execute_system_bootstrap(
                &mut conn,
                "admin_nuevo",
                "Admin Nuevo",
                &RawPassword::new(bad_pw.to_string()),
            );
            assert!(matches!(res, Err(TemperaError::Validation(_))));
        }

        // 16. Username inválido / vacío / con espacios y nombre completo vacío / muy corto
        for (bad_u, bad_n) in [
            ("", "Nombre Valido"),
            ("ab", "Nombre Valido"),
            ("admin con espacios", "Nombre Valido"),
            ("admin_valido", ""),
            ("admin_valido", "A"),
        ] {
            let res = execute_system_bootstrap(
                &mut conn,
                bad_u,
                bad_n,
                &RawPassword::new("ClaveValida2026!".to_string()),
            );
            assert!(matches!(res, Err(TemperaError::Validation(_))));
        }

        // El bootstrap debe seguir pendiente tras los rechazos de validación
        assert!(get_bootstrap_status(&conn).unwrap().bootstrap_required);
    }

    // =========================================================================
    // PRUEBAS 17, 18 y 19: Rollback transaccional ante fallo en rol, alcance,
    // auditoría o marcador + reintento posterior exitoso
    // =========================================================================
    #[test]
    fn test_17_18_19_atomic_rollback_and_retry_recovery() {
        // Caso 17: Falla en historial de asignación de rol (`ROLE_ASSIGNED`)
        {
            let mut conn = create_clean_migrated_db();
            conn.execute(
                "CREATE TRIGGER trg_fail_role_hist
                 BEFORE INSERT ON user_authorization_history
                 WHEN NEW.action_type = 'ROLE_ASSIGNED'
                 BEGIN
                     SELECT RAISE(ABORT, 'Fallo simulado en asignacion de rol');
                 END;",
                [],
            )
            .unwrap();

            let res = execute_system_bootstrap(
                &mut conn,
                "admin_tx1",
                "Admin TX1",
                &RawPassword::new("ClaveRobusta2026!".to_string()),
            );
            assert!(res.is_err());

            let user_exists: i64 = conn
                .query_row("SELECT COUNT(1) FROM users WHERE username = 'admin_tx1'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(user_exists, 0);
            assert!(get_bootstrap_status(&conn).unwrap().bootstrap_required);
        }

        // Caso 18: Falla en asignación de alcance GLOBAL (`user_authorization_scopes`)
        {
            let mut conn = create_clean_migrated_db();
            conn.execute(
                "CREATE TRIGGER trg_fail_scope_assign
                 BEFORE INSERT ON user_authorization_scopes
                 WHEN NEW.scope_type = 'GLOBAL'
                 BEGIN
                     SELECT RAISE(ABORT, 'Fallo simulado en asignacion de alcance');
                 END;",
                [],
            )
            .unwrap();

            let res = execute_system_bootstrap(
                &mut conn,
                "admin_tx2",
                "Admin TX2",
                &RawPassword::new("ClaveRobusta2026!".to_string()),
            );
            assert!(res.is_err());

            let user_exists: i64 = conn
                .query_row("SELECT COUNT(1) FROM users WHERE username = 'admin_tx2'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(user_exists, 0);
            // usr-admin-001 debe permanecer exactamente como estaba (is_active = 1 legacy)
            let legacy_active: i64 = conn
                .query_row("SELECT is_active FROM users WHERE id = 'usr-admin-001'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(legacy_active, 1);
            assert!(get_bootstrap_status(&conn).unwrap().bootstrap_required);
        }

        // Caso 19: Falla en auditoría (`audit_trail`) + reintento posterior exitoso
        {
            let mut conn = create_clean_migrated_db();
            conn.execute(
                "CREATE TRIGGER trg_fail_audit_trail
                 BEFORE INSERT ON audit_trail
                 WHEN NEW.action = 'SYSTEM_BOOTSTRAP_SUPERADMIN'
                 BEGIN
                     SELECT RAISE(ABORT, 'Fallo simulado en auditoria');
                 END;",
                [],
            )
            .unwrap();

            let res = execute_system_bootstrap(
                &mut conn,
                "admin_tx3",
                "Admin TX3",
                &RawPassword::new("ClaveRobusta2026!".to_string()),
            );
            assert!(res.is_err());
            assert!(get_bootstrap_status(&conn).unwrap().bootstrap_required);

            let marker_count: i64 = conn
                .query_row(
                    "SELECT COUNT(1) FROM system_configuration WHERE key = ?1",
                    [BOOTSTRAP_COMPLETED_KEY],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(marker_count, 0, "No debe quedar marcador tras rollback");

            // Eliminar trigger simulado y reintentar bootstrap: debe funcionar limpiamente
            conn.execute("DROP TRIGGER trg_fail_audit_trail", []).unwrap();
            execute_system_bootstrap(
                &mut conn,
                "admin_tx3",
                "Admin TX3",
                &RawPassword::new("ClaveRobusta2026!".to_string()),
            )
            .expect("El reintento después del rollback debe ser exitoso");

            assert!(get_bootstrap_status(&conn).unwrap().bootstrap_completed);
        }

        // Caso extra: Falla al crear marcador en `system_configuration`
        {
            let mut conn = create_clean_migrated_db();
            conn.execute(
                "CREATE TRIGGER trg_fail_sys_conf
                 BEFORE INSERT ON system_configuration
                 WHEN NEW.key = 'system_bootstrap_completed'
                 BEGIN
                     SELECT RAISE(ABORT, 'Fallo simulado en marcador');
                 END;",
                [],
            )
            .unwrap();

            let res = execute_system_bootstrap(
                &mut conn,
                "admin_tx4",
                "Admin TX4",
                &RawPassword::new("ClaveRobusta2026!".to_string()),
            );
            assert!(res.is_err());

            let user_exists: i64 = conn
                .query_row("SELECT COUNT(1) FROM users WHERE username = 'admin_tx4'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(user_exists, 0);
            assert!(get_bootstrap_status(&conn).unwrap().bootstrap_required);
        }
    }

    // =========================================================================
    // PRUEBA 20: Dos intentos concurrentes de bootstrap (multi-hilo WAL real)
    // =========================================================================
    #[test]
    fn test_20_concurrent_bootstrap_attempts_only_one_succeeds() {
        let temp_dir =
            std::env::temp_dir().join(format!("tempera_test_boot_conc_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("tempera_data.db");

        {
            let mut conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
                .unwrap();
            migrations::run_migrations(&mut conn).unwrap();
        }

        let db_path_arc = Arc::new(db_path);
        let barrier = Arc::new(Barrier::new(2));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();

        for idx in 0..2 {
            let p = Arc::clone(&db_path_arc);
            let b = Arc::clone(&barrier);
            let o = Arc::clone(&outcomes);
            handles.push(thread::spawn(move || {
                let mut conn = Connection::open(&*p).unwrap();
                conn.execute_batch(
                    "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 10000;",
                )
                .unwrap();

                b.wait();
                let res = execute_system_bootstrap(
                    &mut conn,
                    &format!("super_hilo_{}", idx),
                    &format!("Super Hilo {}", idx),
                    &RawPassword::new("ClaveConcurrente2026!".to_string()),
                );
                o.lock().unwrap().push(res.is_ok());
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let results = outcomes.lock().unwrap();
        let successes = results.iter().filter(|&&ok| ok).count();
        let failures = results.iter().filter(|&&ok| !ok).count();

        assert_eq!(successes, 1, "Exactamente un hilo debe completar el bootstrap");
        assert_eq!(failures, 1, "El segundo hilo debe ser rechazado");

        let conn = Connection::open(&*db_path_arc).unwrap();
        let active_superadmins: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM users WHERE role = 'SUPERADMIN' AND is_active = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active_superadmins, 1);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    // =========================================================================
    // PRUEBA 22B: Escenarios reales de instalación (Escenario A limpio y
    // Escenario B base existente con datos históricos y cuenta heredada SHA-256)
    // =========================================================================
    #[test]
    fn test_22_installation_scenarios_clean_and_legacy_preserved() {
        // Escenario A: Arranque real mediante DbState::new_at_path en disco limpio
        let dir_a = std::env::temp_dir().join(format!("tempera_boot_a_{}", Uuid::new_v4()));
        let db_a = dir_a.join("tempera").join("tempera_data.db");
        let bak_a = dir_a.join("tempera").join("backups");

        {
            let state = DbState::new_at_path(db_a.clone(), bak_a).unwrap();
            let status = state.with_read_conn(|c| get_bootstrap_status(c)).unwrap();
            assert!(status.bootstrap_required);

            state
                .with_write_conn(|c| {
                    execute_system_bootstrap(
                        c,
                        "director_tecnico",
                        "Director Técnico",
                        &RawPassword::new("CadenaFrio2026!".to_string()),
                    )
                })
                .unwrap();

            let status_after = state.with_read_conn(|c| get_bootstrap_status(c)).unwrap();
            assert!(status_after.bootstrap_completed);

            // Verificar login y acceso operativo RBAC
            let auth_res = state
                .with_write_conn(|c| {
                    verify_user_credentials(
                        c,
                        "director_tecnico",
                        &RawPassword::new("CadenaFrio2026!".to_string()),
                    )
                })
                .unwrap();
            let user = match auth_res {
                AuthenticationResult::Success(u) => u,
                _ => panic!("Debe autenticar tras bootstrap limpio"),
            };
            state
                .with_write_conn(|c| {
                    let s = create_session(c, &user, None, None)?;
                    authorize_action(
                        c,
                        s.token.as_str(),
                        "areas:read",
                        Some(&TargetResource::Area("area-farmacia-01".to_string())),
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir_a);

        // Escenario B: Base existente heredada con mediciones históricas y cuenta SHA-256
        let mut conn_b = create_clean_migrated_db();
        conn_b
            .execute(
                "INSERT INTO measurement_readings (
                    id, measurement_point_id, reading_origin, taken_at_utc,
                    raw_temperature, applied_offset, final_temperature,
                    calibration_status, thermal_evaluation, taken_by_user_id
                 ) VALUES (
                    'mrd-hist-01', 'th-sensor-sup-01', 'EXTRAORDINARY', '2026-10-01T10:00:00Z',
                    4.5, 0.0, 4.5, 'UNDOCUMENTED', 'OPTIMAL', 'usr-admin-001'
                 )",
                [],
            )
            .unwrap();

        assert!(get_bootstrap_status(&conn_b).unwrap().bootstrap_required);

        execute_system_bootstrap(
            &mut conn_b,
            "nuevo_superadmin",
            "Nuevo Superadmin",
            &RawPassword::new("ClaveMigrada2026!".to_string()),
        )
        .unwrap();

        // Medición histórica y auditoría se mantienen intactas
        let hist_count: i64 = conn_b
            .query_row(
                "SELECT COUNT(1) FROM measurement_readings WHERE id = 'mrd-hist-01'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hist_count, 1);

        let legacy_active: i64 = conn_b
            .query_row(
                "SELECT is_active FROM users WHERE id = 'usr-admin-001'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(legacy_active, 0);
    }
}
