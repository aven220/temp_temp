// ==============================================================================
// TEMPERA — SUITE DE PRUEBAS DE CAMBIO DE CONTRASEÑA Y RESOLUCIÓN must_change_password
//
// Pruebas obligatorias (PROMPT 03B.5E Sección 10):
// 1. Cambio exitoso.
// 2. Contraseña actual incorrecta preserva sesión.
// 3. Nueva contraseña vacía rechazada.
// 4. Nueva contraseña por debajo de longitud mínima o igual a la actual rechazada.
// 5. Token de sesión vacío rechazado.
// 6. Token de sesión inválido / no reconocido rechazado.
// 7. Token de sesión expirado rechazado.
// 8. Token de sesión ya revocado rechazado.
// 9. Usuario inactivo rechazado.
// 10. Cuenta en cuarentena rechazada.
// 11. Imposibilidad de modificar contraseña de otro usuario (derivación estricta).
// 12. Confirmación de must_change_password = 0 tras cambio exitoso.
// 13. Antigua contraseña ya no autentica.
// 14. Nueva contraseña autentica exitosamente con must_change_password = false.
// 15. Revocación de todas las sesiones previas del usuario en base de datos.
// 16. Registro en log de auditoría para PASSWORD_CHANGED creado.
// 17. Cero contraseñas en texto plano, hashes o tokens en logs de auditoría.
// 18. Falla transaccional y rollback ante error sin estado parcial.
// 19. Intentos concurrentes de cambio sobre la misma cuenta resueltos de forma segura.
// ==============================================================================

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use crate::auth::{
        crypto::{self, RawPassword},
        models::{AuthenticationFailureReason, AuthenticationResult},
        service::{change_user_password, verify_user_credentials},
        session::{self, create_session, validate_session, SessionValidationResult},
    };
    use crate::db::migrations;
    use crate::error::TemperaError;

    /// Inicializa una base de datos de prueba en memoria con todas las migraciones 001–005 aplicadas
    /// y cuentas canónicas configuradas con hashes Argon2id válidos.
    fn create_test_password_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();

        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar migración 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // Usuarios iniciales
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op', 'operator'),
             ('usr-inactive-01', 'inactivo1', 'Usuario Inactivo', 'inactivo@tempera.local', 'hash_inact', 'operator'),
             ('usr-quarantine-01', 'cuarentena1', 'Usuario Cuarentena', 'cuarentena@tempera.local', 'hash_quar', 'rol_desconocido_x')",
            [],
        ).unwrap();

        // Áreas, equipos y termómetros básicos
        conn.execute(
            "INSERT INTO areas (id, name, code, description) VALUES ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área de almacenamiento')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO equipment (id, area_id, name, code, brand, model, equipment_type) VALUES 
             ('eq-01', 'area-01', 'Nevera Vacunas', 'EQ-VAC-01', 'Bolaris', 'Med300', 'refrigerator')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO thermometers (
                id, equipment_id, name, code, location_in_equipment,
                temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit
             ) VALUES 
             ('th-01', 'eq-01', 'Sonda Digital', 'TH-DIG-01', 'bandeja_superior', 2.0, 3.0, 7.0, 8.0, 'C')",
            [],
        ).unwrap();

        // Aplicar todas las migraciones vigentes (002, 003, 004, 005)
        migrations::run_migrations(&mut conn).expect("Fallo al aplicar migraciones completas");

        // Configurar contraseñas con hash Argon2id válido para 'ClaveInicial2026!'
        let initial_hash = crypto::hash_password("ClaveInicial2026!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1, must_change_password = 1 WHERE id IN ('usr-admin-001', 'usr-op-001')",
            rusqlite::params![initial_hash],
        ).unwrap();

        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 0, must_change_password = 1 WHERE id = 'usr-inactive-01'",
            rusqlite::params![initial_hash],
        ).unwrap();

        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1, must_change_password = 1 WHERE id = 'usr-quarantine-01'",
            rusqlite::params![initial_hash],
        ).unwrap();

        conn
    }

    /// Autentica un usuario y crea su sesión activa retornando el token de sesión
    fn login_and_get_session(conn: &mut Connection, username: &str, password: &str) -> String {
        let raw_pw = RawPassword::new(password.to_string());
        let auth_res = verify_user_credentials(conn, username, &raw_pw).expect("Fallo en login de prueba");
        match auth_res {
            AuthenticationResult::Success(user) => {
                let session = create_session(conn, &user, None, None).expect("Fallo al crear sesión de prueba");
                session.token.as_str().to_string()
            }
            AuthenticationResult::Failure(reason) => {
                panic!("Autenticación fallida al preparar sesión de prueba: {:?}", reason);
            }
        }
    }

    // =========================================================================
    // PRUEBA 1: Cambio exitoso de contraseña
    // =========================================================================
    #[test]
    fn test_01_successful_password_change() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let result = change_user_password(&mut conn, &token, &current_pw, &new_pw);
        assert!(result.is_ok(), "El cambio de contraseña debe ser exitoso");
    }

    // =========================================================================
    // PRUEBA 2: Contraseña actual incorrecta preserva sesión
    // =========================================================================
    #[test]
    fn test_02_incorrect_current_password_preserves_session() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let wrong_current_pw = RawPassword::new("ClaveErronea123!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let result = change_user_password(&mut conn, &token, &wrong_current_pw, &new_pw);
        assert!(result.is_err(), "Debe fallar con contraseña actual errónea");
        match result.unwrap_err() {
            TemperaError::Validation(msg) => {
                assert!(msg.contains("Contraseña actual incorrecta"), "Mensaje debe indicar error en contraseña actual");
            }
            other => panic!("Se esperaba TemperaError::Validation, obtenido: {:?}", other),
        }

        // La sesión del usuario DEBE permanecer válida para permitir un reintento
        let val = validate_session(&mut conn, &token).expect("Error al validar sesión");
        assert!(matches!(val, SessionValidationResult::Valid { .. }), "La sesión debe mantenerse válida");

        // must_change_password sigue en 1
        let must_change: i64 = conn.query_row(
            "SELECT must_change_password FROM users WHERE username = 'operador1'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(must_change, 1, "must_change_password debe conservarse en 1");
    }

    // =========================================================================
    // PRUEBA 3: Nueva contraseña vacía rechazada
    // =========================================================================
    #[test]
    fn test_03_empty_new_password_rejected() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let empty_pw = RawPassword::new("".to_string());
        let spaces_pw = RawPassword::new("     ".to_string());

        let res1 = change_user_password(&mut conn, &token, &current_pw, &empty_pw);
        assert!(res1.is_err());
        assert!(matches!(res1.unwrap_err(), TemperaError::Validation(_)));

        let res2 = change_user_password(&mut conn, &token, &current_pw, &spaces_pw);
        assert!(res2.is_err());
        assert!(matches!(res2.unwrap_err(), TemperaError::Validation(_)));
    }

    // =========================================================================
    // PRUEBA 4: Nueva contraseña por debajo de longitud mínima o igual a la actual
    // =========================================================================
    #[test]
    fn test_04_new_password_policy_violation_and_same_as_current() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let short_pw = RawPassword::new("1234567".to_string()); // 7 caracteres < 8

        let res_short = change_user_password(&mut conn, &token, &current_pw, &short_pw);
        assert!(res_short.is_err());
        match res_short.unwrap_err() {
            TemperaError::Validation(msg) => {
                assert!(msg.contains("al menos 8 caracteres"), "Debe exigir al menos 8 caracteres");
            }
            other => panic!("Error inesperado: {:?}", other),
        }

        // Nueva contraseña igual a la actual
        let same_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let res_same = change_user_password(&mut conn, &token, &current_pw, &same_pw);
        assert!(res_same.is_err());
        match res_same.unwrap_err() {
            TemperaError::Validation(msg) => {
                assert!(msg.contains("diferente de la contraseña actual"), "Debe exigir contraseña distinta a la actual");
            }
            other => panic!("Error inesperado: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 5: Token de sesión vacío rechazado
    // =========================================================================
    #[test]
    fn test_05_empty_session_token_rejected() {
        let mut conn = create_test_password_db();
        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, "   ", &current_pw, &new_pw);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), TemperaError::Unauthorized(_)));
    }

    // =========================================================================
    // PRUEBA 6: Token de sesión inválido / inexistente rechazado
    // =========================================================================
    #[test]
    fn test_06_invalid_session_token_rejected() {
        let mut conn = create_test_password_db();
        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, "token-inventado-completamente-falso", &current_pw, &new_pw);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), TemperaError::Unauthorized(_)));
    }

    // =========================================================================
    // PRUEBA 7: Token de sesión expirado rechazado
    // =========================================================================
    #[test]
    fn test_07_expired_session_token_rejected() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        // Expirar la sesión forzando fechas pasadas
        let past_utc = "2020-01-01T00:00:00Z";
        conn.execute(
            "UPDATE user_sessions SET expires_at_utc = ?1, idle_expires_at_utc = ?1 WHERE session_token_hash = ?2",
            rusqlite::params![past_utc, session::hash_session_token(&token)],
        ).unwrap();

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, &token, &current_pw, &new_pw);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), TemperaError::Unauthorized(_)));
    }

    // =========================================================================
    // PRUEBA 8: Token de sesión ya revocado rechazado
    // =========================================================================
    #[test]
    fn test_08_revoked_session_token_rejected() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        // Revocar la sesión previamente
        session::revoke_session(&mut conn, &token, "MANUAL_LOGOUT").unwrap();

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, &token, &current_pw, &new_pw);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), TemperaError::Unauthorized(_)));
    }

    // =========================================================================
    // PRUEBA 9: Usuario inactivo rechazado
    // =========================================================================
    #[test]
    fn test_09_inactive_user_rejected() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        // Desactivar administrativamente al usuario mientras la sesión existía
        conn.execute("UPDATE users SET is_active = 0 WHERE username = 'operador1'", []).unwrap();

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, &token, &current_pw, &new_pw);
        assert!(res.is_err());
        match res.unwrap_err() {
            TemperaError::Unauthorized(msg) => {
                assert!(msg.to_lowercase().contains("inactiv") || msg.contains("restringida"));
            }
            other => panic!("Se esperaba Unauthorized, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 10: Cuenta en cuarentena rechazada
    // =========================================================================
    #[test]
    fn test_10_quarantined_user_rejected() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        // Colocar al usuario en cuarentena
        conn.execute(
            "INSERT INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason)
             VALUES ('usr-op-001', 'HISTORICAL_UNKNOWN', 'Test quarantine')",
            [],
        ).unwrap();

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveRobusta2026!".to_string());

        let res = change_user_password(&mut conn, &token, &current_pw, &new_pw);
        assert!(res.is_err());
        match res.unwrap_err() {
            TemperaError::Unauthorized(msg) => {
                assert!(msg.contains("cuarentena") || msg.contains("restringida"));
            }
            other => panic!("Se esperaba Unauthorized por cuarentena, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 11: Imposibilidad de modificar contraseña de otro usuario (derivación estricta)
    // =========================================================================
    #[test]
    fn test_11_user_cannot_change_another_user_password() {
        let mut conn = create_test_password_db();

        // Operador1 inicia sesión
        let token_op = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClaveOperador2026!".to_string());

        // change_user_password NO recibe user_id. La identidad se deriva exclusivamente de token_op.
        change_user_password(&mut conn, &token_op, &current_pw, &new_pw).unwrap();

        // Verificar que superadmin NO fue afectado en lo absoluto
        let _admin_hash_after: String = conn.query_row(
            "SELECT password_hash FROM users WHERE username = 'superadmin'",
            [],
            |r| r.get(0),
        ).unwrap();

        // Superadmin sigue autenticando con su clave original
        let check_admin = verify_user_credentials(
            &mut conn,
            "superadmin",
            &RawPassword::new("ClaveInicial2026!".to_string()),
        ).unwrap();
        assert!(matches!(check_admin, AuthenticationResult::Success(_)), "Superadmin no debe ser alterado");
    }

    // =========================================================================
    // PRUEBA 12: Confirmación de must_change_password = 0 tras cambio exitoso
    // =========================================================================
    #[test]
    fn test_12_must_change_password_cleared_to_zero() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!Valida".to_string());

        change_user_password(&mut conn, &token, &current_pw, &new_pw).unwrap();

        let must_change: i64 = conn.query_row(
            "SELECT must_change_password FROM users WHERE username = 'operador1'",
            [],
            |r| r.get(0),
        ).unwrap();

        assert_eq!(must_change, 0, "must_change_password debe ser 0 tras el cambio exitoso");
    }

    // =========================================================================
    // PRUEBA 13: Antigua contraseña ya no autentica
    // =========================================================================
    #[test]
    fn test_13_old_password_fails_authentication() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!Valida".to_string());

        change_user_password(&mut conn, &token, &current_pw, &new_pw).unwrap();

        let old_auth = verify_user_credentials(
            &mut conn,
            "operador1",
            &RawPassword::new("ClaveInicial2026!".to_string()),
        ).unwrap();

        assert!(
            matches!(old_auth, AuthenticationResult::Failure(AuthenticationFailureReason::InvalidCredentials)),
            "La contraseña anterior debe ser rechazada"
        );
    }

    // =========================================================================
    // PRUEBA 14: Nueva contraseña autentica exitosamente con must_change_password = false
    // =========================================================================
    #[test]
    fn test_14_new_password_authenticates_with_must_change_false() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!Valida".to_string());

        change_user_password(&mut conn, &token, &current_pw, &new_pw).unwrap();

        let new_auth = verify_user_credentials(
            &mut conn,
            "operador1",
            &RawPassword::new("NuevaClave2026!Valida".to_string()),
        ).unwrap();

        match new_auth {
            AuthenticationResult::Success(user) => {
                assert_eq!(user.username, "operador1");
                assert_eq!(user.must_change_password, false, "must_change_password debe ser false en el usuario autenticado");
            }
            AuthenticationResult::Failure(reason) => {
                panic!("La nueva contraseña debió autenticar correctamente: {:?}", reason);
            }
        }
    }

    // =========================================================================
    // PRUEBA 15: Revocación de todas las sesiones previas del usuario en base de datos
    // =========================================================================
    #[test]
    fn test_15_all_previous_user_sessions_revoked() {
        let mut conn = create_test_password_db();

        // Crear dos sesiones independientes para el mismo operador
        let token1 = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");
        let token2 = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!Valida".to_string());

        // Ejecutar cambio de contraseña usando token1
        change_user_password(&mut conn, &token1, &current_pw, &new_pw).unwrap();

        // 1. Verificar en base de datos: 0 sesiones activas para operador1
        let active_sessions_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_sessions s
             INNER JOIN users u ON s.user_id = u.id
             WHERE u.username = 'operador1' AND s.is_revoked = 0",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(active_sessions_count, 0, "No deben quedar sesiones activas");

        // 2. Verificar motivo de revocación
        let revoked_count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM user_sessions s
             INNER JOIN users u ON s.user_id = u.id
             WHERE u.username = 'operador1' AND s.is_revoked = 1 AND s.revoked_reason = 'PASSWORD_CHANGED'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(revoked_count, 2, "Ambas sesiones deben quedar revocadas con motivo PASSWORD_CHANGED");

        // 3. validate_session rechaza ambas sesiones
        let v1 = validate_session(&mut conn, &token1).unwrap();
        let v2 = validate_session(&mut conn, &token2).unwrap();
        assert!(matches!(v1, SessionValidationResult::Revoked { .. }));
        assert!(matches!(v2, SessionValidationResult::Revoked { .. }));
    }

    // =========================================================================
    // PRUEBA 16: Registro en log de auditoría para PASSWORD_CHANGED creado
    // =========================================================================
    #[test]
    fn test_16_audit_log_password_changed_recorded() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!Valida".to_string());

        change_user_password(&mut conn, &token, &current_pw, &new_pw).unwrap();

        let audit_row: (String, String, String, String) = conn.query_row(
            "SELECT action, entity_type, entity_id, details FROM audit_logs 
             WHERE action = 'PASSWORD_CHANGED' 
             ORDER BY created_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).expect("Debe existir registro en audit_logs");

        assert_eq!(audit_row.0, "PASSWORD_CHANGED");
        assert_eq!(audit_row.1, "user");
        assert_eq!(audit_row.2, "usr-op-001");
        assert!(audit_row.3.contains("Cambio de contraseña exitoso"));
    }

    // =========================================================================
    // PRUEBA 17: Cero contraseñas en texto plano, hashes o tokens en auditoría
    // =========================================================================
    #[test]
    fn test_17_zero_plaintext_secrets_or_tokens_in_audit() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let old_str = "ClaveInicial2026!";
        let new_str = "NuevaClaveSuperSecreta2026!";
        let current_pw = RawPassword::new(old_str.to_string());
        let new_pw = RawPassword::new(new_str.to_string());

        change_user_password(&mut conn, &token, &current_pw, &new_pw).unwrap();

        // Inspeccionar audit_logs
        let mut stmt = conn.prepare("SELECT details, entity_id FROM audit_logs").unwrap();
        let mut rows = stmt.query([]).unwrap();

        while let Some(row) = rows.next().unwrap() {
            let details: Option<String> = row.get(0).unwrap();
            let entity_id: Option<String> = row.get(1).unwrap();

            if let Some(d) = details {
                assert!(!d.contains(old_str), "La contraseña anterior no debe estar en details");
                assert!(!d.contains(new_str), "La nueva contraseña no debe estar en details");
                assert!(!d.contains(&token), "El token no debe estar en details");
            }
            if let Some(eid) = entity_id {
                assert!(!eid.contains(old_str), "La contraseña anterior no debe estar en entity_id");
                assert!(!eid.contains(new_str), "La nueva contraseña no debe estar en entity_id");
            }
        }

        // Inspeccionar audit_trail encadenado
        let mut stmt_trail = conn
            .prepare("SELECT previous_state_json, new_state_json, reason, entity_id FROM audit_trail")
            .unwrap();
        let mut trail_rows = stmt_trail.query([]).unwrap();
        while let Some(row) = trail_rows.next().unwrap() {
            for idx in 0..4 {
                let val: Option<String> = row.get(idx).unwrap();
                if let Some(v) = val {
                    assert!(!v.contains(old_str), "La contraseña anterior no debe estar en audit_trail");
                    assert!(!v.contains(new_str), "La nueva contraseña no debe estar en audit_trail");
                    assert!(!v.contains(&token), "El token no debe estar en audit_trail");
                }
            }
        }
    }

    // =========================================================================
    // PRUEBA 18: Falla transaccional y rollback ante error sin estado parcial
    // =========================================================================
    #[test]
    fn test_18_transactional_rollback_preserves_consistent_state() {
        let mut conn = create_test_password_db();
        let token = login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!");

        let (hash_before, auth_ver_before): (String, i64) = conn.query_row(
            "SELECT password_hash, authorization_version FROM users WHERE username = 'operador1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        // A. Intento con contraseña actual incorrecta
        let wrong_pw = RawPassword::new("PasswordFalso!".to_string());
        let new_pw = RawPassword::new("NuevaClave2026!".to_string());

        let res = change_user_password(&mut conn, &token, &wrong_pw, &new_pw);
        assert!(res.is_err());

        // B. Falla transaccional inyectada DESPUÉS de UPDATE users y UPDATE user_sessions
        // mediante trigger temporal sobre audit_logs -> debe ejecutar ROLLBACK completo.
        conn.execute(
            "CREATE TRIGGER trg_test_fail_pwd_audit
             BEFORE INSERT ON audit_logs
             WHEN NEW.action = 'PASSWORD_CHANGED'
             BEGIN
                 SELECT RAISE(ABORT, 'Falla transaccional inyectada en auditoria');
             END;",
            [],
        ).unwrap();

        let valid_current_pw = RawPassword::new("ClaveInicial2026!".to_string());
        let res_mid_tx_fail = change_user_password(&mut conn, &token, &valid_current_pw, &new_pw);
        assert!(res_mid_tx_fail.is_err(), "La inyección de error en auditoría debe abortar la transacción");

        // El hash y authorization_version deben ser exactamente los mismos (rollback efectivo)
        let (hash_after, auth_ver_after): (String, i64) = conn.query_row(
            "SELECT password_hash, authorization_version FROM users WHERE username = 'operador1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(hash_before, hash_after, "El hash no debe haber cambiado tras rollback");
        assert_eq!(auth_ver_before, auth_ver_after, "authorization_version debe conservarse tras rollback");

        // must_change_password sigue en 1
        let must_change: i64 = conn.query_row(
            "SELECT must_change_password FROM users WHERE username = 'operador1'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(must_change, 1, "must_change_password debe conservarse en 1");

        // La sesión no fue revocada tras el rollback
        let session_revoked: i64 = conn.query_row(
            "SELECT is_revoked FROM user_sessions WHERE session_token_hash = ?1",
            [session::hash_session_token(&token)],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(session_revoked, 0, "La sesión no debe haberse revocado tras rollback");
    }

    // =========================================================================
    // PRUEBA 19: Intentos concurrentes de cambio sobre la misma cuenta
    // =========================================================================
    #[test]
    fn test_19_concurrent_change_attempts_on_same_account() {
        // Usamos una base temporal persistente en disco para probar concurrencia multiproceso/multihilo en SQLite WAL
        let temp_dir = std::env::temp_dir().join(format!("tempera_test_pwd_conc_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("tempera_test.db");

        {
            let mut conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();
            let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
            conn.execute_batch(m1_sql).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
                 ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin', 'superadmin'),
                 ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op', 'operator')",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO areas (id, name, code, description) VALUES ('area-01', 'Farmacia Central', 'AR-FARM-01', 'Área de almacenamiento')",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO equipment (id, area_id, name, code, brand, model, equipment_type) VALUES 
                 ('eq-01', 'area-01', 'Nevera Vacunas', 'EQ-VAC-01', 'Bolaris', 'Med300', 'refrigerator')",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO thermometers (
                    id, equipment_id, name, code, location_in_equipment,
                    temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit
                 ) VALUES 
                 ('th-01', 'eq-01', 'Sonda Digital', 'TH-DIG-01', 'bandeja_superior', 2.0, 3.0, 7.0, 8.0, 'C')",
                [],
            ).unwrap();
            migrations::run_migrations(&mut conn).unwrap();

            let initial_hash = crypto::hash_password("ClaveInicial2026!").unwrap();
            conn.execute(
                "UPDATE users SET password_hash = ?1, is_active = 1, must_change_password = 1 WHERE id = 'usr-op-001'",
                rusqlite::params![initial_hash],
            ).unwrap();
        }

        // Crear una sesión inicial en la base persistente
        let token = {
            let mut conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            login_and_get_session(&mut conn, "operador1", "ClaveInicial2026!")
        };

        let db_path_arc = Arc::new(db_path);
        let token_arc = Arc::new(token);

        let results = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();

        // Lanzar 2 hilos que intentan cambiar la contraseña concurrentemente con el mismo token
        for i in 0..2 {
            let p = Arc::clone(&db_path_arc);
            let t = Arc::clone(&token_arc);
            let r = Arc::clone(&results);

            handles.push(thread::spawn(move || {
                let mut conn = Connection::open(&*p).unwrap();
                conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 10000;").unwrap();

                let current_pw = RawPassword::new("ClaveInicial2026!".to_string());
                let new_pw = RawPassword::new(format!("NuevaClaveHilo{}2026!", i));

                let outcome = change_user_password(&mut conn, &t, &current_pw, &new_pw);
                let mut guard = r.lock().unwrap();
                guard.push(outcome.is_ok());
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let guard = results.lock().unwrap();
        let successes = guard.iter().filter(|&&ok| ok).count();
        let failures = guard.iter().filter(|&&ok| !ok).count();

        // Exactamente una operación debe tener éxito y la otra debe ser rechazada
        assert_eq!(successes, 1, "Exactamente una operación concurrente debe tener éxito");
        assert_eq!(failures, 1, "La otra operación concurrente debe ser rechazada");

        // Limpiar directorio temporal
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
