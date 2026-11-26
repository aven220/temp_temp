// ==============================================================================
// TEMPERA — SUITE DE PRUEBAS DEL ADMINISTRADOR DE SESIONES (PROMPT 03B.3)
//
// Pruebas obligatorias (Sección 15):
// - Prueba A: Generación de tokens y CSPRNG (1000 tokens, unicidad, longitud 43, URL-safe, redacción Zeroize).
// - Prueba B: Persistencia de hashes y no-persistencia de tokens planos (SHA-256 64 hex, inspección BD y auditoría).
// - Prueba C: Creación vinculada a autenticación y rechazo de estados anómalos (inactivo, cuarentena, bloqueado).
// - Prueba D: Expiración por inactividad a los 15 minutos exactos (14m59s válida y renovada, 15m01s rechazada e IDLE_TIMEOUT).
// - Prueba E: Expiración absoluta a las 8 horas exactas (renovación constante pero rechazada a las 8h00m01s por ABSOLUTE_TIMEOUT).
// - Prueba F: Revocación explícita (logout) e idempotencia (rechazo inmediato y segundo logout inocuo).
// - Prueba G: Invalidación de sesiones previas en arranque de la aplicación (limpieza de huérfanas en inicio).
// - Prueba H: Concurrencia real SQLite WAL con múltiples hilos y conexiones independientes sin deadlocks.
// - Prueba I: Integridad referencial (ON DELETE RESTRICT en usuarios) y encadenamiento criptográfico continuo de audit_trail.
// ==============================================================================

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use rusqlite::Connection;
    use chrono::{DateTime, Duration as ChronoDuration, Utc};
    use uuid::Uuid;

    use crate::auth::{
        self,
        crypto::{hash_password, RawPassword},
        models::AuthenticatedUser,
        SingleInstanceLock, SingleInstanceError,
        SessionValidationResult,
        session::{
            generate_session_token, hash_session_token, create_session,
            create_session_with_coordination, validate_session,
            validate_session_with_coordination, revoke_session,
            invalidate_previous_sessions,
            IDLE_TIMEOUT_MINUTES, ABSOLUTE_TIMEOUT_HOURS,
        },
    };
    use crate::db::migrations::{self, validate_audit_chain};

    /// Crea una base de datos de prueba en memoria con el esquema completo de migraciones 001, 002 y 003
    /// y usuarios estándar listos para pruebas de sesión.
    fn create_test_session_db() -> Connection {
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

        // Aplicar migración 002
        migrations::run_migrations(&mut conn).expect("Error al aplicar migraciones completas (002 y 003)");

        // Establecer contraseñas reales Argon2id para los usuarios de prueba
        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id IN ('usr-admin-001', 'usr-op-001')",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Configurar usuario inactivo
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 0 WHERE id = 'usr-inactive-01'",
            rusqlite::params![valid_hash],
        ).unwrap();

        // Configurar usuario en cuarentena (la migración 003 ya lo insertó en historical_unresolved_accounts)
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id = 'usr-quarantine-01'",
            rusqlite::params![valid_hash],
        ).unwrap();

        conn
    }

    /// Crea una base de datos en archivo en disco temporal con WAL activo y busy_timeout configurado
    fn create_temp_disk_session_db() -> (Connection, std::path::PathBuf) {
        let temp_dir = std::env::temp_dir().join(format!("tempera_test_session_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("session_concurrency.db");

        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        ).unwrap();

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

        migrations::run_migrations(&mut conn).unwrap();

        let valid_hash = hash_password("ClaveSegura123!").unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 1 WHERE id IN ('usr-admin-001', 'usr-op-001')",
            rusqlite::params![valid_hash],
        ).unwrap();

        (conn, db_path)
    }

    // =========================================================================
    // PRUEBA A: Generación de tokens y CSPRNG
    // =========================================================================
    #[test]
    fn test_a_token_generation_csprng_entropy_and_redaction() {
        let mut tokens_set = HashSet::new();
        let mut hashes_set = HashSet::new();
        let iterations = 1000;

        for _ in 0..iterations {
            let (token, token_hash) = generate_session_token();
            let token_str = token.as_str().to_string();

            // 1. Longitud exacta: 32 bytes en Base64 URL-safe sin relleno = 43 caracteres
            assert_eq!(token_str.len(), 43, "El token debe tener exactamente 43 caracteres Base64 URL-safe");

            // 2. Caracteres válidos URL-safe: únicamente [A-Za-z0-9_-]
            assert!(
                token_str.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "El token contiene caracteres fuera del juego URL-safe sin relleno: {}",
                token_str
            );

            // 3. Hash SHA-256 en formato hexadecimal minúscula de 64 caracteres
            assert_eq!(token_hash.len(), 64, "El hash SHA-256 debe tener exactamente 64 caracteres");
            assert!(
                token_hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "El hash SHA-256 debe ser hexadecimal minúscula: {}",
                token_hash
            );
            assert_eq!(hash_session_token(&token_str), token_hash, "El hash debe ser determinista");

            tokens_set.insert(token_str);
            hashes_set.insert(token_hash);
        }

        // 4. Ausencia total de colisiones (unicidad estricta)
        assert_eq!(tokens_set.len(), iterations, "Colisión detectada en generación de tokens CSPRNG");
        assert_eq!(hashes_set.len(), iterations, "Colisión detectada en generación de hashes SHA-256");

        // 5. Verificación de envoltorio de seguridad SessionToken y redacción
        let (sample_token, _) = generate_session_token();
        let display_repr = format!("{}", sample_token);
        let debug_repr = format!("{:?}", sample_token);

        assert_eq!(display_repr, "[REDACTED_SESSION_TOKEN]", "Display debe redactar el token");
        assert_eq!(debug_repr, "SessionToken([REDACTED])", "Debug debe redactar el token");
        assert!(!display_repr.contains(sample_token.as_str()), "Display filtró el token plano");
        assert!(!debug_repr.contains(sample_token.as_str()), "Debug filtró el token plano");
    }

    // =========================================================================
    // PRUEBA B: Persistencia de hashes y no-persistencia de tokens planos
    // =========================================================================
    #[test]
    fn test_b_persistence_of_hashes_and_zero_plaintext_leakage() {
        let mut conn = create_test_session_db();

        let auth_user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: Some("admin@tempera.local".into()),
            role: "superadmin".into(),
            must_change_password: false,
        };

        let session = create_session(&mut conn, &auth_user, Some("TERMINAL-LAB-01"), Some("lab_operator"))
            .expect("Fallo al crear sesión de prueba");

        let raw_token_str = session.token.as_str();
        let expected_hash = hash_session_token(raw_token_str);

        // 1. Consultar user_sessions y comprobar hash
        let (stored_hash, machine, os_user): (String, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT session_token_hash, client_machine_name, os_user_name FROM user_sessions WHERE id = ?1",
                rusqlite::params![session.session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("Sesión no encontrada en BD");

        assert_eq!(stored_hash, expected_hash, "El hash almacenado debe ser SHA-256 del token plano");
        assert_eq!(stored_hash.len(), 64);
        assert_eq!(machine.as_deref(), Some("TERMINAL-LAB-01"));
        assert_eq!(os_user.as_deref(), Some("lab_operator"));

        // 2. Comprobar que el token plano NUNCA aparece en ninguna columna de user_sessions
        let mut stmt = conn.prepare("SELECT * FROM user_sessions WHERE id = ?1").unwrap();
        let column_names: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
        let row = stmt.query_row(rusqlite::params![session.session_id], |r| {
            let mut values = Vec::new();
            for i in 0..column_names.len() {
                let val: Result<String, _> = r.get(i);
                if let Ok(v) = val {
                    values.push(v);
                }
            }
            Ok(values)
        }).unwrap();

        for val in &row {
            assert!(
                !val.contains(raw_token_str),
                "Fuga detectada: el token plano apareció en la base de datos en: {}",
                val
            );
        }

        // 3. Comprobar que el token plano NUNCA aparece en audit_trail
        let mut audit_stmt = conn.prepare(
            "SELECT action, entity_id, previous_state_json, new_state_json, client_context_json FROM audit_trail WHERE entity_id = ?1"
        ).unwrap();

        let audit_records = audit_stmt.query_map(rusqlite::params![session.session_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        }).unwrap();

        let mut found_audit = false;
        for rec in audit_records {
            let (action, ent_id, prev, new_st, ctx) = rec.unwrap();
            found_audit = true;
            assert_eq!(action, "SESSION_CREATED");
            assert_eq!(ent_id, session.session_id);

            if let Some(p) = prev {
                assert!(!p.contains(raw_token_str), "Fuga de token en previous_state_json");
            }
            if let Some(n) = new_st {
                assert!(!n.contains(raw_token_str), "Fuga de token en new_state_json");
            }
            if let Some(c) = ctx {
                assert!(!c.contains(raw_token_str), "Fuga de token en client_context_json");
            }
        }
        assert!(found_audit, "Debe existir al menos un registro de auditoría para la sesión");
    }

    // =========================================================================
    // PRUEBA C: Creación vinculada a autenticación y rechazo de estados anómalos
    // =========================================================================
    #[test]
    fn test_c_session_creation_bound_to_authentication_and_anomalous_states() {
        let mut conn = create_test_session_db();

        // C.1: Autenticación exitosa genera sesión válida
        let auth_res = auth::verify_user_credentials(
            &mut conn,
            "operador1",
            &RawPassword::new("ClaveSegura123!"),
        ).expect("Error en verificación de credenciales");

        let auth_user = match auth_res {
            auth::AuthenticationResult::Success(u) => u,
            _ => panic!("Esperaba éxito de autenticación para operador1"),
        };

        let session = create_session(&mut conn, &auth_user, None, None)
            .expect("Fallo al crear sesión para usuario autenticado");
        assert_eq!(session.user.username, "operador1");

        // C.2: Intento con credenciales erróneas no genera AuthenticatedUser
        let failed_auth = auth::verify_user_credentials(
            &mut conn,
            "operador1",
            &RawPassword::new("ClaveErronea!"),
        ).expect("Error en verificación");

        match failed_auth {
            auth::AuthenticationResult::Failure(_) => {}
            _ => panic!("Credenciales inválidas no deben generar resultado exitoso"),
        }

        // C.3: Intento de crear sesión para usuario inactivo es rechazado por create_session
        let inactive_user = AuthenticatedUser {
            id: "usr-inactive-01".into(),
            username: "inactivo1".into(),
            full_name: "Usuario Inactivo".into(),
            email: None,
            role: "operator".into(),
            must_change_password: false,
        };
        let err_inactive = create_session(&mut conn, &inactive_user, None, None);
        assert!(err_inactive.is_err(), "Usuario inactivo debe ser rechazado al intentar crear sesión");

        // C.4: Intento de crear sesión para usuario en cuarentena es rechazado
        let quarantined_user = AuthenticatedUser {
            id: "usr-quarantine-01".into(),
            username: "cuarentena1".into(),
            full_name: "Usuario Cuarentena".into(),
            email: None,
            role: "rol_desconocido_x".into(),
            must_change_password: false,
        };
        let err_quarantined = create_session(&mut conn, &quarantined_user, None, None);
        assert!(err_quarantined.is_err(), "Usuario en cuarentena debe ser rechazado al crear sesión");

        // C.5: Intento de crear sesión para usuario bloqueado temporalmente es rechazado
        let future_lock = (Utc::now() + ChronoDuration::minutes(15)).to_rfc3339();
        conn.execute(
            "UPDATE users SET locked_until_utc = ?1 WHERE id = 'usr-op-001'",
            rusqlite::params![future_lock],
        ).unwrap();

        let err_locked = create_session(&mut conn, &auth_user, None, None);
        assert!(err_locked.is_err(), "Usuario temporalmente bloqueado debe ser rechazado al crear sesión");
    }

    // =========================================================================
    // PRUEBA D: Expiración por inactividad a los 15 minutos exactos
    // =========================================================================
    #[test]
    fn test_d_idle_expiration_at_exactly_fifteen_minutes() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: Some("carlos@tempera.local".into()),
            role: "operator".into(),
            must_change_password: false,
        };

        // Crear sesión en t0
        let t0 = DateTime::parse_from_rfc3339("2026-11-25T10:00:00Z").unwrap().with_timezone(&Utc);
        let session = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None)
            .expect("Error al crear sesión en t0");

        let token_str = session.token.as_str();

        // 1. Validar a los 14 minutos y 59 segundos (dentro de los 15 minutos) -> DEBE SER VÁLIDA
        let t_valid = t0 + ChronoDuration::seconds(14 * 60 + 59);
        let val_res1 = validate_session_with_coordination(&mut conn, token_str, Some(t_valid), None)
            .expect("Error en validación t_valid");

        match val_res1 {
            SessionValidationResult::Valid { idle_expires_at_utc, expires_at_utc, .. } => {
                // idle_expires_at_utc debe renovarse a t_valid + 15 minutos
                let expected_new_idle = t_valid + ChronoDuration::minutes(IDLE_TIMEOUT_MINUTES);
                assert_eq!(idle_expires_at_utc, expected_new_idle.to_rfc3339());
                // expires_at_utc no se altera (sigue siendo t0 + 8 horas)
                let expected_abs = t0 + ChronoDuration::hours(ABSOLUTE_TIMEOUT_HOURS);
                assert_eq!(expires_at_utc, expected_abs.to_rfc3339());
            }
            other => panic!("Esperaba sesión válida a los 14m59s, se obtuvo: {:?}", other),
        }

        // 2. Desde la última actividad (t_valid), dejar pasar 15 minutos y 1 segundo (inactividad)
        let t_expired = t_valid + ChronoDuration::seconds(15 * 60 + 1);
        let val_res2 = validate_session_with_coordination(&mut conn, token_str, Some(t_expired), None)
            .expect("Error en validación t_expired");

        match val_res2 {
            SessionValidationResult::ExpiredIdle { session_id } => {
                assert_eq!(session_id, session.session_id);
            }
            other => panic!("Esperaba ExpiredIdle a los 15m01s de inactividad, se obtuvo: {:?}", other),
        }

        // 3. Comprobar que en user_sessions se marcó is_revoked = 1 con IDLE_TIMEOUT
        let (is_revoked, reason): (i64, Option<String>) = conn
            .query_row(
                "SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1",
                rusqlite::params![session.session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();

        assert_eq!(is_revoked, 1, "La sesión debe estar revocada tras expirar por inactividad");
        assert_eq!(reason.as_deref(), Some("IDLE_TIMEOUT"));

        // 4. Comprobar auditoría SESSION_EXPIRED_IDLE
        let audit_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_trail WHERE entity_id = ?1 AND action = 'SESSION_EXPIRED_IDLE' AND reason = 'IDLE_TIMEOUT'",
                rusqlite::params![session.session_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1, "Debe registrarse exactamente un evento SESSION_EXPIRED_IDLE");
    }

    // =========================================================================
    // PRUEBA E: Expiración absoluta a las 8 horas exactas
    // =========================================================================
    #[test]
    fn test_e_absolute_expiration_at_eight_hours_despite_constant_activity() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: Some("admin@tempera.local".into()),
            role: "superadmin".into(),
            must_change_password: false,
        };

        let t0 = DateTime::parse_from_rfc3339("2026-11-25T08:00:00Z").unwrap().with_timezone(&Utc);
        let session = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None)
            .expect("Error al crear sesión en t0");

        let token_str = session.token.as_str();

        // Renovar actividad periódicamente cada 10 minutos (dentro del umbral de 15 min de inactividad)
        // hasta las 7 horas y 50 minutos (47 pasos de 10 minutos)
        for step in 1..=47 {
            let t_activity = t0 + ChronoDuration::minutes(step * 10);
            let val = validate_session_with_coordination(&mut conn, token_str, Some(t_activity), None)
                .expect("Error al renovar actividad periódica");
            match val {
                SessionValidationResult::Valid { expires_at_utc, .. } => {
                    // La expiración absoluta jamás debe extenderse
                    assert_eq!(expires_at_utc, (t0 + ChronoDuration::hours(8)).to_rfc3339());
                }
                other => panic!("La sesión debía ser válida en el minuto {}, obtuvo: {:?}", step * 10, other),
            }
        }

        // Validar a las 7 horas y 59 minutos (1 minuto antes del límite absoluto y con actividad fresca)
        let t_7h59 = t0 + ChronoDuration::hours(7) + ChronoDuration::minutes(59);
        let val_7h59 = validate_session_with_coordination(&mut conn, token_str, Some(t_7h59), None)
            .expect("Error a las 7h59m");
        assert!(
            matches!(val_7h59, SessionValidationResult::Valid { .. }),
            "Sesión a las 7h59m debe seguir siendo válida"
        );

        // Validar a las 8 horas y 1 segundo (superó el límite absoluto de 8 horas) -> DEBE EXPIRAR
        let t_8h01s = t0 + ChronoDuration::hours(8) + ChronoDuration::seconds(1);
        let val_8h01s = validate_session_with_coordination(&mut conn, token_str, Some(t_8h01s), None)
            .expect("Error a las 8h00m01s");

        match val_8h01s {
            SessionValidationResult::ExpiredAbsolute { session_id } => {
                assert_eq!(session_id, session.session_id);
            }
            other => panic!("Esperaba ExpiredAbsolute a las 8h00m01s, se obtuvo: {:?}", other),
        }

        // Verificar persistencia de ABSOLUTE_TIMEOUT en user_sessions
        let (is_revoked, reason): (i64, Option<String>) = conn
            .query_row(
                "SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1",
                rusqlite::params![session.session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();

        assert_eq!(is_revoked, 1);
        assert_eq!(reason.as_deref(), Some("ABSOLUTE_TIMEOUT"));

        // Verificar evento en audit_trail
        let audit_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_trail WHERE entity_id = ?1 AND action = 'SESSION_EXPIRED_ABSOLUTE' AND reason = 'ABSOLUTE_TIMEOUT'",
                rusqlite::params![session.session_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1, "Debe registrarse evento SESSION_EXPIRED_ABSOLUTE");
    }

    // =========================================================================
    // PRUEBA F: Revocación explícita (logout) e idempotencia
    // =========================================================================
    #[test]
    fn test_f_explicit_revocation_logout_and_idempotence() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: Some("carlos@tempera.local".into()),
            role: "operator".into(),
            must_change_password: false,
        };

        let session = create_session(&mut conn, &user, None, None).unwrap();
        let token_str = session.token.as_str();

        // 1. Confirmar que la sesión es válida inicialmente
        let val_before = validate_session(&mut conn, token_str).unwrap();
        assert!(matches!(val_before, SessionValidationResult::Valid { .. }));

        // 2. Ejecutar logout explícito
        let revoked_ok = revoke_session(&mut conn, token_str, "MANUAL_LOGOUT").unwrap();
        assert!(revoked_ok, "Logout explícito debe retornar true");

        // 3. Validar sesión post-logout -> DEBE SER RECHAZADA COMO REVOCADA
        let val_after = validate_session(&mut conn, token_str).unwrap();
        match val_after {
            SessionValidationResult::Revoked { session_id, reason } => {
                assert_eq!(session_id, session.session_id);
                assert_eq!(reason.as_deref(), Some("MANUAL_LOGOUT"));
            }
            other => panic!("Esperaba Revoked tras logout, se obtuvo: {:?}", other),
        }

        // 4. Idempotencia: segundo logout con el mismo token debe ser exitoso e inocuo
        let revoked_second = revoke_session(&mut conn, token_str, "MANUAL_LOGOUT").unwrap();
        assert!(revoked_second, "Segundo logout debe ser idempotente y retornar true");

        // 5. Comprobar que en user_sessions persists is_revoked = 1 y reason MANUAL_LOGOUT
        let (is_revoked, reason): (i64, Option<String>) = conn
            .query_row(
                "SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1",
                rusqlite::params![session.session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(is_revoked, 1);
        assert_eq!(reason.as_deref(), Some("MANUAL_LOGOUT"));
    }

    // =========================================================================
    // PRUEBA G: Invalidación de sesiones previas en arranque de la aplicación
    // =========================================================================
    #[test]
    fn test_g_startup_invalidation_of_previous_orphaned_sessions() {
        let mut conn = create_test_session_db();

        let user1 = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };
        let user2 = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: None,
            role: "operator".into(),
            must_change_password: false,
        };

        // Crear 3 sesiones activas (simulando sesiones de una corrida anterior de la app)
        let s1 = create_session(&mut conn, &user1, Some("HOST-A"), None).unwrap();
        let s2 = create_session(&mut conn, &user2, Some("HOST-B"), None).unwrap();
        let s3 = create_session(&mut conn, &user1, Some("HOST-C"), None).unwrap();

        let active_count_before: i64 = conn
            .query_row("SELECT COUNT(*) FROM user_sessions WHERE is_revoked = 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active_count_before, 3, "Deben existir 3 sesiones activas antes del arranque");

        // Simular inicio de aplicación: invalidar sesiones huérfanas
        let invalidated = invalidate_previous_sessions(&mut conn).unwrap();
        assert_eq!(invalidated, 3, "Deben haberse invalidado exactamente 3 sesiones");

        // Verificar que no queda ninguna sesión activa
        let active_count_after: i64 = conn
            .query_row("SELECT COUNT(*) FROM user_sessions WHERE is_revoked = 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active_count_after, 0, "No debe quedar ninguna sesión activa tras arranque");

        // Verificar que todas tienen revoked_reason = 'ORPHANED_UNEXPECTED_SHUTDOWN'
        {
            let mut stmt = conn.prepare("SELECT id, is_revoked, revoked_reason FROM user_sessions").unwrap();
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<String>>(2)?))
            }).unwrap();

            for row in rows {
                let (_, is_rev, reason) = row.unwrap();
                assert_eq!(is_rev, 1);
                assert_eq!(reason.as_deref(), Some("ORPHANED_UNEXPECTED_SHUTDOWN"));
            }
        }

        // Verificar que al intentar validar cualquiera de las sesiones previas, son rechazadas
        let val1 = validate_session(&mut conn, s1.token.as_str()).unwrap();
        let val2 = validate_session(&mut conn, s2.token.as_str()).unwrap();
        let val3 = validate_session(&mut conn, s3.token.as_str()).unwrap();

        assert!(matches!(val1, SessionValidationResult::Revoked { .. }));
        assert!(matches!(val2, SessionValidationResult::Revoked { .. }));
        assert!(matches!(val3, SessionValidationResult::Revoked { .. }));

        // Verificar evento en audit_trail
        let audit_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_trail WHERE action = 'PREVIOUS_SESSIONS_INVALIDATED' AND reason = 'ORPHANED_UNEXPECTED_SHUTDOWN'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1, "Debe registrarse evento PREVIOUS_SESSIONS_INVALIDATED");

        // Ejecutar de nuevo (segundo arranque en base limpia): retorna 0
        let second_run = invalidate_previous_sessions(&mut conn).unwrap();
        assert_eq!(second_run, 0);
    }

    // =========================================================================
    // PRUEBA H: Concurrencia real con conexiones SQLite independientes en modo WAL
    // =========================================================================
    #[test]
    fn test_h_real_concurrency_wal_multi_connection_thread_safety() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        let session = create_session(&mut setup_conn, &user, Some("CONCURRENT-NODE"), None).unwrap();
        let token_str = session.token.as_str().to_string();
        drop(setup_conn); // Cerrar conexión de setup

        let num_threads = 10;
        let mut handles = Vec::new();
        let path_arc = Arc::new(db_path.clone());
        let token_arc = Arc::new(token_str.clone());

        // Lanzar 10 hilos concurrentes que abren conexiones físicas independientes a la BD SQLite
        for i in 0..num_threads {
            let path_clone = Arc::clone(&path_arc);
            let token_clone = Arc::clone(&token_arc);

            let handle = thread::spawn(move || {
                let mut conn = Connection::open(&*path_clone).unwrap();
                conn.execute_batch(
                    "PRAGMA foreign_keys = ON;
                     PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = NORMAL;
                     PRAGMA busy_timeout = 5000;",
                ).unwrap();

                if i == 5 {
                    // Un hilo particular revoca la sesión tras un breve instante
                    thread::sleep(Duration::from_millis(20));
                    let _ = revoke_session(&mut conn, &token_clone, "MANUAL_LOGOUT");
                } else {
                    // Los demás hilos validan y actualizan actividad concurrentemente
                    for _ in 0..5 {
                        let _ = validate_session(&mut conn, &token_clone);
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            });
            handles.push(handle);
        }

        // Esperar a que todos los hilos terminen sin panics ni deadlocks
        for h in handles {
            h.join().expect("Hilo falló con pánico durante contención concurrente");
        }

        // Conexión de verificación final
        let verify_conn = Connection::open(&db_path).unwrap();
        let (is_revoked, reason): (i64, Option<String>) = verify_conn
            .query_row(
                "SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1",
                rusqlite::params![session.session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();

        // Como el hilo 5 revocó la sesión, el estado final debe ser revocado de forma limpia
        assert_eq!(is_revoked, 1, "La sesión debe estar revocada tras la ejecución concurrente");
        assert_eq!(reason.as_deref(), Some("MANUAL_LOGOUT"));

        // Limpiar archivo temporal
        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // =========================================================================
    // PRUEBA I: Integridad referencial y forense de la auditoría
    // =========================================================================
    #[test]
    fn test_i_audit_chain_integrity_and_referential_protection() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        // 1. Ejecutar ciclo completo de eventos: creación, renovación, expiración y revocación
        let s1 = create_session(&mut conn, &user, Some("PC-01"), Some("admin_user")).unwrap();
        let _ = validate_session(&mut conn, s1.token.as_str()).unwrap();
        let _ = revoke_session(&mut conn, s1.token.as_str(), "MANUAL_LOGOUT").unwrap();

        // Evento de expiración idle
        let t0 = DateTime::parse_from_rfc3339("2026-11-25T14:00:00Z").unwrap().with_timezone(&Utc);
        let s2 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
        let t_exp_idle = t0 + ChronoDuration::minutes(16);
        let _ = validate_session_with_coordination(&mut conn, s2.token.as_str(), Some(t_exp_idle), None).unwrap();

        // Evento de expiración absoluta
        let s3 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
        let t_exp_abs = t0 + ChronoDuration::hours(8) + ChronoDuration::seconds(5);
        let _ = validate_session_with_coordination(&mut conn, s3.token.as_str(), Some(t_exp_abs), None).unwrap();

        // Evento de invalidación al arranque
        let _ = invalidate_previous_sessions(&mut conn).unwrap();

        // 2. Verificar integridad estricta del encadenamiento criptográfico en audit_trail
        let audit_report = validate_audit_chain(&conn).expect("Error al validar cadena criptográfica");
        assert!(
            audit_report.is_valid,
            "La cadena de auditoría forense debe ser 100% válida. Error: {:?}",
            audit_report.error_details
        );
        assert!(audit_report.total_records >= 6, "Deben existir múltiples registros auditados");

        // 3. Protección referencial: intentar eliminar al usuario con sesiones activas o históricas
        // Debe fallar con error de clave foránea (ON DELETE RESTRICT en user_sessions y audit_trail)
        let delete_res = conn.execute("DELETE FROM users WHERE id = 'usr-admin-001'", []);
        assert!(
            delete_res.is_err(),
            "Eliminación de usuario con sesiones activas/históricas debe ser rechazada por ON DELETE RESTRICT"
        );

        // Verificar que el usuario no fue borrado
        let user_exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM users WHERE id = 'usr-admin-001'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_exists, 1, "El usuario debe seguir existiendo intacto");
    }

    // =========================================================================
    // PROMPT 03B.3A — PRUEBAS DE INSTANCIA ÚNICA Y ARRANQUE (Sección 3: A a G)
    // =========================================================================
    #[test]
    fn test_prompt_03b3a_single_instance_lifecycle_a_to_g() {
        let temp_dir = std::env::temp_dir().join(format!("tempera_test_instance_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let lock_file = temp_dir.join("tempera_app.lock");
        let db_file = temp_dir.join("instance_test.db");

        // 1. Crear base de datos de prueba en disco con WAL activo
        let mut db_conn = Connection::open(&db_file).unwrap();
        db_conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;",
        ).unwrap();
        let m1 = include_str!("../../migrations/001_initial_schema.sql");
        db_conn.execute_batch(m1).unwrap();
        db_conn.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001', 'c1')", []).unwrap();
        db_conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'h', 'superadmin')",
            [],
        ).unwrap();
        migrations::run_migrations(&mut db_conn).unwrap();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        // --- PRUEBA A: Primera instancia inicia y adquiere el control ---
        let instance_1 = SingleInstanceLock::acquire(&lock_file)
            .expect("Prueba A: Primera instancia debe adquirir el lock exitosamente");
        assert_eq!(instance_1.lock_path(), lock_file);

        // Crear una sesión válida en la primera instancia
        let s1 = create_session(&mut db_conn, &user, Some("HOST-INSTANCE-1"), None)
            .expect("Error al crear sesión en instancia 1");
        assert!(matches!(validate_session(&mut db_conn, s1.token.as_str()).unwrap(), SessionValidationResult::Valid { .. }));

        // --- PRUEBA B: Segunda instancia intenta iniciar mientras la primera sigue activa ---
        let instance_2_res = SingleInstanceLock::acquire(&lock_file);
        assert!(
            matches!(instance_2_res, Err(SingleInstanceError::AlreadyRunning)),
            "Prueba B: Segunda instancia debe ser rechazada inmediatamente con AlreadyRunning"
        );

        // --- PRUEBA C: La segunda instancia no puede ejecutar invalidate_previous_sessions ---
        // Al fallar la adquisición del lock, la segunda instancia aborta y NO llama a invalidate_previous_sessions.

        // --- PRUEBA D: La primera instancia mantiene su sesión válida ---
        let val_d = validate_session(&mut db_conn, s1.token.as_str())
            .expect("Error al validar sesión tras rechazo de instancia 2");
        assert!(
            matches!(val_d, SessionValidationResult::Valid { .. }),
            "Prueba D: La sesión de la primera instancia debe seguir siendo 100% válida"
        );

        // --- PRUEBA E: Primera instancia termina inesperadamente ---
        drop(instance_1); // Simula terminación de proceso 1, liberando el bloqueo a nivel OS

        // --- PRUEBA F: Una nueva instancia inicia y revoca las sesiones huérfanas ---
        let instance_new = SingleInstanceLock::acquire(&lock_file)
            .expect("Prueba F: Nueva instancia debe adquirir el lock liberado");

        // Al adquirir el control de instancia única, se ejecuta invalidate_previous_sessions
        let orphaned_count = invalidate_previous_sessions(&mut db_conn)
            .expect("Error al invalidar sesiones huérfanas");
        assert_eq!(orphaned_count, 1, "Prueba F: Debe invalidar la sesión huérfana de la instancia anterior");

        // Verificar que la sesión anterior ahora está revocada
        let val_f = validate_session(&mut db_conn, s1.token.as_str()).unwrap();
        match val_f {
            SessionValidationResult::Revoked { reason, .. } => {
                assert_eq!(reason.as_deref(), Some("ORPHANED_UNEXPECTED_SHUTDOWN"));
            }
            other => panic!("Esperaba sesión revocada como huérfana, se obtuvo: {:?}", other),
        }

        // --- PRUEBA G: Repetir la inicialización no genera eventos de auditoría duplicados ni modifica sesiones ---
        let audits_before: i64 = db_conn.query_row("SELECT COUNT(*) FROM audit_trail", [], |r| r.get(0)).unwrap();
        let second_init = invalidate_previous_sessions(&mut db_conn).unwrap();
        let audits_after: i64 = db_conn.query_row("SELECT COUNT(*) FROM audit_trail", [], |r| r.get(0)).unwrap();

        assert_eq!(second_init, 0, "Prueba G: Inicialización repetida debe retornar 0 sesiones");
        assert_eq!(audits_before, audits_after, "Prueba G: Inicialización repetida no debe duplicar eventos de auditoría");

        drop(instance_new);
        let _ = std::fs::remove_dir_all(temp_dir);
    }

    // =========================================================================
    // PROMPT 03B.3B — PRUEBA REAL DE INSTANCIA ÚNICA ENTRE PROCESOS (Sección 2: A a H)
    // =========================================================================

    fn run_multiprocess_worker(role: &str) {
        let local_dir = std::env::var("TEMPERA_MP_LOCAL_DIR")
            .expect("TEMPERA_MP_LOCAL_DIR missing in worker");
        let local_dir_path = Path::new(&local_dir);
        let pid = std::process::id();

        match role {
            "ROLE_A" => {
                let db_state = match crate::db::DbState::new_with_migration(None, local_dir_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ROLE_A new_with_migration failed: {}", e);
                        std::process::exit(10);
                    }
                };

                let user = AuthenticatedUser {
                    id: "usr-admin-001".into(),
                    username: "superadmin".into(),
                    full_name: "Administrador Principal".into(),
                    email: None,
                    role: "superadmin".into(),
                    must_change_password: false,
                };

                let session = db_state.with_write_conn(|conn| {
                    create_session(conn, &user, Some("HOST-PROC-A"), Some("os-user-a"))
                }).expect("ROLE_A create_session failed");

                println!("MP_STATUS:READY_A:{}:{}:{}", pid, session.session_id, session.token.as_str());
                let _ = std::io::stdout().flush();

                // Esperar señal por stdin para salida limpia
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);

                drop(db_state);
                println!("MP_STATUS:CLEAN_EXIT_A:{}", pid);
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "ROLE_B" => {
                let res = crate::db::DbState::new_with_migration(None, local_dir_path);
                match res {
                    Err(crate::error::TemperaError::Conflict(msg)) => {
                        println!("MP_STATUS:REJECTED_B:{}:{}", pid, msg);
                        let _ = std::io::stdout().flush();
                        std::process::exit(42);
                    }
                    Ok(_) => {
                        println!("MP_STATUS:UNEXPECTED_OK_B:{}", pid);
                        let _ = std::io::stdout().flush();
                        std::process::exit(1);
                    }
                    Err(e) => {
                        println!("MP_STATUS:OTHER_ERROR_B:{}:{}", pid, e);
                        let _ = std::io::stdout().flush();
                        std::process::exit(2);
                    }
                }
            }
            "ROLE_C" => {
                let db_state = match crate::db::DbState::new_with_migration(None, local_dir_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ROLE_C new_with_migration failed: {}", e);
                        std::process::exit(11);
                    }
                };
                println!("MP_STATUS:READY_C:{}", pid);
                let _ = std::io::stdout().flush();
                drop(db_state);
                std::process::exit(0);
            }
            "ROLE_ABRUPT" => {
                let db_state = match crate::db::DbState::new_with_migration(None, local_dir_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ROLE_ABRUPT new_with_migration failed: {}", e);
                        std::process::exit(12);
                    }
                };

                let user = AuthenticatedUser {
                    id: "usr-admin-001".into(),
                    username: "superadmin".into(),
                    full_name: "Administrador Principal".into(),
                    email: None,
                    role: "superadmin".into(),
                    must_change_password: false,
                };

                let session = db_state.with_write_conn(|conn| {
                    create_session(conn, &user, Some("HOST-PROC-ABRUPT"), Some("os-user-abrupt"))
                }).expect("ROLE_ABRUPT create_session failed");

                println!("MP_STATUS:READY_ABRUPT:{}:{}", pid, session.session_id);
                let _ = std::io::stdout().flush();

                // Esperar ser terminado abruptamente por el proceso padre (SIGKILL)
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            "ROLE_RECOVERY" => {
                let db_state = match crate::db::DbState::new_with_migration(None, local_dir_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ROLE_RECOVERY new_with_migration failed: {}", e);
                        std::process::exit(13);
                    }
                };

                let orphaned_count: i64 = db_state.with_read_conn(|conn| {
                    conn.query_row(
                        "SELECT COUNT(*) FROM user_sessions WHERE is_revoked = 1 AND revoked_reason = 'ORPHANED_UNEXPECTED_SHUTDOWN'",
                        [],
                        |r| r.get(0),
                    ).map_err(crate::error::TemperaError::Database)
                }).unwrap();

                println!("MP_STATUS:RECOVERY_DONE:{}:{}", pid, orphaned_count);
                let _ = std::io::stdout().flush();
                drop(db_state);
                std::process::exit(0);
            }
            "ROLE_RECOVERY_IDEMPOTENT" => {
                let db_state = match crate::db::DbState::new_with_migration(None, local_dir_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ROLE_RECOVERY_IDEMPOTENT new_with_migration failed: {}", e);
                        std::process::exit(14);
                    }
                };

                println!("MP_STATUS:IDEMPOTENT_DONE:{}", pid);
                let _ = std::io::stdout().flush();
                drop(db_state);
                std::process::exit(0);
            }
            unknown => {
                eprintln!("Unknown worker role: {}", unknown);
                std::process::exit(99);
            }
        }
    }

    #[test]
    fn test_multiprocess_worker_entrypoint() {
        let role = match std::env::var("TEMPERA_MP_ROLE") {
            Ok(r) => r,
            Err(_) => return, // Invocado normalmente en cargo test, retornar sin fallo
        };
        run_multiprocess_worker(&role);
    }

    #[test]
    fn test_prompt_03b3b_multiprocess_lifecycle_a_to_h() {
        if std::env::var("TEMPERA_MP_ROLE").is_ok() {
            return; // Proceso hijo, evitar recursión
        }

        let exe_path = std::env::current_exe().expect("current_exe failed");
        let temp_dir = std::env::temp_dir().join(format!("tempera_mp_lifecycle_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let local_dir_str = temp_dir.to_str().unwrap().to_string();

        let os_name = std::env::consts::OS;
        println!("== INICIO PRUEBA MULTIPROCESO A-H (Plataforma: {}) ==", os_name);

        // =====================================================================
        // ESCENARIO A: Proceso A inicia y adquiere el bloqueo a nivel de OS
        // =====================================================================
        let mut child_a = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_A")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso A");

        let pid_a = child_a.id();
        println!("Proceso A iniciado con PID real: {}", pid_a);

        let mut child_a_reader = BufReader::new(child_a.stdout.take().unwrap());
        let mut ready_line_a = String::new();
        loop {
            let mut line = String::new();
            if child_a_reader.read_line(&mut line).expect("Fallo al leer stdout de Proceso A") == 0 {
                break;
            }
            if line.starts_with("MP_STATUS:READY_A") {
                ready_line_a = line;
                break;
            }
        }

        assert!(ready_line_a.starts_with("MP_STATUS:READY_A"), "Proceso A debe reportar READY_A: {}", ready_line_a);
        let parts_a: Vec<&str> = ready_line_a.trim().split(':').collect();
        assert_eq!(parts_a.len(), 5, "Formato READY_A: MP_STATUS:READY_A:PID:SESSION_ID:TOKEN");
        let reported_pid_a: u32 = parts_a[2].parse().unwrap();
        let session_id_a = parts_a[3].to_string();
        let token_a = parts_a[4].to_string();
        assert_eq!(reported_pid_a, pid_a, "El PID reportado por Proceso A debe coincidir con el PID del SO");

        // Comprobar que el archivo de bloqueo existe y está bloqueado
        let lock_file = temp_dir.join("tempera").join("tempera_app.lock");
        assert!(lock_file.exists(), "El archivo de bloqueo físico debe existir");

        // Intentar adquirir desde el proceso coordinador debe fallar con AlreadyRunning
        let coord_lock_res = SingleInstanceLock::acquire(&lock_file);
        assert!(matches!(coord_lock_res, Err(SingleInstanceError::AlreadyRunning)),
            "El bloqueo debe estar retenido exclusivamente por el Proceso A a nivel de kernel");

        // =====================================================================
        // ESCENARIO B: Proceso B intenta iniciar independientemente y es rechazado
        // =====================================================================
        let child_b = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_B")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso B");

        let pid_b = child_b.id();
        println!("Proceso B iniciado con PID real: {} (esperando rechazo)", pid_b);
        assert_ne!(pid_b, pid_a, "Proceso B debe tener un PID de SO diferente al Proceso A");

        let b_output = child_b.wait_with_output().expect("Fallo al esperar Proceso B");
        let b_stdout = String::from_utf8_lossy(&b_output.stdout);
        println!("Proceso B terminó con status: {:?}, stdout: {}", b_output.status, b_stdout.trim());

        assert_eq!(b_output.status.code(), Some(42), "Proceso B debe salir con código 42 al ser rechazado");
        assert!(b_stdout.contains("MP_STATUS:REJECTED_B"), "Proceso B debe reportar REJECTED_B");

        // =====================================================================
        // ESCENARIO C: La sesión activa de A continúa válida tras el intento de B
        // =====================================================================
        let db_file = temp_dir.join("tempera").join("tempera_data.db");
        {
            let mut read_conn = Connection::open(&db_file).expect("Fallo al abrir DB para lectura");
            read_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            let val_res = validate_session(&mut read_conn, &token_a).expect("Fallo al validar sesión de A");
            match val_res {
                SessionValidationResult::Valid { user, .. } => {
                    assert_eq!(user.id, "usr-admin-001");
                    println!("Sesión de Proceso A verificada como 100% VÁLIDA tras intento de B");
                }
                other => panic!("La sesión de A debía permanecer válida, pero fue: {:?}", other),
            }
        }

        // =====================================================================
        // ESCENARIO D: La BD no recibe invalidaciones ni eventos de arranque de B
        // =====================================================================
        {
            let read_conn = Connection::open(&db_file).expect("Fallo al abrir DB");
            read_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            let session_revoked: i64 = read_conn.query_row(
                "SELECT is_revoked FROM user_sessions WHERE id = ?1",
                rusqlite::params![session_id_a],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(session_revoked, 0, "La sesión de A no debe estar revocada");

            let invalidation_count: i64 = read_conn.query_row(
                "SELECT COUNT(*) FROM audit_trail WHERE action = 'PREVIOUS_SESSIONS_INVALIDATED'",
                [],
                |r| r.get(0),
            ).unwrap();
            assert_eq!(invalidation_count, 0, "No debe existir ningún evento de invalidación generado por B");
        }

        // =====================================================================
        // ESCENARIO E: Proceso A termina normalmente y libera el bloqueo
        // =====================================================================
        {
            let stdin_a = child_a.stdin.as_mut().expect("Proceso A stdin");
            writeln!(stdin_a, "EXIT").expect("Fallo al enviar señal de salida a A");
            drop(child_a.stdin.take());
        }

        let a_status = child_a.wait().expect("Fallo al esperar terminación limpia de Proceso A");
        println!("Proceso A terminó limpiamente con status: {:?}", a_status);
        assert!(a_status.success(), "Proceso A debe haber terminado con éxito (código 0)");

        // =====================================================================
        // ESCENARIO F: Proceso C inicia correctamente tras terminar A
        // =====================================================================
        let child_c = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_C")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso C");

        let pid_c = child_c.id();
        println!("Proceso C iniciado con PID real: {}", pid_c);
        let c_output = child_c.wait_with_output().expect("Fallo al esperar Proceso C");
        let c_stdout = String::from_utf8_lossy(&c_output.stdout);
        println!("Proceso C terminó con status: {:?}, stdout: {}", c_output.status, c_stdout.trim());
        assert!(c_output.status.success(), "Proceso C debe adquirir el bloqueo liberado e inicializar exitosamente");
        assert!(c_stdout.contains("MP_STATUS:READY_C"));

        // =====================================================================
        // ESCENARIO G: Proceso A termina abruptamente (SIGKILL); nuevo proceso
        //              adquiere el bloqueo liberado por el OS y recupera huérfanas
        // =====================================================================
        let mut child_abrupt = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_ABRUPT")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso Abrupto");

        let pid_abrupt = child_abrupt.id();
        println!("Proceso Abrupto iniciado con PID real: {}", pid_abrupt);

        let mut abrupt_reader = BufReader::new(child_abrupt.stdout.take().unwrap());
        let mut ready_abrupt_line = String::new();
        loop {
            let mut line = String::new();
            if abrupt_reader.read_line(&mut line).expect("Fallo al leer stdout de Proceso Abrupto") == 0 {
                break;
            }
            if line.starts_with("MP_STATUS:READY_ABRUPT") {
                ready_abrupt_line = line;
                break;
            }
        }
        assert!(ready_abrupt_line.starts_with("MP_STATUS:READY_ABRUPT"), "Fallo al obtener estado de Proceso Abrupto: {}", ready_abrupt_line);
        let parts_abrupt: Vec<&str> = ready_abrupt_line.trim().split(':').collect();
        let session_id_abrupt = parts_abrupt[3].to_string();
        println!("Proceso Abrupto creó sesión activa: {}", session_id_abrupt);

        // MATAR ABRUPTAMENTE al Proceso con SIGKILL (child.kill())
        println!("Enviando SIGKILL a Proceso Abrupto (PID: {})...", pid_abrupt);
        child_abrupt.kill().expect("Fallo al matar Proceso Abrupto");
        let abrupt_status = child_abrupt.wait().expect("Fallo al esperar proceso abrupto");
        println!("Proceso Abrupto terminado por señal OS: {:?}", abrupt_status);

        // Ahora iniciar un nuevo proceso de recuperación
        let child_rec = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_RECOVERY")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso de Recuperación");

        let pid_rec = child_rec.id();
        println!("Proceso de Recuperación iniciado con PID real: {}", pid_rec);
        let rec_output = child_rec.wait_with_output().expect("Fallo al esperar Proceso de Recuperación");
        let rec_stdout = String::from_utf8_lossy(&rec_output.stdout);
        println!("Proceso de Recuperación stdout: {}", rec_stdout.trim());
        assert!(rec_output.status.success(), "Proceso de Recuperación debe inicializar con éxito");
        assert!(rec_stdout.contains("MP_STATUS:RECOVERY_DONE"));

        // Comprobar en base de datos que la sesión de Proceso Abrupto quedó marcada como ORPHANED_UNEXPECTED_SHUTDOWN
        {
            let read_conn = Connection::open(&db_file).expect("Fallo al abrir DB");
            read_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            let (is_revoked, reason): (i64, Option<String>) = read_conn.query_row(
                "SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1",
                rusqlite::params![session_id_abrupt],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap();
            assert_eq!(is_revoked, 1, "La sesión huérfana debe haber sido revocada");
            assert_eq!(reason.as_deref(), Some("ORPHANED_UNEXPECTED_SHUTDOWN"),
                "El motivo de revocación debe ser ORPHANED_UNEXPECTED_SHUTDOWN");
        }

        // =====================================================================
        // ESCENARIO H: Reinicios sucesivos son idempotentes
        // =====================================================================
        let audits_before: i64 = {
            let read_conn = Connection::open(&db_file).expect("Fallo al abrir DB");
            read_conn.query_row("SELECT COUNT(*) FROM audit_trail", [], |r| r.get(0)).unwrap()
        };

        let child_rec2 = Command::new(&exe_path)
            .args(["auth::session_tests::tests::test_multiprocess_worker_entrypoint", "--exact", "--nocapture"])
            .env("TEMPERA_MP_ROLE", "ROLE_RECOVERY_IDEMPOTENT")
            .env("TEMPERA_MP_LOCAL_DIR", &local_dir_str)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Fallo al spawnear Proceso Idempotente");

        let rec2_output = child_rec2.wait_with_output().expect("Fallo al esperar Proceso Idempotente");
        assert!(rec2_output.status.success(), "Reinicio sucesivo debe completar con éxito");

        let audits_after: i64 = {
            let read_conn = Connection::open(&db_file).expect("Fallo al abrir DB");
            read_conn.query_row("SELECT COUNT(*) FROM audit_trail", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(audits_after, audits_before,
            "Reinicio idempotente no debe generar eventos duplicados en auditoría");

        // Validar integridad criptográfica de la cadena de auditoría
        {
            let read_conn = Connection::open(&db_file).expect("Fallo al abrir DB");
            read_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            let chain_report = validate_audit_chain(&read_conn).expect("Fallo al validar audit chain");
            assert!(chain_report.is_valid, "La cadena criptográfica de auditoría debe ser íntegra");
        }

        // Limpieza del directorio temporal de prueba
        let _ = std::fs::remove_dir_all(&temp_dir);
        println!("== FIN PRUEBA MULTIPROCESO A-H: TODOS LOS ESCENARIOS EXITOSOS ==");
    }

    // =========================================================================
    // PROMPT 03B.3A — PRUEBAS DETERMINISTAS DE CONCURRENCIA (Sección 5: A a D)
    // =========================================================================

    // PRUEBA A: Validación en curso es revocada concurrentemente antes de decisión final
    #[test]
    fn test_prompt_03b3a_concurrency_a_revocation_during_validation() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        let user = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: None,
            role: "operator".into(),
            must_change_password: false,
        };

        let session = create_session(&mut setup_conn, &user, None, None).unwrap();
        let token_str = session.token.as_str().to_string();
        drop(setup_conn);

        use std::sync::mpsc::channel;
        let (tx_to_revoker, rx_in_revoker) = channel();
        let (tx_from_revoker, rx_in_validator) = channel();

        let db_path_clone = db_path.clone();
        let token_clone = token_str.clone();

        // Hilo 2: Revocador
        let revoker_handle = thread::spawn(move || {
            let mut conn = Connection::open(&db_path_clone).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

            // Esperar señal de que el validador está en su hook pre-decisión
            rx_in_revoker.recv().unwrap();

            // Revocar la sesión desde esta conexión independiente
            let ok = revoke_session(&mut conn, &token_clone, "MANUAL_LOGOUT").unwrap();
            assert!(ok, "Revocación debe ser exitosa");

            // Avisar al validador que continúe
            tx_from_revoker.send(()).unwrap();
        });

        // Hilo 1: Validador
        let mut val_conn = Connection::open(&db_path).unwrap();
        val_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        let pre_hook = || {
            // Notificar al revocador y esperar que complete
            tx_to_revoker.send(()).unwrap();
            rx_in_validator.recv().unwrap();
        };

        let result = validate_session_with_coordination(&mut val_conn, &token_str, None, Some(&pre_hook))
            .expect("Error al validar con coordinación");

        revoker_handle.join().unwrap();

        // Verificar que la validación fue RECHAZADA porque la sesión fue revocada durante la carrera
        match result {
            SessionValidationResult::Revoked { session_id, reason } => {
                assert_eq!(session_id, session.session_id);
                assert_eq!(reason.as_deref(), Some("MANUAL_LOGOUT"));
            }
            other => panic!("Esperaba que la validación fuera rechazada con Revoked, se obtuvo: {:?}", other),
        }

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // PRUEBA B: Dos validaciones concurrentes no extienden duración absoluta
    #[test]
    fn test_prompt_03b3a_concurrency_b_concurrent_validations_never_extend_absolute() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        let t0 = DateTime::parse_from_rfc3339("2026-11-25T08:00:00Z").unwrap().with_timezone(&Utc);
        let session = create_session_with_coordination(&mut setup_conn, &user, None, None, Some(t0), None).unwrap();
        let token_str = session.token.as_str().to_string();
        drop(setup_conn);

        let t_activity1 = t0 + ChronoDuration::minutes(10);
        let t_activity2 = t0 + ChronoDuration::minutes(12);

        let path1 = db_path.clone();
        let token1 = token_str.clone();
        let handle1 = thread::spawn(move || {
            let mut conn = Connection::open(&path1).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            validate_session_with_coordination(&mut conn, &token1, Some(t_activity1), None).unwrap()
        });

        let path2 = db_path.clone();
        let token2 = token_str.clone();
        let handle2 = thread::spawn(move || {
            let mut conn = Connection::open(&path2).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();
            validate_session_with_coordination(&mut conn, &token2, Some(t_activity2), None).unwrap()
        });

        let res1 = handle1.join().unwrap();
        let res2 = handle2.join().unwrap();

        assert!(matches!(res1, SessionValidationResult::Valid { .. }));
        assert!(matches!(res2, SessionValidationResult::Valid { .. }));

        // Verificar que en la base de datos la expiración absoluta sigue siendo t0 + 8h
        let verify_conn = Connection::open(&db_path).unwrap();
        let expires_at_db: String = verify_conn
            .query_row("SELECT expires_at_utc FROM user_sessions WHERE id = ?1", rusqlite::params![session.session_id], |r| r.get(0))
            .unwrap();
        let expected_abs = (t0 + ChronoDuration::hours(8)).to_rfc3339();
        assert_eq!(expires_at_db, expected_abs, "La expiración absoluta jamás debe alterarse");

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // PRUEBA C: Validación alcanza expiración y persiste motivo correcto
    #[test]
    fn test_prompt_03b3a_concurrency_c_validation_expiration_persists_correct_reason() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        let user = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: None,
            role: "operator".into(),
            must_change_password: false,
        };

        let t0 = DateTime::parse_from_rfc3339("2026-11-25T12:00:00Z").unwrap().with_timezone(&Utc);
        let session = create_session_with_coordination(&mut setup_conn, &user, None, None, Some(t0), None).unwrap();
        let token_str = session.token.as_str().to_string();
        drop(setup_conn);

        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        // Expirar por inactividad
        let t_expired_idle = t0 + ChronoDuration::minutes(15);
        let res_idle = validate_session_with_coordination(&mut conn, &token_str, Some(t_expired_idle), None).unwrap();
        assert!(matches!(res_idle, SessionValidationResult::ExpiredIdle { .. }));

        // Comprobar persistencia del motivo IDLE_TIMEOUT
        let (is_rev, reason): (i64, Option<String>) = conn
            .query_row("SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1", rusqlite::params![session.session_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(is_rev, 1);
        assert_eq!(reason.as_deref(), Some("IDLE_TIMEOUT"));

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // PRUEBA D: Desactivación o cuarentena durante validación rechaza de inmediato
    #[test]
    fn test_prompt_03b3a_concurrency_d_deactivation_during_validation_rejects() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        let user = AuthenticatedUser {
            id: "usr-op-001".into(),
            username: "operador1".into(),
            full_name: "Carlos Operador".into(),
            email: None,
            role: "operator".into(),
            must_change_password: false,
        };

        let session = create_session(&mut setup_conn, &user, None, None).unwrap();
        let token_str = session.token.as_str().to_string();
        drop(setup_conn);

        use std::sync::mpsc::channel;
        let (tx_to_deactivator, rx_in_deactivator) = channel();
        let (tx_from_deactivator, rx_in_validator) = channel();

        let db_path_clone = db_path.clone();

        // Hilo 2: Desactiva al usuario
        let deactivator_handle = thread::spawn(move || {
            let conn = Connection::open(&db_path_clone).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

            rx_in_deactivator.recv().unwrap();

            conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-op-001'", []).unwrap();

            tx_from_deactivator.send(()).unwrap();
        });

        // Hilo 1: Validador
        let mut val_conn = Connection::open(&db_path).unwrap();
        val_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        let pre_hook = || {
            tx_to_deactivator.send(()).unwrap();
            rx_in_validator.recv().unwrap();
        };

        let result = validate_session_with_coordination(&mut val_conn, &token_str, None, Some(&pre_hook))
            .expect("Error en validación");

        deactivator_handle.join().unwrap();

        // Debe ser rechazada como UserInactiveOrQuarantined
        match result {
            SessionValidationResult::UserInactiveOrQuarantined { session_id } => {
                assert_eq!(session_id, session.session_id);
            }
            other => panic!("Esperaba UserInactiveOrQuarantined, se obtuvo: {:?}", other),
        }

        // Comprobar que en BD quedó marcada como USER_DEACTIVATED
        let (is_rev, reason): (i64, Option<String>) = val_conn
            .query_row("SELECT is_revoked, revoked_reason FROM user_sessions WHERE id = ?1", rusqlite::params![session.session_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(is_rev, 1);
        assert_eq!(reason.as_deref(), Some("USER_DEACTIVATED"));

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // =========================================================================
    // PROMPT 03B.3A — CARRERA DE CREACIÓN FRENTE A DESACTIVACIÓN (Sección 6)
    // =========================================================================
    #[test]
    fn test_prompt_03b3a_creation_race_auth_then_deactivation_fails_closed() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        // 1. Verificar credenciales exitosamente
        let auth_res = auth::verify_user_credentials(
            &mut setup_conn,
            "operador1",
            &RawPassword::new("ClaveSegura123!"),
        ).unwrap();

        let auth_user = match auth_res {
            auth::AuthenticationResult::Success(u) => u,
            _ => panic!("Esperaba éxito en verificación de credenciales"),
        };
        drop(setup_conn);

        use std::sync::mpsc::channel;
        let (tx_to_mutator, rx_in_mutator) = channel();
        let (tx_from_mutator, rx_in_creator) = channel();

        let db_path_clone = db_path.clone();

        // Hilo 2: Desactiva la cuenta antes de persistir la sesión
        let mutator_handle = thread::spawn(move || {
            let conn = Connection::open(&db_path_clone).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

            rx_in_mutator.recv().unwrap();

            conn.execute("UPDATE users SET is_active = 0 WHERE id = 'usr-op-001'", []).unwrap();

            tx_from_mutator.send(()).unwrap();
        });

        // Hilo 1: Intentar crear sesión tras pausar
        let mut creator_conn = Connection::open(&db_path).unwrap();
        creator_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        let pre_hook = || {
            tx_to_mutator.send(()).unwrap();
            rx_in_creator.recv().unwrap();
        };

        let create_res = create_session_with_coordination(
            &mut creator_conn,
            &auth_user,
            None,
            None,
            None,
            Some(&pre_hook),
        );

        mutator_handle.join().unwrap();

        // La creación DEBE FALLAR con error de autorización
        assert!(create_res.is_err(), "La creación de sesión debe fallar si la cuenta fue desactivada");

        // Comprobar que en user_sessions NO se creó ninguna fila para el usuario
        let session_count: i64 = creator_conn
            .query_row("SELECT COUNT(*) FROM user_sessions WHERE user_id = 'usr-op-001'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(session_count, 0, "No debe haberse insertado ninguna sesión en la base de datos");

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // =========================================================================
    // PROMPT 03B.3B — CARRERA DE CREACIÓN FRENTE A CUARENTENA CONCURRENTE (Sección 4)
    // =========================================================================
    #[test]
    fn test_prompt_03b3b_creation_race_auth_then_quarantine_fails_closed() {
        let (mut setup_conn, db_path) = create_temp_disk_session_db();

        // 1. Verificar credenciales exitosamente
        let auth_res = auth::verify_user_credentials(
            &mut setup_conn,
            "operador1",
            &RawPassword::new("ClaveSegura123!"),
        ).unwrap();

        let auth_user = match auth_res {
            auth::AuthenticationResult::Success(u) => u,
            _ => panic!("Esperaba éxito en verificación de credenciales"),
        };
        drop(setup_conn);

        use std::sync::mpsc::channel;
        let (tx_to_mutator, rx_in_mutator) = channel();
        let (tx_from_mutator, rx_in_creator) = channel();

        let db_path_clone = db_path.clone();

        // Hilo 2: Conexión SQLite independiente en WAL pone la cuenta en cuarentena
        let mutator_handle = thread::spawn(move || {
            let conn = Connection::open(&db_path_clone).unwrap();
            conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

            rx_in_mutator.recv().unwrap();

            conn.execute(
                "INSERT INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason)
                 VALUES ('usr-op-001', 'operator', 'SUSPICIOUS_CONCURRENT_AUDIT')",
                [],
            ).unwrap();

            tx_from_mutator.send(()).unwrap();
        });

        // Hilo 1: Intentar crear sesión tras pausar
        let mut creator_conn = Connection::open(&db_path).unwrap();
        creator_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        let pre_hook = || {
            tx_to_mutator.send(()).unwrap();
            rx_in_creator.recv().unwrap();
        };

        let create_res = create_session_with_coordination(
            &mut creator_conn,
            &auth_user,
            None,
            None,
            None,
            Some(&pre_hook),
        );

        mutator_handle.join().unwrap();

        // 4. La operación DEBE RECHAZAR la creación con error de autorización
        assert!(create_res.is_err(), "La creación de sesión debe fallar si la cuenta fue puesta en cuarentena");

        // 5. No queda una sesión activa ni un registro parcialmente creado
        let session_count: i64 = creator_conn
            .query_row("SELECT COUNT(*) FROM user_sessions WHERE user_id = 'usr-op-001'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(session_count, 0, "No debe haberse insertado ninguna sesión para un usuario en cuarentena");

        // 6. Verificar que la cadena de auditoría permanece íntegra y válida
        let audit_report = validate_audit_chain(&creator_conn).unwrap();
        assert!(audit_report.is_valid, "La cadena de auditoría debe ser íntegra y válida");

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    // =========================================================================
    // PROMPT 03B.3A — FRONTERAS EXACTAS DE EXPIRACIÓN (Sección 7)
    // =========================================================================
    #[test]
    fn test_prompt_03b3a_exact_boundary_expiration_idle() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        let t0 = DateTime::parse_from_rfc3339("2026-11-25T12:00:00Z").unwrap().with_timezone(&Utc);

        // Caso 1: 14 minutos y 59 segundos de inactividad -> VÁLIDA
        {
            let session1 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            let t_14m59s = t0 + ChronoDuration::seconds(14 * 60 + 59);
            let val = validate_session_with_coordination(&mut conn, session1.token.as_str(), Some(t_14m59s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::Valid { .. }), "14m59s debe ser VÁLIDA");
        }

        // Caso 2: Exactamente 15 minutos (900 segundos) de inactividad -> EXPIRADA (IDLE_TIMEOUT)
        {
            let session2 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            let t_15m00s = t0 + ChronoDuration::minutes(15);
            let val = validate_session_with_coordination(&mut conn, session2.token.as_str(), Some(t_15m00s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::ExpiredIdle { .. }), "Exactamente 15m00s debe ser EXPIRADA");

            // Confirmar que la sesión expirada no puede renovarse
            let val_retry = validate_session_with_coordination(&mut conn, session2.token.as_str(), Some(t_15m00s + ChronoDuration::seconds(10)), None).unwrap();
            assert!(matches!(val_retry, SessionValidationResult::Revoked { .. }), "Sesión expirada no puede renovarse");
        }

        // Caso 3: 15 minutos y 1 segundo (901 segundos) de inactividad -> EXPIRADA (IDLE_TIMEOUT)
        {
            let session3 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            let t_15m01s = t0 + ChronoDuration::seconds(15 * 60 + 1);
            let val = validate_session_with_coordination(&mut conn, session3.token.as_str(), Some(t_15m01s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::ExpiredIdle { .. }), "15m01s debe ser EXPIRADA");
        }
    }

    #[test]
    fn test_prompt_03b3a_exact_boundary_expiration_absolute() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        let t0 = DateTime::parse_from_rfc3339("2026-11-25T08:00:00Z").unwrap().with_timezone(&Utc);

        // Caso 1: 7 horas, 59 minutos y 59 segundos (con actividad periódica reciente) -> VÁLIDA
        {
            let session1 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            // Mantener activa validando cada 10 minutos hasta 7h50m
            for s in 1..=47 {
                let _ = validate_session_with_coordination(&mut conn, session1.token.as_str(), Some(t0 + ChronoDuration::minutes(s * 10)), None).unwrap();
            }
            let t_7h59m59s = t0 + ChronoDuration::hours(7) + ChronoDuration::minutes(59) + ChronoDuration::seconds(59);
            let val = validate_session_with_coordination(&mut conn, session1.token.as_str(), Some(t_7h59m59s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::Valid { .. }), "7h59m59s debe ser VÁLIDA");
        }

        // Caso 2: Exactamente 8 horas (28,800 segundos) -> EXPIRADA (ABSOLUTE_TIMEOUT)
        {
            let session2 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            for s in 1..=47 {
                let _ = validate_session_with_coordination(&mut conn, session2.token.as_str(), Some(t0 + ChronoDuration::minutes(s * 10)), None).unwrap();
            }
            let t_8h00m00s = t0 + ChronoDuration::hours(8);
            let val = validate_session_with_coordination(&mut conn, session2.token.as_str(), Some(t_8h00m00s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::ExpiredAbsolute { .. }), "Exactamente 8h00m00s debe ser EXPIRADA");

            // Confirmar que la sesión no puede renovarse
            let val_retry = validate_session_with_coordination(&mut conn, session2.token.as_str(), Some(t_8h00m00s + ChronoDuration::minutes(1)), None).unwrap();
            assert!(matches!(val_retry, SessionValidationResult::Revoked { .. }), "Sesión con expiración absoluta no puede renovarse");
        }

        // Caso 3: 8 horas y 1 segundo (28,801 segundos) -> EXPIRADA (ABSOLUTE_TIMEOUT)
        {
            let session3 = create_session_with_coordination(&mut conn, &user, None, None, Some(t0), None).unwrap();
            for s in 1..=47 {
                let _ = validate_session_with_coordination(&mut conn, session3.token.as_str(), Some(t0 + ChronoDuration::minutes(s * 10)), None).unwrap();
            }
            let t_8h00m01s = t0 + ChronoDuration::hours(8) + ChronoDuration::seconds(1);
            let val = validate_session_with_coordination(&mut conn, session3.token.as_str(), Some(t_8h00m01s), None).unwrap();
            assert!(matches!(val, SessionValidationResult::ExpiredAbsolute { .. }), "8h00m01s debe ser EXPIRADA");
        }
    }

    // =========================================================================
    // PROMPT 03B.3A — AUDITORÍA E IDEMPOTENCIA (Sección 8)
    // =========================================================================
    #[test]
    fn test_prompt_03b3a_audit_trail_idempotence_and_zero_token_leakage() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        let session = create_session(&mut conn, &user, None, None).unwrap();
        let raw_token = session.token.as_str();

        // 1. Revocación inicial
        let audits_before_rev = conn.query_row("SELECT COUNT(*) FROM audit_trail WHERE entity_id = ?1", rusqlite::params![session.session_id], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(audits_before_rev, 1); // SESSION_CREATED

        revoke_session(&mut conn, raw_token, "MANUAL_LOGOUT").unwrap();
        let audits_after_rev = conn.query_row("SELECT COUNT(*) FROM audit_trail WHERE entity_id = ?1", rusqlite::params![session.session_id], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(audits_after_rev, 2); // SESSION_CREATED + SESSION_REVOKED

        // Revocación repetida (idempotente)
        revoke_session(&mut conn, raw_token, "MANUAL_LOGOUT").unwrap();
        let audits_after_second_rev = conn.query_row("SELECT COUNT(*) FROM audit_trail WHERE entity_id = ?1", rusqlite::params![session.session_id], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(audits_after_second_rev, 2, "Revocación repetida no debe generar eventos duplicados");

        // 2. Comprobar que en audit_trail no existe el token plano ni su hash en ningún texto libre
        let token_hash = hash_session_token(raw_token);
        let audit_texts: Vec<String> = conn.prepare("SELECT COALESCE(previous_state_json, '') || ' ' || COALESCE(new_state_json, '') || ' ' || COALESCE(client_context_json, '') FROM audit_trail").unwrap()
            .query_map([], |r| r.get(0)).unwrap()
            .map(|r| r.unwrap())
            .collect();

        for text in audit_texts {
            assert!(!text.contains(raw_token), "Fuga de token plano en audit_trail");
            assert!(!text.contains(&token_hash), "Fuga de token hash en campos de auditoría");
        }

        // 3. Cadena de auditoría 100% válida
        let report = validate_audit_chain(&conn).unwrap();
        assert!(report.is_valid, "La cadena de auditoría debe ser íntegra");
    }

    // =========================================================================
    // PROMPT 03B.3B — AUDITORÍA INTEGRAL DE NO EXPOSICIÓN DE TOKENS (Sección 3)
    // =========================================================================
    #[test]
    fn test_prompt_03b3b_token_audit_lifecycle_and_non_exposure() {
        let mut conn = create_test_session_db();

        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: None,
            role: "superadmin".into(),
            must_change_password: false,
        };

        // 1. Creación de sesión
        let session = create_session(&mut conn, &user, Some("AUDIT-HOST"), Some("audit-os-user")).unwrap();
        let raw_token = session.token.as_str().to_string();
        let token_hash = hash_session_token(&raw_token);

        // A. Validar que SessionToken implementa Debug redacted
        assert_eq!(format!("{:?}", session.token), "SessionToken([REDACTED])");

        // B. Comprobar que en user_sessions física se almacena session_token_hash (64 hex chars), JAMÁS el token plano
        let (stored_hash, count_raw): (String, i64) = conn.query_row(
            "SELECT session_token_hash, (SELECT COUNT(*) FROM user_sessions WHERE id = ?1 AND (
                user_id LIKE '%' || ?2 || '%' OR
                client_machine_name LIKE '%' || ?2 || '%' OR
                os_user_name LIKE '%' || ?2 || '%'
            )) FROM user_sessions WHERE id = ?1",
            rusqlite::params![session.session_id, raw_token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(stored_hash, token_hash, "El hash almacenado debe ser el SHA-256 del token");
        assert_eq!(stored_hash.len(), 64, "El hash SHA-256 debe tener exactamente 64 caracteres hexadecimales");
        assert_ne!(stored_hash, raw_token, "El hash nunca debe coincidir con el token en texto claro");
        assert_eq!(count_raw, 0, "El token en texto claro jamás debe figurar en ninguna columna de user_sessions");

        // C. Validar sesión: comprobar que validate_session nunca expone el token ni su hash
        let val_res = validate_session(&mut conn, &raw_token).unwrap();
        match val_res {
            SessionValidationResult::Valid { session_id, user: val_user, .. } => {
                assert_eq!(session_id, session.session_id);
                assert_eq!(val_user.id, "usr-admin-001");
                // Comprobar que AuthenticatedUser no contiene campos de token ni hash
                let user_json = serde_json::to_string(&val_user).unwrap();
                assert!(!user_json.contains(&raw_token), "El modelo de usuario no debe contener el token");
                assert!(!user_json.contains(&token_hash), "El modelo de usuario no debe contener el hash");
            }
            other => panic!("Esperaba sesión válida, se obtuvo: {:?}", other),
        }

        // D. Comprobar modelos DTO de IPC: ValidateSessionResponse, LogoutResponse, VerifyCredentialsResponse
        use crate::auth::models::{ValidateSessionResponse, LogoutResponse, VerifyCredentialsResponse};
        let val_dto = ValidateSessionResponse::valid(user.clone().into(), "2026-11-26T20:00:00Z".to_string(), "2026-11-26T12:15:00Z".to_string());
        let val_dto_json = serde_json::to_string(&val_dto).unwrap();
        assert!(!val_dto_json.contains(&raw_token));
        assert!(!val_dto_json.contains(&token_hash));
        assert!(!val_dto_json.contains("session_token"));

        let logout_dto = LogoutResponse::success();
        let logout_dto_json = serde_json::to_string(&logout_dto).unwrap();
        assert!(logout_dto.success);
        assert!(!logout_dto_json.contains(&raw_token));
        assert!(!logout_dto_json.contains(&token_hash));

        let verify_dto = VerifyCredentialsResponse::success(user.clone());
        let verify_dto_json = serde_json::to_string(&verify_dto).unwrap();
        assert!(!verify_dto_json.contains(&raw_token));
        assert!(!verify_dto_json.contains(&token_hash));

        // E. Revocar sesión (logout) y verificar auditoría exhaustiva
        revoke_session(&mut conn, &raw_token, "MANUAL_LOGOUT").unwrap();

        let mut stmt = conn.prepare("SELECT action, entity_id, previous_state_json, new_state_json, reason, client_context_json FROM audit_trail").unwrap();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        }).unwrap();

        for row in rows {
            let (action, entity_id, prev, new_st, reason, ctx) = row.unwrap();
            let all_text = format!("{} {} {} {} {} {}",
                action,
                entity_id,
                prev.unwrap_or_default(),
                new_st.unwrap_or_default(),
                reason.unwrap_or_default(),
                ctx.unwrap_or_default(),
            );
            assert!(!all_text.contains(&raw_token), "Fuga de token plano en audit_trail (acción: {})", action);
            assert!(!all_text.contains(&token_hash), "Fuga de hash en audit_trail (acción: {})", action);
        }

        // F. Verificar cadena criptográfica de auditoría
        let chain_report = validate_audit_chain(&conn).unwrap();
        assert!(chain_report.is_valid, "La cadena de auditoría debe ser 100% íntegra y válida");
    }
}
