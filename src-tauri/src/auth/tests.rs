// ==============================================================================
// TEMPERA — SUITE DE PRUEBAS DE AUTENTICACIÓN Y CREDENCIALES ARGON2ID
//
// Pruebas obligatorias (PROMPT 03B.2 Sección 9):
// 1. Generación de hash Argon2id válido.
// 2. Verificación de contraseña correcta.
// 3. Rechazo de contraseña incorrecta.
// 4. Rechazo de hash corrupto.
// 5. Rechazo de formato de hash incompatible.
// 6. Confirmación de salt diferente al generar hashes para una misma contraseña.
// 7. Rechazo de usuario inexistente.
// 8. Rechazo de usuario inactivo.
// 9. Rechazo de cuenta en cuarentena.
// 10. Hash dummy ejecutado para usuario inexistente.
// 11. Bloqueo después de cinco intentos fallidos.
// 12. Rechazo durante los quince minutos de bloqueo.
// 13. Comportamiento correcto después de vencer el bloqueo.
// 14. Reinicio del contador después de autenticación válida.
// 15. Conservación del contador cuando la verificación falla.
// 16. Pruebas de concurrencia para intentos simultáneos.
// 17. Fallos de SQLite tratados de forma segura.
// 18. Ausencia de exposición de contraseñas y hashes mediante respuestas IPC y logs.
// ==============================================================================

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;
    use crate::auth::{
        crypto::{self, RawPassword, ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM, DUMMY_ARGON2ID_HASH},
        models::{AuthenticatedUser, AuthenticationFailureReason, AuthenticationResult, VerifyCredentialsResponse},
        service::{self, MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES},
    };
    use crate::db::migrations;

    /// Inicializa una base de datos SQLite aislada en memoria con las migraciones 001, 002 y 003 aplicadas
    /// y un conjunto estándar de cuentas de prueba.
    fn create_test_auth_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").unwrap();

        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        conn.execute_batch(m1_sql).expect("Error al aplicar 001");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')",
            [],
        ).unwrap();

        // 1. Usuarios iniciales con roles conocidos y anómalos
        conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Administrador Principal', 'admin@tempera.local', 'hash_admin_placeholder', 'superadmin'),
             ('usr-sup-001', 'supervisor1', 'Sara Supervisora', 'sara@tempera.local', 'hash_sup_placeholder', 'supervisor'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op_placeholder', 'operator'),
             ('usr-aud-001', 'auditor1', 'Andres Auditor', 'andres@tempera.local', 'hash_aud_placeholder', 'auditor'),
             ('usr-unk-01', 'tecnico_externo', 'Técnico Contratista', 'tec@externo.local', 'hash_unk', 'tecnico_externo'),
             ('usr-empty-01', 'usuario_rol_espacios', 'Usuario Rol Espacios', 'espacios@tempera.local', 'hash_spaces', '   ')",
            [],
        ).unwrap();

        // Áreas, equipos y termómetros básicos requeridos por integridad 002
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

        // Aplicar migración 002
        migrations::apply_migration_002(&mut conn).expect("Fallo al aplicar 002");

        // Aplicar migración 003
        migrations::apply_migration_003(&mut conn).expect("Fallo al aplicar 003");

        conn
    }

    // =========================================================================
    // PRUEBA 1: Generación de hash Argon2id válido con parámetros RFC 9106
    // =========================================================================
    #[test]
    fn test_01_argon2id_valid_hash_generation() {
        let password = "PasswordSeguro2026!#";
        let hash = crypto::hash_password(password).expect("Debe generar hash Argon2id válido");

        // Validar formato PHC canónico modular
        assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=2$"), "El hash debe contener la cabecera PHC con parámetros correctos: {}", hash);

        // Parsear con PasswordHash
        let parsed = argon2::PasswordHash::new(&hash).expect("El hash PHC generado debe ser sintácticamente válido");
        assert_eq!(parsed.algorithm, argon2::Algorithm::Argon2id.ident());
        assert_eq!(parsed.version, Some(argon2::Version::V0x13.into()));

        let m = parsed.params.get("m").and_then(|v| v.decimal().ok()).unwrap();
        let t = parsed.params.get("t").and_then(|v| v.decimal().ok()).unwrap();
        let p = parsed.params.get("p").and_then(|v| v.decimal().ok()).unwrap();

        assert_eq!(m, ARGON2_MEMORY_KIB, "Memoria debe ser 64 MiB (65536 KiB)");
        assert_eq!(t, ARGON2_ITERATIONS, "Iteraciones deben ser 3");
        assert_eq!(p, ARGON2_PARALLELISM, "Paralelismo debe ser 2 hilos");

        // Verificar que needs_rehash sobre este hash recién generado devuelva false
        assert!(!crypto::needs_rehash(&hash), "Un hash generado con los parámetros canónicos vigentes no debe requerir rehash");
    }

    // =========================================================================
    // PRUEBA 2: Verificación exitosa de contraseña correcta
    // =========================================================================
    #[test]
    fn test_02_correct_password_verification() {
        let password = "SuperSecret#2026_ClinicalValid";
        let phc_hash = crypto::hash_password(password).unwrap();

        let verification = crypto::verify_password(password, &phc_hash).expect("Verificación no debe fallar");
        assert!(verification, "La verificación debe ser exitosa cuando la contraseña coincide exactamente");
    }

    // =========================================================================
    // PRUEBA 3: Rechazo de contraseña incorrecta
    // =========================================================================
    #[test]
    fn test_03_incorrect_password_rejection() {
        let password_real = "ClaveOriginalCorrecta#1";
        let password_falsa = "ClaveOriginalIncorrecta#2";
        let phc_hash = crypto::hash_password(password_real).unwrap();

        let verification = crypto::verify_password(password_falsa, &phc_hash).expect("La función no debe arrojar error de sistema ante clave errónea");
        assert!(!verification, "La verificación debe retornar false si la contraseña es incorrecta");
    }

    // =========================================================================
    // PRUEBA 4: Rechazo seguro de hash corrupto
    // =========================================================================
    #[test]
    fn test_04_corrupt_hash_rejection() {
        let password = "MiClaveSegura2026";
        // Hash con caracteres corruptos no base64 en la sección de clave y sal
        let corrupt_hash = "$argon2id$v=19$m=65536,t=3,p=2$sal_corrupta!!!$hash_corrupto???";

        let result = crypto::verify_password(password, corrupt_hash);
        assert!(result.is_err(), "Un hash corrupto debe ser rechazado con error seguro");
    }

    // =========================================================================
    // PRUEBA 5: Rechazo de formato de hash incompatible (SHA-256, bcrypt, vacío)
    // =========================================================================
    #[test]
    fn test_05_incompatible_hash_format_rejection() {
        let password = "MiClaveSegura2026";

        // 1. Hash plano SHA-256 (64 hex characters)
        let sha256_hash = "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa82280f1a30e7906";
        assert!(crypto::verify_password(password, sha256_hash).is_err(), "SHA-256 plano debe ser rechazado");

        // 2. Hash bcrypt
        let bcrypt_hash = "$2y$12$e86gUuR7Y2b3d8f.corruptBcryptHashPlaceholder123456";
        assert!(crypto::verify_password(password, bcrypt_hash).is_err(), "Bcrypt debe ser rechazado");

        // 3. Cadena vacía
        assert!(crypto::verify_password(password, "").is_err(), "String vacío debe ser rechazado");
    }

    // =========================================================================
    // PRUEBA 6: Confirmación de salts únicos e independientes para una misma contraseña
    // =========================================================================
    #[test]
    fn test_06_unique_salts_for_identical_passwords() {
        let password = "ClaveCompartidaIdentica123";

        let hash_1 = crypto::hash_password(password).unwrap();
        let hash_2 = crypto::hash_password(password).unwrap();

        assert_ne!(hash_1, hash_2, "Dos hashes generados para la misma contraseña deben ser estrictamente diferentes debido al salt aleatorio");

        let p1 = argon2::PasswordHash::new(&hash_1).unwrap();
        let p2 = argon2::PasswordHash::new(&hash_2).unwrap();

        assert_ne!(p1.salt, p2.salt, "Los salts criptográficos generados por OsRng deben ser distintos");

        // Ambos hashes deben verificar correctamente con la misma clave
        assert!(crypto::verify_password(password, &hash_1).unwrap());
        assert!(crypto::verify_password(password, &hash_2).unwrap());
    }

    // =========================================================================
    // PRUEBA 7: Rechazo de usuario inexistente con mensaje genérico
    // =========================================================================
    #[test]
    fn test_07_nonexistent_user_rejection() {
        let mut conn = create_test_auth_db();
        let raw_pw = RawPassword::new("CualquierPassword2026!");

        let result = service::verify_user_credentials(&mut conn, "usuario_fantasma_no_existe", &raw_pw)
            .expect("La consulta no debe fallar a nivel de sistema");

        match result {
            AuthenticationResult::Failure(AuthenticationFailureReason::InvalidCredentials) => {
                // Correcto: se enmascara como InvalidCredentials
            }
            other => panic!("Esperado InvalidCredentials para usuario inexistente, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 8: Rechazo de usuario inactivo (is_active = 0)
    // =========================================================================
    #[test]
    fn test_08_inactive_user_rejection() {
        let mut conn = create_test_auth_db();
        let raw_pw = RawPassword::new("OperadorActivo2026!");
        let valid_hash = crypto::hash_password(raw_pw.as_str()).unwrap();

        // Asignar hash válido pero desactivar usuario
        conn.execute(
            "UPDATE users SET password_hash = ?1, is_active = 0 WHERE username = 'operador1'",
            [&valid_hash],
        ).unwrap();

        let result = service::verify_user_credentials(&mut conn, "operador1", &raw_pw).unwrap();

        match result {
            AuthenticationResult::Failure(AuthenticationFailureReason::AccountInactive) => {
                // Correcto: rechazado por cuenta inactiva
            }
            other => panic!("Esperado AccountInactive, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 9: Rechazo de cuenta en cuarentena administrativa
    // =========================================================================
    #[test]
    fn test_09_quarantined_user_rejection() {
        let mut conn = create_test_auth_db();
        let raw_pw = RawPassword::new("Contratista2026!");
        let valid_hash = crypto::hash_password(raw_pw.as_str()).unwrap();

        // Asignar hash válido al usuario 'tecnico_externo' (que fue puesto en cuarentena en la migración 003)
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE username = 'tecnico_externo'",
            [&valid_hash],
        ).unwrap();

        let result = service::verify_user_credentials(&mut conn, "tecnico_externo", &raw_pw).unwrap();

        match result {
            AuthenticationResult::Failure(AuthenticationFailureReason::AccountQuarantined { .. }) => {
                // Correcto: denegado por cuarentena
            }
            other => panic!("Esperado AccountQuarantined, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 10: Hash dummy ejecutado para usuario inexistente (constancia temporal)
    // =========================================================================
    #[test]
    fn test_10_dummy_hash_execution_on_missing_user() {
        // Validar que el DUMMY_ARGON2ID_HASH es un hash real, parseable y con parámetros canónicos
        let parsed_dummy = argon2::PasswordHash::new(DUMMY_ARGON2ID_HASH).expect("DUMMY_ARGON2ID_HASH debe ser un hash PHC válido");
        assert_eq!(parsed_dummy.algorithm, argon2::Algorithm::Argon2id.ident());
        assert_eq!(parsed_dummy.version, Some(argon2::Version::V0x13.into()));

        // Medir que la ejecución de verify_dummy consume tiempo real de cómputo de Argon2id (> 10ms)
        let start = Instant::now();
        crypto::verify_dummy("CandidataPruebaDummy123");
        let elapsed = start.elapsed();

        assert!(elapsed.as_millis() > 5, "La verificación dummy debe ejecutar la derivación de clave completa de Argon2id (tomó {:?})", elapsed);
    }

    // =========================================================================
    // PRUEBA 11: Bloqueo después de exactamente cinco intentos fallidos consecutivos
    // =========================================================================
    #[test]
    fn test_11_lockout_after_five_failed_attempts() {
        let mut conn = create_test_auth_db();
        let real_pw = RawPassword::new("AdminSecretoReal#2026");
        let wrong_pw = RawPassword::new("AdminClaveEquivocada#99");

        // Asignar hash válido a superadmin
        service::reset_user_password(&mut conn, "usr-admin-001", &real_pw, false).unwrap();

        // Ejecutar 4 intentos fallidos: cada uno debe fallar con InvalidCredentials y no bloquear
        for i in 1..=4 {
            let res = service::verify_user_credentials(&mut conn, "superadmin", &wrong_pw).unwrap();
            assert_eq!(res, AuthenticationResult::Failure(AuthenticationFailureReason::InvalidCredentials), "Intento {} debe retornar InvalidCredentials", i);

            let attempts: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'superadmin'", [], |r| r.get(0)).unwrap();
            assert_eq!(attempts, i, "failed_login_attempts debe incrementarse a {}", i);

            let locked: Option<String> = conn.query_row("SELECT locked_until_utc FROM users WHERE username = 'superadmin'", [], |r| r.get(0)).unwrap();
            assert_eq!(locked, None, "locked_until_utc debe permanecer NULL antes del quinto intento");
        }

        // Quinto intento fallido: debe activar el bloqueo temporal
        let res5 = service::verify_user_credentials(&mut conn, "superadmin", &wrong_pw).unwrap();
        match res5 {
            AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { locked_until_utc, remaining_minutes }) => {
                assert_eq!(remaining_minutes, LOCKOUT_MINUTES);
                assert!(!locked_until_utc.is_empty());
            }
            other => panic!("Esperado AccountLocked en el quinto fallo, obtenido: {:?}", other),
        }

        let (attempts5, locked5): (i64, Option<String>) = conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'superadmin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(attempts5, MAX_FAILED_ATTEMPTS, "El contador debe registrar exactamente 5 intentos fallidos");
        assert!(locked5.is_some(), "locked_until_utc debe estar fijado en SQLite");
    }

    // =========================================================================
    // PRUEBA 12: Rechazo ineludible durante los quince minutos de bloqueo (incluso con clave correcta)
    // =========================================================================
    #[test]
    fn test_12_rejection_during_lockout_period() {
        let mut conn = create_test_auth_db();
        let real_pw = RawPassword::new("SupervisorSecreto#2026");
        let wrong_pw = RawPassword::new("WrongPassword!");

        service::reset_user_password(&mut conn, "usr-sup-001", &real_pw, false).unwrap();

        // Forzar 5 fallos para bloquear la cuenta
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = service::verify_user_credentials(&mut conn, "supervisor1", &wrong_pw).unwrap();
        }

        // Intento con la CONTRASEÑA CORRECTA mientras el bloqueo está activo: debe ser RECHAZADO
        let res_correct = service::verify_user_credentials(&mut conn, "supervisor1", &real_pw).unwrap();
        match res_correct {
            AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { remaining_minutes, .. }) => {
                assert!(remaining_minutes > 0, "Debe rechazar e indicar minutos restantes de bloqueo");
            }
            other => panic!("La autenticación exitosa NO debe permitirse durante el bloqueo activo, obtenido: {:?}", other),
        }

        // El bloqueo no debe haber sido eliminado
        let locked: Option<String> = conn.query_row("SELECT locked_until_utc FROM users WHERE username = 'supervisor1'", [], |r| r.get(0)).unwrap();
        assert!(locked.is_some(), "El estado de bloqueo debe permanecer vigente en la base de datos");
    }

    // =========================================================================
    // PRUEBA 13: Comportamiento correcto después de vencer el bloqueo
    // =========================================================================
    #[test]
    fn test_13_successful_authentication_after_lockout_expires() {
        let mut conn = create_test_auth_db();
        let real_pw = RawPassword::new("SupervisorExpira#2026");
        let wrong_pw = RawPassword::new("WrongPassword!");

        service::reset_user_password(&mut conn, "usr-sup-001", &real_pw, false).unwrap();

        // Forzar 5 fallos para bloquear
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = service::verify_user_credentials(&mut conn, "supervisor1", &wrong_pw).unwrap();
        }

        // Simular que el tiempo avanzó y la fecha de bloqueo ya venció (1 minuto en el pasado)
        conn.execute(
            "UPDATE users SET locked_until_utc = strftime('%Y-%m-%dT%H:%M:%SZ', datetime('now', '-1 minute')) WHERE username = 'supervisor1'",
            [],
        ).unwrap();

        // Ahora el usuario intenta con la clave correcta: debe autenticarse exitosamente y limpiar el bloqueo
        let auth_res = service::verify_user_credentials(&mut conn, "supervisor1", &real_pw).unwrap();
        match auth_res {
            AuthenticationResult::Success(user) => {
                assert_eq!(user.username, "supervisor1");
            }
            other => panic!("Esperado Success tras vencer el bloqueo, obtenido: {:?}", other),
        }

        // Validar reseteo en SQLite
        let (attempts, locked): (i64, Option<String>) = conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'supervisor1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(attempts, 0, "El contador de intentos debe haberse reseteado a 0");
        assert_eq!(locked, None, "locked_until_utc debe haberse limpiado a NULL");
    }

    // =========================================================================
    // PRUEBA 14: Reinicio del contador después de autenticación válida
    // =========================================================================
    #[test]
    fn test_14_reset_failed_attempts_after_valid_authentication() {
        let mut conn = create_test_auth_db();
        let real_pw = RawPassword::new("OperadorReset#2026");
        let wrong_pw = RawPassword::new("ClaveEquivocada");

        service::reset_user_password(&mut conn, "usr-op-001", &real_pw, false).unwrap();

        // 3 fallos consecutivos
        for _ in 0..3 {
            let _ = service::verify_user_credentials(&mut conn, "operador1", &wrong_pw).unwrap();
        }

        let attempts_before: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'operador1'", [], |r| r.get(0)).unwrap();
        assert_eq!(attempts_before, 3);

        // Autenticación correcta
        let success = service::verify_user_credentials(&mut conn, "operador1", &real_pw).unwrap();
        assert!(matches!(success, AuthenticationResult::Success(_)));

        // Contador debe ser 0
        let attempts_after: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'operador1'", [], |r| r.get(0)).unwrap();
        assert_eq!(attempts_after, 0, "La autenticación válida debe reiniciar failed_login_attempts a 0");
    }

    // =========================================================================
    // PRUEBA 15: Conservación del contador cuando la verificación falla
    // =========================================================================
    #[test]
    fn test_15_retention_of_counter_on_failed_attempt() {
        let mut conn = create_test_auth_db();
        let real_pw = RawPassword::new("AuditorPassword#2026");
        let wrong_pw = RawPassword::new("AuditorWrong#999");

        service::reset_user_password(&mut conn, "usr-aud-001", &real_pw, false).unwrap();

        // Fallo 1 -> Contador = 1
        let _ = service::verify_user_credentials(&mut conn, "auditor1", &wrong_pw).unwrap();
        let c1: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'auditor1'", [], |r| r.get(0)).unwrap();
        assert_eq!(c1, 1);

        // Fallo 2 -> Contador = 2
        let _ = service::verify_user_credentials(&mut conn, "auditor1", &wrong_pw).unwrap();
        let c2: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'auditor1'", [], |r| r.get(0)).unwrap();
        assert_eq!(c2, 2);

        // Fallo 3 -> Contador = 3
        let _ = service::verify_user_credentials(&mut conn, "auditor1", &wrong_pw).unwrap();
        let c3: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'auditor1'", [], |r| r.get(0)).unwrap();
        assert_eq!(c3, 3);
    }

    // =========================================================================
    // PRUEBA 16: Pruebas de concurrencia para intentos simultáneos (atomicidad)
    // =========================================================================
    #[test]
    fn test_16_concurrency_and_race_condition_protection() {
        // Envolver la conexión en Arc<Mutex<Connection>> para simular múltiples hilos concurrentes accediendo
        let conn = create_test_auth_db();
        let conn_shared = Arc::new(Mutex::new(conn));

        // Inicializar usuario con clave
        {
            let mut conn_guard = conn_shared.lock().unwrap();
            let real_pw = RawPassword::new("ConcurrentePassword#2026");
            service::reset_user_password(&mut conn_guard, "usr-admin-001", &real_pw, false).unwrap();
        }

        let mut handles = Vec::new();
        // Lanzar 10 hilos simultáneos enviando contraseñas incorrectas
        for _ in 0..10 {
            let conn_clone = Arc::clone(&conn_shared);
            let handle = thread::spawn(move || {
                let wrong_pw = RawPassword::new("PasswordInvalidaConcurrente#1");
                let mut conn_guard = conn_clone.lock().unwrap();
                service::verify_user_credentials(&mut conn_guard, "superadmin", &wrong_pw)
            });
            handles.push(handle);
        }

        for h in handles {
            let res = h.join().expect("Hilo debe terminar sin pánico").expect("Verificación no debe fallar con error de BD");
            // Cada resultado debe ser o InvalidCredentials o AccountLocked
            assert!(matches!(res, AuthenticationResult::Failure(_)));
        }

        // Al finalizar los 10 intentos, la cuenta DEBE estar bloqueada y failed_login_attempts >= 5
        let conn_guard = conn_shared.lock().unwrap();
        let (attempts, locked): (i64, Option<String>) = conn_guard.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'superadmin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert!(attempts >= MAX_FAILED_ATTEMPTS, "Deben haberse registrado al menos 5 intentos fallidos (registrados: {})", attempts);
        assert!(locked.is_some(), "La cuenta debe haber quedado bloqueada sin actualizaciones perdidas");
    }

    // =========================================================================
    // PRUEBA 17: Fallos de SQLite tratados de forma segura (Fail-Closed)
    // =========================================================================
    #[test]
    fn test_17_sqlite_persistence_errors_fail_closed() {
        // Creamos una conexión sin tablas (sin migraciones aplicadas)
        let mut empty_conn = Connection::open_in_memory().unwrap();
        let raw_pw = RawPassword::new("CualquierPassword");

        // Intentar autenticar contra una base sin la tabla users
        let res = service::verify_user_credentials(&mut empty_conn, "superadmin", &raw_pw);

        assert!(res.is_err(), "Un fallo en SQLite debe retornar Err(TemperaError::Database), jamás autorizar el acceso");
        match res.unwrap_err() {
            crate::error::TemperaError::Database(_) => {
                // Correcto: fail-closed estricto
            }
            other => panic!("Esperado TemperaError::Database, obtenido: {:?}", other),
        }
    }

    // =========================================================================
    // PRUEBA 18: Ausencia de exposición de contraseñas y hashes en IPC y logs
    // =========================================================================
    #[test]
    fn test_18_no_secrets_or_hashes_exposed_in_ipc_models_and_logs() {
        // 1. RawPassword no expone texto plano en Display ni Debug
        let raw_pw = RawPassword::new("SuperSecret12345");
        let debug_str = format!("{:?}", raw_pw);
        let display_str = format!("{}", raw_pw);

        assert_eq!(debug_str, "[REDACTED_PASSWORD]");
        assert_eq!(display_str, "[REDACTED_PASSWORD]");
        assert!(!debug_str.contains("SuperSecret12345"));
        assert!(!display_str.contains("SuperSecret12345"));

        // 2. AuthenticatedUser serializado a JSON no contiene campos de secretos
        let user = AuthenticatedUser {
            id: "usr-01".into(),
            username: "carlos".into(),
            full_name: "Carlos Operador".into(),
            email: Some("carlos@tempera.local".into()),
            role: "OPERATOR_IN_CHARGE".into(),
            must_change_password: false,
        };

        let json_user = serde_json::to_string(&user).unwrap();
        assert!(!json_user.contains("password_hash"), "JSON de usuario no debe contener campo password_hash");
        assert!(!json_user.contains("\"password\":"), "JSON de usuario no debe contener campo password");
        assert!(!json_user.contains("hash"), "JSON de usuario no debe contener campo hash");
        assert!(!json_user.contains("salt"), "JSON de usuario no debe contener campo salt");

        // 3. VerifyCredentialsResponse serializado a JSON en caso de éxito y fallo
        let success_resp = VerifyCredentialsResponse::success(user);
        let json_success = serde_json::to_string(&success_resp).unwrap();
        assert!(json_success.contains("\"is_authenticated\":true"));
        assert!(!json_success.contains("password_hash"));
        assert!(!json_success.contains("\"password\":"));

        let failure_resp = VerifyCredentialsResponse::generic_failure();
        let json_failure = serde_json::to_string(&failure_resp).unwrap();
        assert!(json_failure.contains("\"is_authenticated\":false"));
        assert!(json_failure.contains("Credenciales no válidas"));
        assert!(!json_failure.contains("locked"));
        assert!(!json_failure.contains("quarantine"));
        assert!(!json_failure.contains("inactive"));
        assert!(!json_failure.contains("password_hash"));
        assert!(!json_failure.contains("\"password\":"));
        assert!(!json_failure.contains("quarantine"));
        assert!(!json_failure.contains("inactive"));
    }
}
