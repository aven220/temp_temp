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
        assert!(!json_success.contains("\"role\":"), "VerifyCredentialsResponse no debe exponer role");
        assert!(!json_success.contains("\"id\":"), "VerifyCredentialsResponse no debe exponer UUID id interno");

        let failure_resp = VerifyCredentialsResponse::generic_failure();
        let json_failure = serde_json::to_string(&failure_resp).unwrap();
        assert!(json_failure.contains("\"is_authenticated\":false"));
        assert!(json_failure.contains("Credenciales no válidas"));
        assert!(!json_failure.contains("locked"));
        assert!(!json_failure.contains("quarantine"));
        assert!(!json_failure.contains("inactive"));
        assert!(!json_failure.contains("password_hash"));
        assert!(!json_failure.contains("\"password\":"));
    }

    // =========================================================================
    // PRUEBA 19: Unificación de respuestas IPC y prevención de enumeración (Sección 3)
    // =========================================================================
    #[test]
    fn test_19_ipc_uniform_rejection_across_all_failure_causes() {
        let mut conn = create_test_auth_db();
        let valid_pw = RawPassword::new("ClaveValidaSuper#2026");
        let wrong_pw = RawPassword::new("ClaveEquivocada#999");

        service::reset_user_password(&mut conn, "usr-admin-001", &valid_pw, false).unwrap();

        // 1. Caso A: Usuario inexistente
        let res_missing = service::verify_user_credentials(&mut conn, "usuario_inexistente_999", &wrong_pw).unwrap();
        let ipc_missing = match res_missing {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // 2. Caso B: Contraseña incorrecta
        let res_wrong_pw = service::verify_user_credentials(&mut conn, "superadmin", &wrong_pw).unwrap();
        let ipc_wrong_pw = match res_wrong_pw {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // 3. Caso C: Usuario inactivo
        conn.execute("UPDATE users SET is_active = 0 WHERE username = 'operador1'", []).unwrap();
        let res_inactive = service::verify_user_credentials(&mut conn, "operador1", &valid_pw).unwrap();
        let ipc_inactive = match res_inactive {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // 4. Caso D: Cuenta en cuarentena
        let res_quarantined = service::verify_user_credentials(&mut conn, "tecnico_externo", &valid_pw).unwrap();
        let ipc_quarantined = match res_quarantined {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // 5. Caso E: Usuario sin contraseña Argon2id inicializada (placeholder en hash)
        let res_uninit = service::verify_user_credentials(&mut conn, "auditor1", &valid_pw).unwrap();
        let ipc_uninit = match res_uninit {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // 6. Caso F: Cuenta bloqueada
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = service::verify_user_credentials(&mut conn, "superadmin", &wrong_pw).unwrap();
        }
        let res_locked = service::verify_user_credentials(&mut conn, "superadmin", &valid_pw).unwrap();
        let ipc_locked = match res_locked {
            AuthenticationResult::Success(u) => VerifyCredentialsResponse::success(u),
            AuthenticationResult::Failure(_) => VerifyCredentialsResponse::generic_failure(),
        };

        // Todos los 6 casos deben ser idénticos al serializarse a JSON
        let json_missing = serde_json::to_string(&ipc_missing).unwrap();
        let json_wrong_pw = serde_json::to_string(&ipc_wrong_pw).unwrap();
        let json_inactive = serde_json::to_string(&ipc_inactive).unwrap();
        let json_quarantined = serde_json::to_string(&ipc_quarantined).unwrap();
        let json_uninit = serde_json::to_string(&ipc_uninit).unwrap();
        let json_locked = serde_json::to_string(&ipc_locked).unwrap();

        assert_eq!(json_missing, json_wrong_pw, "Respuesta para inexistente y clave errónea deben ser idénticas");
        assert_eq!(json_wrong_pw, json_inactive, "Respuesta para clave errónea e inactivo deben ser idénticas");
        assert_eq!(json_inactive, json_quarantined, "Respuesta para inactivo y cuarentena deben ser idénticas");
        assert_eq!(json_quarantined, json_uninit, "Respuesta para cuarentena y no inicializado deben ser idénticas");
        assert_eq!(json_uninit, json_locked, "Respuesta para no inicializado y bloqueado deben ser idénticas");

        // El contenido debe ser neutral y no discriminatorio
        assert_eq!(json_missing, "{\"is_authenticated\":false,\"user\":null,\"error_message\":\"Credenciales no válidas o acceso restringido.\"}");
    }

    // =========================================================================
    // PRUEBA 20: Concurrencia real sobre SQLite respaldado por archivo con conexiones independientes (Sección 5)
    // =========================================================================
    #[test]
    fn test_20_real_file_backed_sqlite_concurrency_with_independent_connections() {
        // 1. Crear base de datos temporal respaldada por archivo físico en disco
        let temp_dir = std::env::temp_dir();
        let db_file_name = format!("tempera_test_concurrency_{}.db", uuid::Uuid::new_v4());
        let db_path = temp_dir.join(db_file_name);

        {
            let mut setup_conn = Connection::open(&db_path).unwrap();
            setup_conn.execute_batch("
                PRAGMA journal_mode = WAL;
                PRAGMA busy_timeout = 5000;
                PRAGMA foreign_keys = ON;
                PRAGMA synchronous = NORMAL;
            ").unwrap();

            let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
            setup_conn.execute_batch(m1_sql).unwrap();
            setup_conn.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')", []).unwrap();

            setup_conn.execute(
                "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
                 ('usr-admin-001', 'superadmin', 'Admin Concurrente', 'admin@tempera.local', 'hash_admin', 'superadmin'),
                 ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op', 'operator')",
                [],
            ).unwrap();

            setup_conn.execute("INSERT INTO areas (id, name, code, description) VALUES ('area-01', 'Farmacia', 'AR-01', 'Desc')", []).unwrap();
            setup_conn.execute("INSERT INTO equipment (id, area_id, name, code, brand, model, equipment_type) VALUES ('eq-01', 'area-01', 'Nevera', 'EQ-01', 'Brand', 'Model', 'refrigerator')", []).unwrap();
            setup_conn.execute("INSERT INTO thermometers (id, equipment_id, name, code, location_in_equipment, temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit) VALUES ('th-01', 'eq-01', 'Sonda', 'TH-01', 'top', 2.0, 3.0, 7.0, 8.0, 'C')", []).unwrap();

            migrations::apply_migration_002(&mut setup_conn).unwrap();
            migrations::apply_migration_003(&mut setup_conn).unwrap();

            let valid_pw = RawPassword::new("AdminConcurrente#2026");
            service::reset_user_password(&mut setup_conn, "usr-admin-001", &valid_pw, false).unwrap();
        }

        // 2. Lanzar 10 hilos simultáneos independientes. Cada hilo abre su PROPIA conexión a db_path
        let mut handles = Vec::new();
        for _ in 0..10 {
            let path_clone = db_path.clone();
            let handle = thread::spawn(move || {
                let mut conn = Connection::open(&path_clone).expect("Fallo al abrir conexión independiente a SQLite");
                conn.execute_batch("
                    PRAGMA journal_mode = WAL;
                    PRAGMA busy_timeout = 5000;
                    PRAGMA foreign_keys = ON;
                    PRAGMA synchronous = NORMAL;
                ").unwrap();

                let wrong_pw = RawPassword::new("ClaveErroneaConcurrente#99");
                service::verify_user_credentials(&mut conn, "superadmin", &wrong_pw)
            });
            handles.push(handle);
        }

        // 3. Recoger resultados: ninguno debe provocar pánico ni corrupción
        for h in handles {
            let res = h.join().expect("Hilo no debe entrar en pánico").expect("Transacción no debe abortar");
            assert!(matches!(res, AuthenticationResult::Failure(_)));
        }

        // 4. Conexión de verificación final sobre el archivo físico de SQLite
        let mut verify_conn = Connection::open(&db_path).unwrap();
        verify_conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();

        let (attempts, locked): (i64, Option<String>) = verify_conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'superadmin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        // 5. Verificar que se registraron los 10 intentos y la cuenta quedó bloqueada
        assert_eq!(attempts, 10, "Deben haberse registrado exactamente 10 intentos fallidos sin actualizaciones perdidas");
        assert!(locked.is_some(), "La cuenta debe quedar bloqueada en locked_until_utc");

        // 6. Verificar que intento con contraseña correcta mientras está bloqueado es RECHAZADO
        let valid_pw = RawPassword::new("AdminConcurrente#2026");
        let res_during_lock = service::verify_user_credentials(&mut verify_conn, "superadmin", &valid_pw).unwrap();
        assert!(matches!(res_during_lock, AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { .. })));

        // 7. Limpiar archivo de base de datos temporal
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    // =========================================================================
    // PRUEBA 21: Combinación concurrente de intentos correctos e incorrectos (Sección 5)
    // =========================================================================
    #[test]
    fn test_21_concurrent_mixed_correct_and_incorrect_logins() {
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("tempera_test_mixed_{}.db", uuid::Uuid::new_v4()));

        {
            let mut setup_conn = Connection::open(&db_path).unwrap();
            setup_conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();

            let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
            setup_conn.execute_batch(m1_sql).unwrap();
            setup_conn.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')", []).unwrap();

            setup_conn.execute(
                "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
                 ('usr-admin-001', 'superadmin', 'Admin Mixed', 'admin@tempera.local', 'hash_admin', 'superadmin')",
                [],
            ).unwrap();
            setup_conn.execute("INSERT INTO areas (id, name, code, description) VALUES ('area-01', 'Farmacia', 'AR-01', 'Desc')", []).unwrap();
            setup_conn.execute("INSERT INTO equipment (id, area_id, name, code, brand, model, equipment_type) VALUES ('eq-01', 'area-01', 'Nevera', 'EQ-01', 'Brand', 'Model', 'refrigerator')", []).unwrap();
            setup_conn.execute("INSERT INTO thermometers (id, equipment_id, name, code, location_in_equipment, temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit) VALUES ('th-01', 'eq-01', 'Sonda', 'TH-01', 'top', 2.0, 3.0, 7.0, 8.0, 'C')", []).unwrap();

            migrations::apply_migration_002(&mut setup_conn).unwrap();
            migrations::apply_migration_003(&mut setup_conn).unwrap();

            let valid_pw = RawPassword::new("ClaveValidaMixed#2026");
            service::reset_user_password(&mut setup_conn, "usr-admin-001", &valid_pw, false).unwrap();
        }

        // Lanzar 2 hilos con clave correcta y 2 hilos con clave incorrecta
        let mut handles = Vec::new();
        for i in 0..4 {
            let path_clone = db_path.clone();
            let is_correct = i % 2 == 0;
            let handle = thread::spawn(move || {
                let mut conn = Connection::open(&path_clone).unwrap();
                conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
                let pw = if is_correct {
                    RawPassword::new("ClaveValidaMixed#2026")
                } else {
                    RawPassword::new("ClaveInvalidaMixed#999")
                };
                service::verify_user_credentials(&mut conn, "superadmin", &pw)
            });
            handles.push(handle);
        }

        for h in handles {
            let res = h.join().expect("Hilo no debe fallar").expect("Operación debe completar");
            match res {
                AuthenticationResult::Success(_) | AuthenticationResult::Failure(_) => {}
            }
        }

        let verify_conn = Connection::open(&db_path).unwrap();
        let integrity: String = verify_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "La base de datos SQLite debe permanecer 100% íntegra");

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    // =========================================================================
    // PRUEBA 22: Control de consumo de recursos Argon2id y límite de concurrencia (Sección 6)
    // =========================================================================
    #[test]
    fn test_22_argon2_resource_limiter_bounded_concurrency() {
        use std::time::Duration;
        use crate::auth::crypto::Argon2ResourceLimiter;

        // 1. Instanciar un limitador con capacidad máxima de 2 permisos
        let limiter = Argon2ResourceLimiter::new(2);
        assert_eq!(limiter.active_operations(), 0);

        // 2. Adquirir permiso 1
        let permit_1 = limiter.acquire_permit(Duration::from_millis(500)).expect("Debe adquirir permiso 1");
        assert_eq!(limiter.active_operations(), 1);

        // 3. Adquirir permiso 2 (capacidad al 100%)
        let permit_2 = limiter.acquire_permit(Duration::from_millis(500)).expect("Debe adquirir permiso 2");
        assert_eq!(limiter.active_operations(), 2);

        // 4. Intentar adquirir un tercer permiso con timeout corto de 50ms: debe ser RECHAZADO por saturación
        let timeout_result = limiter.acquire_permit(Duration::from_millis(50));
        assert!(timeout_result.is_err(), "Debe rechazar la adquisición del tercer permiso cuando se agota la capacidad");
        let err_msg = timeout_result.unwrap_err().to_string();
        assert!(err_msg.contains("Capacidad de procesamiento criptográfico temporalmente saturada"), "Mensaje debe indicar saturación segura: {}", err_msg);

        // 5. Liberar permiso 1 (simulando finalización de cómputo)
        drop(permit_1);
        assert_eq!(limiter.active_operations(), 1);

        // 6. Ahora la adquisición de un nuevo permiso debe tener éxito inmediato
        let permit_3 = limiter.acquire_permit(Duration::from_millis(500)).expect("Debe adquirir permiso al liberarse una ranura");
        assert_eq!(limiter.active_operations(), 2);

        drop(permit_2);
        drop(permit_3);
        assert_eq!(limiter.active_operations(), 0);
    }

    // =========================================================================
    // PRUEBA 23: Protección de cuentas en cuarentena ante restablecimiento y desbloqueo (Sección 7)
    // =========================================================================
    #[test]
    fn test_23_quarantine_protection_on_administrative_functions() {
        let mut conn = create_test_auth_db();
        let new_pw = RawPassword::new("NuevaClaveContratista#2026");

        // 1. Intentar resetear contraseña de usuario en cuarentena ('usr-unk-01')
        let reset_result = service::reset_user_password(&mut conn, "usr-unk-01", &new_pw, false);
        assert!(reset_result.is_err(), "reset_user_password debe rechazar cuentas en cuarentena");
        let err_msg = reset_result.unwrap_err().to_string();
        assert!(err_msg.contains("cuarentena administrativa"), "Error debe indicar prohibición de cuarentena: {}", err_msg);

        // 2. Intentar desbloquear usuario en cuarentena
        let unlock_result = service::unlock_user_account(&mut conn, "usr-unk-01");
        assert!(unlock_result.is_err(), "unlock_user_account debe rechazar cuentas en cuarentena");
        let err_unlock = unlock_result.unwrap_err().to_string();
        assert!(err_unlock.contains("cuarentena administrativa"), "Error debe indicar prohibición de cuarentena: {}", err_unlock);

        // 3. Confirmar que la cuenta en SQLite sigue intacta y en cuarentena
        let role: String = conn.query_row("SELECT role FROM users WHERE id = 'usr-unk-01'", [], |r| r.get(0)).unwrap();
        assert_eq!(role, "HISTORICAL_UNKNOWN_ROLE");
    }

    // =========================================================================
    // PRUEBA 24: Aislamiento estricto de comandos IPC y ausencia de endpoints admin no autorizados (Sección 9)
    // =========================================================================
    #[test]
    fn test_24_ipc_command_isolation_and_no_admin_exposure() {
        // Confirmar que el resumen sanitizado no contiene ID ni role
        let user = AuthenticatedUser {
            id: "usr-admin-001".into(),
            username: "superadmin".into(),
            full_name: "Administrador Principal".into(),
            email: Some("admin@tempera.local".into()),
            role: "SUPERADMIN".into(),
            must_change_password: true,
        };

        let summary = crate::auth::models::VerifiedUserSummary::from(user);
        let json_summary = serde_json::to_string(&summary).unwrap();

        assert_eq!(json_summary, "{\"username\":\"superadmin\",\"full_name\":\"Administrador Principal\",\"must_change_password\":true}");
        assert!(!json_summary.contains("SUPERADMIN"), "El rol no debe exponerse en el resumen de autenticación");
        assert!(!json_summary.contains("usr-admin-001"), "El identificador interno de usuario no debe exponerse");
    }

    fn setup_physical_test_db(db_path: &std::path::Path) -> Connection {
        let mut setup_conn = Connection::open(db_path).unwrap();
        setup_conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
        let m1_sql = include_str!("../../migrations/001_initial_schema.sql");
        setup_conn.execute_batch(m1_sql).unwrap();
        setup_conn.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (1, '001_initial_schema', 'chk-v1')", []).unwrap();

        setup_conn.execute(
            "INSERT INTO users (id, username, full_name, email, password_hash, role) VALUES 
             ('usr-admin-001', 'superadmin', 'Admin Concurrente', 'admin@tempera.local', 'hash_admin', 'superadmin'),
             ('usr-op-001', 'operador1', 'Carlos Operador', 'carlos@tempera.local', 'hash_op', 'operator')",
            [],
        ).unwrap();

        setup_conn.execute("INSERT INTO areas (id, name, code, description) VALUES ('area-01', 'Farmacia', 'AR-01', 'Desc')", []).unwrap();
        setup_conn.execute("INSERT INTO equipment (id, area_id, name, code, brand, model, equipment_type) VALUES ('eq-01', 'area-01', 'Nevera', 'EQ-01', 'Brand', 'Model', 'refrigerator')", []).unwrap();
        setup_conn.execute("INSERT INTO thermometers (id, equipment_id, name, code, location_in_equipment, temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit) VALUES ('th-01', 'eq-01', 'Sonda', 'TH-01', 'top', 2.0, 3.0, 7.0, 8.0, 'C')", []).unwrap();

        migrations::apply_migration_002(&mut setup_conn).unwrap();
        migrations::apply_migration_003(&mut setup_conn).unwrap();
        setup_conn
    }

    // =========================================================================
    // PRUEBA 25 (Prueba A Obligatoria - Prompt 03B.2B Sección 4):
    // Bloqueo mientras se calcula una contraseña correcta.
    // 1. Dejar la cuenta con cuatro intentos fallidos.
    // 2. Iniciar una autenticación correcta.
    // 3. Pausar el flujo después de verificar la contraseña y antes de la decisión final.
    // 4. Ejecutar un quinto intento incorrecto desde otra conexión.
    // 5. Confirmar que la cuenta queda bloqueada.
    // 6. Reanudar la autenticación correcta.
    // 7. Verificar que el resultado es rechazado (AccountLocked).
    // 8. Verificar que el bloqueo continúa activo y los contadores no se resetearon.
    // =========================================================================
    #[test]
    fn test_25_lockout_during_active_password_computation_rejects_and_preserves_lock() {
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("tempera_test_p25_{}.db", uuid::Uuid::new_v4()));

        // Configuración inicial de la base de datos física
        {
            let mut setup_conn = setup_physical_test_db(&db_path);
            let valid_pw = RawPassword::new("ClaveValidaTest25#2026");
            service::reset_user_password(&mut setup_conn, "usr-op-001", &valid_pw, false).unwrap();

            // 1. Dejar la cuenta con 4 intentos fallidos
            setup_conn.execute(
                "UPDATE users SET failed_login_attempts = 4, locked_until_utc = NULL WHERE username = 'operador1'",
                [],
            ).unwrap();
        }

        // Canales de coordinación determinista
        let (tx_paused, rx_paused) = std::sync::mpsc::channel();
        let (tx_resume, rx_resume) = std::sync::mpsc::channel();

        let db_path_thread1 = db_path.clone();
        let db_path_thread2 = db_path.clone();

        // 2. Iniciar autenticación correcta en Hilo 1 con hook de pausa
        let handle1 = thread::spawn(move || {
            let mut conn1 = Connection::open(&db_path_thread1).unwrap();
            conn1.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            let valid_pw = RawPassword::new("ClaveValidaTest25#2026");

            // 3. Pausar el flujo después de verificar la contraseña y antes de la decisión final
            let hook = move || {
                tx_paused.send(()).unwrap();
                rx_resume.recv().unwrap();
            };

            service::verify_user_credentials_with_coordination(
                &mut conn1,
                "operador1",
                &valid_pw,
                Some(&hook),
                None,
            )
        });

        // 4. Esperar a que Hilo 1 termine de verificar la contraseña y se pause
        rx_paused.recv().expect("Hilo 1 debe alcanzar el punto de coordinación post-hash");

        // Ejecutar un quinto intento incorrecto desde Hilo 2 con conexión SQLite independiente
        let handle2 = thread::spawn(move || {
            let mut conn2 = Connection::open(&db_path_thread2).unwrap();
            conn2.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            let wrong_pw = RawPassword::new("ClaveIncorrectaIntento5!");
            service::verify_user_credentials(&mut conn2, "operador1", &wrong_pw)
        });

        let res2 = handle2.join().unwrap().unwrap();
        assert!(matches!(res2, AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { .. })),
            "El 5to intento fallido debe bloquear la cuenta");

        // 5. Confirmar que la cuenta quedó bloqueada en SQLite antes de reanudar Hilo 1
        {
            let verify_conn = Connection::open(&db_path).unwrap();
            let (attempts, locked): (i64, Option<String>) = verify_conn.query_row(
                "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'operador1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap();
            assert_eq!(attempts, 5);
            assert!(locked.is_some(), "La cuenta debe estar bloqueada en disco");
        }

        // 6. Reanudar Hilo 1 para que ejecute su decisión final atómica
        tx_resume.send(()).unwrap();

        // 7. Verificar que el resultado de Hilo 1 es RECHAZADO a pesar de tener la clave correcta
        let res1 = handle1.join().unwrap().unwrap();
        match res1 {
            AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { locked_until_utc, remaining_minutes }) => {
                assert!(remaining_minutes > 0, "Debe rechazar con minutos restantes de bloqueo");
                assert!(!locked_until_utc.is_empty(), "Debe reportar fecha de bloqueo activa");
            }
            other => panic!("Esperado rechazo AccountLocked por carrera con bloqueo, pero se obtuvo: {:?}", other),
        }

        // 8. Verificar que el bloqueo continúa activo y los contadores NO fueron reseteados
        {
            let verify_conn = Connection::open(&db_path).unwrap();
            let (attempts, locked): (i64, Option<String>) = verify_conn.query_row(
                "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'operador1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap();
            assert_eq!(attempts, 5, "Los intentos no deben haberse reseteado a 0");
            assert!(locked.is_some(), "El bloqueo debe seguir activo en la base de datos");
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    // =========================================================================
    // PRUEBA 26 (Prueba B Obligatoria - Prompt 03B.2B Sección 4):
    // Varios intentos incorrectos simultáneos con conexiones SQLite independientes.
    // =========================================================================
    #[test]
    fn test_26_ten_concurrent_failed_attempts_with_independent_file_connections() {
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("tempera_test_p26_{}.db", uuid::Uuid::new_v4()));

        {
            let mut setup_conn = setup_physical_test_db(&db_path);
            let valid_pw = RawPassword::new("ClaveValidaTest26#2026");
            service::reset_user_password(&mut setup_conn, "usr-op-001", &valid_pw, false).unwrap();
        }

        // Lanzar 10 hilos independientes concurrentes
        let mut handles = Vec::new();
        for _ in 0..10 {
            let path_clone = db_path.clone();
            let handle = thread::spawn(move || {
                let mut conn = Connection::open(&path_clone).unwrap();
                conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
                let wrong_pw = RawPassword::new("ClaveErroneaP26#999");
                service::verify_user_credentials(&mut conn, "operador1", &wrong_pw)
            });
            handles.push(handle);
        }

        for h in handles {
            let res = h.join().expect("Hilo no debe entrar en pánico").expect("Transacción no debe abortar");
            assert!(matches!(res, AuthenticationResult::Failure(_)));
        }

        let verify_conn = Connection::open(&db_path).unwrap();
        let (attempts, locked): (i64, Option<String>) = verify_conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'operador1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(attempts, 10, "Deben haberse registrado exactamente 10 intentos sin lost updates");
        assert!(locked.is_some(), "La cuenta debe quedar bloqueada tras alcanzar el umbral");

        let integrity: String = verify_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "La base SQLite debe permanecer íntegra");

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    // =========================================================================
    // PRUEBA 27 (Prueba C Obligatoria - Prompt 03B.2B Sección 4):
    // Autenticación correcta concurrente con intentos incorrectos:
    // El bloqueo prevalece sobre lecturas iniciales obsoletas.
    // =========================================================================
    #[test]
    fn test_27_concurrent_mixed_logins_lockout_prevales_over_stale_read() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("tempera_test_p27_{}.db", uuid::Uuid::new_v4()));

        {
            let mut setup_conn = setup_physical_test_db(&db_path);
            let valid_pw = RawPassword::new("ClaveValidaTest27#2026");
            service::reset_user_password(&mut setup_conn, "usr-op-001", &valid_pw, false).unwrap();

            // Dejar la cuenta con 4 intentos fallidos previos
            setup_conn.execute("UPDATE users SET failed_login_attempts = 4 WHERE username = 'operador1'", []).unwrap();
        }

        // Coordinación para provocar expresamente la condición de carrera:
        // Los hilos con clave correcta inician primero cuando la cuenta aún NO está bloqueada,
        // pero se pausan tras computar el hash. En ese instante, el intento incorrecto
        // bloquea la cuenta alcanzando 5 fallos. Al reanudarse, ningún intento correcto puede
        // eliminar el bloqueo.
        let (tx_paused, rx_paused) = std::sync::mpsc::channel();
        let (tx_resume, rx_resume) = std::sync::mpsc::channel();
        let rx_resume = Arc::new(Mutex::new(rx_resume));
        let paused_count = Arc::new(AtomicUsize::new(0));

        let num_correct_threads = 2;
        let mut correct_handles = Vec::new();

        for _ in 0..num_correct_threads {
            let path_clone = db_path.clone();
            let tx_p = tx_paused.clone();
            let rx_r = Arc::clone(&rx_resume);
            let p_count = Arc::clone(&paused_count);

            let handle = thread::spawn(move || {
                let mut conn = Connection::open(&path_clone).unwrap();
                conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
                let valid_pw = RawPassword::new("ClaveValidaTest27#2026");

                let hook = move || {
                    let c = p_count.fetch_add(1, Ordering::SeqCst) + 1;
                    if c == num_correct_threads {
                        tx_p.send(()).unwrap();
                    }
                    let rx_lock = rx_r.lock().unwrap();
                    let _ = rx_lock.recv();
                };

                service::verify_user_credentials_with_coordination(
                    &mut conn,
                    "operador1",
                    &valid_pw,
                    Some(&hook),
                    None,
                )
            });
            correct_handles.push(handle);
        }

        // Esperar a que ambos hilos con clave correcta hayan validado la contraseña y estén en pausa
        rx_paused.recv().expect("Los hilos con clave correcta deben pausarse");

        // Ejecutar el quinto intento incorrecto desde otra conexión para bloquear formalmente la cuenta
        {
            let mut wrong_conn = Connection::open(&db_path).unwrap();
            wrong_conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            let wrong_pw = RawPassword::new("ClaveErroneaProvocadora#5");
            let wrong_res = service::verify_user_credentials(&mut wrong_conn, "operador1", &wrong_pw).unwrap();
            assert!(matches!(wrong_res, AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { .. })),
                "El intento incorrecto debe aplicar el bloqueo");
        }

        // Reanudar los hilos con clave correcta
        tx_resume.send(()).unwrap();
        tx_resume.send(()).unwrap();

        // Recoger resultados: AMBOS hilos correctos deben haber sido RECHAZADOS (AccountLocked)
        for h in correct_handles {
            let res = h.join().unwrap().unwrap();
            assert!(matches!(res, AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { .. })),
                "Autenticación correcta en carrera debe ser rechazada porque la cuenta fue bloqueada concurrentemente");
        }

        // Verificar el estado final de la base de datos
        let verify_conn = Connection::open(&db_path).unwrap();
        let (attempts, locked): (i64, Option<String>) = verify_conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'operador1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(attempts, 5, "Los intentos deben registrar el bloqueo de 5");
        assert!(locked.is_some(), "El estado de bloqueo debe permanecer activo sin haber sido limpiado");

        let integrity: String = verify_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok");

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    // =========================================================================
    // PRUEBA 28 (Prueba D Obligatoria - Prompt 03B.2B Sección 4 y 5):
    // Autenticación después de expirar el bloqueo mediante control de reloj.
    // =========================================================================
    #[test]
    fn test_28_authentication_after_lockout_expires_with_clock_control() {
        use chrono::Duration as ChronoDuration;

        let mut conn = create_test_auth_db();
        let valid_pw = RawPassword::new("SupervisorExpira#2026");
        let wrong_pw = RawPassword::new("WrongPassword!");

        service::reset_user_password(&mut conn, "usr-sup-001", &valid_pw, false).unwrap();

        // 1. Forzar bloqueo con 5 intentos fallidos en T0
        let t0 = chrono::Utc::now();
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = service::verify_user_credentials_with_coordination(
                &mut conn,
                "supervisor1",
                &wrong_pw,
                None,
                Some(t0),
            ).unwrap();
        }

        // Confirmar bloqueo activo en T0
        let locked: Option<String> = conn.query_row(
            "SELECT locked_until_utc FROM users WHERE username = 'supervisor1'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(locked.is_some());

        // 2. Intentar autenticación con clave correcta en T0 + 5 minutos (bloqueo aún vigente)
        let t_5min = t0 + ChronoDuration::minutes(5);
        let res_during_lock = service::verify_user_credentials_with_coordination(
            &mut conn,
            "supervisor1",
            &valid_pw,
            None,
            Some(t_5min),
        ).unwrap();

        assert!(matches!(res_during_lock, AuthenticationResult::Failure(AuthenticationFailureReason::AccountLocked { .. })),
            "Debe ser rechazada a los 5 minutos");

        // 3. Intentar autenticación con clave correcta en T0 + 16 minutos (bloqueo expirado)
        let t_16min = t0 + ChronoDuration::minutes(16);
        let res_after_expiry = service::verify_user_credentials_with_coordination(
            &mut conn,
            "supervisor1",
            &valid_pw,
            None,
            Some(t_16min),
        ).unwrap();

        match res_after_expiry {
            AuthenticationResult::Success(user) => {
                assert_eq!(user.username, "supervisor1");
            }
            other => panic!("Esperado Success tras expirar el bloqueo, obtenido: {:?}", other),
        }

        // 4. Validar que la decisión final atómica limpió los contadores en SQLite
        let (attempts, locked_after): (i64, Option<String>) = conn.query_row(
            "SELECT failed_login_attempts, locked_until_utc FROM users WHERE username = 'supervisor1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();

        assert_eq!(attempts, 0, "Intentos deben reiniciarse a 0 tras éxito post-expiración");
        assert_eq!(locked_after, None, "locked_until_utc debe limpiarse a NULL");
    }

    // =========================================================================
    // PRUEBA 29 (Prueba E Obligatoria - Prompt 03B.2B Sección 4):
    // Fallos de persistencia en la decisión final: fail-closed sin modificaciones parciales.
    // =========================================================================
    #[test]
    fn test_29_persistence_and_transaction_failures_fail_closed_without_partial_updates() {
        let mut conn = create_test_auth_db();
        let valid_pw = RawPassword::new("ClaveValidaP29#2026");

        service::reset_user_password(&mut conn, "usr-op-001", &valid_pw, false).unwrap();
        conn.execute("UPDATE users SET failed_login_attempts = 2 WHERE username = 'operador1'", []).unwrap();

        // Provocar fallo de persistencia en la decisión final atómica inyectando un trigger que aborte transacciones en users
        conn.execute_batch("
            CREATE TRIGGER fail_on_login_update
            BEFORE UPDATE OF failed_login_attempts ON users
            BEGIN
                SELECT RAISE(FAIL, 'Error simulado de persistencia de transaccion');
            END;
        ").unwrap();

        let res = service::verify_user_credentials(&mut conn, "operador1", &valid_pw);
        assert!(res.is_err(), "Debe fallar con error ante fallo transaccional SQLite");

        // Eliminar el trigger para consultar el estado
        conn.execute("DROP TRIGGER fail_on_login_update", []).unwrap();

        // Validar que el fallo transaccional provocó rollback y no alteró contadores parcialmente
        let attempts: i64 = conn.query_row("SELECT failed_login_attempts FROM users WHERE username = 'operador1'", [], |r| r.get(0)).unwrap();
        assert_eq!(attempts, 2, "El contador debe mantenerse intacto (rollback completo)");
    }

    // =========================================================================
    // PRUEBA 30 (Prueba F Obligatoria - Prompt 03B.2B Sección 4):
    // Desactivación y cuarentena concurrentes durante la verificación de clave:
    // La decisión final atómica rechaza con datos frescos.
    // =========================================================================
    #[test]
    fn test_30_deactivation_and_quarantine_concurrent_with_authentication_rejects_stale_data() {
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("tempera_test_p30_{}.db", uuid::Uuid::new_v4()));

        {
            let mut setup_conn = setup_physical_test_db(&db_path);
            let valid_pw = RawPassword::new("ClaveValidaTest30#2026");
            service::reset_user_password(&mut setup_conn, "usr-op-001", &valid_pw, false).unwrap();
        }

        // Escenario 1: Desactivación concurrente (is_active = 0) mientras se calcula la clave
        let (tx_paused_1, rx_paused_1) = std::sync::mpsc::channel();
        let (tx_resume_1, rx_resume_1) = std::sync::mpsc::channel();
        let p1_clone = db_path.clone();

        let handle_auth = thread::spawn(move || {
            let mut conn = Connection::open(&p1_clone).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            let pw = RawPassword::new("ClaveValidaTest30#2026");
            let hook = move || {
                tx_paused_1.send(()).unwrap();
                rx_resume_1.recv().unwrap();
            };
            service::verify_user_credentials_with_coordination(&mut conn, "operador1", &pw, Some(&hook), None)
        });

        rx_paused_1.recv().unwrap();

        // En otra conexión, el administrador desactiva la cuenta
        {
            let admin_conn = Connection::open(&db_path).unwrap();
            admin_conn.execute("UPDATE users SET is_active = 0 WHERE username = 'operador1'", []).unwrap();
        }

        tx_resume_1.send(()).unwrap();
        let res_deactivated = handle_auth.join().unwrap().unwrap();
        assert!(matches!(res_deactivated, AuthenticationResult::Failure(AuthenticationFailureReason::AccountInactive)),
            "La decisión atómica final debe rechazar cuenta desactivada concurrentemente");

        // Reactivar para Escenario 2: Cuarentena concurrente
        {
            let admin_conn = Connection::open(&db_path).unwrap();
            admin_conn.execute("UPDATE users SET is_active = 1 WHERE username = 'operador1'", []).unwrap();
        }

        let (tx_paused_2, rx_paused_2) = std::sync::mpsc::channel();
        let (tx_resume_2, rx_resume_2) = std::sync::mpsc::channel();
        let p2_clone = db_path.clone();

        let handle_auth_2 = thread::spawn(move || {
            let mut conn = Connection::open(&p2_clone).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;").unwrap();
            let pw = RawPassword::new("ClaveValidaTest30#2026");
            let hook = move || {
                tx_paused_2.send(()).unwrap();
                rx_resume_2.recv().unwrap();
            };
            service::verify_user_credentials_with_coordination(&mut conn, "operador1", &pw, Some(&hook), None)
        });

        rx_paused_2.recv().unwrap();

        // En otra conexión, se inserta la cuenta en cuarentena
        {
            let admin_conn = Connection::open(&db_path).unwrap();
            admin_conn.execute(
                "INSERT INTO historical_unresolved_accounts (user_id, original_role_value, quarantine_reason) VALUES ('usr-op-001', 'operator', 'Cuarentena de prueba')",
                [],
            ).unwrap();
        }

        tx_resume_2.send(()).unwrap();
        let res_quarantined = handle_auth_2.join().unwrap().unwrap();
        assert!(matches!(res_quarantined, AuthenticationResult::Failure(AuthenticationFailureReason::AccountQuarantined { .. })),
            "La decisión atómica final debe rechazar cuenta puesta en cuarentena concurrentemente");

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
