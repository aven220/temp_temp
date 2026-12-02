// ==============================================================================
// TEMPERA — COMANDOS IPC DE AUTENTICACIÓN
// ==============================================================================

use tauri::State;
use crate::db::DbState;
use crate::auth::{
    self, BootstrapStatusResponse, LoginResponse, LogoutResponse, RawPassword,
    ValidateSessionResponse, VerifyCredentialsResponse,
};

/// Comando IPC público de solo lectura que consulta si el sistema requiere bootstrap inicial.
/// No expone usuarios, identificadores, hashes ni metadatos internos de autorización.
#[tauri::command]
pub fn get_bootstrap_status(
    db: State<DbState>,
) -> Result<BootstrapStatusResponse, String> {
    db.with_read_conn(|conn| auth::get_bootstrap_status(conn))
        .map_err(|e| {
            log::error!("Fallo al consultar el estado de inicialización del sistema: {}", e);
            "Error interno del sistema al verificar el estado de inicialización.".to_string()
        })
}

/// Comando IPC para ejecutar el bootstrap único e irreversible del primer Superadministrador.
/// No acepta `user_id`, `role`, `scope` ni permisos desde el cliente.
#[tauri::command]
pub fn execute_system_bootstrap(
    db: State<DbState>,
    username: String,
    full_name: String,
    password: String,
) -> Result<(), String> {
    let raw_pw = RawPassword::new(password);

    db.with_write_conn(|conn| {
        auth::execute_system_bootstrap(conn, &username, &full_name, &raw_pw)
    })
    .map_err(|e| {
        log::error!("Fallo durante el bootstrap inicial del sistema: {}", e);
        match e {
            crate::error::TemperaError::Validation(msg) => msg,
            crate::error::TemperaError::Conflict(msg) => msg,
            crate::error::TemperaError::Unauthorized(msg) => msg,
            _ => "Error interno del sistema durante la inicialización del administrador.".to_string(),
        }
    })
}

/// Comando IPC para verificar credenciales de usuario.
/// Aplica el principio de no discriminación y retorno sanitizado:
/// nunca expone hashes, sales, contraseñas ni detalles de existencia o estado de cuentas.
#[tauri::command]
pub fn verify_credentials(
    db: State<DbState>,
    username: String,
    password: String,
) -> Result<VerifyCredentialsResponse, String> {
    let raw_pw = RawPassword::new(password);

    let result = db
        .with_write_conn(|conn| auth::verify_user_credentials(conn, &username, &raw_pw))
        .map_err(|e| {
            // Se registra el fallo técnico sin incluir contraseñas ni hashes
            log::error!("Fallo de persistencia durante verificación de credenciales: {}", e);
            "Error interno del sistema durante la verificación de credenciales.".to_string()
        })?;

    match result {
        auth::AuthenticationResult::Success(user) => Ok(VerifyCredentialsResponse::success(user)),
        auth::AuthenticationResult::Failure(_) => Ok(VerifyCredentialsResponse::generic_failure()),
    }
}

/// Comando IPC para autenticar un usuario y crear una sesión persistente.
/// Retorna el token criptográfico al cliente para su uso en peticiones subsecuentes.
#[tauri::command]
pub fn login(
    db: State<DbState>,
    username: String,
    password: String,
) -> Result<LoginResponse, String> {
    let raw_pw = RawPassword::new(password);

    // 1. Verificación segura con Argon2id y dummy timing
    let auth_result = db
        .with_write_conn(|conn| auth::verify_user_credentials(conn, &username, &raw_pw))
        .map_err(|e| {
            log::error!("Fallo técnico durante proceso de login: {}", e);
            "Error interno del sistema durante el inicio de sesión.".to_string()
        })?;

    let auth_user = match auth_result {
        auth::AuthenticationResult::Success(user) => user,
        auth::AuthenticationResult::Failure(_) => {
            return Ok(LoginResponse::generic_failure());
        }
    };

    // 2. Creación atómica de sesión y registro forense
    let session = db
        .with_write_conn(|conn| auth::create_session(conn, &auth_user, None, None))
        .map_err(|e| {
            log::error!("Fallo al registrar sesión para usuario {}: {}", auth_user.username, e);
            "Error interno al inicializar sesión de usuario.".to_string()
        })?;

    Ok(LoginResponse::success(
        session.token.as_str(),
        auth_user.into(),
        &session.expires_at_utc,
        &session.idle_expires_at_utc,
    ))
}

/// Comando IPC para validar y renovar la actividad de una sesión activa.
#[tauri::command]
pub fn validate_session(
    db: State<DbState>,
    session_token: String,
) -> Result<ValidateSessionResponse, String> {
    let result = db
        .with_write_conn(|conn| auth::validate_session(conn, &session_token))
        .map_err(|e| {
            log::error!("Fallo de persistencia durante validación de sesión: {}", e);
            "Error interno durante la verificación de sesión.".to_string()
        })?;

    match result {
        auth::SessionValidationResult::Valid { user, expires_at_utc, idle_expires_at_utc, .. } => {
            Ok(ValidateSessionResponse::valid(user.into(), expires_at_utc, idle_expires_at_utc))
        }
        auth::SessionValidationResult::ExpiredIdle { .. } => {
            Ok(ValidateSessionResponse::invalid("Sesión expirada por inactividad."))
        }
        auth::SessionValidationResult::ExpiredAbsolute { .. } => {
            Ok(ValidateSessionResponse::invalid("Sesión expirada por duración máxima."))
        }
        auth::SessionValidationResult::Revoked { .. } => {
            Ok(ValidateSessionResponse::invalid("Sesión revocada o finalizada."))
        }
        auth::SessionValidationResult::UserInactiveOrQuarantined { .. } => {
            Ok(ValidateSessionResponse::invalid("Acceso no autorizado o cuenta restringida."))
        }
        auth::SessionValidationResult::NotFound => {
            Ok(ValidateSessionResponse::invalid("Sesión no válida o inexistente."))
        }
    }
}

/// Comando IPC para revocar explícitamente una sesión activa (logout).
#[tauri::command]
pub fn logout(
    db: State<DbState>,
    session_token: String,
) -> Result<LogoutResponse, String> {
    db.with_write_conn(|conn| auth::revoke_session(conn, &session_token, "MANUAL_LOGOUT"))
        .map_err(|e| {
            log::error!("Fallo técnico durante logout de sesión: {}", e);
            "Error interno al cerrar sesión.".to_string()
        })?;

    Ok(LogoutResponse::success())
}

/// Comando IPC para cambio de contraseña en autoservicio.
/// La identidad del usuario se deriva estrictamente del token de sesión autenticado.
/// No se acepta ningún `user_id` desde el cliente.
#[tauri::command]
pub fn change_password(
    db: State<DbState>,
    session_token: String,
    current_password: String,
    new_password: String,
) -> Result<(), String> {
    let current_pw = RawPassword::new(current_password);
    let new_pw = RawPassword::new(new_password);

    db.with_write_conn(|conn| {
        auth::change_user_password(conn, &session_token, &current_pw, &new_pw)
    })
    .map_err(|e| {
        log::error!("Fallo durante el cambio de contraseña: {}", e);
        match e {
            crate::error::TemperaError::Validation(msg) => msg,
            crate::error::TemperaError::Unauthorized(msg) => msg,
            _ => "Error interno del sistema durante el cambio de contraseña.".to_string(),
        }
    })
}
