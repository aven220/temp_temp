// ==============================================================================
// TEMPERA — COMANDOS IPC DE AUTENTICACIÓN
// ==============================================================================

use tauri::State;
use crate::db::DbState;
use crate::auth::{self, RawPassword, VerifyCredentialsResponse};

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
