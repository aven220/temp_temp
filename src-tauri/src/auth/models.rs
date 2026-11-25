// ==============================================================================
// TEMPERA — MODELOS Y ESTRUCTURAS DEL SUBSISTEMA DE AUTENTICACIÓN
// ==============================================================================

use serde::{Deserialize, Serialize};

/// Información institucional del usuario autenticado de forma exitosa.
/// No contiene contraseñas, hashes, sales ni secretos criptográficos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedUser {
    pub id: String,
    pub username: String,
    pub full_name: String,
    pub email: Option<String>,
    pub role: String,
    pub must_change_password: bool,
}

/// Motivo técnico interno del fallo de autenticación para trazabilidad y auditoría.
/// Permite al sistema interno gestionar bloqueos, alertas y logs sin exponerlos al cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationFailureReason {
    /// Contraseña incorrecta, hash corrupto o usuario inexistente
    InvalidCredentials,
    /// Cuenta temporalmente bloqueada por superar el límite de 5 intentos fallidos
    AccountLocked {
        locked_until_utc: String,
        remaining_minutes: i64,
    },
    /// Cuenta desactivada administrativamente (is_active = 0)
    AccountInactive,
    /// Cuenta en cuarentena administrativa por rol no resuelto (historical_unresolved_accounts)
    AccountQuarantined {
        reason: String,
    },
    /// Cuenta con hash legacy o no inicializado con Argon2id
    UninitializedPassword,
}

/// Resultado interno detallado de la verificación de credenciales.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationResult {
    Success(AuthenticatedUser),
    Failure(AuthenticationFailureReason),
}

/// Respuesta sanitizada para interfaces externas o canal IPC.
/// Aplica el principio de no discriminación de existencia de cuentas:
/// devuelve un mensaje neutral e idéntico ante cualquier fallo para mitigar enumeración de usuarios.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCredentialsResponse {
    pub is_authenticated: bool,
    pub user: Option<AuthenticatedUser>,
    pub error_message: Option<String>,
}

impl VerifyCredentialsResponse {
    pub fn success(user: AuthenticatedUser) -> Self {
        Self {
            is_authenticated: true,
            user: Some(user),
            error_message: None,
        }
    }

    pub fn generic_failure() -> Self {
        Self {
            is_authenticated: false,
            user: None,
            error_message: Some("Credenciales no válidas o acceso restringido.".into()),
        }
    }
}
