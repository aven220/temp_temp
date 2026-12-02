// ==============================================================================
// TEMPERA — MODELOS Y ESTRUCTURAS DEL SUBSISTEMA DE AUTENTICACIÓN
// ==============================================================================

use serde::{Deserialize, Serialize};

/// Información institucional interna del usuario autenticado de forma exitosa.
/// Diseñada para uso exclusivo en el backend de Rust (creación posterior de sesiones y auditoría).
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

/// Resumen sanitizado mínimo expuesto al frontend y canal IPC de Tauri.
/// Aplica el principio de mínimo privilegio de datos:
/// - No expone identificadores internos de base de datos (UUIDs primarios).
/// - No expone roles para evitar que el cliente React implemente autorización insegura en frontend.
/// - No expone correos ni metadatos innecesarios para el flujo de acceso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUserSummary {
    pub username: String,
    pub full_name: String,
    pub must_change_password: bool,
}

impl From<AuthenticatedUser> for VerifiedUserSummary {
    fn from(u: AuthenticatedUser) -> Self {
        Self {
            username: u.username,
            full_name: u.full_name,
            must_change_password: u.must_change_password,
        }
    }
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

/// Resultado interno detallado de la verificación de credenciales para el servicio de Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationResult {
    Success(AuthenticatedUser),
    Failure(AuthenticationFailureReason),
}

/// Mensaje de error neutral estandarizado para todas las causas de rechazo de credenciales.
pub const GENERIC_AUTH_ERROR_MESSAGE: &str = "Credenciales no válidas o acceso restringido.";

/// Respuesta sanitizada para interfaces externas o canal IPC.
/// Aplica el principio de no discriminación de existencia de cuentas:
/// devuelve un mensaje neutral e idéntico ante cualquier fallo para mitigar enumeración de usuarios.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCredentialsResponse {
    pub is_authenticated: bool,
    pub user: Option<VerifiedUserSummary>,
    pub error_message: Option<String>,
}

impl VerifyCredentialsResponse {
    pub fn success(user: impl Into<VerifiedUserSummary>) -> Self {
        Self {
            is_authenticated: true,
            user: Some(user.into()),
            error_message: None,
        }
    }

    pub fn generic_failure() -> Self {
        Self {
            is_authenticated: false,
            user: None,
            error_message: Some(GENERIC_AUTH_ERROR_MESSAGE.into()),
        }
    }
}

/// Respuesta para comando IPC de inicio de sesión.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    pub success: bool,
    pub session_token: Option<String>,
    pub user: Option<VerifiedUserSummary>,
    pub expires_at_utc: Option<String>,
    pub idle_expires_at_utc: Option<String>,
    pub error_message: Option<String>,
}

impl LoginResponse {
    pub fn success(
        token: &str,
        user: VerifiedUserSummary,
        expires_at_utc: &str,
        idle_expires_at_utc: &str,
    ) -> Self {
        Self {
            success: true,
            session_token: Some(token.to_string()),
            user: Some(user),
            expires_at_utc: Some(expires_at_utc.to_string()),
            idle_expires_at_utc: Some(idle_expires_at_utc.to_string()),
            error_message: None,
        }
    }

    pub fn generic_failure() -> Self {
        Self {
            success: false,
            session_token: None,
            user: None,
            expires_at_utc: None,
            idle_expires_at_utc: None,
            error_message: Some(GENERIC_AUTH_ERROR_MESSAGE.into()),
        }
    }
}

/// Respuesta sanitizada para validación periódica o al vuelo de sesión en IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateSessionResponse {
    pub is_valid: bool,
    pub user: Option<VerifiedUserSummary>,
    pub expires_at_utc: Option<String>,
    pub idle_expires_at_utc: Option<String>,
    pub reason: Option<String>,
}

impl ValidateSessionResponse {
    pub fn valid(
        user: VerifiedUserSummary,
        expires_at_utc: String,
        idle_expires_at_utc: String,
    ) -> Self {
        Self {
            is_valid: true,
            user: Some(user),
            expires_at_utc: Some(expires_at_utc),
            idle_expires_at_utc: Some(idle_expires_at_utc),
            reason: None,
        }
    }

    pub fn invalid(reason: &str) -> Self {
        Self {
            is_valid: false,
            user: None,
            expires_at_utc: None,
            idle_expires_at_utc: None,
            reason: Some(reason.to_string()),
        }
    }
}

/// Respuesta sanitizada para cierre de sesión en IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResponse {
    pub success: bool,
    pub message: String,
}

impl LogoutResponse {
    pub fn success() -> Self {
        Self {
            success: true,
            message: "Sesión cerrada satisfactoriamente.".to_string(),
        }
    }
}

/// Estado mínimo sanitizado del bootstrap inicial del sistema (`get_bootstrap_status`).
/// No expone usuarios, IDs, hashes ni metadatos internos de autorización.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStatusResponse {
    pub bootstrap_completed: bool,
    pub bootstrap_required: bool,
}
