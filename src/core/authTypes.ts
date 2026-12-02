// ==============================================================================
// TEMPERA — TIPOS Y CONTRATOS DE AUTENTICACIÓN
// Coincidentes exactamente con src-tauri/src/auth/models.rs
// ==============================================================================

/**
 * Resumen sanitizado de usuario autenticado expuesto al cliente.
 * Principio de mínimo privilegio:
 * - No expone identificadores internos de base de datos (UUIDs primarios).
 * - No expone roles para prevenir autorizaciones inseguras en frontend.
 * - No expone correos ni metadatos innecesarios.
 */
export interface VerifiedUserSummary {
  username: string;
  full_name: string;
  must_change_password: boolean;
}

/**
 * Respuesta para comando IPC de inicio de sesión (`login`).
 */
export interface LoginResponse {
  success: boolean;
  session_token?: string;
  user?: VerifiedUserSummary;
  expires_at_utc?: string;
  idle_expires_at_utc?: string;
  error_message?: string;
}

/**
 * Respuesta sanitizada para validación periódica o al vuelo de sesión en IPC (`validate_session`).
 */
export interface ValidateSessionResponse {
  is_valid: boolean;
  user?: VerifiedUserSummary;
  expires_at_utc?: string;
  idle_expires_at_utc?: string;
  reason?: string;
}

/**
 * Respuesta sanitizada para cierre de sesión en IPC (`logout`).
 */
export interface LogoutResponse {
  success: boolean;
  message: string;
}

/**
 * Respuesta sanitizada para verificación de credenciales sin sesión (`verify_credentials`).
 */
export interface VerifyCredentialsResponse {
  is_authenticated: boolean;
  user?: VerifiedUserSummary;
  error_message?: string;
}

/**
 * Estado mínimo sanitizado de inicialización del sistema (`get_bootstrap_status`).
 */
export interface BootstrapStatusResponse {
  bootstrap_completed: boolean;
  bootstrap_required: boolean;
}
