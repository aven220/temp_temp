pub mod bootstrap;
pub mod crypto;
pub mod models;
pub mod service;
pub mod session;
pub mod instance;
pub mod rbac;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod password_tests;
#[cfg(test)]
mod bootstrap_tests;

pub use bootstrap::{
    is_bootstrap_completed, get_bootstrap_status, execute_system_bootstrap,
    BOOTSTRAP_COMPLETED_KEY,
};
pub use crypto::{
    hash_password, verify_password, verify_dummy, needs_rehash, get_argon2_limiter,
    RawPassword, Argon2ResourceLimiter, Argon2Permit,
    ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM, ARGON2_KEY_LEN,
    MAX_CONCURRENT_ARGON2_OPERATIONS, ARGON2_PERMIT_TIMEOUT_MS, DUMMY_ARGON2ID_HASH,
};
pub use models::{
    AuthenticatedUser, VerifiedUserSummary, AuthenticationFailureReason, AuthenticationResult,
    VerifyCredentialsResponse, LoginResponse, ValidateSessionResponse, LogoutResponse,
    BootstrapStatusResponse, GENERIC_AUTH_ERROR_MESSAGE,
};
pub use service::{
    verify_user_credentials, validate_password_policy,
    reset_user_password, unlock_user_account, change_user_password,
    MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES, MIN_PASSWORD_LENGTH,
};
pub use session::{
    create_session, validate_session, revoke_session, invalidate_previous_sessions,
    generate_session_token, hash_session_token,
    SessionToken, CreatedSession, SessionValidationResult,
    IDLE_TIMEOUT_MINUTES, ABSOLUTE_TIMEOUT_HOURS,
};
pub use instance::{SingleInstanceLock, SingleInstanceError};
pub use rbac::{
    Role, PermissionDef, ScopeType, ScopeAssignment, TargetResource,
    AuthorizedContext, authorize_action,
};

#[cfg(test)]
pub use service::verify_user_credentials_with_coordination;
#[cfg(test)]
pub use session::{
    create_session_with_coordination, validate_session_with_coordination, revoke_session_with_coordination,
};
