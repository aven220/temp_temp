pub mod crypto;
pub mod models;
pub mod service;
#[cfg(test)]
mod tests;

pub use crypto::{
    hash_password, verify_password, verify_dummy, needs_rehash, get_argon2_limiter,
    RawPassword, Argon2ResourceLimiter, Argon2Permit,
    ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM, ARGON2_KEY_LEN,
    MAX_CONCURRENT_ARGON2_OPERATIONS, ARGON2_PERMIT_TIMEOUT_MS, DUMMY_ARGON2ID_HASH,
};
pub use models::{
    AuthenticatedUser, VerifiedUserSummary, AuthenticationFailureReason, AuthenticationResult,
    VerifyCredentialsResponse, GENERIC_AUTH_ERROR_MESSAGE,
};
pub use service::{
    verify_user_credentials,
    reset_user_password, unlock_user_account, MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES,
};

#[cfg(test)]
pub use service::verify_user_credentials_with_coordination;
