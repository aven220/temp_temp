pub mod crypto;
pub mod models;
pub mod service;
#[cfg(test)]
mod tests;

pub use crypto::{
    hash_password, verify_password, verify_dummy, needs_rehash, RawPassword,
    ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM, ARGON2_KEY_LEN, DUMMY_ARGON2ID_HASH,
};
pub use models::{AuthenticatedUser, AuthenticationFailureReason, AuthenticationResult, VerifyCredentialsResponse};
pub use service::{verify_user_credentials, reset_user_password, unlock_user_account, MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES};
