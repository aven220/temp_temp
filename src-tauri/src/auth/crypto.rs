// ==============================================================================
// TEMPERA — MOTOR CRIPTOGRÁFICO DE CREDENCIALES (ARGON2ID RFC 9106)
//
// Parámetros aprobados (docs/AUTH_SECURITY_DESIGN_001.md Sección 3.1):
// - Variante: Argon2id (RFC 9106)
// - Versión: 0x13 (v19)
// - Memoria: 64 MiB (65,536 KiB)
// - Iteraciones de tiempo: 3
// - Paralelismo: 2 hilos (lanes)
// - Salt: 16 bytes generados con CSPRNG (OsRng)
// - Longitud de clave derivada: 32 bytes (256 bits)
// - Formato: Modular Crypt Format PHC string
// ==============================================================================

use argon2::{
    password_hash::{
        Error as PasswordHashError,
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
    },
    Argon2, Algorithm, Version, Params,
};
use rand_core::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::error::{TemperaError, TemperaResult};

/// Memoria en KiB (64 MiB = 65,536 KiB)
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
/// Iteraciones de tiempo (t = 3)
pub const ARGON2_ITERATIONS: u32 = 3;
/// Grado de paralelismo (p = 2 hilos)
pub const ARGON2_PARALLELISM: u32 = 2;
/// Longitud de la clave derivada en bytes (32 bytes = 256 bits)
pub const ARGON2_KEY_LEN: usize = 32;

/// Hash dummy pre-generado con los parámetros canónicos exactos (m=65536, t=3, p=2, key_len=32).
/// Se utiliza para ejecutar verificaciones de tiempo constante frente a usuarios inexistentes,
/// cuentas inactivas, cuentas en cuarentena o registros con hashes inválidos/legacy,
/// impidiendo la discriminación de existencia de cuentas mediante ataques de canal lateral (timing attacks).
pub const DUMMY_ARGON2ID_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=2$L50FTAQ1F1ddAaT1XQcsIA$5J2/LaG7mKv/4xyDLm8bZ05vHbF3ixTxOaBiyFNtvTE";

/// Envoltura segura para contraseñas en memoria volátil de Rust.
/// Implementa Zeroize y ZeroizeOnDrop para garantizar la sobreescritura de los bytes con ceros al salir del ámbito.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RawPassword(String);

impl RawPassword {
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for RawPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_PASSWORD]")
    }
}

impl std::fmt::Display for RawPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_PASSWORD]")
    }
}

/// Crea una instancia del hasher Argon2id configurada con los parámetros institucionales aprobados.
pub fn get_argon2_instance() -> TemperaResult<Argon2<'static>> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_KEY_LEN),
    ).map_err(|e| TemperaError::System(format!("Configuración inválida de parámetros Argon2id: {}", e)))?;

    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Genera un nuevo hash Argon2id en formato modular PHC a partir de una contraseña en memoria.
/// Genera un salt criptográficamente seguro de 16 bytes mediante OsRng.
pub fn hash_password(password: &str) -> TemperaResult<String> {
    let argon2 = get_argon2_instance()?;
    let salt = SaltString::generate(&mut OsRng);

    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| TemperaError::System(format!("Fallo al calcular hash Argon2id: {}", e)))?;

    Ok(password_hash.to_string())
}

/// Verifica una contraseña candidata contra un hash PHC.
/// Retorna Ok(true) si la contraseña coincide, Ok(false) si la contraseña no coincide,
/// o Err(TemperaError) si el formato del hash es corrupto o incompatible.
pub fn verify_password(password: &str, phc_hash: &str) -> TemperaResult<bool> {
    // 1. Validar que la cadena no esté vacía y tenga formato PHC
    if phc_hash.is_empty() || !phc_hash.starts_with("$argon2") {
        return Err(TemperaError::Validation("Formato de hash de contraseña inválido o no compatible".into()));
    }

    // 2. Parsear el hash PHC
    let parsed_hash = match PasswordHash::new(phc_hash) {
        Ok(h) => h,
        Err(e) => {
            return Err(TemperaError::Validation(format!("Hash de contraseña corrupto o inválido: {}", e)));
        }
    };

    // 3. Verificar mediante la función del algoritmo (soporta parámetros embebidos en el PHC)
    let argon2 = Argon2::default();
    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(PasswordHashError::Password) => Ok(false),
        Err(e) => Err(TemperaError::Validation(format!("Error durante verificación de contraseña: {}", e))),
    }
}

/// Ejecuta una verificación contra el hash dummy de tiempo constante.
/// Se utiliza cuando el usuario solicitado no existe, está inactivo, en cuarentena
/// o posee un hash corrupto o legacy en la base de datos.
pub fn verify_dummy(password: &str) {
    // Ejecuta la función de verificación contra el hash dummy para consumir el tiempo objetivo
    // de cómputo (~80-180ms), ignorando deliberadamente el resultado negativo.
    if let Ok(parsed_dummy) = PasswordHash::new(DUMMY_ARGON2ID_HASH) {
        let argon2 = Argon2::default();
        let _ = argon2.verify_password(password.as_bytes(), &parsed_dummy);
    }
}

/// Evalúa si el hash PHC almacenado difiere de los parámetros canónicos vigentes
/// (64 MiB, 3 iteraciones, 2 hilos, Argon2id v19), para permitir rehash dinámico transparente.
pub fn needs_rehash(phc_hash: &str) -> bool {
    let parsed_hash = match PasswordHash::new(phc_hash) {
        Ok(h) => h,
        Err(_) => return true,
    };

    // Validar algoritmo
    if parsed_hash.algorithm != Algorithm::Argon2id.ident() {
        return true;
    }

    // Validar versión
    if parsed_hash.version != Some(Version::V0x13.into()) {
        return true;
    }

    // Validar parámetros
    let m = parsed_hash.params.get("m").and_then(|v| v.decimal().ok());
    let t = parsed_hash.params.get("t").and_then(|v| v.decimal().ok());
    let p = parsed_hash.params.get("p").and_then(|v| v.decimal().ok());

    match (m, t, p) {
        (Some(m_val), Some(t_val), Some(p_val)) => {
            m_val != ARGON2_MEMORY_KIB || t_val != ARGON2_ITERATIONS || p_val != ARGON2_PARALLELISM
        }
        _ => true,
    }
}
