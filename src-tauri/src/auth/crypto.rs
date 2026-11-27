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
// - Control de recursos: Semáforo de concurrencia acotada (máx 2 operaciones paralelas)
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
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;
use crate::error::{TemperaError, TemperaResult};

/// Memoria en KiB (64 MiB = 65,536 KiB)
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
/// Iteraciones de tiempo (t = 3)
pub const ARGON2_ITERATIONS: u32 = 3;
/// Grado de paralelismo (p = 2 hilos)
pub const ARGON2_PARALLELISM: u32 = 2;
/// Longitud de la clave derivada en bytes (32 bytes = 256 bits)
pub const ARGON2_KEY_LEN: usize = 32;

/// Límite máximo de operaciones simultáneas de derivación Argon2id (64 MiB c/u).
/// En una estación clínica local, 2 operaciones paralelas consumen un máximo de 128 MiB de RAM,
/// evitando saturación de memoria (OOM) o inanición de hilos ante ráfagas concurrentes.
pub const MAX_CONCURRENT_ARGON2_OPERATIONS: usize = 2;

/// Tiempo máximo de espera para adquirir un permiso de cómputo Argon2id antes de rechazar con fallo seguro.
pub const ARGON2_PERMIT_TIMEOUT_MS: u64 = 60000;

/// Hash dummy pre-generado con los parámetros canónicos exactos (m=65536, t=3, p=2, key_len=32).
/// Se utiliza para ejecutar verificaciones de tiempo equivalente frente a usuarios inexistentes,
/// cuentas inactivas, cuentas en cuarentena o registros con hashes inválidos/legacy,
/// mitigando la discriminación de existencia de cuentas mediante ataques de canal lateral (timing attacks).
pub const DUMMY_ARGON2ID_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=2$L50FTAQ1F1ddAaT1XQcsIA$5J2/LaG7mKv/4xyDLm8bZ05vHbF3ixTxOaBiyFNtvTE";

/// Administrador de concurrencia acotada para derivaciones Argon2id.
pub struct Argon2ResourceLimiter {
    active_count: Mutex<usize>,
    cvar: Condvar,
    max_permits: usize,
}

impl Argon2ResourceLimiter {
    pub fn new(max_permits: usize) -> Self {
        Self {
            active_count: Mutex::new(0),
            cvar: Condvar::new(),
            max_permits,
        }
    }

    /// Intenta adquirir un permiso de cómputo criptográfico dentro del tiempo límite.
    pub fn acquire_permit(&self, timeout: Duration) -> TemperaResult<Argon2Permit<'_>> {
        let mut count = self.active_count.lock().map_err(|_| {
            TemperaError::System("Error en sincronización de recursos criptográficos".into())
        })?;

        let start = std::time::Instant::now();
        while *count >= self.max_permits {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Err(TemperaError::System(
                    "Capacidad de procesamiento criptográfico temporalmente saturada. Intente nuevamente en unos instantes.".into(),
                ));
            }
            let remaining = timeout - elapsed;
            let (new_count, timeout_res) = self.cvar.wait_timeout(count, remaining).map_err(|_| {
                TemperaError::System("Error en espera de recursos criptográficos".into())
            })?;
            count = new_count;
            if timeout_res.timed_out() && *count >= self.max_permits {
                return Err(TemperaError::System(
                    "Capacidad de procesamiento criptográfico temporalmente saturada. Intente nuevamente en unos instantes.".into(),
                ));
            }
        }

        *count += 1;
        Ok(Argon2Permit { limiter: self })
    }

    /// Retorna el número actual de operaciones en curso (para pruebas de diagnóstico).
    pub fn active_operations(&self) -> usize {
        self.active_count.lock().map(|c| *c).unwrap_or(0)
    }
}

/// Permiso RAII que libera automáticamente la ranura de memoria al ser descartado.
pub struct Argon2Permit<'a> {
    limiter: &'a Argon2ResourceLimiter,
}

impl<'a> std::fmt::Debug for Argon2Permit<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Argon2Permit").finish()
    }
}

impl<'a> Drop for Argon2Permit<'a> {
    fn drop(&mut self) {
        if let Ok(mut count) = self.limiter.active_count.lock() {
            if *count > 0 {
                *count -= 1;
            }
            self.limiter.cvar.notify_one();
        }
    }
}

static GLOBAL_ARGON2_LIMITER: OnceLock<Argon2ResourceLimiter> = OnceLock::new();

/// Retorna el limitador de recursos global de Argon2id.
pub fn get_argon2_limiter() -> &'static Argon2ResourceLimiter {
    GLOBAL_ARGON2_LIMITER.get_or_init(|| Argon2ResourceLimiter::new(MAX_CONCURRENT_ARGON2_OPERATIONS))
}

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
/// Adquiere un permiso de recursos para evitar sobrecarga de memoria antes de computar.
pub fn hash_password(password: &str) -> TemperaResult<String> {
    let _permit = get_argon2_limiter().acquire_permit(Duration::from_millis(ARGON2_PERMIT_TIMEOUT_MS))?;
    let argon2 = get_argon2_instance()?;
    let salt = SaltString::generate(&mut OsRng);

    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| TemperaError::System(format!("Fallo al calcular hash Argon2id: {}", e)))?;

    Ok(password_hash.to_string())
}

/// Verifica una contraseña candidata contra un hash PHC.
/// Retorna Ok(true) si la contraseña coincide, Ok(false) si la contraseña no coincide,
/// o Err(TemperaError) si el formato del hash es corrupto, incompatible o se saturó la capacidad de recursos.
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

    // 3. Adquirir permiso de concurrencia acotada de memoria (64 MiB)
    let _permit = get_argon2_limiter().acquire_permit(Duration::from_millis(ARGON2_PERMIT_TIMEOUT_MS))?;

    // 4. Verificar mediante la función del algoritmo (soporta parámetros embebidos en el PHC)
    let argon2 = Argon2::default();
    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(PasswordHashError::Password) => Ok(false),
        Err(e) => Err(TemperaError::Validation(format!("Error durante verificación de contraseña: {}", e))),
    }
}

/// Ejecuta una verificación contra el hash dummy pre-configurado como mitigación de temporización.
/// Se utiliza cuando el usuario solicitado no existe, está inactivo, en cuarentena
/// o posee un hash corrupto o legacy en la base de datos.
///
/// Nota de diseño y modelo de amenazas:
/// El dummy hash es una mitigación práctica de ingeniería para reducir drásticamente la discrepancia
/// temporal entre intentos con cuentas existentes e inexistentes al forzar la derivación completa
/// de Argon2id (m=64MiB, t=3, p=2). No constituye una garantía teórica de tiempo constante absoluto
/// en todas las circunstancias de hardware, dado que la latencia puede verse afectada por la contención
/// de CPU, la jerarquía de caché de la arquitectura subyacente y la planificación del sistema operativo.
pub fn verify_dummy(password: &str) {
    if let Ok(_permit) = get_argon2_limiter().acquire_permit(Duration::from_millis(ARGON2_PERMIT_TIMEOUT_MS)) {
        if let Ok(parsed_dummy) = PasswordHash::new(DUMMY_ARGON2ID_HASH) {
            let argon2 = Argon2::default();
            let _ = argon2.verify_password(password.as_bytes(), &parsed_dummy);
        }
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
