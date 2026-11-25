use serde::{Serialize, Serializer};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TemperaError {
    #[error("Error de base de datos SQLite: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Error de serialización JSON: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Error de entrada/salida (I/O): {0}")]
    Io(#[from] std::io::Error),

    #[error("Recurso no encontrado: {0}")]
    NotFound(String),

    #[error("Validación fallida: {0}")]
    Validation(String),

    #[error("Conflicto de integridad: {0}")]
    Conflict(String),

    #[error("No autorizado: {0}")]
    Unauthorized(String),

    #[error("Error de migración de base de datos: {0}")]
    Migration(String),

    #[error("Error general del sistema: {0}")]
    System(String),
}

// Para Tauri commands, serializamos el error como un string amigable o estructura tipada
impl Serialize for TemperaError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type TemperaResult<T> = Result<T, TemperaError>;
