// ==============================================================================
// TEMPERA — MODELO DE ALCANCE JERÁRQUICO ORGANIZACIONAL (PROMPT 03B.4)
//
// Estructura: SEDE (Facility) -> ÁREA -> EQUIPO -> PUNTO DE MEDICIÓN
// Reglas de gobernanza:
// - SUPERADMIN tiene alcance GLOBAL implícito.
// - ADMINISTRATOR solo accede a sedes y ámbitos autorizados.
// - OPERATOR_IN_CHARGE y AUDITOR solo acceden a los recursos autorizados.
// - Una asignación a una sede cubre sus descendientes, pero no sedes hermanas.
// - Una asignación a un área cubre sus descendientes, pero no áreas hermanas.
// - Una asignación a un equipo cubre sus puntos, pero no equipos hermanos.
// - Un punto cubre únicamente ese punto exacto.
// ==============================================================================

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use crate::error::{TemperaError, TemperaResult};

/// Tipo de alcance jerárquico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeType {
    Global,
    Facility,
    Area,
    Equipment,
    Point,
}

impl ScopeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeType::Global => "GLOBAL",
            ScopeType::Facility => "FACILITY",
            ScopeType::Area => "AREA",
            ScopeType::Equipment => "EQUIPMENT",
            ScopeType::Point => "POINT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_uppercase().as_str() {
            "GLOBAL" => Some(ScopeType::Global),
            "FACILITY" => Some(ScopeType::Facility),
            "AREA" => Some(ScopeType::Area),
            "EQUIPMENT" => Some(ScopeType::Equipment),
            "POINT" => Some(ScopeType::Point),
            _ => None,
        }
    }
}

/// Asignación activa de alcance a un usuario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeAssignment {
    pub id: String,
    pub user_id: String,
    pub scope_type: ScopeType,
    pub facility_id: Option<String>,
    pub area_id: Option<String>,
    pub equipment_id: Option<String>,
    pub measurement_point_id: Option<String>,
    pub is_active: bool,
}

impl ScopeAssignment {
    /// Comprueba si esta asignación de alcance cubre la jerarquía del recurso objetivo.
    pub fn covers(&self, target: &ResolvedHierarchy) -> bool {
        if !self.is_active {
            return false;
        }

        match self.scope_type {
            // Alcance Global cubre todos los recursos organizacionales
            ScopeType::Global => true,

            // Alcance Sede: Debe coincidir la sede. Cubre todas sus áreas, equipos y puntos.
            // NO cubre sedes hermanas.
            ScopeType::Facility => {
                match (&self.facility_id, &target.facility_id) {
                    (Some(my_fac), Some(target_fac)) => my_fac == target_fac,
                    _ => false,
                }
            }

            // Alcance Área: Debe coincidir sede y área. Cubre todos sus equipos y puntos.
            // NO cubre áreas hermanas ni otras sedes.
            ScopeType::Area => {
                match (&self.facility_id, &target.facility_id, &self.area_id, &target.area_id) {
                    (Some(my_fac), Some(target_fac), Some(my_area), Some(target_area)) => {
                        my_fac == target_fac && my_area == target_area
                    }
                    _ => false,
                }
            }

            // Alcance Equipo: Debe coincidir sede, área y equipo. Cubre todos sus puntos de medición.
            // NO cubre equipos hermanos.
            ScopeType::Equipment => {
                match (
                    &self.facility_id, &target.facility_id,
                    &self.area_id, &target.area_id,
                    &self.equipment_id, &target.equipment_id,
                ) {
                    (
                        Some(my_fac), Some(target_fac),
                        Some(my_area), Some(target_area),
                        Some(my_eq), Some(target_eq),
                    ) => {
                        my_fac == target_fac && my_area == target_area && my_eq == target_eq
                    }
                    _ => false,
                }
            }

            // Alcance Punto de Medición: Debe coincidir exactamente el punto de medición.
            // NO cubre otros puntos del mismo equipo.
            ScopeType::Point => {
                match (&self.measurement_point_id, &target.measurement_point_id) {
                    (Some(my_pt), Some(target_pt)) => my_pt == target_pt,
                    _ => false,
                }
            }
        }
    }
}

/// Identificador o especificación del recurso objetivo a autorizar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetResource {
    Global,
    Facility(String),
    Area(String),
    Equipment(String),
    MeasurementPoint(String),
    HistoricalReading {
        reading_id: String,
        timestamp_utc: String,
    },
}

/// Jerarquía organizacional completa resuelta para un recurso objetivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHierarchy {
    pub facility_id: Option<String>,
    pub area_id: Option<String>,
    pub equipment_id: Option<String>,
    pub measurement_point_id: Option<String>,
}

/// Resuelve la jerarquía organizacional del recurso objetivo consultando la base de datos real.
/// Si el recurso no existe, está inactivo o tiene relaciones inconsistentes, retorna error (Denegación por defecto).
pub fn resolve_target_hierarchy(
    conn: &Connection,
    target: &TargetResource,
) -> TemperaResult<ResolvedHierarchy> {
    match target {
        TargetResource::Global => Ok(ResolvedHierarchy {
            facility_id: None,
            area_id: None,
            equipment_id: None,
            measurement_point_id: None,
        }),

        TargetResource::Facility(facility_id) => {
            let is_active: Option<i64> = conn
                .query_row(
                    "SELECT is_active FROM facilities WHERE id = ?1",
                    [facility_id],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        TemperaError::NotFound(format!("Sede no encontrada: {}", facility_id))
                    }
                    other => TemperaError::Database(other),
                })?;

            if is_active != Some(1) {
                return Err(TemperaError::Unauthorized(format!(
                    "La sede '{}' está inactiva o archivada",
                    facility_id
                )));
            }

            Ok(ResolvedHierarchy {
                facility_id: Some(facility_id.clone()),
                area_id: None,
                equipment_id: None,
                measurement_point_id: None,
            })
        }

        TargetResource::Area(area_id) => {
            let (facility_id, is_active): (String, i64) = conn
                .query_row(
                    "SELECT facility_id, is_active FROM areas WHERE id = ?1",
                    [area_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        TemperaError::NotFound(format!("Área no encontrada: {}", area_id))
                    }
                    other => TemperaError::Database(other),
                })?;

            if is_active != 1 {
                return Err(TemperaError::Unauthorized(format!(
                    "El área '{}' está inactiva o archivada",
                    area_id
                )));
            }

            // Validar que la sede padre exista y esté activa
            let fac_active: i64 = conn
                .query_row(
                    "SELECT is_active FROM facilities WHERE id = ?1",
                    [&facility_id],
                    |r| r.get(0),
                )
                .map_err(|_| TemperaError::Unauthorized("Inconsistencia: Sede padre no encontrada".into()))?;

            if fac_active != 1 {
                return Err(TemperaError::Unauthorized("La sede padre del área está inactiva".into()));
            }

            Ok(ResolvedHierarchy {
                facility_id: Some(facility_id),
                area_id: Some(area_id.clone()),
                equipment_id: None,
                measurement_point_id: None,
            })
        }

        TargetResource::Equipment(equipment_id) => {
            let (facility_id, area_id, is_active): (String, String, i64) = conn
                .query_row(
                    "SELECT facility_id, area_id, is_active FROM equipment WHERE id = ?1",
                    [equipment_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        TemperaError::NotFound(format!("Equipo no encontrado: {}", equipment_id))
                    }
                    other => TemperaError::Database(other),
                })?;

            if is_active != 1 {
                return Err(TemperaError::Unauthorized(format!(
                    "El equipo '{}' está inactivo o dado de baja",
                    equipment_id
                )));
            }

            // Validar que área y sede padre estén activas
            let (area_active, area_fac): (i64, String) = conn
                .query_row(
                    "SELECT is_active, facility_id FROM areas WHERE id = ?1",
                    [&area_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|_| TemperaError::Unauthorized("Inconsistencia: Área padre no encontrada".into()))?;

            if area_active != 1 || area_fac != facility_id {
                return Err(TemperaError::Unauthorized("Inconsistencia jerárquica en área/sede del equipo".into()));
            }

            Ok(ResolvedHierarchy {
                facility_id: Some(facility_id),
                area_id: Some(area_id),
                equipment_id: Some(equipment_id.clone()),
                measurement_point_id: None,
            })
        }

        TargetResource::MeasurementPoint(point_id) => {
            let mp_opt: Option<(String, i64)> = conn
                .query_row(
                    "SELECT equipment_id, is_active FROM measurement_points WHERE id = ?1",
                    [point_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok();

            let (equipment_id, is_active) = match mp_opt {
                Some(res) => res,
                None => {
                    // Fallback para tabla/vista thermometers de versiones anteriores
                    conn.query_row(
                        "SELECT equipment_id, is_active FROM thermometers WHERE id = ?1",
                        [point_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => {
                            TemperaError::NotFound(format!("Punto de medición no encontrado: {}", point_id))
                        }
                        other => TemperaError::Database(other),
                    })?
                }
            };

            if is_active != 1 {
                return Err(TemperaError::Unauthorized(format!(
                    "El punto de medición '{}' está inactivo o archivado",
                    point_id
                )));
            }

            // Resolver equipo padre recursivamente
            let eq_hierarchy = resolve_target_hierarchy(conn, &TargetResource::Equipment(equipment_id.clone()))?;

            Ok(ResolvedHierarchy {
                facility_id: eq_hierarchy.facility_id,
                area_id: eq_hierarchy.area_id,
                equipment_id: Some(equipment_id),
                measurement_point_id: Some(point_id.clone()),
            })
        }

        TargetResource::HistoricalReading { reading_id, timestamp_utc } => {
            // Sección 9 & 10: Para registros históricos:
            // 1. Identificar el punto de medición del registro cuando se generó.
            // 2. Resolver la ubicación organizacional histórica del equipo en ese timestamp.
            // 3. Si la información histórica es insuficiente, denegar por defecto (no inferir).
            let pt_id: String = conn
                .query_row(
                    "SELECT thermometer_id FROM temperature_records WHERE id = ?1
                     UNION ALL
                     SELECT measurement_point_id FROM measurement_readings WHERE id = ?1
                     LIMIT 1",
                    [reading_id],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        TemperaError::NotFound(format!("Registro histórico de medición no encontrado: {}", reading_id))
                    }
                    other => TemperaError::Database(other),
                })?;

            // Obtener el equipo al que pertenecía el punto (desde measurement_points o thermometers)
            let eq_id: String = conn
                .query_row(
                    "SELECT equipment_id FROM measurement_points WHERE id = ?1
                     UNION ALL
                     SELECT equipment_id FROM thermometers WHERE id = ?1
                     LIMIT 1",
                    [&pt_id],
                    |r| r.get(0),
                )
                .map_err(|_| TemperaError::Unauthorized("Inconsistencia en punto histórico".into()))?;

            // Buscar en equipment_location_history la asignación exacta que cubría timestamp_utc
            let historical_loc: Option<(String, String)> = conn
                .query_row(
                    "SELECT a.facility_id, loc.area_id
                     FROM equipment_location_history loc
                     JOIN areas a ON loc.area_id = a.id
                     WHERE loc.equipment_id = ?1
                       AND loc.assigned_from_utc <= ?2
                       AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > ?2)
                     ORDER BY loc.assigned_from_utc DESC LIMIT 1",
                    rusqlite::params![eq_id, timestamp_utc],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok();

            let (fac_id, area_id) = match historical_loc {
                Some((f, a)) => (f, a),
                None => {
                    // Si no existe registro histórico de ubicación que cubra la fecha, denegar por defecto (Sección 10)
                    return Err(TemperaError::Unauthorized(
                        "Información histórica insuficiente para verificar la ubicación del equipo en la fecha solicitada".into(),
                    ));
                }
            };

            // Validar que la sede histórica exista y esté activa
            let fac_active: Option<i64> = conn
                .query_row("SELECT is_active FROM facilities WHERE id = ?1", [&fac_id], |r| r.get(0))
                .ok();
            if fac_active != Some(1) {
                return Err(TemperaError::Unauthorized("Sede histórica inactiva o no encontrada".into()));
            }

            // Validar que el área histórica exista y esté activa
            let area_active: Option<i64> = conn
                .query_row("SELECT is_active FROM areas WHERE id = ?1", [&area_id], |r| r.get(0))
                .ok();
            if area_active != Some(1) {
                return Err(TemperaError::Unauthorized("Área histórica inactiva o no encontrada".into()));
            }

            Ok(ResolvedHierarchy {
                facility_id: Some(fac_id),
                area_id: Some(area_id),
                equipment_id: Some(eq_id),
                measurement_point_id: Some(pt_id),
            })
        }
    }
}
