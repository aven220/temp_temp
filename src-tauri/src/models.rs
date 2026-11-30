use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Area {
    pub id: String,
    pub name: String,
    pub code: String,
    pub description: Option<String>,
    pub is_active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Equipment {
    pub id: String,
    pub area_id: String,
    pub area_name: Option<String>,
    pub name: String,
    pub code: String,
    pub brand: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub equipment_type: String,
    pub is_active: bool,
    pub notes: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thermometer {
    pub id: String,
    pub equipment_id: String,
    pub equipment_name: Option<String>,
    pub name: String,
    pub code: String,
    pub location_in_equipment: Option<String>,
    pub temp_min_critical: f64,
    pub temp_min_warning: f64,
    pub temp_max_warning: f64,
    pub temp_max_critical: f64,
    pub unit: String,
    pub calibration_offset: f64,
    pub is_active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementSchedule {
    pub id: String,
    pub thermometer_id: String,
    pub name: String,
    pub target_time: String,
    pub tolerance_minutes: i64,
    pub active_days_mask: i64,
    pub is_mandatory: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemperatureRecord {
    pub id: String,
    pub thermometer_id: String,
    pub thermometer_name: Option<String>,
    pub equipment_name: Option<String>,
    pub schedule_id: Option<String>,
    pub user_id: String,
    pub user_name: Option<String>,
    pub measured_temperature: f64,
    pub calibration_applied: f64,
    pub final_temperature: f64,
    pub status: String, // optimal, warning, critical
    pub recorded_at: String,
    pub measurement_type: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub thermometer_id: String,
    pub thermometer_name: Option<String>,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub detected_at: String,
    pub reported_by_user_id: String,
    pub status: String,
    pub corrective_action: Option<String>,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: String,
    pub user_id: Option<String>,
    pub action: String,
    pub entity_type: String,
    pub entity_id: Option<String>,
    pub details: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStats {
    pub areas_count: i64,
    pub equipment_count: i64,
    pub thermometers_count: i64,
    pub records_today_count: i64,
    pub active_incidents_count: i64,
    pub db_size_bytes: i64,
    pub sqlite_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRecordInput {
    pub thermometer_id: String,
    pub measured_temperature: f64,
    pub schedule_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    pub notes: Option<String>,
}
