// TEMPERA Core Domain Types & Interfaces

export type ThermalStatus = 'optimal' | 'warning' | 'critical' | 'inactive';

export type IncidentStatus = 'open' | 'in_progress' | 'resolved' | 'closed';

export type UserRole = 'superadmin' | 'supervisor' | 'operator' | 'auditor';

export interface Area {
  id: string;
  name: string;
  code: string;
  description?: string;
  is_active: boolean;
  created_at: string;
}

export interface Equipment {
  id: string;
  area_id: string;
  area_name?: string;
  name: string;
  code: string;
  brand?: string;
  model?: string;
  serial_number?: string;
  equipment_type: 'refrigerator' | 'freezer' | 'ultra_freezer' | 'cold_room' | 'display_case';
  is_active: boolean;
  notes?: string;
  created_at: string;
}

export interface Thermometer {
  id: string;
  equipment_id: string;
  equipment_name?: string;
  name: string;
  code: string;
  location_in_equipment?: string;
  temp_min_critical: number;
  temp_min_warning: number;
  temp_max_warning: number;
  temp_max_critical: number;
  unit: 'C' | 'F';
  calibration_offset: number;
  is_active: boolean;
  created_at: string;
}

export interface MeasurementSchedule {
  id: string;
  thermometer_id: string;
  name: string;
  target_time: string; // HH:MM
  tolerance_minutes: number;
  active_days_mask: number;
  is_mandatory: boolean;
}

export interface TemperatureRecord {
  id: string;
  thermometer_id: string;
  thermometer_name?: string;
  equipment_name?: string;
  schedule_id?: string;
  user_id: string;
  user_name?: string;
  measured_temperature: number;
  calibration_applied: number;
  final_temperature: number;
  status: ThermalStatus;
  recorded_at: string;
  measurement_type: 'manual' | 'automated_sensor' | 'verified';
  notes?: string;
}

export interface Incident {
  id: string;
  thermometer_id: string;
  thermometer_name?: string;
  severity: 'warning' | 'critical';
  title: string;
  description: string;
  detected_at: string;
  reported_by_user_id: string;
  status: IncidentStatus;
  corrective_action?: string;
  resolved_at?: string;
}

export interface AuditLog {
  id: string;
  user_id?: string;
  action: string;
  entity_type: string;
  entity_id?: string;
  details?: string;
  created_at: string;
}

export interface SystemStats {
  areas_count: number;
  equipment_count: number;
  thermometers_count: number;
  records_today_count: number;
  active_incidents_count: number;
  db_size_bytes: number;
  sqlite_version: string;
}

export interface NewRecordInput {
  thermometer_id: string;
  measured_temperature: number;
  schedule_id?: string;
  user_id?: string;
  notes?: string;
}
