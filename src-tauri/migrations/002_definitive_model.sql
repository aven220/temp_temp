-- ==============================================================================
-- TEMPERA Database Migration 002: Definitive 24-Table Model
-- Comprehensive Relational Persistence, Metrological Traceability & Integrity
-- ==============================================================================

-- 1. SEDES (FACILITIES)
CREATE TABLE IF NOT EXISTS facilities (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT 'Cauca',
    municipality TEXT NOT NULL DEFAULT 'Popayán',
    address TEXT NOT NULL DEFAULT 'Sede Principal Institucional',
    sanitary_license TEXT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(length(code) >= 2)
);

-- Sede institucional predeterminada para alojar áreas de 001
INSERT OR IGNORE INTO facilities (id, code, name, department, municipality, address, sanitary_license, is_active)
VALUES ('SEDE-PRINCIPAL', 'SEDE-PRINCIPAL', 'Sede Principal Institucional', 'Cauca', 'Popayán', 'Sede Principal Institucional', 'REG-SAN-001', 1);

-- 2. ÁREAS (AREAS)
CREATE TABLE IF NOT EXISTS areas (
    id TEXT PRIMARY KEY,
    facility_id TEXT NOT NULL DEFAULT 'SEDE-PRINCIPAL' REFERENCES facilities(id) ON DELETE RESTRICT,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    floor_or_location TEXT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(facility_id, code)
);

-- 3. EQUIPOS (EQUIPMENT)
CREATE TABLE IF NOT EXISTS equipment (
    id TEXT PRIMARY KEY,
    facility_id TEXT NOT NULL DEFAULT 'SEDE-PRINCIPAL' REFERENCES facilities(id) ON DELETE RESTRICT,
    area_id TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    brand TEXT,
    model TEXT,
    serial_number TEXT,
    equipment_type TEXT NOT NULL DEFAULT 'refrigerator' 
        CHECK(equipment_type IN ('refrigerator', 'freezer', 'ultra_freezer', 'cold_room', 'ambient_room', 'display_case')),
    criticality_level TEXT NOT NULL DEFAULT 'STANDARD' 
        CHECK(criticality_level IN ('STANDARD', 'HIGH', 'VITAL_COLD_CHAIN')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    notes TEXT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 4. HISTORIAL DE UBICACIÓN DE EQUIPOS
CREATE TABLE IF NOT EXISTS equipment_location_history (
    id TEXT PRIMARY KEY,
    equipment_id TEXT NOT NULL REFERENCES equipment(id) ON DELETE RESTRICT,
    area_id TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    assigned_from_utc TEXT NOT NULL,
    assigned_to_utc TEXT,
    reason TEXT NOT NULL,
    moved_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_current_equipment_location 
ON equipment_location_history(equipment_id) 
WHERE assigned_to_utc IS NULL;

-- 5. PUNTOS DE MEDICIÓN / SONDAS
CREATE TABLE IF NOT EXISTS measurement_points (
    id TEXT PRIMARY KEY,
    equipment_id TEXT NOT NULL REFERENCES equipment(id) ON DELETE RESTRICT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    position_type TEXT NOT NULL DEFAULT 'middle_shelf' 
        CHECK(position_type IN ('top_shelf', 'middle_shelf', 'bottom_shelf', 'internal_logger', 'needle_probe', 'ambient_external', 'door')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 6. RANGOS TÉRMICOS VERSIONADOS TEMPORALMENTE
CREATE TABLE IF NOT EXISTS temperature_ranges (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    version_number INTEGER NOT NULL,
    min_critical_temp REAL NOT NULL,
    min_warning_temp REAL NOT NULL,
    max_warning_temp REAL NOT NULL,
    max_critical_temp REAL NOT NULL,
    valid_from_utc TEXT NOT NULL,
    valid_to_utc TEXT,
    change_reason TEXT NOT NULL,
    validation_status TEXT NOT NULL DEFAULT 'FORMALLY_VALIDATED' 
        CHECK(validation_status IN ('PENDING_VALIDATION', 'FORMALLY_VALIDATED', 'SUPERSEDED')),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(min_critical_temp <= min_warning_temp AND min_warning_temp < max_warning_temp AND max_warning_temp <= max_critical_temp)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_active_temp_range 
ON temperature_ranges(measurement_point_id) 
WHERE valid_to_utc IS NULL;

-- 7. CALIBRACIONES METROLÓGICAS
CREATE TABLE IF NOT EXISTS calibration_records (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    certificate_number TEXT NOT NULL,
    calibration_laboratory TEXT NOT NULL,
    calibrated_at_utc TEXT NOT NULL,
    valid_from_utc TEXT NOT NULL,
    valid_until_utc TEXT NOT NULL,
    applied_offset REAL NOT NULL DEFAULT 0.0,
    expanded_uncertainty REAL NOT NULL DEFAULT 0.0,
    attachment_id TEXT,
    is_currently_active INTEGER NOT NULL DEFAULT 0 CHECK(is_currently_active IN (0, 1)),
    registered_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(valid_from_utc <= valid_until_utc)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_active_calibration_point 
ON calibration_records(measurement_point_id) 
WHERE is_currently_active = 1;

-- 8. PLANTILLAS DE HORARIOS Y TURNOS
CREATE TABLE IF NOT EXISTS schedule_templates (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    time_start TEXT NOT NULL,
    time_end TEXT NOT NULL,
    grace_period_minutes INTEGER NOT NULL DEFAULT 30 CHECK(grace_period_minutes >= 0),
    days_of_week_mask INTEGER NOT NULL DEFAULT 127 CHECK(days_of_week_mask BETWEEN 1 AND 127),
    applies_on_holidays INTEGER NOT NULL DEFAULT 0 CHECK(applies_on_holidays IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(time_start < time_end)
);

-- 9. EXCEPCIONES DE CALENDARIO, FESTIVOS Y MANTENIMIENTOS
CREATE TABLE IF NOT EXISTS calendar_exceptions (
    id TEXT PRIMARY KEY,
    exception_date TEXT NOT NULL,
    facility_id TEXT REFERENCES facilities(id) ON DELETE CASCADE,
    area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
    measurement_point_id TEXT REFERENCES measurement_points(id) ON DELETE CASCADE,
    exception_type TEXT NOT NULL CHECK(exception_type IN ('NATIONAL_HOLIDAY', 'REGIONAL_HOLIDAY', 'PLANNED_MAINTENANCE', 'TEMPORARY_CLOSURE', 'SPECIAL_OPERATION')),
    is_operating INTEGER NOT NULL CHECK(is_operating IN (0, 1)),
    reason TEXT NOT NULL,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(exception_date, facility_id, area_id, measurement_point_id)
);

-- 10. OBLIGACIONES PROGRAMADAS (SCHEDULED OBLIGATIONS)
CREATE TABLE IF NOT EXISTS scheduled_obligations (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    schedule_template_id TEXT NOT NULL REFERENCES schedule_templates(id) ON DELETE RESTRICT,
    scheduled_date TEXT NOT NULL,
    window_start_utc TEXT NOT NULL,
    window_end_utc TEXT NOT NULL,
    grace_end_utc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' 
        CHECK(status IN ('pending', 'fulfilled_ontime', 'fulfilled_late', 'overdue', 'omitted_justified', 'cancelled', 'suspended')),
    reading_id TEXT UNIQUE REFERENCES measurement_readings(id) ON DELETE RESTRICT,
    justification_id TEXT UNIQUE REFERENCES omission_justifications(id) ON DELETE RESTRICT,
    cancellation_reason TEXT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CONSTRAINT chk_exclusive_resolution CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL)),
    UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)
);

-- 11. MEDICIONES / LECTURAS EFECTIVAS (INMUTABLES)
CREATE TABLE IF NOT EXISTS measurement_readings (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    obligation_id TEXT UNIQUE REFERENCES scheduled_obligations(id) ON DELETE RESTRICT,
    reading_origin TEXT NOT NULL CHECK(reading_origin IN ('SCHEDULED', 'EXTRAORDINARY', 'LEGACY_IMPORT')),
    taken_at_utc TEXT NOT NULL,
    raw_temperature REAL NOT NULL,
    applied_offset REAL DEFAULT NULL,
    final_temperature REAL NOT NULL,
    calibration_id TEXT REFERENCES calibration_records(id) ON DELETE RESTRICT,
    calibration_status TEXT NOT NULL CHECK(calibration_status IN ('ACTIVE_VALID', 'EXPIRED', 'UNDOCUMENTED')),
    temperature_range_id TEXT REFERENCES temperature_ranges(id) ON DELETE RESTRICT,
    thermal_evaluation TEXT NOT NULL CHECK(thermal_evaluation IN ('OPTIMAL', 'WARNING_LOW', 'WARNING_HIGH', 'CRITICAL_LOW', 'CRITICAL_HIGH', 'UNRATED')),
    notes TEXT,
    taken_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    legacy_source_id TEXT,
    legacy_is_deleted INTEGER NOT NULL DEFAULT 0 CHECK(legacy_is_deleted IN (0, 1)),
    legacy_deleted_at_utc TEXT DEFAULT NULL,
    legacy_deleted_by_user_id TEXT DEFAULT NULL REFERENCES users(id) ON DELETE RESTRICT,
    legacy_deletion_reason TEXT DEFAULT NULL,
    CONSTRAINT chk_reading_origin_obligation CHECK (
        (reading_origin = 'SCHEDULED' AND obligation_id IS NOT NULL) OR 
        (reading_origin IN ('EXTRAORDINARY', 'LEGACY_IMPORT') AND obligation_id IS NULL)
    )
);

-- 12. CORRECCIONES FORMALES DE LECTURAS
CREATE TABLE IF NOT EXISTS measurement_corrections (
    id TEXT PRIMARY KEY,
    reading_id TEXT NOT NULL REFERENCES measurement_readings(id) ON DELETE RESTRICT,
    correction_sequence INTEGER NOT NULL,
    previous_final_temp REAL NOT NULL,
    corrected_final_temp REAL NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'APPROVED' CHECK(status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED')),
    requested_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    requested_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    approved_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    approved_at_utc TEXT,
    rejection_reason TEXT,
    UNIQUE(reading_id, correction_sequence),
    CHECK(length(reason) >= 10)
);

-- 13. JUSTIFICACIONES DE OMISIÓN
CREATE TABLE IF NOT EXISTS omission_justifications (
    id TEXT PRIMARY KEY,
    obligation_id TEXT NOT NULL UNIQUE REFERENCES scheduled_obligations(id) ON DELETE RESTRICT,
    omission_reason_type TEXT NOT NULL CHECK(omission_reason_type IN ('POWER_OUTAGE', 'PHYSICAL_IMPOSSIBILITY', 'STAFF_EMERGENCY', 'EQUIPMENT_UNDER_MAINTENANCE', 'FACILITY_CLOSED', 'OTHER')),
    reason TEXT NOT NULL,
    justified_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    justified_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(length(reason) >= 10)
);

-- 14. INCIDENCIAS TÉRMICAS Y OPERATIVAS
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    reading_id TEXT REFERENCES measurement_readings(id) ON DELETE RESTRICT,
    incident_type TEXT NOT NULL CHECK(incident_type IN ('THERMAL_DEVIATION_CRITICAL', 'THERMAL_DEVIATION_WARNING', 'EXPIRED_CALIBRATION_USAGE', 'CONSECUTIVE_OMISSIONS', 'EQUIPMENT_FAILURE')),
    severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'INVESTIGATING', 'ACTION_REQUIRED', 'RESOLVED', 'CLOSED_VERIFIED')),
    reported_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    reported_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    closed_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    closed_at_utc TEXT,
    closure_summary TEXT
);

-- 15. ACCIONES CORRECTIVAS Y PREVENTIVAS (CAPA)
CREATE TABLE IF NOT EXISTS corrective_actions (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
    action_type TEXT NOT NULL CHECK(action_type IN ('IMMEDIATE_CONTAINMENT', 'EQUIPMENT_REGULATION', 'PHYSICAL_RELOCATION', 'BIOLOGICAL_DISPOSAL', 'TECHNICAL_MAINTENANCE', 'SENSOR_RECALIBRATION', 'HISTORICAL_UNCLASSIFIED')),
    description TEXT NOT NULL,
    executed_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    executed_at_utc TEXT NOT NULL,
    verified_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    verified_at_utc TEXT,
    is_effective INTEGER DEFAULT NULL CHECK(is_effective IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(
        (action_type != 'HISTORICAL_UNCLASSIFIED' AND length(description) >= 10) OR
        (action_type = 'HISTORICAL_UNCLASSIFIED' AND length(trim(description, ' ' || char(9) || char(10) || char(13))) >= 1)
    )
);

-- 16. PERÍODOS DE CIERRE MENSUAL
CREATE TABLE IF NOT EXISTS monthly_closure_periods (
    id TEXT PRIMARY KEY,
    measurement_point_id TEXT NOT NULL REFERENCES measurement_points(id) ON DELETE RESTRICT,
    year INTEGER NOT NULL,
    month INTEGER NOT NULL CHECK(month BETWEEN 1 AND 12),
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'UNDER_REVIEW', 'CLOSED', 'REOPENED')),
    current_version_number INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(measurement_point_id, year, month)
);

-- 17. VERSIONES INMUTABLES DE ACTAS DE CIERRE
CREATE TABLE IF NOT EXISTS monthly_closure_versions (
    id TEXT PRIMARY KEY,
    period_id TEXT NOT NULL REFERENCES monthly_closure_periods(id) ON DELETE RESTRICT,
    version_number INTEGER NOT NULL,
    total_obligations INTEGER NOT NULL,
    total_fulfilled_ontime INTEGER NOT NULL,
    total_fulfilled_late INTEGER NOT NULL,
    total_omitted INTEGER NOT NULL,
    total_justified INTEGER NOT NULL,
    compliance_percentage REAL NOT NULL,
    total_thermal_deviations INTEGER NOT NULL,
    open_incidents_count INTEGER NOT NULL,
    readings_merkle_root_hash TEXT NOT NULL,
    pdf_report_sha256 TEXT NOT NULL,
    pdf_attachment_id TEXT,
    closed_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    closed_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(period_id, version_number)
);

-- 18. REAPERTURAS EXTRAORDINARIAS DE CIERRES
CREATE TABLE IF NOT EXISTS closure_reopenings (
    id TEXT PRIMARY KEY,
    period_id TEXT NOT NULL REFERENCES monthly_closure_periods(id) ON DELETE RESTRICT,
    previous_version_id TEXT NOT NULL REFERENCES monthly_closure_versions(id) ON DELETE RESTRICT,
    justification TEXT NOT NULL,
    authorized_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    reopened_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK(length(justification) >= 15)
);

-- 19. USUARIOS (USERS)
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    must_change_password INTEGER NOT NULL DEFAULT 0,
    last_login_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 20. ALCANCES OPERATIVOS DE USUARIO POR SEDE Y ÁREA
CREATE TABLE IF NOT EXISTS user_area_scopes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    facility_id TEXT NOT NULL REFERENCES facilities(id) ON DELETE CASCADE,
    area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
    can_measure INTEGER NOT NULL DEFAULT 1 CHECK(can_measure IN (0, 1)),
    can_justify INTEGER NOT NULL DEFAULT 0 CHECK(can_justify IN (0, 1)),
    can_audit INTEGER NOT NULL DEFAULT 0 CHECK(can_audit IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(user_id, facility_id, area_id)
);

-- 21. BITÁCORA FORENSE APPEND-ONLY CON ENCADENAMIENTO HASH (AUDIT TRAIL)
CREATE TABLE IF NOT EXISTS audit_trail (
    sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    previous_state_json TEXT,
    new_state_json TEXT,
    reason TEXT,
    ip_address TEXT,
    client_context_json TEXT,
    previous_record_hash TEXT NOT NULL,
    current_record_hash TEXT NOT NULL,
    event_origin TEXT NOT NULL DEFAULT 'SYSTEM_GENERATED_V2' CHECK(event_origin IN ('SYSTEM_GENERATED_V2', 'LEGACY_IMPORT'))
);

-- 22. ARCHIVOS ADJUNTOS EN DISCO (FILE ATTACHMENTS)
CREATE TABLE IF NOT EXISTS file_attachments (
    id TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL CHECK(entity_type IN ('calibration_certificate', 'incident_evidence', 'monthly_closure_pdf', 'audit_export', 'measurement_reading', 'closure_reopening')),
    entity_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL CHECK(file_size_bytes <= 10485760),
    sha256_checksum TEXT NOT NULL,
    relative_storage_path TEXT NOT NULL,
    uploaded_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    uploaded_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    verification_status TEXT NOT NULL DEFAULT 'VERIFIED' CHECK(verification_status IN ('VERIFIED', 'MISSING', 'TAMPERED')),
    last_verified_at_utc TEXT
);

-- 23. HISTORIAL DE RESPALDOS GENERADOS (BACKUP RECORDS)
CREATE TABLE IF NOT EXISTS backup_records (
    id TEXT PRIMARY KEY,
    backup_path TEXT NOT NULL,
    backup_type TEXT NOT NULL CHECK(backup_type IN ('FULL_ONLINE', 'SNAPSHOT', 'PRE_RESTORATION')),
    sqlite_page_count INTEGER NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    attachments_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED', 'VERIFIED')),
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 24. AUDITORÍA DE RESTAURACIONES Y CONTINGENCIAS (RESTORATION RECORDS)
CREATE TABLE IF NOT EXISTS restoration_records (
    id TEXT PRIMARY KEY,
    backup_record_id TEXT REFERENCES backup_records(id) ON DELETE SET NULL,
    source_backup_path TEXT NOT NULL,
    pre_restoration_backup_path TEXT NOT NULL,
    sqlite_integrity_check_passed INTEGER NOT NULL CHECK(sqlite_integrity_check_passed IN (0, 1)),
    attachments_verified_count INTEGER NOT NULL DEFAULT 0,
    attachments_failed_count INTEGER NOT NULL DEFAULT 0,
    restored_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    restored_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    notes TEXT
);

-- ==============================================================================
-- ÍNDICES ESTRATÉGICOS
-- ==============================================================================
CREATE INDEX IF NOT EXISTS idx_readings_point_taken ON measurement_readings(measurement_point_id, taken_at_utc);
CREATE INDEX IF NOT EXISTS idx_readings_origin ON measurement_readings(reading_origin);
CREATE INDEX IF NOT EXISTS idx_obligations_point_date ON scheduled_obligations(measurement_point_id, scheduled_date);
CREATE INDEX IF NOT EXISTS idx_obligations_status ON scheduled_obligations(status);
CREATE INDEX IF NOT EXISTS idx_incidents_point_status ON incidents(measurement_point_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_trail(sequence_number);
CREATE INDEX IF NOT EXISTS idx_attachments_hash ON file_attachments(sha256_checksum);
CREATE INDEX IF NOT EXISTS idx_backup_hash ON backup_records(checksum_sha256);

-- ==============================================================================
-- VISTAS DE CONSULTA Y SEPARACIÓN DE REGISTROS
-- ==============================================================================

-- Vista 1: Lecturas activas vigentes para operación y reportes oficiales (excluye eliminadas en 001)
CREATE VIEW IF NOT EXISTS v_current_measurement_readings AS
SELECT 
    r.id,
    r.measurement_point_id,
    r.obligation_id,
    r.taken_at_utc,
    r.raw_temperature,
    r.applied_offset,
    r.final_temperature AS original_final_temperature,
    COALESCE(latest_corr.corrected_final_temp, r.final_temperature) AS effective_final_temperature,
    CASE WHEN latest_corr.id IS NOT NULL THEN 1 ELSE 0 END AS is_corrected,
    latest_corr.id AS latest_correction_id,
    r.reading_origin,
    r.calibration_status,
    r.thermal_evaluation,
    r.taken_by_user_id,
    r.notes
FROM measurement_readings r
LEFT JOIN (
    SELECT c1.*
    FROM measurement_corrections c1
    INNER JOIN (
        SELECT reading_id, MAX(correction_sequence) AS max_seq
        FROM measurement_corrections
        WHERE status = 'APPROVED'
        GROUP BY reading_id
    ) c2 ON c1.reading_id = c2.reading_id AND c1.correction_sequence = c2.max_seq
) latest_corr ON r.id = latest_corr.reading_id
WHERE r.legacy_is_deleted = 0;

-- Vista 2: Registros históricos con eliminación lógica previa para auditoría forense
CREATE VIEW IF NOT EXISTS v_historical_deleted_readings AS
SELECT 
    r.id,
    r.legacy_source_id,
    r.measurement_point_id,
    r.taken_at_utc,
    r.raw_temperature,
    r.final_temperature,
    r.taken_by_user_id,
    r.legacy_deleted_at_utc,
    r.legacy_deleted_by_user_id,
    r.legacy_deletion_reason,
    r.notes
FROM measurement_readings r
WHERE r.legacy_is_deleted = 1;

-- Vista 3: Ubicaciones físicas activas de equipos
CREATE VIEW IF NOT EXISTS v_active_equipment_locations AS
SELECT 
    eq.id AS equipment_id,
    eq.code AS equipment_code,
    eq.name AS equipment_name,
    eq.equipment_type,
    a.id AS area_id,
    a.code AS area_code,
    a.name AS area_name,
    loc.assigned_from_utc,
    loc.reason
FROM equipment eq
INNER JOIN equipment_location_history loc ON loc.equipment_id = eq.id AND loc.assigned_to_utc IS NULL
INNER JOIN areas a ON a.id = loc.area_id;

-- ==============================================================================
-- TRIGGERS DE INMUTABILIDAD Y VALIDACIÓN
-- ==============================================================================

-- Inmutabilidad de mediciones primarias (prohíbe UPDATE directo)
CREATE TRIGGER IF NOT EXISTS trg_prevent_direct_update_readings
BEFORE UPDATE ON measurement_readings
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: Direct modification of measurement readings is strictly forbidden. Use measurement_corrections.');
END;

-- Inmutabilidad de mediciones primarias (prohíbe DELETE)
CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_readings
BEFORE DELETE ON measurement_readings
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: Direct deletion of measurement readings is strictly forbidden.');
END;

-- Inmutabilidad absoluta de la bitácora de auditoría
CREATE TRIGGER IF NOT EXISTS trg_audit_trail_no_update
BEFORE UPDATE ON audit_trail
BEGIN
    SELECT RAISE(ABORT, 'ERR_AUDIT_IMMUTABLE: audit_trail records are permanently immutable.');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_trail_no_delete
BEFORE DELETE ON audit_trail
BEGIN
    SELECT RAISE(ABORT, 'ERR_AUDIT_IMMUTABLE: Deletion of audit_trail records is strictly forbidden.');
END;

-- Inmutabilidad de usuarios con histórico (exige soft-archive is_active = 0)
CREATE TRIGGER IF NOT EXISTS trg_prevent_user_hard_delete
BEFORE DELETE ON users
BEGIN
    SELECT CASE 
        WHEN EXISTS (SELECT 1 FROM measurement_readings WHERE taken_by_user_id = OLD.id) OR
             EXISTS (SELECT 1 FROM audit_trail WHERE user_id = OLD.id) OR
             EXISTS (SELECT 1 FROM monthly_closure_versions WHERE closed_by_user_id = OLD.id)
        THEN RAISE(ABORT, 'ERR_USER_INTEGRITY: Cannot physically delete a user with recorded actions. Set is_active = 0.')
    END;
END;

-- Bloqueo de inserciones en períodos mensuales formalmente cerrados
CREATE TRIGGER IF NOT EXISTS trg_prevent_readings_on_closed_period
BEFORE INSERT ON measurement_readings
BEGIN
    SELECT CASE 
        WHEN EXISTS (
            SELECT 1 FROM monthly_closure_periods 
            WHERE measurement_point_id = NEW.measurement_point_id
              AND year = CAST(strftime('%Y', NEW.taken_at_utc) AS INTEGER)
              AND month = CAST(strftime('%m', NEW.taken_at_utc) AS INTEGER)
              AND status = 'CLOSED'
        )
        THEN RAISE(ABORT, 'ERR_PERIOD_CLOSED: Cannot record reading in a closed and locked monthly period.')
    END;
END;

-- Inmutabilidad estricta de actas de cierre de versiones mensuales (Hallazgo 07)
CREATE TRIGGER IF NOT EXISTS trg_closure_versions_no_update
BEFORE UPDATE ON monthly_closure_versions
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: monthly_closure_versions records are permanently immutable.');
END;

CREATE TRIGGER IF NOT EXISTS trg_closure_versions_no_delete
BEFORE DELETE ON monthly_closure_versions
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: Deletion of monthly_closure_versions records is strictly forbidden.');
END;

-- Inmutabilidad estricta de eventos de reapertura de cierres (Hallazgo 07)
CREATE TRIGGER IF NOT EXISTS trg_closure_reopenings_no_update
BEFORE UPDATE ON closure_reopenings
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: closure_reopenings records are permanently immutable.');
END;

CREATE TRIGGER IF NOT EXISTS trg_closure_reopenings_no_delete
BEFORE DELETE ON closure_reopenings
BEGIN
    SELECT RAISE(ABORT, 'ERR_IMMUTABLE: Deletion of closure_reopenings records is strictly forbidden.');
END;

-- Integridad referencial estricta para adjuntos asociados a entidades polimórficas (Prompt 02C)
-- 1. Adjuntos asociados a mediciones (measurement_reading)
CREATE TRIGGER IF NOT EXISTS trg_file_attachments_reading_fk_insert
BEFORE INSERT ON file_attachments
WHEN NEW.entity_type = 'measurement_reading'
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (SELECT 1 FROM measurement_readings WHERE id = NEW.entity_id)
        THEN RAISE(ABORT, 'ERR_FK_ATTACHMENT: Referenced measurement_readings record does not exist.')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_file_attachments_reading_fk_update
BEFORE UPDATE OF entity_id, entity_type ON file_attachments
WHEN NEW.entity_type = 'measurement_reading'
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (SELECT 1 FROM measurement_readings WHERE id = NEW.entity_id)
        THEN RAISE(ABORT, 'ERR_FK_ATTACHMENT: Referenced measurement_readings record does not exist.')
    END;
END;

-- 2. Adjuntos asociados a reaperturas de cierre (closure_reopening)
CREATE TRIGGER IF NOT EXISTS trg_file_attachments_reopening_fk_insert
BEFORE INSERT ON file_attachments
WHEN NEW.entity_type = 'closure_reopening'
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (SELECT 1 FROM closure_reopenings WHERE id = NEW.entity_id)
        THEN RAISE(ABORT, 'ERR_FK_ATTACHMENT: Referenced closure_reopenings record does not exist.')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_file_attachments_reopening_fk_update
BEFORE UPDATE OF entity_id, entity_type ON file_attachments
WHEN NEW.entity_type = 'closure_reopening'
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (SELECT 1 FROM closure_reopenings WHERE id = NEW.entity_id)
        THEN RAISE(ABORT, 'ERR_FK_ATTACHMENT: Referenced closure_reopenings record does not exist.')
    END;
END;
