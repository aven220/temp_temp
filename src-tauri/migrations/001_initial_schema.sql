-- TEMPERA Database Migration 001: Initial Schema
-- Designed for High Reliability, Strict Integrity & Compliance

-- Pragma checks are enforced in connection initialization:
-- PRAGMA foreign_keys = ON;
-- PRAGMA journal_mode = WAL;

-- 1. Tabla de Control de Migraciones Internas
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    checksum TEXT NOT NULL
);

-- 2. Áreas o Secciones
CREATE TABLE IF NOT EXISTS areas (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    code TEXT NOT NULL UNIQUE,
    description TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 3. Equipos de Refrigeración
CREATE TABLE IF NOT EXISTS equipment (
    id TEXT PRIMARY KEY,
    area_id TEXT NOT NULL,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    brand TEXT,
    model TEXT,
    serial_number TEXT,
    equipment_type TEXT NOT NULL DEFAULT 'refrigerator', -- refrigerator, freezer, ultra_freezer, cold_room, display_case
    is_active INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (area_id) REFERENCES areas(id) ON DELETE RESTRICT
);

-- 4. Termómetros / Puntos de Medición por Equipo
-- Cada termómetro tiene su propia calibración y límites térmicos individuales
CREATE TABLE IF NOT EXISTS thermometers (
    id TEXT PRIMARY KEY,
    equipment_id TEXT NOT NULL,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    location_in_equipment TEXT, -- superior, inferior, puerta, sonda interna
    temp_min_critical REAL NOT NULL, -- e.g. 2.0 °C
    temp_min_warning REAL NOT NULL,  -- e.g. 3.0 °C
    temp_max_warning REAL NOT NULL,  -- e.g. 7.0 °C
    temp_max_critical REAL NOT NULL, -- e.g. 8.0 °C
    unit TEXT NOT NULL DEFAULT 'C',  -- C, F
    calibration_offset REAL NOT NULL DEFAULT 0.0,
    last_calibrated_at DATETIME,
    calibration_certificate TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (equipment_id) REFERENCES equipment(id) ON DELETE RESTRICT
);

-- 5. Horarios / Turnos de Medición Configurables por Termómetro
-- No impone 2 mediciones fijas: cada termómetro define sus tomas diarias y tolerancias
CREATE TABLE IF NOT EXISTS measurement_schedules (
    id TEXT PRIMARY KEY,
    thermometer_id TEXT NOT NULL,
    name TEXT NOT NULL,             -- e.g. "Mañana", "Tarde", "Noche", "Ronda Extra"
    target_time TEXT NOT NULL,      -- HH:MM format (24h)
    tolerance_minutes INTEGER NOT NULL DEFAULT 60, -- +/- ventana para registrar a tiempo
    active_days_mask INTEGER NOT NULL DEFAULT 127, -- Bitmask: 1=Mon, 2=Tue, 4=Wed, 8=Thu, 16=Fri, 32=Sat, 64=Sun (127=Todos los días)
    is_mandatory INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (thermometer_id) REFERENCES thermometers(id) ON DELETE CASCADE
);

-- 6. Usuarios y Roles del Sistema
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator', -- superadmin, supervisor, operator, auditor
    is_active INTEGER NOT NULL DEFAULT 1,
    last_login_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 7. Histórico de Registros de Temperatura
-- Inviolable: sin eliminación silenciosa
CREATE TABLE IF NOT EXISTS temperature_records (
    id TEXT PRIMARY KEY,
    thermometer_id TEXT NOT NULL,
    schedule_id TEXT,               -- Opcional si es medición extraordinaria fuera de turno
    user_id TEXT NOT NULL,
    measured_temperature REAL NOT NULL,
    calibration_applied REAL NOT NULL DEFAULT 0.0,
    final_temperature REAL NOT NULL, -- measured + calibration_applied
    status TEXT NOT NULL,           -- 'optimal', 'warning', 'critical'
    recorded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    measurement_type TEXT NOT NULL DEFAULT 'manual', -- manual, automated_sensor, verified
    notes TEXT,
    is_deleted INTEGER NOT NULL DEFAULT 0, -- Soft delete strictly audited
    deletion_reason TEXT,
    deleted_by_user_id TEXT,
    deleted_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (thermometer_id) REFERENCES thermometers(id) ON DELETE RESTRICT,
    FOREIGN KEY (schedule_id) REFERENCES measurement_schedules(id) ON DELETE SET NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT,
    FOREIGN KEY (deleted_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
);

-- 8. Incidencias Térmicas u Operativas
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    thermometer_id TEXT NOT NULL,
    temperature_record_id TEXT,
    severity TEXT NOT NULL,         -- 'warning', 'critical'
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reported_by_user_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', -- 'open', 'in_progress', 'resolved', 'closed'
    corrective_action TEXT,
    resolved_by_user_id TEXT,
    resolved_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (thermometer_id) REFERENCES thermometers(id) ON DELETE RESTRICT,
    FOREIGN KEY (temperature_record_id) REFERENCES temperature_records(id) ON DELETE SET NULL,
    FOREIGN KEY (reported_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
    FOREIGN KEY (resolved_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
);

-- 9. Registro de Auditoría Inmutable
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    action TEXT NOT NULL,           -- CREATE, UPDATE, SOFT_DELETE, LOGIN, EXPORT, BACKUP, SETTING_CHANGE
    entity_type TEXT NOT NULL,      -- temperature_record, equipment, user, setting, closure
    entity_id TEXT,
    old_values TEXT,                -- JSON
    new_values TEXT,                -- JSON
    details TEXT,
    ip_or_machine TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- 10. Cierres Mensuales y Bloqueo de Períodos Auditados
CREATE TABLE IF NOT EXISTS monthly_closures (
    id TEXT PRIMARY KEY,
    year INTEGER NOT NULL,
    month INTEGER NOT NULL,         -- 1 to 12
    total_records INTEGER NOT NULL,
    total_incidents INTEGER NOT NULL,
    closed_by_user_id TEXT NOT NULL,
    closed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes TEXT,
    status TEXT NOT NULL DEFAULT 'locked', -- locked, reopened
    FOREIGN KEY (closed_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
    UNIQUE(year, month)
);

-- 11. Parámetros Operativos del Sistema
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    value_type TEXT NOT NULL DEFAULT 'string', -- string, number, boolean, json
    description TEXT,
    category TEXT NOT NULL DEFAULT 'general', -- general, alerts, backup, display
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 12. Historial de Copias de Seguridad
CREATE TABLE IF NOT EXISTS backup_history (
    id TEXT PRIMARY KEY,
    file_path TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    backup_type TEXT NOT NULL DEFAULT 'manual', -- manual, scheduled, pre_upgrade
    status TEXT NOT NULL DEFAULT 'success',     -- success, failed, verified
    created_by_user_id TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- Índices estratégicos para rendimiento y búsquedas rápidas
CREATE INDEX IF NOT EXISTS idx_records_thermometer_date ON temperature_records(thermometer_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_records_status ON temperature_records(status);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_equipment_area ON equipment(area_id);
CREATE INDEX IF NOT EXISTS idx_thermometers_equip ON thermometers(equipment_id);
