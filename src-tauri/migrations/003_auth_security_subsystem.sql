-- ==============================================================================
-- TEMPERA — SISTEMA DE CONTROL DE TEMPERATURAS
-- MIGRACIÓN 003: SUBSISTEMA DE AUTENTICACIÓN, SESIONES Y SEGURIDAD
--
-- Documento de diseño aprobado: docs/AUTH_SECURITY_DESIGN_001.md
-- Objetivo: Persistencia de control de fuerza bruta, tabla de sesiones,
--           configuración con bootstrap irreversible y aislamiento de roles.
-- ==============================================================================

-- 1. TABLA DE CONFIGURACIÓN DEL SISTEMA Y MARCADOR PERMANENTE DE BOOTSTRAP
CREATE TABLE IF NOT EXISTS system_configuration (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    is_locked INTEGER NOT NULL DEFAULT 0 CHECK(is_locked IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Triggers de inmutabilidad estricta sobre configuraciones bloqueadas
CREATE TRIGGER IF NOT EXISTS trg_protect_locked_system_configuration
BEFORE UPDATE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be modified or reset.');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_locked_system_configuration
BEFORE DELETE ON system_configuration
FOR EACH ROW
WHEN OLD.is_locked = 1
BEGIN
    SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be deleted.');
END;

-- 2. TABLA DE CUARENTENA PARA CUENTAS CON ROLES HISTÓRICOS DESCONOCIDOS O NULOS
CREATE TABLE IF NOT EXISTS historical_unresolved_accounts (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE RESTRICT,
    original_role_value TEXT,
    quarantine_reason TEXT NOT NULL,
    flagged_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    resolved_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    resolved_at_utc TEXT,
    resolution_notes TEXT
);

-- 3. TABLA DE SESIONES PERSISTENTES (TABLA 25 DEL MODELO DEFINITIVO)
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    session_token_hash TEXT NOT NULL UNIQUE,
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_activity_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at_utc TEXT NOT NULL,
    idle_expires_at_utc TEXT NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0 CHECK(is_revoked IN (0, 1)),
    revoked_reason TEXT DEFAULT NULL CHECK(revoked_reason IS NULL OR revoked_reason IN (
        'MANUAL_LOGOUT', 'IDLE_TIMEOUT', 'ABSOLUTE_TIMEOUT', 'USER_DEACTIVATED', 
        'PASSWORD_CHANGED', 'ADMIN_REVOCATION', 'SYSTEM_SHUTDOWN', 'ORPHANED_UNEXPECTED_SHUTDOWN'
    )),
    client_machine_name TEXT,
    os_user_name TEXT
);

-- Índices de alto rendimiento para sesiones
CREATE INDEX IF NOT EXISTS idx_user_sessions_lookup ON user_sessions(session_token_hash, is_revoked);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active ON user_sessions(user_id) WHERE is_revoked = 0;

-- 4. TABLA DE TRAZABILIDAD Y REGISTRO HISTÓRICO DE TRANSFORMACIONES DE ROLES
CREATE TABLE IF NOT EXISTS user_role_history_log (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    original_role_value TEXT,
    canonical_role_assigned TEXT NOT NULL,
    migration_version TEXT NOT NULL DEFAULT '003_auth_security_subsystem',
    transformation_status TEXT NOT NULL CHECK(transformation_status IN ('HOMOLOGATED', 'QUARANTINED')),
    details TEXT,
    transformed_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_user_role_history_user ON user_role_history_log(user_id);
CREATE INDEX IF NOT EXISTS idx_user_role_history_status ON user_role_history_log(transformation_status);

-- Triggers de inmutabilidad estricta para user_role_history_log
CREATE TRIGGER IF NOT EXISTS trg_prevent_update_user_role_history_log
BEFORE UPDATE ON user_role_history_log
BEGIN
    SELECT RAISE(ABORT, 'ERR_ROLE_HISTORY_IMMUTABLE: user_role_history_log records are permanently immutable.');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_user_role_history_log
BEFORE DELETE ON user_role_history_log
BEGIN
    SELECT RAISE(ABORT, 'ERR_ROLE_HISTORY_IMMUTABLE: Deletion of user_role_history_log records is strictly forbidden.');
END;

-- 5. VISTA FORENSE DE HISTORIAL DE SESIONES
CREATE VIEW IF NOT EXISTS v_session_history AS
SELECT 
    s.id AS session_id,
    u.id AS user_id,
    u.username,
    u.full_name,
    u.role,
    s.created_at_utc,
    s.last_activity_utc,
    s.is_revoked,
    s.revoked_reason,
    s.client_machine_name,
    s.os_user_name
FROM user_sessions s
INNER JOIN users u ON s.user_id = u.id;
