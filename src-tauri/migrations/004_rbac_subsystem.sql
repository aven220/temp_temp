-- ==============================================================================
-- TEMPERA — SISTEMA DE CONTROL DE TEMPERATURAS
-- MIGRACIÓN 004: SUBSISTEMA DE AUTORIZACIÓN, RBAC Y ALCANCES JERÁRQUICOS
--
-- Documento de diseño: PROMPT 03B.4
-- Objetivo: Catálogo de permisos tipados, roles canónicos, matriz de autorización,
--           alcances jerárquicos organizacionales, historial de asignaciones
--           y versionado de autorización para invalidación en tiempo real.
-- ==============================================================================

-- 1. CATÁLOGO DE PERMISOS GRANULARES
CREATE TABLE IF NOT EXISTS permissions (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    resource TEXT NOT NULL,
    action TEXT NOT NULL,
    description TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_permissions_domain ON permissions(domain);
CREATE INDEX IF NOT EXISTS idx_permissions_resource ON permissions(resource);

-- 2. ROLES CANÓNICOS DEL SISTEMA
CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    hierarchy_level INTEGER NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 1 CHECK(is_system IN (0, 1)),
    created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 3. MATRIZ DE AUTORIZACIÓN: RELACIÓN ROL-PERMISOS
CREATE TABLE IF NOT EXISTS role_permissions (
    role_name TEXT NOT NULL REFERENCES roles(name) ON DELETE RESTRICT,
    permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE RESTRICT,
    granted_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (role_name, permission_id)
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_perm ON role_permissions(permission_id);

-- 4. ALCANCES DE AUTORIZACIÓN JERÁRQUICA (SEDE -> ÁREA -> EQUIPO -> PUNTO)
CREATE TABLE IF NOT EXISTS user_authorization_scopes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    scope_type TEXT NOT NULL CHECK(scope_type IN ('GLOBAL', 'FACILITY', 'AREA', 'EQUIPMENT', 'POINT')),
    facility_id TEXT REFERENCES facilities(id) ON DELETE RESTRICT,
    area_id TEXT REFERENCES areas(id) ON DELETE RESTRICT,
    equipment_id TEXT REFERENCES equipment(id) ON DELETE RESTRICT,
    measurement_point_id TEXT REFERENCES measurement_points(id) ON DELETE RESTRICT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    assigned_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    assigned_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    revoked_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    revoked_at_utc TEXT DEFAULT NULL,
    revocation_reason TEXT DEFAULT NULL,
    CHECK (
        (scope_type = 'GLOBAL' AND facility_id IS NULL AND area_id IS NULL AND equipment_id IS NULL AND measurement_point_id IS NULL) OR
        (scope_type = 'FACILITY' AND facility_id IS NOT NULL AND area_id IS NULL AND equipment_id IS NULL AND measurement_point_id IS NULL) OR
        (scope_type = 'AREA' AND facility_id IS NOT NULL AND area_id IS NOT NULL AND equipment_id IS NULL AND measurement_point_id IS NULL) OR
        (scope_type = 'EQUIPMENT' AND facility_id IS NOT NULL AND area_id IS NOT NULL AND equipment_id IS NOT NULL AND measurement_point_id IS NULL) OR
        (scope_type = 'POINT' AND facility_id IS NOT NULL AND area_id IS NOT NULL AND equipment_id IS NOT NULL AND measurement_point_id IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_auth_scopes_user ON user_authorization_scopes(user_id, is_active);
CREATE INDEX IF NOT EXISTS idx_auth_scopes_facility ON user_authorization_scopes(facility_id);
CREATE INDEX IF NOT EXISTS idx_auth_scopes_area ON user_authorization_scopes(area_id);
CREATE INDEX IF NOT EXISTS idx_auth_scopes_equipment ON user_authorization_scopes(equipment_id);
CREATE INDEX IF NOT EXISTS idx_auth_scopes_point ON user_authorization_scopes(measurement_point_id);

-- 5. HISTORIAL DE ASIGNACIONES Y CAMBIOS DE PRIVILEGIOS
CREATE TABLE IF NOT EXISTS user_authorization_history (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    action_type TEXT NOT NULL CHECK(action_type IN (
        'ROLE_ASSIGNED', 'ROLE_REVOKED', 'SCOPE_ASSIGNED', 'SCOPE_REVOKED', 
        'AUTH_VERSION_BUMPED', 'PRIVILEGE_ESCALATION_BLOCKED'
    )),
    target_role TEXT,
    target_scope_id TEXT,
    details TEXT,
    reason TEXT NOT NULL,
    performed_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_auth_history_user ON user_authorization_history(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_history_actor ON user_authorization_history(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_auth_history_action ON user_authorization_history(action_type);

-- Triggers de inmutabilidad estricta para user_authorization_history
CREATE TRIGGER IF NOT EXISTS trg_prevent_update_user_auth_history
BEFORE UPDATE ON user_authorization_history
BEGIN
    SELECT RAISE(ABORT, 'ERR_AUTH_HISTORY_IMMUTABLE: user_authorization_history records cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_user_auth_history
BEFORE DELETE ON user_authorization_history
BEGIN
    SELECT RAISE(ABORT, 'ERR_AUTH_HISTORY_IMMUTABLE: user_authorization_history records cannot be deleted.');
END;
