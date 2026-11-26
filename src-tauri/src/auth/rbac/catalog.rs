// ==============================================================================
// TEMPERA — CATÁLOGO DE PERMISOS TIPADOS Y ROLES CANÓNICOS (PROMPT 03B.4)
// ==============================================================================

use std::collections::HashSet;
use serde::{Deserialize, Serialize};

/// Roles canónicos institucionales del sistema TEMPERA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    /// Control integral de la plataforma (Alcance Global)
    Superadmin,
    /// Administración operativa de la organización (Alcance por Sede y descendientes)
    Administrator,
    /// Registro y gestión operativa de mediciones (Alcance operativo asignado)
    OperatorInCharge,
    /// Consulta y revisión de información (Alcance asignado, Solo lectura)
    Auditor,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Superadmin => "SUPERADMIN",
            Role::Administrator => "ADMINISTRATOR",
            Role::OperatorInCharge => "OPERATOR_IN_CHARGE",
            Role::Auditor => "AUDITOR",
        }
    }

    pub fn hierarchy_rank(&self) -> u8 {
        match self {
            Role::Superadmin => 4,
            Role::Administrator => 3,
            Role::OperatorInCharge => 2,
            Role::Auditor => 1,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_uppercase().as_str() {
            "SUPERADMIN" => Some(Role::Superadmin),
            "ADMINISTRATOR" | "SUPERVISOR" => Some(Role::Administrator),
            "OPERATOR_IN_CHARGE" | "OPERATOR" => Some(Role::OperatorInCharge),
            "AUDITOR" => Some(Role::Auditor),
            _ => None,
        }
    }

    pub fn all() -> &'static [Role] {
        &[
            Role::Superadmin,
            Role::Administrator,
            Role::OperatorInCharge,
            Role::Auditor,
        ]
    }
}

/// Definición de permiso granular con recurso y acción tipados.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PermissionDef {
    pub id: &'static str,
    pub domain: &'static str,
    pub resource: &'static str,
    pub action: &'static str,
    pub description: &'static str,
}

/// Catálogo centralizado y completo de permisos granulares del sistema TEMPERA.
pub const PERMISSIONS_CATALOG: &[PermissionDef] = &[
    // --- 1. IDENTIDAD Y SEGURIDAD ---
    PermissionDef {
        id: "users:read",
        domain: "identity_security",
        resource: "users",
        action: "read",
        description: "Consultar usuarios y sus perfiles",
    },
    PermissionDef {
        id: "users:create",
        domain: "identity_security",
        resource: "users",
        action: "create",
        description: "Crear nuevos usuarios en el sistema",
    },
    PermissionDef {
        id: "users:update",
        domain: "identity_security",
        resource: "users",
        action: "update",
        description: "Modificar datos y perfiles de usuarios",
    },
    PermissionDef {
        id: "users:deactivate",
        domain: "identity_security",
        resource: "users",
        action: "deactivate",
        description: "Desactivar administrativamente cuentas de usuario",
    },
    PermissionDef {
        id: "roles:read",
        domain: "identity_security",
        resource: "roles",
        action: "read",
        description: "Consultar catálogo de roles institucionales",
    },
    PermissionDef {
        id: "roles:assign",
        domain: "identity_security",
        resource: "roles",
        action: "assign",
        description: "Asignar o revocar roles a usuarios",
    },
    PermissionDef {
        id: "permissions:read",
        domain: "identity_security",
        resource: "permissions",
        action: "read",
        description: "Consultar catálogo y matriz de permisos",
    },
    PermissionDef {
        id: "permissions:assign",
        domain: "identity_security",
        resource: "permissions",
        action: "assign",
        description: "Asignar o revocar permisos específicos a usuarios o roles",
    },
    PermissionDef {
        id: "security:read",
        domain: "identity_security",
        resource: "security",
        action: "read",
        description: "Consultar configuraciones y parámetros de seguridad",
    },
    PermissionDef {
        id: "security:manage",
        domain: "identity_security",
        resource: "security",
        action: "manage",
        description: "Modificar parámetros y políticas globales de seguridad",
    },
    PermissionDef {
        id: "sessions:read",
        domain: "identity_security",
        resource: "sessions",
        action: "read",
        description: "Consultar sesiones activas e historial forense de sesiones",
    },
    PermissionDef {
        id: "sessions:revoke",
        domain: "identity_security",
        resource: "sessions",
        action: "revoke",
        description: "Revocar administrativamente sesiones activas de usuarios",
    },

    // --- 2. ESTRUCTURA ORGANIZACIONAL ---
    PermissionDef {
        id: "sites:read",
        domain: "organizational_structure",
        resource: "sites",
        action: "read",
        description: "Consultar sedes institucionales (facilities)",
    },
    PermissionDef {
        id: "sites:create",
        domain: "organizational_structure",
        resource: "sites",
        action: "create",
        description: "Crear nuevas sedes institucionales",
    },
    PermissionDef {
        id: "sites:update",
        domain: "organizational_structure",
        resource: "sites",
        action: "update",
        description: "Modificar sedes institucionales",
    },
    PermissionDef {
        id: "sites:archive",
        domain: "organizational_structure",
        resource: "sites",
        action: "archive",
        description: "Archivar o dar de baja sedes institucionales",
    },
    PermissionDef {
        id: "areas:read",
        domain: "organizational_structure",
        resource: "areas",
        action: "read",
        description: "Consultar áreas por sede",
    },
    PermissionDef {
        id: "areas:create",
        domain: "organizational_structure",
        resource: "areas",
        action: "create",
        description: "Crear áreas dentro de sedes autorizadas",
    },
    PermissionDef {
        id: "areas:update",
        domain: "organizational_structure",
        resource: "areas",
        action: "update",
        description: "Modificar áreas existentes",
    },
    PermissionDef {
        id: "areas:archive",
        domain: "organizational_structure",
        resource: "areas",
        action: "archive",
        description: "Archivar o desactivar áreas",
    },
    PermissionDef {
        id: "equipment:read",
        domain: "organizational_structure",
        resource: "equipment",
        action: "read",
        description: "Consultar inventario de equipos de frío",
    },
    PermissionDef {
        id: "equipment:create",
        domain: "organizational_structure",
        resource: "equipment",
        action: "create",
        description: "Registrar nuevos equipos de frío",
    },
    PermissionDef {
        id: "equipment:update",
        domain: "organizational_structure",
        resource: "equipment",
        action: "update",
        description: "Modificar datos y características de equipos",
    },
    PermissionDef {
        id: "equipment:archive",
        domain: "organizational_structure",
        resource: "equipment",
        action: "archive",
        description: "Dar de baja o archivar equipos",
    },
    PermissionDef {
        id: "measurement_points:read",
        domain: "organizational_structure",
        resource: "measurement_points",
        action: "read",
        description: "Consultar puntos de medición y termómetros",
    },
    PermissionDef {
        id: "measurement_points:create",
        domain: "organizational_structure",
        resource: "measurement_points",
        action: "create",
        description: "Crear nuevos puntos de medición en equipos",
    },
    PermissionDef {
        id: "measurement_points:update",
        domain: "organizational_structure",
        resource: "measurement_points",
        action: "update",
        description: "Modificar puntos de medición y sensores",
    },
    PermissionDef {
        id: "measurement_points:archive",
        domain: "organizational_structure",
        resource: "measurement_points",
        action: "archive",
        description: "Archivar puntos de medición",
    },

    // --- 3. OPERACIÓN Y MEDICIONES ---
    PermissionDef {
        id: "measurements:read",
        domain: "future_operations",
        resource: "measurements",
        action: "read",
        description: "Consultar tomas de temperatura registradas",
    },
    PermissionDef {
        id: "measurements:create",
        domain: "future_operations",
        resource: "measurements",
        action: "create",
        description: "Registrar nuevas mediciones de temperatura",
    },
    PermissionDef {
        id: "measurements:update",
        domain: "future_operations",
        resource: "measurements",
        action: "update",
        description: "Registrar correcciones formales de mediciones",
    },
    PermissionDef {
        id: "measurements:export",
        domain: "future_operations",
        resource: "measurements",
        action: "export",
        description: "Exportar datos crudos de mediciones",
    },
    PermissionDef {
        id: "schedules:read",
        domain: "future_operations",
        resource: "schedules",
        action: "read",
        description: "Consultar cronogramas y turnos de medición",
    },
    PermissionDef {
        id: "schedules:manage",
        domain: "future_operations",
        resource: "schedules",
        action: "manage",
        description: "Configurar cronogramas, plantillas y excepciones de calendario",
    },
    PermissionDef {
        id: "temperature_ranges:read",
        domain: "future_operations",
        resource: "temperature_ranges",
        action: "read",
        description: "Consultar rangos normativos de temperatura",
    },
    PermissionDef {
        id: "temperature_ranges:manage",
        domain: "future_operations",
        resource: "temperature_ranges",
        action: "manage",
        description: "Configurar rangos de temperatura y umbrales de alerta",
    },
    PermissionDef {
        id: "deviations:read",
        domain: "future_operations",
        resource: "deviations",
        action: "read",
        description: "Consultar desviaciones de temperatura detectadas",
    },
    PermissionDef {
        id: "deviations:manage",
        domain: "future_operations",
        resource: "deviations",
        action: "manage",
        description: "Gestionar y justificar omisiones y desviaciones",
    },
    PermissionDef {
        id: "incidents:read",
        domain: "future_operations",
        resource: "incidents",
        action: "read",
        description: "Consultar incidentes de cadena de frío",
    },
    PermissionDef {
        id: "incidents:create",
        domain: "future_operations",
        resource: "incidents",
        action: "create",
        description: "Declarar incidentes de temperatura o cadena de frío",
    },
    PermissionDef {
        id: "incidents:update",
        domain: "future_operations",
        resource: "incidents",
        action: "update",
        description: "Actualizar seguimiento de incidentes",
    },
    PermissionDef {
        id: "incidents:close",
        domain: "future_operations",
        resource: "incidents",
        action: "close",
        description: "Cerrar formalmente incidentes atendidos",
    },
    PermissionDef {
        id: "maintenance:read",
        domain: "future_operations",
        resource: "maintenance",
        action: "read",
        description: "Consultar historial de mantenimiento y calibraciones",
    },
    PermissionDef {
        id: "maintenance:manage",
        domain: "future_operations",
        resource: "maintenance",
        action: "manage",
        description: "Registrar mantenimientos preventivos y calibraciones",
    },
    PermissionDef {
        id: "corrective_actions:read",
        domain: "future_operations",
        resource: "corrective_actions",
        action: "read",
        description: "Consultar acciones correctivas registradas",
    },
    PermissionDef {
        id: "corrective_actions:create",
        domain: "future_operations",
        resource: "corrective_actions",
        action: "create",
        description: "Crear e implementar planes de acción correctiva",
    },
    PermissionDef {
        id: "corrective_actions:update",
        domain: "future_operations",
        resource: "corrective_actions",
        action: "update",
        description: "Modificar estado y avance de acciones correctivas",
    },
    PermissionDef {
        id: "corrective_actions:close",
        domain: "future_operations",
        resource: "corrective_actions",
        action: "close",
        description: "Cerrar formalmente acciones correctivas concluidas",
    },

    // --- 4. CONTROL Y CONSULTA ---
    PermissionDef {
        id: "historical_records:read",
        domain: "control_audit",
        resource: "historical_records",
        action: "read",
        description: "Consultar registros históricos de mediciones y eventos",
    },
    PermissionDef {
        id: "historical_records:export",
        domain: "control_audit",
        resource: "historical_records",
        action: "export",
        description: "Exportar históricos de mediciones y trazabilidad",
    },
    PermissionDef {
        id: "audit:read",
        domain: "control_audit",
        resource: "audit",
        action: "read",
        description: "Consultar la pista de auditoría inmutable (audit_trail)",
    },
    PermissionDef {
        id: "audit:export",
        domain: "control_audit",
        resource: "audit",
        action: "export",
        description: "Exportar registros forenses de auditoría",
    },
    PermissionDef {
        id: "monthly_closures:read",
        domain: "control_audit",
        resource: "monthly_closures",
        action: "read",
        description: "Consultar cierres mensuales de temperatura",
    },
    PermissionDef {
        id: "monthly_closures:create",
        domain: "control_audit",
        resource: "monthly_closures",
        action: "create",
        description: "Iniciar periodos y borradores de cierre mensual",
    },
    PermissionDef {
        id: "monthly_closures:close",
        domain: "control_audit",
        resource: "monthly_closures",
        action: "close",
        description: "Aprobar y congelar cierres mensuales definitivos",
    },
    PermissionDef {
        id: "monthly_closures:reopen",
        domain: "control_audit",
        resource: "monthly_closures",
        action: "reopen",
        description: "Reabrir formalmente cierres mensuales para corrección",
    },
    PermissionDef {
        id: "monthly_closures:export",
        domain: "control_audit",
        resource: "monthly_closures",
        action: "export",
        description: "Exportar libros y reportes oficiales de cierre mensual",
    },
    PermissionDef {
        id: "reports:read",
        domain: "control_audit",
        resource: "reports",
        action: "read",
        description: "Generar y consultar reportes estadísticos y ejecutivos",
    },
    PermissionDef {
        id: "reports:export",
        domain: "control_audit",
        resource: "reports",
        action: "export",
        description: "Exportar reportes en formatos PDF o Excel",
    },
    PermissionDef {
        id: "backups:read",
        domain: "control_audit",
        resource: "backups",
        action: "read",
        description: "Consultar estado e integridad de copias de seguridad",
    },
    PermissionDef {
        id: "backups:create",
        domain: "control_audit",
        resource: "backups",
        action: "create",
        description: "Generar copias de seguridad inmediatas del sistema",
    },
    PermissionDef {
        id: "backups:restore",
        domain: "control_audit",
        resource: "backups",
        action: "restore",
        description: "Restaurar el sistema desde una copia de respaldo",
    },
    PermissionDef {
        id: "system_configuration:read",
        domain: "control_audit",
        resource: "system_configuration",
        action: "read",
        description: "Consultar parámetros de configuración general del sistema",
    },
    PermissionDef {
        id: "system_configuration:manage",
        domain: "control_audit",
        resource: "system_configuration",
        action: "manage",
        description: "Modificar parámetros y ajustes globales de configuración",
    },
];

/// Comprueba si un identificador de permiso existe en el catálogo canónico.
pub fn is_valid_permission_id(id: &str) -> bool {
    PERMISSIONS_CATALOG.iter().any(|p| p.id == id)
}

/// Obtiene la definición de un permiso por su identificador exacto.
pub fn get_permission_def(id: &str) -> Option<&'static PermissionDef> {
    PERMISSIONS_CATALOG.iter().find(|p| p.id == id)
}

/// Retorna el conjunto de permisos predeterminados para un rol canónico
/// de acuerdo con la matriz de autorización aprobada (Sección 4 de PROMPT 03B.4).
pub fn get_default_permissions_for_role(role: Role) -> HashSet<&'static str> {
    match role {
        // SUPERADMIN: Posee todos los permisos del catálogo
        Role::Superadmin => PERMISSIONS_CATALOG.iter().map(|p| p.id).collect(),

        // ADMINISTRATOR: Gestión de usuarios en ámbito, estructura organizacional, operaciones y cierres
        Role::Administrator => [
            // Usuarios y Seguridad limitada
            "users:read", "users:create", "users:update", "users:deactivate",
            "roles:read", "permissions:read", "security:read", "sessions:read", "sessions:revoke",
            // Estructura organizacional
            "sites:read", "areas:read", "areas:create", "areas:update",
            "equipment:read", "equipment:create", "equipment:update",
            "measurement_points:read", "measurement_points:create", "measurement_points:update",
            // Operaciones
            "measurements:read", "measurements:create", "measurements:update", "measurements:export",
            "schedules:read", "schedules:manage",
            "temperature_ranges:read", "temperature_ranges:manage",
            "deviations:read", "deviations:manage",
            "incidents:read", "incidents:create", "incidents:update", "incidents:close",
            "maintenance:read", "maintenance:manage",
            "corrective_actions:read", "corrective_actions:create", "corrective_actions:update", "corrective_actions:close",
            // Control y auditoría
            "historical_records:read", "historical_records:export",
            "audit:read",
            "monthly_closures:read", "monthly_closures:create", "monthly_closures:close", "monthly_closures:export",
            "reports:read", "reports:export",
            "backups:read", "backups:create",
            "system_configuration:read",
        ].into_iter().collect(),

        // OPERATOR_IN_CHARGE: Operación de tomas de temperatura y gestión inmediata en ámbitos asignados
        Role::OperatorInCharge => [
            "sites:read", "areas:read", "equipment:read", "measurement_points:read",
            "measurements:read", "measurements:create",
            "temperature_ranges:read", "schedules:read", "deviations:read",
            "incidents:read", "incidents:create", "incidents:update",
            "corrective_actions:read", "corrective_actions:create", "corrective_actions:update",
            "maintenance:read",
            "historical_records:read",
            "reports:read",
        ].into_iter().collect(),

        // AUDITOR: Consulta estricta y exportación dentro de sus ámbitos autorizados (Solo Lectura)
        Role::Auditor => [
            "users:read", "roles:read", "permissions:read", "security:read", "sessions:read",
            "sites:read", "areas:read", "equipment:read", "measurement_points:read",
            "measurements:read", "measurements:export",
            "schedules:read", "temperature_ranges:read", "deviations:read",
            "incidents:read", "maintenance:read", "corrective_actions:read",
            "historical_records:read", "historical_records:export",
            "audit:read", "audit:export",
            "monthly_closures:read", "monthly_closures:export",
            "reports:read", "reports:export",
            "backups:read",
            "system_configuration:read",
        ].into_iter().collect(),
    }
}
