// ==============================================================================
// TEMPERA — SUBSISTEMA DE AUTORIZACIÓN, RBAC Y CONTROL DE ALCANCE (PROMPT 03B.4)
// ==============================================================================

pub mod catalog;
pub mod scope;
pub mod engine;
pub mod service;

#[cfg(test)]
pub mod tests;

pub use catalog::{
    Role, PermissionDef, PERMISSIONS_CATALOG,
    is_valid_permission_id, get_permission_def, get_default_permissions_for_role,
};

pub use scope::{
    ScopeType, ScopeAssignment, TargetResource, ResolvedHierarchy,
    resolve_target_hierarchy,
};

pub use engine::{
    AuthorizedContext, authorize_action, authenticate_session,
};

pub use service::{
    UserAuthorizationSummary, UserAuthHistoryRecord,
    assign_role, revoke_user_role, update_role_permissions,
    assign_scope, revoke_scope, get_user_authorization,
    validate_actor_can_inspect_user, validate_actor_can_manage_user,
    get_user_active_scope_assignments,
};
