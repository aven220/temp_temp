// TEMPERA API Client Abstraction Layer
// Decouples UI from direct IPC/Tauri, enabling future migration to REST/GraphQL client-server architecture

import type {
  Area,
  AuditLog,
  Equipment,
  Incident,
  NewRecordInput,
  SystemStats,
  TemperatureRecord,
  Thermometer,
} from '@/core/types';
import type {
  BootstrapStatusResponse,
  LoginResponse,
  LogoutResponse,
  ValidateSessionResponse,
  VerifiedUserSummary,
} from '@/core/authTypes';

// Tipos de error clasificados para el cliente API
export enum ApiErrorKind {
  Authentication = 'AUTHENTICATION',
  Authorization = 'AUTHORIZATION',
  Validation = 'VALIDATION',
  NotFound = 'NOT_FOUND',
  System = 'SYSTEM',
}

// Códigos de error estables institucionales
export enum ApiErrorCode {
  AuthSessionInvalid = 'AUTH_SESSION_INVALID',
  AuthSessionExpired = 'AUTH_SESSION_EXPIRED',
  AuthSessionRevoked = 'AUTH_SESSION_REVOKED',
  AuthAccountRestricted = 'AUTH_ACCOUNT_RESTRICTED',
  AuthPermissionDenied = 'AUTH_PERMISSION_DENIED',
  AuthScopeDenied = 'AUTH_SCOPE_DENIED',
  AuthCurrentPasswordIncorrect = 'AUTH_CURRENT_PASSWORD_INCORRECT',
  AuthNewPasswordPolicyViolation = 'AUTH_NEW_PASSWORD_POLICY_VIOLATION',
  AuthBootstrapCompleted = 'AUTH_BOOTSTRAP_COMPLETED',
  ValidationError = 'VALIDATION_ERROR',
  NotFound = 'NOT_FOUND',
  SystemError = 'SYSTEM_ERROR',
}

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly code: ApiErrorCode;
  readonly originalError?: unknown;

  constructor(
    message: string,
    kind: ApiErrorKind,
    code?: ApiErrorCode,
    originalError?: unknown
  ) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.code = code || defaultCodeForKind(kind);
    this.originalError = originalError;
    Object.setPrototypeOf(this, ApiError.prototype);
  }
}

function defaultCodeForKind(kind: ApiErrorKind): ApiErrorCode {
  switch (kind) {
    case ApiErrorKind.Authentication:
      return ApiErrorCode.AuthSessionInvalid;
    case ApiErrorKind.Authorization:
      return ApiErrorCode.AuthPermissionDenied;
    case ApiErrorKind.Validation:
      return ApiErrorCode.ValidationError;
    case ApiErrorKind.NotFound:
      return ApiErrorCode.NotFound;
    case ApiErrorKind.System:
    default:
      return ApiErrorCode.SystemError;
  }
}

export function classifyError(errorMsg: string, originalErr?: unknown): ApiError {
  const lower = errorMsg.toLowerCase();

  // 1. Authorization: Jurisdicción, alcance territorial y falta de permisos
  if (
    lower.includes('jurisdicción') ||
    lower.includes('jurisdiccion') ||
    lower.includes('alcance territorial') ||
    lower.includes('fuera de su alcance') ||
    lower.includes('instalación solicitada')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authorization, ApiErrorCode.AuthScopeDenied, originalErr);
  }

  if (
    lower.includes('permiso requerido') ||
    lower.includes('no tiene permisos') ||
    lower.includes('permisos suficientes') ||
    lower.includes('no puede revocar') ||
    lower.includes('rol con alcance global') ||
    lower.includes('no está autorizado') ||
    lower.includes('no autorizado')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authorization, ApiErrorCode.AuthPermissionDenied, originalErr);
  }

  // 2. Authentication: Sesión ausente, expirada, revocada, inválida o cuenta restringida
  if (
    lower.includes('sesión expirada') ||
    lower.includes('sesion expirada') ||
    lower.includes('inactividad') ||
    lower.includes('duración máxima') ||
    lower.includes('duracion maxima')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authentication, ApiErrorCode.AuthSessionExpired, originalErr);
  }

  if (
    lower.includes('sesión revocada') ||
    lower.includes('sesion revocada') ||
    lower.includes('finalizada')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authentication, ApiErrorCode.AuthSessionRevoked, originalErr);
  }

  if (
    lower.includes('cuenta inactiva') ||
    lower.includes('usuario inactivo') ||
    lower.includes('cuarentena') ||
    lower.includes('requiere cambio obligatorio de contraseña') ||
    lower.includes('requiere cambio obligatorio de contrasena')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authentication, ApiErrorCode.AuthAccountRestricted, originalErr);
  }

  if (
    lower.includes('se requiere sesión autenticada') ||
    lower.includes('se requiere sesion autenticada') ||
    lower.includes('token de sesión requerido') ||
    lower.includes('token de sesion requerido') ||
    lower.includes('sesión inexistente') ||
    lower.includes('sesion inexistente') ||
    lower.includes('token no reconocido') ||
    lower.includes('credenciales no válidas') ||
    lower.includes('credenciales no validas')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Authentication, ApiErrorCode.AuthSessionInvalid, originalErr);
  }

  // Fallback si contiene "acceso denegado" pero no coincidió con auth previa
  if (lower.includes('acceso denegado')) {
    return new ApiError(errorMsg, ApiErrorKind.Authorization, ApiErrorCode.AuthPermissionDenied, originalErr);
  }

  // 3. NotFound
  if (lower.includes('no encontrado') || lower.includes('no existe') || lower.includes('not found')) {
    return new ApiError(errorMsg, ApiErrorKind.NotFound, ApiErrorCode.NotFound, originalErr);
  }

  // 4. Validation
  if (
    lower.includes('contraseña actual incorrecta') ||
    lower.includes('contrasena actual incorrecta') ||
    lower.includes('la contraseña actual no es correcta')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Validation, ApiErrorCode.AuthCurrentPasswordIncorrect, originalErr);
  }

  if (
    lower.includes('ya ha sido inicializado') ||
    lower.includes('ya fue inicializado') ||
    lower.includes('bootstrap inicial no puede ejecutarse')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Validation, ApiErrorCode.AuthBootstrapCompleted, originalErr);
  }

  if (
    lower.includes('política de contraseña') ||
    lower.includes('politica de contrasena') ||
    lower.includes('al menos 8 caracteres') ||
    lower.includes('diferente de la contraseña actual') ||
    lower.includes('diferente de la contrasena actual') ||
    lower.includes('la nueva contraseña no puede estar vacía') ||
    lower.includes('la nueva contrasena no puede estar vacia') ||
    lower.includes('la contraseña no puede estar vacía') ||
    lower.includes('la contrasena no puede estar vacia')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Validation, ApiErrorCode.AuthNewPasswordPolicyViolation, originalErr);
  }

  if (
    lower.includes('inválido') ||
    lower.includes('invalido') ||
    lower.includes('validación') ||
    lower.includes('validacion') ||
    lower.includes('requerido') ||
    lower.includes('es obligatorio') ||
    lower.includes('sin espacios') ||
    lower.includes('ya se encuentra registrado') ||
    lower.includes('rango')
  ) {
    return new ApiError(errorMsg, ApiErrorKind.Validation, ApiErrorCode.ValidationError, originalErr);
  }

  // 5. System
  return new ApiError(errorMsg, ApiErrorKind.System, ApiErrorCode.SystemError, originalErr);
}

// Abstracción de provisión de token e invalidación de sesión
export type TokenProvider = () => string | null;
export type SessionInvalidHandler = (reason?: string) => void;

let globalTokenProvider: TokenProvider | null = null;
let globalSessionInvalidHandler: SessionInvalidHandler | null = null;

export const setTokenProvider = (provider: TokenProvider | null): void => {
  globalTokenProvider = provider;
};

export const setSessionInvalidHandler = (handler: SessionInvalidHandler | null): void => {
  globalSessionInvalidHandler = handler;
};

export const getTokenProvider = (): TokenProvider | null => globalTokenProvider;
export const getSessionInvalidHandler = (): SessionInvalidHandler | null => globalSessionInvalidHandler;

export interface ITemperaApi {
  // Bootstrap inicial del sistema (sin sesión previa)
  getBootstrapStatus(): Promise<BootstrapStatusResponse>;
  executeSystemBootstrap(username: string, fullName: string, password: string): Promise<void>;

  // Autenticación & Sesión (validateSession y logout requieren token explícito del ciclo de vida)
  login(username: string, password: string): Promise<LoginResponse>;
  validateSession(sessionToken: string): Promise<ValidateSessionResponse>;
  logout(sessionToken: string): Promise<LogoutResponse>;
  changePassword(currentPassword: string, newPassword: string): Promise<void>;

  // Temperatura (protegidos obligatoriamente vía globalTokenProvider)
  recordTemperature(input: NewRecordInput): Promise<TemperatureRecord>;
  getRecentRecords(limit?: number): Promise<TemperatureRecord[]>;

  // Equipamiento (protegidos obligatoriamente vía globalTokenProvider)
  getAreas(): Promise<Area[]>;
  getEquipmentByArea(areaId?: string): Promise<Equipment[]>;
  getThermometers(equipmentId?: string): Promise<Thermometer[]>;

  // Sistema, Auditoría & Backup (protegidos obligatoriamente vía globalTokenProvider)
  getSystemStats(): Promise<SystemStats>;
  getRecentIncidents(limit?: number): Promise<Incident[]>;
  getRecentAudits(limit?: number): Promise<AuditLog[]>;
  triggerBackup(): Promise<string>;
  checkBackupIntegrity(filePath: string): Promise<boolean>;
}

// 1. Implementación Nativa de Escritorio vía Tauri 2 IPC
export class TauriDesktopApi implements ITemperaApi {
  private resolveToken(): string {
    const token = globalTokenProvider?.();
    if (!token || !token.trim()) {
      throw new ApiError('Acceso denegado: Se requiere sesión autenticada.', ApiErrorKind.Authentication);
    }
    return token;
  }

  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<T>(cmd, args);
    } catch (err) {
      const errorMsg = typeof err === 'string' ? err : (err as Error)?.message || 'Error en backend';
      const apiError = classifyError(errorMsg, err);

      // ÚNICAMENTE los errores de autenticación (sesión no válida / expirada / revocada)
      // deben activar el handler de invalidación de sesión.
      // Las denegaciones de autorización o alcance territorial NUNCA deben cerrar la sesión.
      // Errores de contraseña actual incorrecta o cuenta restringida NO deben invalidar la sesión activa.
      if (
        apiError.kind === ApiErrorKind.Authentication &&
        apiError.code !== ApiErrorCode.AuthCurrentPasswordIncorrect &&
        apiError.code !== ApiErrorCode.AuthAccountRestricted
      ) {
        if (globalSessionInvalidHandler) {
          globalSessionInvalidHandler(apiError.message);
        }
      }

      // Registrar el error técnico sin exponer contraseñas ni secretos en logs
      console.error(`[TauriDesktopApi] Error invocando comando IPC '${cmd}':`, err);
      throw apiError;
    }
  }

  // Comandos IPC de Bootstrap Inicial
  getBootstrapStatus(): Promise<BootstrapStatusResponse> {
    return this.invoke<BootstrapStatusResponse>('get_bootstrap_status');
  }

  executeSystemBootstrap(username: string, fullName: string, password: string): Promise<void> {
    return this.invoke<void>('execute_system_bootstrap', {
      username,
      fullName,
      password,
    });
  }

  // Comandos IPC de Autenticación
  login(username: string, password: string): Promise<LoginResponse> {
    return this.invoke<LoginResponse>('login', { username, password });
  }

  validateSession(sessionToken: string): Promise<ValidateSessionResponse> {
    return this.invoke<ValidateSessionResponse>('validate_session', { sessionToken });
  }

  logout(sessionToken: string): Promise<LogoutResponse> {
    return this.invoke<LogoutResponse>('logout', { sessionToken });
  }

  changePassword(currentPassword: string, newPassword: string): Promise<void> {
    const token = this.resolveToken();
    return this.invoke<void>('change_password', {
      sessionToken: token,
      currentPassword,
      newPassword,
    });
  }

  // Comandos de Temperatura
  recordTemperature(input: NewRecordInput): Promise<TemperatureRecord> {
    const token = this.resolveToken();
    return this.invoke<TemperatureRecord>('record_temperature', { input, sessionToken: token });
  }

  getRecentRecords(limit: number = 50): Promise<TemperatureRecord[]> {
    const token = this.resolveToken();
    return this.invoke<TemperatureRecord[]>('get_recent_records', { limit, sessionToken: token });
  }

  // Comandos de Equipamiento
  getAreas(): Promise<Area[]> {
    const token = this.resolveToken();
    return this.invoke<Area[]>('get_areas', { sessionToken: token });
  }

  getEquipmentByArea(areaId?: string): Promise<Equipment[]> {
    const token = this.resolveToken();
    return this.invoke<Equipment[]>('get_equipment_by_area', { areaId, sessionToken: token });
  }

  getThermometers(equipmentId?: string): Promise<Thermometer[]> {
    const token = this.resolveToken();
    return this.invoke<Thermometer[]>('get_thermometers', { equipmentId, sessionToken: token });
  }

  // Comandos de Sistema, Auditoría y Backup
  getSystemStats(): Promise<SystemStats> {
    const token = this.resolveToken();
    return this.invoke<SystemStats>('get_system_stats', { sessionToken: token });
  }

  getRecentIncidents(limit: number = 20): Promise<Incident[]> {
    const token = this.resolveToken();
    return this.invoke<Incident[]>('get_recent_incidents', { limit, sessionToken: token });
  }

  getRecentAudits(limit: number = 50): Promise<AuditLog[]> {
    const token = this.resolveToken();
    return this.invoke<AuditLog[]>('get_recent_audits', { limit, sessionToken: token });
  }

  triggerBackup(): Promise<string> {
    const token = this.resolveToken();
    return this.invoke<string>('trigger_backup', { sessionToken: token });
  }

  checkBackupIntegrity(filePath: string): Promise<boolean> {
    const token = this.resolveToken();
    return this.invoke<boolean>('check_backup_integrity', { filePath, sessionToken: token });
  }
}

// 2. Implementación Mock / Fallback para desarrollo en navegador o pruebas unitarias aisladas
export class MockDevelopmentApi implements ITemperaApi {
  private mockBootstrapCompleted: boolean;

  constructor(options?: { bootstrapRequired?: boolean }) {
    this.mockBootstrapCompleted = !(options?.bootstrapRequired ?? false);
  }

  private activeMockSession: {
    token: string;
    user: VerifiedUserSummary;
    expiresAt: number;
    idleExpiresAt: number;
  } | null = null;

  private resolveToken(): string {
    const token = globalTokenProvider?.() || this.activeMockSession?.token;
    if (!token || !token.trim()) {
      throw new ApiError('Acceso denegado: Se requiere sesión autenticada.', ApiErrorKind.Authentication);
    }
    if (this.activeMockSession && this.activeMockSession.token !== token) {
      if (globalSessionInvalidHandler) {
        globalSessionInvalidHandler('Sesión no válida o inexistente.');
      }
      throw new ApiError('Acceso denegado: Sesión inexistente o token no reconocido.', ApiErrorKind.Authentication);
    }
    return token;
  }

  private mockStats: SystemStats = {
    areas_count: 1,
    equipment_count: 1,
    thermometers_count: 1,
    records_today_count: 2,
    active_incidents_count: 0,
    db_size_bytes: 40960,
    sqlite_version: '3.45.1 (Mock / Offline Browser)',
  };

  private mockRecords: TemperatureRecord[] = [
    {
      id: 'rec-mock-01',
      thermometer_id: 'th-sensor-sup-01',
      thermometer_name: 'Sensor Digital Bandeja Superior',
      equipment_name: 'Nevera de Biológicos 01',
      user_id: 'usr-admin-001',
      user_name: 'Administrador Principal',
      measured_temperature: 4.8,
      calibration_applied: 0.0,
      final_temperature: 4.8,
      status: 'optimal',
      recorded_at: new Date(Date.now() - 3600000 * 2).toISOString(),
      measurement_type: 'manual',
      notes: 'Toma matutina normal',
    },
    {
      id: 'rec-mock-02',
      thermometer_id: 'th-sensor-sup-01',
      thermometer_name: 'Sensor Digital Bandeja Superior',
      equipment_name: 'Nevera de Biológicos 01',
      user_id: 'usr-admin-001',
      user_name: 'Administrador Principal',
      measured_temperature: 5.2,
      calibration_applied: 0.0,
      final_temperature: 5.2,
      status: 'optimal',
      recorded_at: new Date(Date.now() - 3600000 * 6).toISOString(),
      measurement_type: 'manual',
      notes: 'Toma de control estándar',
    },
  ];

  // Métodos de Autenticación Mock
  private mockUsers: Record<string, { name: string; mustChange: boolean; password?: string }> = {
    superadmin: { name: 'Administrador Principal', mustChange: false },
    operario1: { name: 'Operario de Turno', mustChange: false },
    auditor: { name: 'Auditor de Calidad', mustChange: false },
    user_reset: { name: 'Usuario Con Reset Obligatorio', mustChange: true },
  };

  async getBootstrapStatus(): Promise<BootstrapStatusResponse> {
    return {
      bootstrap_completed: this.mockBootstrapCompleted,
      bootstrap_required: !this.mockBootstrapCompleted,
    };
  }

  async executeSystemBootstrap(username: string, fullName: string, password: string): Promise<void> {
    if (this.mockBootstrapCompleted) {
      throw new ApiError(
        'El sistema ya ha sido inicializado. El bootstrap inicial no puede ejecutarse nuevamente.',
        ApiErrorKind.Validation,
        ApiErrorCode.AuthBootstrapCompleted
      );
    }

    const trimmedUser = username.trim().toLowerCase();
    const trimmedName = fullName.trim();
    if (!trimmedUser || trimmedUser.length < 3 || /\s/.test(trimmedUser)) {
      throw new ApiError(
        'El nombre de usuario debe tener entre 3 y 64 caracteres sin espacios.',
        ApiErrorKind.Validation,
        ApiErrorCode.ValidationError
      );
    }
    if (!trimmedName || trimmedName.length < 2) {
      throw new ApiError(
        'El nombre completo debe tener entre 2 y 120 caracteres válidos.',
        ApiErrorKind.Validation,
        ApiErrorCode.ValidationError
      );
    }
    if (!password || !password.trim() || password.length < 8) {
      throw new ApiError(
        'La nueva contraseña debe tener al menos 8 caracteres.',
        ApiErrorKind.Validation,
        ApiErrorCode.AuthNewPasswordPolicyViolation
      );
    }

    this.mockUsers[trimmedUser] = {
      name: trimmedName,
      mustChange: false,
      password,
    };
    this.mockBootstrapCompleted = true;
  }

  async login(username: string, password: string): Promise<LoginResponse> {
    // Validación estricta de credenciales en mock (sin bypass)
    if (!this.mockBootstrapCompleted) {
      return {
        success: false,
        error_message: 'Credenciales no válidas o acceso restringido.',
      };
    }

    const trimmedUser = username.trim().toLowerCase();
    const userInfo = this.mockUsers[trimmedUser];

    // Contraseña requerida no vacía, usuario existente y coincidencia exacta si se registró en bootstrap
    const passwordValid =
      userInfo &&
      password &&
      password.length >= 4 &&
      password !== 'wrong_password' &&
      (userInfo.password === undefined || userInfo.password === password);

    if (!passwordValid) {
      return {
        success: false,
        error_message: 'Credenciales no válidas o acceso restringido.',
      };
    }

    const now = Date.now();
    const token = `mock-token-${Math.random().toString(36).substring(2, 15)}-${Date.now()}`;
    const expiresAt = now + 8 * 3600 * 1000; // 8 horas
    const idleExpiresAt = now + 15 * 60 * 1000; // 15 minutos

    const user: VerifiedUserSummary = {
      username: trimmedUser,
      full_name: userInfo.name,
      must_change_password: userInfo.mustChange,
    };

    this.activeMockSession = {
      token,
      user,
      expiresAt,
      idleExpiresAt,
    };

    return {
      success: true,
      session_token: token,
      user,
      expires_at_utc: new Date(expiresAt).toISOString(),
      idle_expires_at_utc: new Date(idleExpiresAt).toISOString(),
    };
  }

  async validateSession(sessionToken: string): Promise<ValidateSessionResponse> {
    if (!this.activeMockSession || this.activeMockSession.token !== sessionToken) {
      return {
        is_valid: false,
        reason: 'Sesión no válida o inexistente.',
      };
    }

    const now = Date.now();
    if (now > this.activeMockSession.expiresAt) {
      this.activeMockSession = null;
      return {
        is_valid: false,
        reason: 'Sesión expirada por duración máxima.',
      };
    }

    if (now > this.activeMockSession.idleExpiresAt) {
      this.activeMockSession = null;
      return {
        is_valid: false,
        reason: 'Sesión expirada por inactividad.',
      };
    }

    // Renovar inactividad (15 min)
    this.activeMockSession.idleExpiresAt = now + 15 * 60 * 1000;

    return {
      is_valid: true,
      user: this.activeMockSession.user,
      expires_at_utc: new Date(this.activeMockSession.expiresAt).toISOString(),
      idle_expires_at_utc: new Date(this.activeMockSession.idleExpiresAt).toISOString(),
    };
  }

  async logout(sessionToken: string): Promise<LogoutResponse> {
    if (this.activeMockSession && this.activeMockSession.token === sessionToken) {
      this.activeMockSession = null;
    }
    return {
      success: true,
      message: 'Sesión cerrada satisfactoriamente.',
    };
  }

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    this.resolveToken();
    if (!currentPassword || currentPassword === 'wrong_password') {
      throw new ApiError('Contraseña actual incorrecta.', ApiErrorKind.Validation, ApiErrorCode.AuthCurrentPasswordIncorrect);
    }
    if (!newPassword || newPassword.trim().length < 8) {
      throw new ApiError('La nueva contraseña debe tener al menos 8 caracteres.', ApiErrorKind.Validation, ApiErrorCode.AuthNewPasswordPolicyViolation);
    }
    if (newPassword === currentPassword) {
      throw new ApiError('La nueva contraseña debe ser diferente de la contraseña actual.', ApiErrorKind.Validation, ApiErrorCode.AuthNewPasswordPolicyViolation);
    }
    if (this.activeMockSession) {
      const activeUser = this.activeMockSession.user.username.trim().toLowerCase();
      if (this.mockUsers[activeUser]) {
        this.mockUsers[activeUser].mustChange = false;
      }
      this.activeMockSession.user.must_change_password = false;
      this.activeMockSession = null;
    }
  }

  // Métodos de Dominio Mock protegidos con sesión obligatoria
  async recordTemperature(input: NewRecordInput): Promise<TemperatureRecord> {
    this.resolveToken();
    const activeUser = this.activeMockSession?.user.username || 'usr-admin-001';
    const activeFullName = this.activeMockSession?.user.full_name || 'Administrador Principal';
    const final_temp = input.measured_temperature;
    const status =
      final_temp < 2.0 || final_temp > 8.0
        ? 'critical'
        : final_temp < 3.0 || final_temp > 7.0
          ? 'warning'
          : 'optimal';
    const rec: TemperatureRecord = {
      id: `rec-${Date.now()}`,
      thermometer_id: input.thermometer_id,
      thermometer_name: 'Sensor Digital Bandeja Superior',
      equipment_name: 'Nevera de Biológicos 01',
      user_id: activeUser,
      user_name: activeFullName,
      measured_temperature: input.measured_temperature,
      calibration_applied: 0,
      final_temperature: final_temp,
      status,
      recorded_at: new Date().toISOString(),
      measurement_type: 'manual',
      notes: input.notes,
    };
    this.mockRecords.unshift(rec);
    this.mockStats.records_today_count += 1;
    return rec;
  }

  async getRecentRecords(limit: number = 50): Promise<TemperatureRecord[]> {
    this.resolveToken();
    return [...this.mockRecords].slice(0, limit);
  }

  async getAreas(): Promise<Area[]> {
    this.resolveToken();
    return [
      {
        id: 'area-farmacia-01',
        name: 'Cadena de Frío y Farmacia',
        code: 'AR-FARM-01',
        description: 'Área principal de conservación de biológicos y reactivos',
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ];
  }

  async getEquipmentByArea(areaId?: string): Promise<Equipment[]> {
    this.resolveToken();
    return [
      {
        id: 'eq-refri-bio-01',
        area_id: areaId || 'area-farmacia-01',
        area_name: 'Cadena de Frío y Farmacia',
        name: 'Nevera de Biológicos 01',
        code: 'EQ-REF-01',
        brand: 'ThermoScientific',
        model: 'TSX Series',
        equipment_type: 'refrigerator',
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ];
  }

  async getThermometers(equipmentId?: string): Promise<Thermometer[]> {
    this.resolveToken();
    return [
      {
        id: 'th-sensor-sup-01',
        equipment_id: equipmentId || 'eq-refri-bio-01',
        equipment_name: 'Nevera de Biológicos 01',
        name: 'Sensor Digital Bandeja Superior',
        code: 'TH-BIO-01',
        location_in_equipment: 'Bandeja Superior',
        temp_min_critical: 2.0,
        temp_min_warning: 3.0,
        temp_max_warning: 7.0,
        temp_max_critical: 8.0,
        unit: 'C',
        calibration_offset: 0.0,
        is_active: true,
        created_at: new Date().toISOString(),
      },
    ];
  }

  async getSystemStats(): Promise<SystemStats> {
    this.resolveToken();
    return { ...this.mockStats };
  }

  async getRecentIncidents(_limit: number = 20): Promise<Incident[]> {
    this.resolveToken();
    return [];
  }

  async getRecentAudits(_limit: number = 50): Promise<AuditLog[]> {
    this.resolveToken();
    return [
      {
        id: 'aud-01',
        action: 'SYSTEM_START',
        entity_type: 'system',
        details: 'Inicio de sesión en modo diagnóstico',
        created_at: new Date().toISOString(),
      },
    ];
  }

  async triggerBackup(): Promise<string> {
    this.resolveToken();
    return 'C:\\ProgramData\\TEMPERA\\backups\\tempera_backup_manual_mock.db';
  }

  async checkBackupIntegrity(_filePath: string): Promise<boolean> {
    this.resolveToken();
    return true;
  }
}

// Factoría para determinar si estamos dentro de Tauri Desktop o en entorno Web/Test
export const isTauriEnvironment = (): boolean => {
  return (
    typeof window !== 'undefined' && ('__TAURI_INTERNALS__' in window || '__TAURI__' in window)
  );
};

/**
 * Resuelve la instancia de la API garantizando que una compilación de producción
 * NUNCA seleccione accidentalmente MockDevelopmentApi.
 */
export const createApiClient = (env?: { isProd?: boolean; isTauri?: boolean }): ITemperaApi => {
  const isProd =
    env?.isProd !== undefined
      ? env.isProd
      : Boolean((import.meta as unknown as { env?: { PROD?: boolean } }).env?.PROD);
  const isTauri = env?.isTauri !== undefined ? env.isTauri : isTauriEnvironment();

  if (isProd) {
    // En producción se requiere estrictamente la API nativa de Tauri
    return new TauriDesktopApi();
  }

  // En desarrollo o testing aislado en navegador
  return isTauri ? new TauriDesktopApi() : new MockDevelopmentApi();
};

export const api: ITemperaApi = createApiClient();
