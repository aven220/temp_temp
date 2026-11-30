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
  LoginResponse,
  LogoutResponse,
  ValidateSessionResponse,
  VerifiedUserSummary,
} from '@/core/authTypes';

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
  // Autenticación & Sesión
  login(username: string, password: string): Promise<LoginResponse>;
  validateSession(sessionToken: string): Promise<ValidateSessionResponse>;
  logout(sessionToken: string): Promise<LogoutResponse>;

  // Temperatura
  recordTemperature(input: NewRecordInput, sessionToken?: string): Promise<TemperatureRecord>;
  getRecentRecords(limit?: number, sessionToken?: string): Promise<TemperatureRecord[]>;

  // Equipamiento
  getAreas(sessionToken?: string): Promise<Area[]>;
  getEquipmentByArea(areaId?: string, sessionToken?: string): Promise<Equipment[]>;
  getThermometers(equipmentId?: string, sessionToken?: string): Promise<Thermometer[]>;

  // Sistema, Auditoría & Backup
  getSystemStats(sessionToken?: string): Promise<SystemStats>;
  getRecentIncidents(limit?: number, sessionToken?: string): Promise<Incident[]>;
  getRecentAudits(limit?: number, sessionToken?: string): Promise<AuditLog[]>;
  triggerBackup(sessionToken?: string): Promise<string>;
  checkBackupIntegrity(filePath: string, sessionToken?: string): Promise<boolean>;
}

// 1. Implementación Nativa de Escritorio vía Tauri 2 IPC
export class TauriDesktopApi implements ITemperaApi {
  private resolveToken(explicitToken?: string): string {
    const token = explicitToken || globalTokenProvider?.();
    if (!token || !token.trim()) {
      throw new Error('Acceso denegado: Se requiere sesión autenticada.');
    }
    return token;
  }

  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<T>(cmd, args);
    } catch (err) {
      const errorMsg = typeof err === 'string' ? err : (err as Error)?.message || 'Error en backend';
      // Comprobar si el error indica sesión no válida / expirada / revocada para notificar a AuthContext
      if (
        errorMsg.includes('Se requiere sesión autenticada') ||
        errorMsg.includes('Sesión inexistente o token no reconocido') ||
        errorMsg.includes('Sesión expirada') ||
        errorMsg.includes('Sesión revocada') ||
        errorMsg.includes('Cuenta inactiva o en cuarentena')
      ) {
        if (globalSessionInvalidHandler) {
          globalSessionInvalidHandler(errorMsg);
        }
      }
      // Registrar el error técnico sin exponer contraseñas ni secretos en logs
      console.error(`[TauriDesktopApi] Error invocando comando IPC '${cmd}':`, err);
      throw new Error(errorMsg);
    }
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

  // Comandos de Temperatura
  recordTemperature(input: NewRecordInput, sessionToken?: string): Promise<TemperatureRecord> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<TemperatureRecord>('record_temperature', { input, sessionToken: token });
  }

  getRecentRecords(limit: number = 50, sessionToken?: string): Promise<TemperatureRecord[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<TemperatureRecord[]>('get_recent_records', { limit, sessionToken: token });
  }

  // Comandos de Equipamiento
  getAreas(sessionToken?: string): Promise<Area[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<Area[]>('get_areas', { sessionToken: token });
  }

  getEquipmentByArea(areaId?: string, sessionToken?: string): Promise<Equipment[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<Equipment[]>('get_equipment_by_area', { areaId, sessionToken: token });
  }

  getThermometers(equipmentId?: string, sessionToken?: string): Promise<Thermometer[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<Thermometer[]>('get_thermometers', { equipmentId, sessionToken: token });
  }

  // Comandos de Sistema, Auditoría y Backup
  getSystemStats(sessionToken?: string): Promise<SystemStats> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<SystemStats>('get_system_stats', { sessionToken: token });
  }

  getRecentIncidents(limit: number = 20, sessionToken?: string): Promise<Incident[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<Incident[]>('get_recent_incidents', { limit, sessionToken: token });
  }

  getRecentAudits(limit: number = 50, sessionToken?: string): Promise<AuditLog[]> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<AuditLog[]>('get_recent_audits', { limit, sessionToken: token });
  }

  triggerBackup(sessionToken?: string): Promise<string> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<string>('trigger_backup', { sessionToken: token });
  }

  checkBackupIntegrity(filePath: string, sessionToken?: string): Promise<boolean> {
    const token = this.resolveToken(sessionToken);
    return this.invoke<boolean>('check_backup_integrity', { filePath, sessionToken: token });
  }
}

// 2. Implementación Mock / Fallback para desarrollo en navegador o pruebas unitarias aisladas
export class MockDevelopmentApi implements ITemperaApi {
  private activeMockSession: {
    token: string;
    user: VerifiedUserSummary;
    expiresAt: number;
    idleExpiresAt: number;
  } | null = null;

  private resolveToken(explicitToken?: string): string {
    const token = explicitToken || globalTokenProvider?.() || this.activeMockSession?.token;
    if (!token || !token.trim()) {
      throw new Error('Acceso denegado: Se requiere sesión autenticada.');
    }
    if (this.activeMockSession && this.activeMockSession.token !== token) {
      if (globalSessionInvalidHandler) {
        globalSessionInvalidHandler('Sesión no válida o inexistente.');
      }
      throw new Error('Acceso denegado: Sesión inexistente o token no reconocido.');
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
  async login(username: string, password: string): Promise<LoginResponse> {
    // Validación estricta de credenciales en mock (sin bypass)
    const validUsers: Record<string, { name: string; mustChange: boolean }> = {
      superadmin: { name: 'Administrador Principal', mustChange: false },
      operario1: { name: 'Operario de Turno', mustChange: false },
      auditor: { name: 'Auditor de Calidad', mustChange: false },
      user_reset: { name: 'Usuario Con Reset Obligatorio', mustChange: true },
    };

    const trimmedUser = username.trim().toLowerCase();
    const userInfo = validUsers[trimmedUser];

    // Contraseña requerida no vacía y usuario existente
    if (!userInfo || !password || password.length < 4 || password === 'wrong_password') {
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

  // Métodos de Dominio Mock protegidos con sesión obligatoria
  async recordTemperature(input: NewRecordInput, sessionToken?: string): Promise<TemperatureRecord> {
    this.resolveToken(sessionToken);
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

  async getRecentRecords(limit: number = 50, sessionToken?: string): Promise<TemperatureRecord[]> {
    this.resolveToken(sessionToken);
    return [...this.mockRecords].slice(0, limit);
  }

  async getAreas(sessionToken?: string): Promise<Area[]> {
    this.resolveToken(sessionToken);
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

  async getEquipmentByArea(areaId?: string, sessionToken?: string): Promise<Equipment[]> {
    this.resolveToken(sessionToken);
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

  async getThermometers(equipmentId?: string, sessionToken?: string): Promise<Thermometer[]> {
    this.resolveToken(sessionToken);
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

  async getSystemStats(sessionToken?: string): Promise<SystemStats> {
    this.resolveToken(sessionToken);
    return { ...this.mockStats };
  }

  async getRecentIncidents(_limit: number = 20, sessionToken?: string): Promise<Incident[]> {
    this.resolveToken(sessionToken);
    return [];
  }

  async getRecentAudits(_limit: number = 50, sessionToken?: string): Promise<AuditLog[]> {
    this.resolveToken(sessionToken);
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

  async triggerBackup(sessionToken?: string): Promise<string> {
    this.resolveToken(sessionToken);
    return 'C:\\ProgramData\\TEMPERA\\backups\\tempera_backup_manual_mock.db';
  }

  async checkBackupIntegrity(_filePath: string, sessionToken?: string): Promise<boolean> {
    this.resolveToken(sessionToken);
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
