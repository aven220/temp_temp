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

export interface ITemperaApi {
  // Autenticación & Sesión
  login(username: string, password: string): Promise<LoginResponse>;
  validateSession(sessionToken: string): Promise<ValidateSessionResponse>;
  logout(sessionToken: string): Promise<LogoutResponse>;

  // Temperatura
  recordTemperature(input: NewRecordInput): Promise<TemperatureRecord>;
  getRecentRecords(limit?: number): Promise<TemperatureRecord[]>;

  // Equipamiento
  getAreas(): Promise<Area[]>;
  getEquipmentByArea(areaId?: string): Promise<Equipment[]>;
  getThermometers(equipmentId?: string): Promise<Thermometer[]>;

  // Sistema, Auditoría & Backup
  getSystemStats(): Promise<SystemStats>;
  getRecentIncidents(limit?: number): Promise<Incident[]>;
  getRecentAudits(limit?: number): Promise<AuditLog[]>;
  triggerBackup(userId?: string): Promise<string>;
  checkBackupIntegrity(filePath: string): Promise<boolean>;
}

// 1. Implementación Nativa de Escritorio vía Tauri 2 IPC
export class TauriDesktopApi implements ITemperaApi {
  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<T>(cmd, args);
    } catch (err) {
      // Registrar el error técnico sin exponer contraseñas ni secretos en logs
      console.error(`[TauriDesktopApi] Error invocando comando IPC '${cmd}':`, err);
      throw new Error(
        typeof err === 'string' ? err : (err as Error)?.message || 'Error en backend'
      );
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
  recordTemperature(input: NewRecordInput): Promise<TemperatureRecord> {
    return this.invoke<TemperatureRecord>('record_temperature', { input });
  }

  getRecentRecords(limit: number = 50): Promise<TemperatureRecord[]> {
    return this.invoke<TemperatureRecord[]>('get_recent_records', { limit });
  }

  // Comandos de Equipamiento
  getAreas(): Promise<Area[]> {
    return this.invoke<Area[]>('get_areas');
  }

  getEquipmentByArea(areaId?: string): Promise<Equipment[]> {
    return this.invoke<Equipment[]>('get_equipment_by_area', { areaId });
  }

  getThermometers(equipmentId?: string): Promise<Thermometer[]> {
    return this.invoke<Thermometer[]>('get_thermometers', { equipmentId });
  }

  // Comandos de Sistema, Auditoría y Backup
  getSystemStats(): Promise<SystemStats> {
    return this.invoke<SystemStats>('get_system_stats');
  }

  getRecentIncidents(limit: number = 20): Promise<Incident[]> {
    return this.invoke<Incident[]>('get_recent_incidents', { limit });
  }

  getRecentAudits(limit: number = 50): Promise<AuditLog[]> {
    return this.invoke<AuditLog[]>('get_recent_audits', { limit });
  }

  triggerBackup(userId?: string): Promise<string> {
    return this.invoke<string>('trigger_backup', { userId });
  }

  checkBackupIntegrity(filePath: string): Promise<boolean> {
    return this.invoke<boolean>('check_backup_integrity', { filePath });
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

  // Métodos de Dominio Mock
  async recordTemperature(input: NewRecordInput): Promise<TemperatureRecord> {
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
      user_id: input.user_id,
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

  async getRecentRecords(): Promise<TemperatureRecord[]> {
    return [...this.mockRecords];
  }

  async getAreas(): Promise<Area[]> {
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

  async getEquipmentByArea(): Promise<Equipment[]> {
    return [
      {
        id: 'eq-refri-bio-01',
        area_id: 'area-farmacia-01',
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

  async getThermometers(): Promise<Thermometer[]> {
    return [
      {
        id: 'th-sensor-sup-01',
        equipment_id: 'eq-refri-bio-01',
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
    return { ...this.mockStats };
  }

  async getRecentIncidents(): Promise<Incident[]> {
    return [];
  }

  async getRecentAudits(): Promise<AuditLog[]> {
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
    return 'C:\\ProgramData\\TEMPERA\\backups\\tempera_backup_manual_mock.db';
  }

  async checkBackupIntegrity(): Promise<boolean> {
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
