import { describe, it, expect, vi, afterEach } from 'vitest';
import { temperatureService } from '@/services/temperatureService';
import { equipmentService } from '@/services/equipmentService';
import { systemService } from '@/services/systemService';
import {
  MockDevelopmentApi,
  TauriDesktopApi,
  createApiClient,
  setTokenProvider,
  setSessionInvalidHandler,
  ApiError,
  ApiErrorKind,
  classifyError,
} from '@/services/apiClient';

describe('TEMPERA Servicios y Capa de Abstracción de API', () => {
  afterEach(() => {
    setTokenProvider(null);
    setSessionInvalidHandler(null);
  });

  describe('Clasificación Tipada de Errores (ApiError & ApiErrorKind)', () => {
    it('debe clasificar correctamente errores de autenticación', () => {
      const authErrors = [
        'Acceso denegado: Se requiere sesión autenticada.',
        'Acceso denegado: Sesión inexistente o token no reconocido.',
        'Acceso denegado: Sesión expirada por inactividad.',
        'Acceso denegado: Sesión expirada por duración máxima.',
        'Acceso denegado: Sesión revocada.',
        'Acceso denegado: Cuenta inactiva o en cuarentena.',
        'Credenciales no válidas o acceso restringido.',
        'Acceso denegado: La cuenta requiere cambio obligatorio de contraseña antes de operar.',
      ];

      for (const msg of authErrors) {
        const err = classifyError(msg);
        expect(err).toBeInstanceOf(ApiError);
        expect(err.kind).toBe(ApiErrorKind.Authentication);
      }
    });

    it('debe clasificar correctamente errores de autorización y alcance territorial sin invalidar sesión', () => {
      const authzErrors = [
        "Acceso denegado: No tiene el permiso requerido 'tempera:temperature:create'.",
        'Acceso denegado: Jurisdicción denegada: El usuario no tiene permisos sobre la instalación solicitada.',
        'Acceso denegado: Operación fuera de su alcance territorial.',
        'Acceso denegado: No tiene permisos suficientes para asignar este rol.',
        'Acceso denegado: No puede revocar a un usuario con rol de igual o mayor jerarquía.',
        'Acceso denegado: Se requiere rol con alcance global para esta operación.',
        'Usuario no autorizado para modificar configuración.',
      ];

      for (const msg of authzErrors) {
        const err = classifyError(msg);
        expect(err).toBeInstanceOf(ApiError);
        expect(err.kind).toBe(ApiErrorKind.Authorization);
      }
    });

    it('debe clasificar errores de validación, not found y sistema', () => {
      expect(classifyError('Identificador inválido').kind).toBe(ApiErrorKind.Validation);
      expect(classifyError('Parámetros requeridos faltantes').kind).toBe(ApiErrorKind.Validation);
      expect(classifyError('Equipo no encontrado en la base de datos').kind).toBe(ApiErrorKind.NotFound);
      expect(classifyError('Termómetro no existe').kind).toBe(ApiErrorKind.NotFound);
      expect(classifyError('Error de disco SQLite: IO error').kind).toBe(ApiErrorKind.System);
    });
  });

  describe('Protección de Servicios de Dominio ante Ausencia de Sesión', () => {
    it('debe abortar localmente las peticiones de dominio si no hay token disponible', async () => {
      setTokenProvider(null);

      await expect(systemService.getStats()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(equipmentService.getAreas()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(equipmentService.getByArea()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(equipmentService.getThermometers()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(
        temperatureService.record({
          thermometer_id: 'th-sensor-sup-01',
          measured_temperature: 4.2,
        })
      ).rejects.toThrow('Acceso denegado: Se requiere sesión autenticada.');

      await expect(temperatureService.getRecent()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(systemService.getRecentIncidents()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(systemService.getAuditLogs()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(systemService.createBackup()).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );

      await expect(systemService.checkBackupIntegrity('backup.db')).rejects.toThrow(
        'Acceso denegado: Se requiere sesión autenticada.'
      );
    });

    it('debe ejecutar los servicios con éxito cuando se provee un token de sesión válido', async () => {
      setTokenProvider(() => 'mock-valid-session-token');

      const stats = await systemService.getStats();
      expect(stats).toBeDefined();
      expect(stats.sqlite_version).toBeDefined();
      expect(stats.records_today_count).toBeGreaterThanOrEqual(0);

      const areas = await equipmentService.getAreas();
      expect(areas.length).toBeGreaterThan(0);

      const equips = await equipmentService.getByArea();
      expect(equips.length).toBeGreaterThan(0);

      const newRecord = await temperatureService.record({
        thermometer_id: 'th-sensor-sup-01',
        measured_temperature: 4.2,
        notes: 'Test automatizado de integración',
      });
      expect(newRecord.id).toBeDefined();
      expect(newRecord.final_temperature).toBe(4.2);
      expect(newRecord.status).toBe('optimal');

      const backupPath = await systemService.createBackup();
      expect(backupPath).toBeDefined();

      const isIntegrityOk = await systemService.checkBackupIntegrity(backupPath);
      expect(isIntegrityOk).toBe(true);
    });

    it('debe rechazar mediciones con valores inválidos antes de invocar la API', async () => {
      setTokenProvider(() => 'mock-valid-session-token');

      await expect(
        temperatureService.record({
          thermometer_id: 'th-sensor-sup-01',
          measured_temperature: NaN,
        })
      ).rejects.toThrow('La temperatura medida debe ser un número válido.');
    });
  });

  describe('MockDevelopmentApi — Comandos de Autenticación', () => {
    it('debe autenticar usuarios canónicos y mantener sesión en memoria', async () => {
      const mockApi = new MockDevelopmentApi();

      const loginRes = await mockApi.login('superadmin', 'Tempera2026!');
      expect(loginRes.success).toBe(true);
      expect(loginRes.session_token).toBeTruthy();
      expect(loginRes.user?.username).toBe('superadmin');
      expect(loginRes.user?.full_name).toBe('Administrador Principal');

      const validateRes = await mockApi.validateSession(loginRes.session_token!);
      expect(validateRes.is_valid).toBe(true);
      expect(validateRes.user?.username).toBe('superadmin');

      const logoutRes = await mockApi.logout(loginRes.session_token!);
      expect(logoutRes.success).toBe(true);

      const postLogoutValidate = await mockApi.validateSession(loginRes.session_token!);
      expect(postLogoutValidate.is_valid).toBe(false);
      expect(postLogoutValidate.reason).toBe('Sesión no válida o inexistente.');
    });

    it('debe rechazar usuarios desconocidos o contraseñas inválidas con error genérico', async () => {
      const mockApi = new MockDevelopmentApi();

      const resUnknown = await mockApi.login('usuario_inexistente', 'Tempera2026!');
      expect(resUnknown.success).toBe(false);
      expect(resUnknown.error_message).toBe('Credenciales no válidas o acceso restringido.');

      const resBadPass = await mockApi.login('operario1', 'wrong_password');
      expect(resBadPass.success).toBe(false);
      expect(resBadPass.error_message).toBe('Credenciales no válidas o acceso restringido.');
    });
  });

  describe('TauriDesktopApi — Invocación IPC y Gestión Centralizada de Sesión', () => {
    it('debe invocar los comandos IPC nativos de autenticación correspondientes', async () => {
      const mockInvoke = vi.fn();
      vi.doMock('@tauri-apps/api/core', () => ({
        invoke: mockInvoke,
      }));

      const desktopApi = new TauriDesktopApi();

      mockInvoke.mockResolvedValueOnce({
        success: true,
        session_token: 'tauri-token-abc',
        user: { username: 'operario1', full_name: 'Operario', must_change_password: false },
      });

      const loginRes = await desktopApi.login('operario1', 'Tempera2026!');
      expect(mockInvoke).toHaveBeenCalledWith('login', { username: 'operario1', password: 'Tempera2026!' });
      expect(loginRes.success).toBe(true);
      expect(loginRes.session_token).toBe('tauri-token-abc');

      mockInvoke.mockResolvedValueOnce({ is_valid: true, user: { username: 'operario1' } });
      const validateRes = await desktopApi.validateSession('tauri-token-abc');
      expect(mockInvoke).toHaveBeenCalledWith('validate_session', { sessionToken: 'tauri-token-abc' });
      expect(validateRes.is_valid).toBe(true);

      mockInvoke.mockResolvedValueOnce({ success: true, message: 'Sesión cerrada satisfactoriamente.' });
      const logoutRes = await desktopApi.logout('tauri-token-abc');
      expect(mockInvoke).toHaveBeenCalledWith('logout', { sessionToken: 'tauri-token-abc' });
      expect(logoutRes.success).toBe(true);

      vi.doUnmock('@tauri-apps/api/core');
    });

    it('debe inyectar transparentemente el token activo en comandos de dominio', async () => {
      const mockInvoke = vi.fn();
      vi.doMock('@tauri-apps/api/core', () => ({
        invoke: mockInvoke,
      }));

      setTokenProvider(() => 'injected-session-token-xyz');
      const desktopApi = new TauriDesktopApi();

      mockInvoke.mockResolvedValueOnce([]);
      await desktopApi.getAreas();
      expect(mockInvoke).toHaveBeenCalledWith('get_areas', { sessionToken: 'injected-session-token-xyz' });

      mockInvoke.mockResolvedValueOnce({
        id: 'rec-123',
        user_id: 'usr-op-01',
        measured_temperature: 4.5,
      });
      await desktopApi.recordTemperature({
        thermometer_id: 'th-01',
        measured_temperature: 4.5,
      });
      expect(mockInvoke).toHaveBeenCalledWith('record_temperature', {
        input: { thermometer_id: 'th-01', measured_temperature: 4.5 },
        sessionToken: 'injected-session-token-xyz',
      });

      // triggerBackup no debe incluir userId en el payload
      mockInvoke.mockResolvedValueOnce('path/to/backup.db');
      await desktopApi.triggerBackup();
      expect(mockInvoke).toHaveBeenCalledWith('trigger_backup', {
        sessionToken: 'injected-session-token-xyz',
      });

      vi.doUnmock('@tauri-apps/api/core');
    });

    it('debe notificar al handler de invalidación si el backend rechaza la sesión por autenticación', async () => {
      const mockInvoke = vi.fn();
      vi.doMock('@tauri-apps/api/core', () => ({
        invoke: mockInvoke,
      }));

      const invalidationSpy = vi.fn();
      setTokenProvider(() => 'expired-token');
      setSessionInvalidHandler(invalidationSpy);

      const desktopApi = new TauriDesktopApi();
      mockInvoke.mockRejectedValueOnce('Sesión expirada por inactividad');

      await expect(desktopApi.getAreas()).rejects.toThrow('Sesión expirada por inactividad');
      expect(invalidationSpy).toHaveBeenCalledWith('Sesión expirada por inactividad');

      vi.doUnmock('@tauri-apps/api/core');
    });

    it('NO debe notificar al handler de invalidación si el rechazo es por falta de permisos o jurisdicción territorial', async () => {
      const mockInvoke = vi.fn();
      vi.doMock('@tauri-apps/api/core', () => ({
        invoke: mockInvoke,
      }));

      const invalidationSpy = vi.fn();
      setTokenProvider(() => 'valid-token-limited-user');
      setSessionInvalidHandler(invalidationSpy);

      const desktopApi = new TauriDesktopApi();
      mockInvoke.mockRejectedValueOnce(
        'Acceso denegado: Jurisdicción denegada: El usuario no tiene permisos sobre la instalación solicitada.'
      );

      let caughtError: unknown;
      try {
        await desktopApi.getAreas();
      } catch (err) {
        caughtError = err;
      }

      expect(caughtError).toBeInstanceOf(ApiError);
      expect((caughtError as ApiError).kind).toBe(ApiErrorKind.Authorization);
      // El handler de sesión NO debe haber sido invocado: el usuario sigue teniendo sesión válida
      expect(invalidationSpy).not.toHaveBeenCalled();

      vi.doUnmock('@tauri-apps/api/core');
    });
  });

  describe('createApiClient — Selección segura de entorno (Test 17)', () => {
    it('debe seleccionar estrictamente TauriDesktopApi en producción y nunca MockDevelopmentApi', () => {
      const prodApi = createApiClient({ isProd: true, isTauri: false });
      expect(prodApi).toBeInstanceOf(TauriDesktopApi);
      expect(prodApi).not.toBeInstanceOf(MockDevelopmentApi);
    });

    it('debe permitir MockDevelopmentApi en desarrollo cuando no se detecta entorno Tauri', () => {
      const devMockApi = createApiClient({ isProd: false, isTauri: false });
      expect(devMockApi).toBeInstanceOf(MockDevelopmentApi);
    });

    it('debe seleccionar TauriDesktopApi en desarrollo si se detecta entorno Tauri', () => {
      const devTauriApi = createApiClient({ isProd: false, isTauri: true });
      expect(devTauriApi).toBeInstanceOf(TauriDesktopApi);
    });
  });
});

