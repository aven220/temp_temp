import { describe, it, expect } from 'vitest';
import { temperatureService } from '@/services/temperatureService';
import { equipmentService } from '@/services/equipmentService';
import { systemService } from '@/services/systemService';

describe('TEMPERA Servicios y Capa de Abstracción de API', () => {
  it('debe obtener las estadísticas del sistema sin error', async () => {
    const stats = await systemService.getStats();
    expect(stats).toBeDefined();
    expect(stats.sqlite_version).toBeDefined();
    expect(stats.records_today_count).toBeGreaterThanOrEqual(0);
  });

  it('debe listar áreas y equipos', async () => {
    const areas = await equipmentService.getAreas();
    expect(areas.length).toBeGreaterThan(0);

    const equips = await equipmentService.getByArea();
    expect(equips.length).toBeGreaterThan(0);
  });

  it('debe registrar una medición a través de temperatureService y calcular el estado', async () => {
    const newRecord = await temperatureService.record({
      thermometer_id: 'th-sensor-sup-01',
      measured_temperature: 4.2,
      user_id: 'usr-admin-001',
      notes: 'Test automatizado de integración',
    });

    expect(newRecord.id).toBeDefined();
    expect(newRecord.final_temperature).toBe(4.2);
    expect(newRecord.status).toBe('optimal');
  });

  it('debe rechazar mediciones con valores inválidos', async () => {
    await expect(
      temperatureService.record({
        thermometer_id: 'th-sensor-sup-01',
        measured_temperature: NaN,
        user_id: 'usr-admin-001',
      })
    ).rejects.toThrow();
  });

  it('debe permitir generar y verificar backups a través de la capa de servicios', async () => {
    const backupPath = await systemService.createBackup('usr-admin-001');
    expect(backupPath).toBeDefined();
    const isIntegrityOk = await systemService.checkBackupIntegrity(backupPath);
    expect(isIntegrityOk).toBe(true);
  });
});
