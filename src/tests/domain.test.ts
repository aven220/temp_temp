import { describe, it, expect } from 'vitest';
import type { Thermometer } from '@/core/types';

describe('TEMPERA Dominio y Lógica Térmica', () => {
  const mockThermometer: Thermometer = {
    id: 'th-test-01',
    equipment_id: 'eq-test-01',
    name: 'Sensor Nevera Biológicos',
    code: 'TH-01',
    temp_min_critical: 2.0,
    temp_min_warning: 3.0,
    temp_max_warning: 7.0,
    temp_max_critical: 8.0,
    unit: 'C',
    calibration_offset: 0.2, // +0.2 °C offset
    is_active: true,
    created_at: new Date().toISOString(),
  };

  const evaluateStatus = (measured: number, thermo: Thermometer) => {
    const finalVal = measured + thermo.calibration_offset;
    if (finalVal < thermo.temp_min_critical || finalVal > thermo.temp_max_critical) {
      return { finalVal, status: 'critical' as const };
    }
    if (finalVal < thermo.temp_min_warning || finalVal > thermo.temp_max_warning) {
      return { finalVal, status: 'warning' as const };
    }
    return { finalVal, status: 'optimal' as const };
  };

  it('debe calcular la temperatura final aplicando el offset de calibración', () => {
    const { finalVal, status } = evaluateStatus(4.8, mockThermometer);
    expect(finalVal).toBeCloseTo(5.0, 2);
    expect(status).toBe('optimal');
  });

  it('debe clasificar como óptimo valores dentro de [min_warning, max_warning]', () => {
    const { status } = evaluateStatus(3.5, mockThermometer); // 3.5 + 0.2 = 3.7
    expect(status).toBe('optimal');
  });

  it('debe clasificar como advertencia valores entre warning y critical', () => {
    // 7.2 + 0.2 = 7.4 (está entre 7.0 y 8.0)
    const { status } = evaluateStatus(7.2, mockThermometer);
    expect(status).toBe('warning');
  });

  it('debe clasificar como crítico valores que superen el límite crítico', () => {
    // 8.1 + 0.2 = 8.3 (> 8.0)
    const { status } = evaluateStatus(8.1, mockThermometer);
    expect(status).toBe('critical');

    // 1.5 + 0.2 = 1.7 (< 2.0)
    const subZero = evaluateStatus(1.5, mockThermometer);
    expect(subZero.status).toBe('critical');
  });
});
