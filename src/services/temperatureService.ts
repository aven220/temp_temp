import { api } from './apiClient';
import type { NewRecordInput, TemperatureRecord } from '@/core/types';

export const temperatureService = {
  record: async (input: NewRecordInput): Promise<TemperatureRecord> => {
    if (isNaN(input.measured_temperature)) {
      throw new Error('La temperatura medida debe ser un número válido.');
    }
    return await api.recordTemperature(input);
  },

  getRecent: async (limit: number = 50): Promise<TemperatureRecord[]> => {
    return await api.getRecentRecords(limit);
  },
};
