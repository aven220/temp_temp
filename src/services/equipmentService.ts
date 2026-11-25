import { api } from './apiClient';
import type { Area, Equipment, Thermometer } from '@/core/types';

export const equipmentService = {
  getAreas: async (): Promise<Area[]> => {
    return await api.getAreas();
  },

  getByArea: async (areaId?: string): Promise<Equipment[]> => {
    return await api.getEquipmentByArea(areaId);
  },

  getThermometers: async (equipmentId?: string): Promise<Thermometer[]> => {
    return await api.getThermometers(equipmentId);
  },
};
