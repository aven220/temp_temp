import { api } from './apiClient';
import type { AuditLog, Incident, SystemStats } from '@/core/types';

export const systemService = {
  getStats: async (): Promise<SystemStats> => {
    return await api.getSystemStats();
  },

  getRecentIncidents: async (limit: number = 20): Promise<Incident[]> => {
    return await api.getRecentIncidents(limit);
  },

  getAuditLogs: async (limit: number = 50): Promise<AuditLog[]> => {
    return await api.getRecentAudits(limit);
  },

  createBackup: async (userId?: string): Promise<string> => {
    return await api.triggerBackup(userId);
  },

  checkBackupIntegrity: async (filePath: string): Promise<boolean> => {
    return await api.checkBackupIntegrity(filePath);
  },
};
