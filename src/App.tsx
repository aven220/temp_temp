import React, { useEffect, useState } from 'react';
import { AppLayout, NavTab } from './components/layout/AppLayout';
import { DashboardView } from './views/DashboardView';
import { EquipmentView } from './views/EquipmentView';
import { AuditView } from './views/AuditView';
import { ReportsView } from './views/ReportsView';
import { RecordTemperatureModal } from './views/RecordTemperatureModal';

import { temperatureService } from './services/temperatureService';
import { equipmentService } from './services/equipmentService';
import { systemService } from './services/systemService';

import type {
  Area,
  AuditLog,
  Equipment,
  Incident,
  NewRecordInput,
  SystemStats,
  TemperatureRecord,
  Thermometer,
} from './core/types';

export const App: React.FC = () => {
  const [currentTab, setCurrentTab] = useState<NavTab>('dashboard');
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [isBackingUp, setIsBackingUp] = useState<boolean>(false);

  // Estados del dominio
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [records, setRecords] = useState<TemperatureRecord[]>([]);
  const [areas, setAreas] = useState<Area[]>([]);
  const [equipment, setEquipment] = useState<Equipment[]>([]);
  const [thermometers, setThermometers] = useState<Thermometer[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  const loadData = async () => {
    try {
      const [statsData, recordsData, areasData, equipData, thermoData, incidentsData, auditsData] =
        await Promise.all([
          systemService.getStats(),
          temperatureService.getRecent(50),
          equipmentService.getAreas(),
          equipmentService.getByArea(),
          equipmentService.getThermometers(),
          systemService.getRecentIncidents(20),
          systemService.getAuditLogs(50),
        ]);

      setStats(statsData);
      setRecords(recordsData);
      setAreas(areasData);
      setEquipment(equipData);
      setThermometers(thermoData);
      setIncidents(incidentsData);
      setAuditLogs(auditsData);
    } catch (err) {
      console.error('Error cargando datos del sistema:', err);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRecordSubmit = async (input: NewRecordInput) => {
    await temperatureService.record(input);
    await loadData();
  };

  const handleTriggerBackup = async () => {
    setIsBackingUp(true);
    try {
      const backupPath = await systemService.createBackup('usr-admin-001');
      alert(`Copia de seguridad realizada con éxito en:\n${backupPath}`);
      await loadData();
    } catch (err) {
      alert(`Error al generar copia de seguridad: ${(err as Error).message}`);
    } finally {
      setIsBackingUp(false);
    }
  };

  return (
    <AppLayout
      currentTab={currentTab}
      onSelectTab={setCurrentTab}
      onOpenRecordModal={() => setIsModalOpen(true)}
      onTriggerBackup={handleTriggerBackup}
      isBackingUp={isBackingUp}
      sqliteVersion={stats?.sqlite_version}
      dbSizeBytes={stats?.db_size_bytes}
    >
      {currentTab === 'dashboard' && (
        <DashboardView
          stats={stats}
          records={records}
          incidents={incidents}
          onOpenRecordModal={() => setIsModalOpen(true)}
        />
      )}

      {currentTab === 'equipment' && (
        <EquipmentView areas={areas} equipment={equipment} thermometers={thermometers} />
      )}

      {currentTab === 'audit' && <AuditView logs={auditLogs} />}

      {currentTab === 'reports' && <ReportsView records={records} />}

      <RecordTemperatureModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        thermometers={thermometers}
        onRecordCreated={loadData}
        onSubmit={handleRecordSubmit}
      />
    </AppLayout>
  );
};

export default App;
