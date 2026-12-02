// ==============================================================================
// TEMPERA — PUNTO DE ENTRADA Y AUTH GATE
// Principio rector: SIN SESIÓN VÁLIDA NO HAY ACCESO A LA INTERFAZ OPERATIVA.
// Ningún dato del dominio se carga sin sesión autenticada.
// ==============================================================================

import React, { useEffect, useState, useCallback, useRef } from 'react';
import { AuthProvider } from './context/AuthContext';
import { useAuth } from './hooks/useAuth';
import { LoginView } from './components/auth/LoginView';
import { RestrictedAccessView } from './components/auth/RestrictedAccessView';
import { SystemBootstrapView } from './components/auth/SystemBootstrapView';
import { AppLayout, NavTab } from './components/layout/AppLayout';
import { DashboardView } from './views/DashboardView';
import { EquipmentView } from './views/EquipmentView';
import { AuditView } from './views/AuditView';
import { ReportsView } from './views/ReportsView';
import { RecordTemperatureModal } from './views/RecordTemperatureModal';

import { temperatureService } from './services/temperatureService';
import { equipmentService } from './services/equipmentService';
import { systemService } from './services/systemService';

import { ThermometerSnowflake, Loader2, AlertTriangle, RefreshCw } from 'lucide-react';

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

/**
 * Componente Operativo: Se monta EXCLUSIVAMENTE cuando el usuario está plenamente autenticado
 * y no tiene requerimiento de cambio obligatorio de contraseña.
 * Al desmontarse (por logout o expiración), su estado local se destruye de inmediato.
 */
const OperativeApp: React.FC = () => {
  const [currentTab, setCurrentTab] = useState<NavTab>('dashboard');
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [isBackingUp, setIsBackingUp] = useState<boolean>(false);

  // Estados del dominio operativo
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [records, setRecords] = useState<TemperatureRecord[]>([]);
  const [areas, setAreas] = useState<Area[]>([]);
  const [equipment, setEquipment] = useState<Equipment[]>([]);
  const [thermometers, setThermometers] = useState<Thermometer[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  // Bandera de cancelación para evitar actualizaciones asíncronas si se desmonta
  const isMountedRef = useRef<boolean>(true);

  const loadData = useCallback(async () => {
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

      if (isMountedRef.current) {
        setStats(statsData);
        setRecords(recordsData);
        setAreas(areasData);
        setEquipment(equipData);
        setThermometers(thermoData);
        setIncidents(incidentsData);
        setAuditLogs(auditsData);
      }
    } catch (err) {
      console.error('[TEMPERA] Error cargando datos operativos del sistema:', err);
    }
  }, []);

  // Carga reactiva de datos: SOLO al montar la sesión operativa autenticada
  useEffect(() => {
    isMountedRef.current = true;
    loadData();

    return () => {
      isMountedRef.current = false;
    };
  }, [loadData]);

  const handleRecordSubmit = async (input: NewRecordInput) => {
    await temperatureService.record(input);
    await loadData();
  };

  const handleTriggerBackup = async () => {
    setIsBackingUp(true);
    try {
      // Sin user_id hardcodeado: el backend deriva la identidad estrictamente del contexto de sesión
      const backupPath = await systemService.createBackup();
      alert(`Copia de seguridad realizada con éxito en:\n${backupPath}`);
      await loadData();
    } catch (err) {
      alert(`Error al generar copia de seguridad: ${(err as Error).message}`);
    } finally {
      if (isMountedRef.current) {
        setIsBackingUp(false);
      }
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

/**
 * Puerta de Enlace de Seguridad (Auth Gate):
 * Evalúa el estado del proveedor de autenticación y previene cualquier renderizado transitorio
 * o fuga de interfaz operativa sin credenciales validadas.
 */
export const AuthGate: React.FC = () => {
  const {
    status,
    bootstrapState,
    bootstrapError,
    refreshBootstrapStatus,
    isPasswordChangeRequired,
  } = useAuth();

  // 1. Estado de inicialización / verificación inicial de bootstrap: Evita renderizado transitorio
  if (bootstrapState === 'checking' || status === 'initializing') {
    return (
      <div
        role="status"
        aria-live="polite"
        className="min-h-screen w-screen flex flex-col items-center justify-center bg-slate-100 select-none"
      >
        <div className="flex flex-col items-center gap-3">
          <div className="w-12 h-12 rounded-2xl bg-blue-600 flex items-center justify-center text-white shadow-md shadow-blue-500/20">
            <ThermometerSnowflake className="w-6 h-6 animate-pulse" />
          </div>
          <div className="flex items-center gap-2 text-xs font-medium text-slate-600">
            <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
            <span>Inicializando entorno de seguridad TEMPERA...</span>
          </div>
        </div>
      </div>
    );
  }

  // 2. Fallo al consultar el estado del bootstrap: Fail-closed con opción de reintento
  if (bootstrapState === 'error') {
    return (
      <div
        role="alert"
        className="min-h-screen w-screen flex flex-col items-center justify-center bg-slate-100 px-4 select-none"
      >
        <div className="w-full max-w-md bg-white rounded-2xl border border-rose-200 shadow-lg p-8 text-center">
          <div className="w-12 h-12 rounded-xl bg-rose-100 text-rose-700 flex items-center justify-center mx-auto mb-3">
            <AlertTriangle className="w-6 h-6" />
          </div>
          <h1 className="text-base font-bold text-slate-900">
            Error de Verificación de Inicialización
          </h1>
          <p className="text-xs text-slate-600 mt-2">
            {bootstrapError || 'No fue posible comprobar el estado inicial del sistema.'}
          </p>
          <button
            type="button"
            onClick={() => void refreshBootstrapStatus()}
            className="mt-5 inline-flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-900 text-white text-xs font-medium rounded-lg transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Reintentar verificación</span>
          </button>
        </div>
      </div>
    );
  }

  // 3. Si el sistema requiere bootstrap inicial del primer Superadministrador
  if (bootstrapState === 'required') {
    return <SystemBootstrapView />;
  }

  // 4. Si el usuario no está autenticado (o expiró, o error, o deslogueando): Mostrar LoginView
  if (status !== 'authenticated') {
    return <LoginView />;
  }

  // 5. Si el usuario está autenticado pero requiere cambio obligatorio de contraseña: Acceso restringido
  if (isPasswordChangeRequired) {
    return <RestrictedAccessView />;
  }

  // 6. Sesión válida y autorizada: Renderizar entorno operativo
  return <OperativeApp />;
};

/**
 * Punto de entrada principal con proveedor de contexto global
 */
export const App: React.FC = () => {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
};

export default App;
