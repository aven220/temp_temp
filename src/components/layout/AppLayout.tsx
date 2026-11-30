import React, { ReactNode } from 'react';
import {
  ThermometerSnowflake,
  LayoutDashboard,
  ClipboardList,
  Server,
  ShieldCheck,
  FileSpreadsheet,
  Database,
  RefreshCw,
  HardDrive,
  CheckCircle2,
  LogOut,
  Loader2,
} from 'lucide-react';
import { useAuth } from '@/hooks/useAuth';

export type NavTab = 'dashboard' | 'equipment' | 'audit' | 'reports';

interface AppLayoutProps {
  currentTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onOpenRecordModal: () => void;
  onTriggerBackup: () => void;
  isBackingUp: boolean;
  sqliteVersion?: string;
  dbSizeBytes?: number;
  children: ReactNode;
}

export const getInitials = (name?: string): string => {
  if (!name) return 'OP';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'OP';
  if (parts.length === 1) return parts[0].substring(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
};

export const AppLayout: React.FC<AppLayoutProps> = ({
  currentTab,
  onSelectTab,
  onOpenRecordModal,
  onTriggerBackup,
  isBackingUp,
  sqliteVersion = '3.45',
  dbSizeBytes = 0,
  children,
}) => {
  const { user, logout, status } = useAuth();

  const handleLogout = async () => {
    await logout();
  };
  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 KB';
    const k = 1024;
    return `${(bytes / k).toFixed(1)} KB`;
  };

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', label: 'Panel de Control', icon: <LayoutDashboard className="w-5 h-5" /> },
    { id: 'equipment', label: 'Equipos y Sensores', icon: <Server className="w-5 h-5" /> },
    { id: 'audit', label: 'Bitácora y Auditoría', icon: <ShieldCheck className="w-5 h-5" /> },
    { id: 'reports', label: 'Reportes y Cierres', icon: <FileSpreadsheet className="w-5 h-5" /> },
  ];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-surface-app">
      {/* 1. Menú Lateral Compacto y Profesional */}
      <aside className="w-64 flex flex-col bg-slate-900 border-r border-slate-800 select-none">
        {/* Brand Header */}
        <div className="h-16 flex items-center px-5 gap-3 border-b border-slate-800/80 bg-slate-950/40">
          <div className="w-9 h-9 rounded-lg bg-teal-600 flex items-center justify-center text-white shadow-md shadow-teal-900/30">
            <ThermometerSnowflake className="w-5 h-5" />
          </div>
          <div>
            <div className="font-bold text-white tracking-wide text-sm flex items-center gap-1.5">
              TEMPERA
              <span className="text-[10px] font-mono font-medium px-1.5 py-0.2 bg-teal-950 text-teal-400 border border-teal-800/60 rounded">
                v0.1
              </span>
            </div>
            <div className="text-[11px] text-slate-400 leading-none mt-0.5">
              Control de Cadena de Frío
            </div>
          </div>
        </div>

        {/* Action Button: Registro Rápido */}
        <div className="p-3">
          <button
            onClick={onOpenRecordModal}
            className="w-full py-2.5 px-3 rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-medium text-sm flex items-center justify-center gap-2 shadow-sm transition-colors duration-150 active:scale-[0.98]"
          >
            <ClipboardList className="w-4 h-4" />
            <span>Registrar Medición</span>
          </button>
        </div>

        {/* Navigation Items */}
        <nav className="flex-1 px-3 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const active = currentTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors duration-150 text-left ${
                  active
                    ? 'bg-teal-700/30 text-teal-300 border-l-4 border-teal-400'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <span className={active ? 'text-teal-400' : 'text-slate-400'}>{item.icon}</span>
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Database & System Status (Footer Sidebar) */}
        <div className="p-3.5 border-t border-slate-800/90 bg-slate-950/60 text-xs text-slate-400">
          <div className="flex items-center justify-between mb-1.5">
            <span className="flex items-center gap-1.5 font-medium text-slate-300">
              <Database className="w-3.5 h-3.5 text-teal-400" />
              SQLite Local
            </span>
            <span className="text-[11px] text-emerald-400 flex items-center gap-1">
              <CheckCircle2 className="w-3 h-3" /> Conectado
            </span>
          </div>
          <div className="flex justify-between text-[11px] text-slate-500 mb-2">
            <span>Versión: {sqliteVersion}</span>
            <span>Espacio: {formatBytes(dbSizeBytes)}</span>
          </div>
          <button
            onClick={onTriggerBackup}
            disabled={isBackingUp}
            className="w-full py-1.5 px-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 rounded border border-slate-700 text-[11px] flex items-center justify-center gap-1.5 transition-colors"
          >
            <RefreshCw className={`w-3 h-3 ${isBackingUp ? 'animate-spin' : ''}`} />
            {isBackingUp ? 'Generando copia...' : 'Generar Backup Ahora'}
          </button>
        </div>
      </aside>

      {/* 2. Área Principal de Trabajo */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Header Superior */}
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between shadow-xs">
          <div>
            <h1 className="text-base font-semibold text-slate-800 tracking-tight">
              {navItems.find((i) => i.id === currentTab)?.label}
            </h1>
            <p className="text-xs text-slate-500">
              Operación local sin conexión externa — Modo Windows Desktop
            </p>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 px-3 py-1.5 bg-slate-100 rounded-lg text-xs text-slate-700 border border-slate-200">
              <HardDrive className="w-3.5 h-3.5 text-slate-500" />
              <span>
                Modo: <strong>Monopuesto Seguro</strong>
              </span>
            </div>

            {/* Identidad Real del Operador */}
            <div className="flex items-center gap-2.5 pl-2 border-l border-slate-200">
              <div
                className="w-8 h-8 rounded-full bg-blue-100 text-blue-800 font-bold text-xs flex items-center justify-center border border-blue-200 select-none"
                title={user?.full_name || 'Operador'}
              >
                {getInitials(user?.full_name)}
              </div>
              <div className="text-left text-xs">
                <div className="font-semibold text-slate-800 leading-tight">
                  {user?.full_name || 'Operador Autenticado'}
                </div>
                <div className="text-[11px] text-slate-500 leading-tight font-mono">
                  @{user?.username || 'usuario'}
                </div>
              </div>
            </div>

            {/* Acción de Cierre de Sesión */}
            <button
              type="button"
              onClick={handleLogout}
              disabled={status === 'logging_out'}
              title="Cerrar sesión"
              aria-label="Cerrar sesión"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:text-rose-700 hover:bg-rose-50 border border-slate-200 transition-colors cursor-pointer disabled:opacity-50"
            >
              {status === 'logging_out' ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <LogOut className="w-3.5 h-3.5" />
              )}
              <span className="hidden sm:inline">
                {status === 'logging_out' ? 'Saliendo...' : 'Cerrar sesión'}
              </span>
            </button>
          </div>
        </header>

        {/* Contenido Dinámico */}
        <main className="flex-1 overflow-y-auto p-6 bg-slate-50/60">
          <div className="max-w-7xl mx-auto">{children}</div>
        </main>
      </div>
    </div>
  );
};
