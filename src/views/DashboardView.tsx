import React from 'react';
import { Thermometer, Layers, AlertOctagon, Clock, PlusCircle, TrendingUp } from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine,
} from 'recharts';
import { MetricCard } from '@/components/common/MetricCard';
import { StatusBadge } from '@/components/common/StatusBadge';
import type { Incident, SystemStats, TemperatureRecord } from '@/core/types';

interface DashboardViewProps {
  stats: SystemStats | null;
  records: TemperatureRecord[];
  incidents: Incident[];
  onOpenRecordModal: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  stats,
  records,
  incidents,
  onOpenRecordModal,
}) => {
  // Preparar datos para gráfica cronológica
  const chartData = [...records]
    .reverse()
    .slice(-12)
    .map((r) => ({
      hora: new Date(r.recorded_at).toLocaleTimeString('es-CO', {
        hour: '2-digit',
        minute: '2-digit',
      }),
      temperatura: r.final_temperature,
      sensor: r.thermometer_name || 'Sensor',
    }));

  return (
    <div className="space-y-6">
      {/* 1. Alerta de Incidencias Activas si existen */}
      {incidents.length > 0 && (
        <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 flex items-start gap-3 shadow-xs">
          <AlertOctagon className="w-5 h-5 text-rose-600 mt-0.5 shrink-0" />
          <div className="flex-1 text-xs">
            <div className="font-bold text-sm text-rose-900">
              Atención: Existen {incidents.length} incidencia(s) térmica(s) activas
            </div>
            <p className="mt-0.5 text-rose-700">
              Se detectaron desviaciones de temperatura fuera de los límites establecidos. Requiere
              revisión y registro de acciones correctivas.
            </p>
          </div>
        </div>
      )}

      {/* 2. Tarjetas de Métricas de Control */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Mediciones Hoy"
          value={stats?.records_today_count ?? 0}
          subtitle="Registros válidos hoy"
          icon={<Clock className="w-5 h-5" />}
        />
        <MetricCard
          title="Equipos en Control"
          value={stats?.equipment_count ?? 0}
          subtitle={`${stats?.thermometers_count ?? 0} puntos térmicos`}
          icon={<Layers className="w-5 h-5" />}
        />
        <MetricCard
          title="Incidencias Abiertas"
          value={stats?.active_incidents_count ?? 0}
          subtitle={
            stats?.active_incidents_count === 0 ? 'Sin alertas activas' : 'Requiere atención'
          }
          icon={<AlertOctagon className="w-5 h-5" />}
          badge={
            <StatusBadge
              status={stats?.active_incidents_count === 0 ? 'optimal' : 'critical'}
              label={stats?.active_incidents_count === 0 ? 'Estable' : 'Alerta'}
            />
          }
        />
        <MetricCard
          title="Áreas Operativas"
          value={stats?.areas_count ?? 0}
          subtitle="Secciones activas"
          icon={<Thermometer className="w-5 h-5" />}
        />
      </div>

      {/* 3. Gráfica de Tendencia Térmica */}
      <div className="bg-white rounded-xl border border-slate-200/90 p-5 shadow-card">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-sm font-bold text-slate-800 flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-teal-600" />
              Tendencia de Temperatura Reciente
            </h2>
            <p className="text-xs text-slate-500">
              Últimas lecturas y límites normativos (2°C - 8°C)
            </p>
          </div>
          <button
            onClick={onOpenRecordModal}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-teal-700 bg-teal-50 hover:bg-teal-100 rounded-lg border border-teal-200 transition-colors"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            Nueva Medición
          </button>
        </div>

        <div className="h-64 w-full">
          {chartData.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={chartData} margin={{ top: 10, right: 30, left: -10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                <XAxis dataKey="hora" tick={{ fontSize: 11, fill: '#64748b' }} />
                <YAxis domain={[0, 10]} tick={{ fontSize: 11, fill: '#64748b' }} unit="°C" />
                <Tooltip
                  formatter={(val: number) => [`${val.toFixed(2)} °C`, 'Temperatura']}
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    border: 'none',
                    borderRadius: '8px',
                    color: '#fff',
                    fontSize: '12px',
                  }}
                />
                {/* Líneas de referencia normativas OMS */}
                <ReferenceLine
                  y={8.0}
                  stroke="#ef4444"
                  strokeDasharray="4 4"
                  label={{ value: 'Límite Máx (8°C)', fill: '#ef4444', fontSize: 10 }}
                />
                <ReferenceLine
                  y={2.0}
                  stroke="#ef4444"
                  strokeDasharray="4 4"
                  label={{ value: 'Límite Mín (2°C)', fill: '#ef4444', fontSize: 10 }}
                />
                <Line
                  type="monotone"
                  dataKey="temperatura"
                  stroke="#0d9488"
                  strokeWidth={2.5}
                  dot={{ r: 4, fill: '#0d9488' }}
                  activeDot={{ r: 6 }}
                />
              </LineChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-full flex items-center justify-center text-xs text-slate-400">
              No hay mediciones registradas hoy para graficar.
            </div>
          )}
        </div>
      </div>

      {/* 4. Tabla de Mediciones Recientes */}
      <div className="bg-white rounded-xl border border-slate-200/90 shadow-card overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-slate-800">Historial Reciente de Mediciones</h2>
            <p className="text-xs text-slate-500">Últimos registros auditados</p>
          </div>
          <span className="text-xs text-slate-400 font-medium">
            Total en lista: {records.length}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50/80 text-slate-600 font-semibold border-b border-slate-100">
              <tr>
                <th className="px-4 py-3">Fecha y Hora</th>
                <th className="px-4 py-3">Equipo</th>
                <th className="px-4 py-3">Termómetro / Sensor</th>
                <th className="px-4 py-3 text-right">Temp. Final</th>
                <th className="px-4 py-3 text-center">Estado</th>
                <th className="px-4 py-3">Responsable</th>
                <th className="px-4 py-3">Notas</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {records.length > 0 ? (
                records.map((r) => (
                  <tr key={r.id} className="table-row-hover">
                    <td className="px-4 py-3 whitespace-nowrap font-medium text-slate-800">
                      {new Date(r.recorded_at).toLocaleDateString('es-CO')}{' '}
                      <span className="text-slate-400">
                        {new Date(r.recorded_at).toLocaleTimeString('es-CO', {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-medium">
                      {r.equipment_name || 'Nevera Biológicos 01'}
                    </td>
                    <td className="px-4 py-3 text-slate-600">
                      {r.thermometer_name || 'Sensor Bandeja Superior'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-bold text-slate-900">
                      {r.final_temperature.toFixed(2)} °C
                    </td>
                    <td className="px-4 py-3 text-center">
                      <StatusBadge status={r.status} />
                    </td>
                    <td className="px-4 py-3 text-slate-500">
                      {r.user_name || 'Superadministrador'}
                    </td>
                    <td className="px-4 py-3 text-slate-500 truncate max-w-xs">{r.notes || '—'}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="text-center py-8 text-slate-400">
                    No se han registrado mediciones todavía.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
