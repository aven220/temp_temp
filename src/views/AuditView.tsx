import React from 'react';
import { ShieldCheck } from 'lucide-react';
import type { AuditLog } from '@/core/types';

interface AuditViewProps {
  logs: AuditLog[];
}

export const AuditView: React.FC<AuditViewProps> = ({ logs }) => {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-teal-600" />
          Bitácora Inmutable de Auditoría
        </h2>
        <p className="text-xs text-slate-500">
          Registro estricto y secuencial de todas las operaciones, tomas de datos, modificaciones y
          respaldos.
        </p>
      </div>

      <div className="bg-white rounded-xl border border-slate-200/90 shadow-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 font-semibold border-b border-slate-100">
              <tr>
                <th className="px-4 py-3">Timestamp (Local)</th>
                <th className="px-4 py-3">Acción</th>
                <th className="px-4 py-3">Entidad</th>
                <th className="px-4 py-3">Usuario</th>
                <th className="px-4 py-3">Detalles</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {logs.length > 0 ? (
                logs.map((log) => (
                  <tr key={log.id} className="table-row-hover font-mono">
                    <td className="px-4 py-3 whitespace-nowrap text-slate-500 font-sans">
                      {new Date(log.created_at).toLocaleString('es-CO')}
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-teal-50 text-teal-800 border border-teal-200">
                        {log.action}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-600 font-sans">{log.entity_type}</td>
                    <td className="px-4 py-3 text-slate-600 font-sans">
                      {log.user_id || 'Sistema'}
                    </td>
                    <td className="px-4 py-3 text-slate-600 font-sans max-w-md truncate">
                      {log.details || '—'}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="text-center py-8 text-slate-400 font-sans">
                    No se registran eventos de auditoría todavía.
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
