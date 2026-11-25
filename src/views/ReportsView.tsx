import React, { useState } from 'react';
import { FileSpreadsheet, FileText, Download, CheckCircle } from 'lucide-react';
import { reportService } from '@/services/reportService';
import type { TemperatureRecord } from '@/core/types';

interface ReportsViewProps {
  records: TemperatureRecord[];
}

export const ReportsView: React.FC<ReportsViewProps> = ({ records }) => {
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const handleExportExcel = () => {
    try {
      reportService.exportToExcel(records);
      showSuccess('Archivo Excel (.xlsx) generado exitosamente.');
    } catch (e) {
      alert('Error al generar Excel: ' + (e as Error).message);
    }
  };

  const handleExportPDF = () => {
    try {
      reportService.exportToPDF(records);
      showSuccess('Reporte PDF formal generado exitosamente.');
    } catch (e) {
      alert('Error al generar PDF: ' + (e as Error).message);
    }
  };

  const showSuccess = (msg: string) => {
    setSuccessMessage(msg);
    setTimeout(() => setSuccessMessage(null), 4000);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <FileSpreadsheet className="w-5 h-5 text-teal-600" />
          Centro de Reportes y Cierres Mensuales
        </h2>
        <p className="text-xs text-slate-500">
          Generación local de informes oficiales para auditorías sanitarias, trazabilidad y control
          de calidad.
        </p>
      </div>

      {successMessage && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs flex items-center gap-2">
          <CheckCircle className="w-4 h-4 shrink-0 text-emerald-600" />
          <span>{successMessage}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Opción PDF */}
        <div className="bg-white rounded-xl border border-slate-200/90 shadow-card p-5 space-y-4">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-xl bg-teal-50 text-teal-700">
              <FileText className="w-6 h-6" />
            </div>
            <div>
              <h3 className="font-bold text-sm text-slate-900">Informe Formal en PDF</h3>
              <p className="text-xs text-slate-500">
                Formato institucional listo para impresión y firma de auditoría
              </p>
            </div>
          </div>

          <p className="text-xs text-slate-600">
            Incluye encabezado de cumplimiento, resumen de parámetros, tabla detallada de registros,
            estados y observaciones.
          </p>

          <button
            onClick={handleExportPDF}
            className="w-full py-2.5 px-4 bg-teal-700 hover:bg-teal-600 text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-colors shadow-sm"
          >
            <Download className="w-4 h-4" />
            Descargar Reporte PDF
          </button>
        </div>

        {/* Opción Excel */}
        <div className="bg-white rounded-xl border border-slate-200/90 shadow-card p-5 space-y-4">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-xl bg-emerald-50 text-emerald-700">
              <FileSpreadsheet className="w-6 h-6" />
            </div>
            <div>
              <h3 className="font-bold text-sm text-slate-900">Libro de Datos en Excel (.xlsx)</h3>
              <p className="text-xs text-slate-500">
                Datos estructurados para análisis estadístico y conciliación
              </p>
            </div>
          </div>

          <p className="text-xs text-slate-600">
            Exporta todas las columnas operativas con anchos formateados para compatibilidad total
            con Microsoft Excel en Windows.
          </p>

          <button
            onClick={handleExportExcel}
            className="w-full py-2.5 px-4 bg-emerald-700 hover:bg-emerald-600 text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-colors shadow-sm"
          >
            <Download className="w-4 h-4" />
            Descargar Archivo Excel (.xlsx)
          </button>
        </div>
      </div>
    </div>
  );
};
