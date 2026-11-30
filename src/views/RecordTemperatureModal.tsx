import React, { useState } from 'react';
import { X, Thermometer as ThermoIcon, AlertTriangle, CheckCircle, Clock } from 'lucide-react';
import type { NewRecordInput, Thermometer } from '@/core/types';

interface RecordTemperatureModalProps {
  isOpen: boolean;
  onClose: () => void;
  thermometers: Thermometer[];
  operatorId?: string;
  onRecordCreated: () => void;
  onSubmit: (input: NewRecordInput) => Promise<void>;
}

export const RecordTemperatureModal: React.FC<RecordTemperatureModalProps> = ({
  isOpen,
  onClose,
  thermometers,
  operatorId,
  onRecordCreated,
  onSubmit,
}) => {
  const [selectedThermometerId, setSelectedThermometerId] = useState<string>(
    thermometers[0]?.id || ''
  );
  const [temperatureStr, setTemperatureStr] = useState<string>('');
  const [notes, setNotes] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  if (!isOpen) return null;

  const currentThermometer =
    thermometers.find((t) => t.id === selectedThermometerId) || thermometers[0];

  const parsedTemp = parseFloat(temperatureStr);
  const isValidTemp = !isNaN(parsedTemp);

  // Estimación previa de estado
  const previewStatus = (() => {
    if (!isValidTemp || !currentThermometer) return null;
    const finalVal = parsedTemp + currentThermometer.calibration_offset;
    if (
      finalVal < currentThermometer.temp_min_critical ||
      finalVal > currentThermometer.temp_max_critical
    ) {
      return {
        type: 'critical',
        label: 'Crítico — Fuera de Tolerancia Máxima',
        color: 'text-rose-600 bg-rose-50 border-rose-200',
      };
    }
    if (
      finalVal < currentThermometer.temp_min_warning ||
      finalVal > currentThermometer.temp_max_warning
    ) {
      return {
        type: 'warning',
        label: 'Advertencia — Fuera de Rango Óptimo',
        color: 'text-amber-700 bg-amber-50 border-amber-200',
      };
    }
    return {
      type: 'optimal',
      label: 'Óptimo — Dentro de Parámetros Normales',
      color: 'text-emerald-700 bg-emerald-50 border-emerald-200',
    };
  })();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedThermometerId) {
      setErrorMessage('Seleccione un sensor o termómetro.');
      return;
    }
    if (!isValidTemp) {
      setErrorMessage('Ingrese un valor numérico válido de temperatura.');
      return;
    }

    setIsSubmitting(true);
    setErrorMessage(null);

    try {
      await onSubmit({
        thermometer_id: selectedThermometerId,
        measured_temperature: parsedTemp,
        user_id: operatorId || '',
        notes: notes.trim() ? notes.trim() : undefined,
      });

      setTemperatureStr('');
      setNotes('');
      onRecordCreated();
      onClose();
    } catch (err) {
      setErrorMessage(
        typeof err === 'string' ? err : (err as Error)?.message || 'Error al guardar'
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4">
      <div className="bg-white rounded-2xl border border-slate-200 shadow-elevated w-full max-w-lg overflow-hidden animate-in fade-in duration-150">
        {/* Header */}
        <div className="px-6 py-4 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-teal-100 text-teal-800">
              <ThermoIcon className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-800">
                Registrar Medición de Temperatura
              </h2>
              <p className="text-xs text-slate-500">Toma individual por termómetro</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-200/60"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Formulario */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {errorMessage && (
            <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Selector de Termómetro / Punto de Medición */}
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">
              Equipo / Punto de Medición
            </label>
            <select
              value={selectedThermometerId}
              onChange={(e) => setSelectedThermometerId(e.target.value)}
              className="w-full text-xs py-2 px-3 border border-slate-300 rounded-lg focus:ring-2 focus:ring-teal-500 focus:border-teal-500 bg-white"
            >
              {thermometers.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.equipment_name || 'Equipo'}) — {t.location_in_equipment || 'General'}
                </option>
              ))}
            </select>
          </div>

          {/* Rango Configurado del Termómetro */}
          {currentThermometer && (
            <div className="p-3 bg-teal-50/50 rounded-lg border border-teal-100 text-xs text-slate-600 flex items-center justify-between">
              <div>
                <span className="font-semibold text-teal-900">Rango configurado:</span>{' '}
                {currentThermometer.temp_min_critical.toFixed(1)}°C a{' '}
                {currentThermometer.temp_max_critical.toFixed(1)}°C (Óptimo:{' '}
                {currentThermometer.temp_min_warning.toFixed(1)}°C -{' '}
                {currentThermometer.temp_max_warning.toFixed(1)}°C)
              </div>
              {currentThermometer.calibration_offset !== 0 && (
                <span className="text-[11px] font-mono bg-teal-100 text-teal-800 px-1.5 py-0.5 rounded">
                  Calib: {currentThermometer.calibration_offset > 0 ? '+' : ''}
                  {currentThermometer.calibration_offset}°C
                </span>
              )}
            </div>
          )}

          {/* Valor de Temperatura */}
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">
              Temperatura Medida (°C)
            </label>
            <div className="relative">
              <input
                type="number"
                step="0.1"
                placeholder="Ej: 4.5"
                value={temperatureStr}
                onChange={(e) => setTemperatureStr(e.target.value)}
                autoFocus
                required
                className="w-full text-lg font-bold py-2.5 px-3 border border-slate-300 rounded-lg focus:ring-2 focus:ring-teal-500 focus:border-teal-500 text-slate-900"
              />
              <span className="absolute right-3 top-3 text-sm font-semibold text-slate-400">
                °C
              </span>
            </div>
          </div>

          {/* Vista previa semántica de estado */}
          {previewStatus && (
            <div
              className={`p-2.5 rounded-lg border text-xs font-medium flex items-center gap-2 ${previewStatus.color}`}
            >
              {previewStatus.type === 'optimal' ? (
                <CheckCircle className="w-4 h-4 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0" />
              )}
              <span>{previewStatus.label}</span>
            </div>
          )}

          {/* Observaciones */}
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">
              Observaciones / Incidencias operativas (Opcional)
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Ej: Puerta abierta por reposición de stock, toma de verificación..."
              className="w-full text-xs py-2 px-3 border border-slate-300 rounded-lg focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
            />
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-100 text-[11px] text-slate-400">
            <span className="flex items-center gap-1">
              <Clock className="w-3.5 h-3.5" /> Se registrará hora del sistema local
            </span>
            <span>Auditoría: Activa</span>
          </div>

          {/* Acciones */}
          <div className="flex items-center justify-end gap-2 pt-3">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="px-4 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={isSubmitting || !isValidTemp}
              className="px-5 py-2 text-xs font-medium text-white bg-teal-600 hover:bg-teal-500 disabled:opacity-50 rounded-lg shadow-sm transition-colors"
            >
              {isSubmitting ? 'Guardando...' : 'Confirmar Medición'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
