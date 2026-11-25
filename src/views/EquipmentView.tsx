import React from 'react';
import { Server, Thermometer, Sliders } from 'lucide-react';
import type { Area, Equipment, Thermometer as ThermoType } from '@/core/types';

interface EquipmentViewProps {
  areas: Area[];
  equipment: Equipment[];
  thermometers: ThermoType[];
}

export const EquipmentView: React.FC<EquipmentViewProps> = ({ areas, equipment, thermometers }) => {
  return (
    <div className="space-y-6">
      {/* Encabezado */}
      <div>
        <h2 className="text-base font-bold text-slate-900">Estructura de Cadena de Frío</h2>
        <p className="text-xs text-slate-500">
          Jerarquía de áreas, equipos de refrigeración y parámetros térmicos individuales por
          sensor.
        </p>
      </div>

      {/* Áreas y Equipos */}
      <div className="grid grid-cols-1 gap-6">
        {equipment.map((eq) => {
          const area = areas.find((a) => a.id === eq.area_id);
          const eqThermometers = thermometers.filter((t) => t.equipment_id === eq.id);

          return (
            <div
              key={eq.id}
              className="bg-white rounded-xl border border-slate-200/90 shadow-card p-5 space-y-4"
            >
              <div className="flex items-start justify-between border-b border-slate-100 pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-lg bg-teal-50 text-teal-700">
                    <Server className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="font-bold text-sm text-slate-900">{eq.name}</h3>
                      <span className="text-[10px] font-mono px-2 py-0.5 bg-slate-100 text-slate-600 rounded">
                        {eq.code}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500">
                      Área: <strong>{area?.name || eq.area_name || 'General'}</strong> | Marca:{' '}
                      {eq.brand || 'N/A'} {eq.model ? `(${eq.model})` : ''}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <span className="px-2.5 py-1 text-xs font-medium rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
                    Operativo
                  </span>
                </div>
              </div>

              {/* Termómetros y Puntos de Medición asociados */}
              <div>
                <h4 className="text-xs font-semibold text-slate-700 mb-2.5 flex items-center gap-1.5">
                  <Thermometer className="w-3.5 h-3.5 text-teal-600" />
                  Puntos de Medición y Rangos Térmicos Configurables ({eqThermometers.length})
                </h4>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {eqThermometers.map((th) => (
                    <div
                      key={th.id}
                      className="p-3.5 rounded-lg border border-slate-200 bg-slate-50/50 space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between font-semibold text-slate-800">
                        <span>{th.name}</span>
                        <span className="text-[11px] font-mono text-slate-500">{th.code}</span>
                      </div>

                      <div className="text-[11px] text-slate-500">
                        Ubicación: {th.location_in_equipment || 'General'} | Offset Calib:{' '}
                        <strong>{th.calibration_offset}°C</strong>
                      </div>

                      {/* Parámetros Térmicos */}
                      <div className="p-2 rounded bg-white border border-slate-200/80 flex items-center justify-between text-[11px]">
                        <div>
                          <span className="text-slate-400 block text-[10px]">Rango Crítico</span>
                          <span className="font-bold text-rose-700 font-mono">
                            {th.temp_min_critical}°C a {th.temp_max_critical}°C
                          </span>
                        </div>
                        <div className="text-right">
                          <span className="text-slate-400 block text-[10px]">Rango Óptimo</span>
                          <span className="font-bold text-emerald-700 font-mono">
                            {th.temp_min_warning}°C a {th.temp_max_warning}°C
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-[11px] text-slate-500 pt-1">
                        <span className="flex items-center gap-1 text-teal-700">
                          <Sliders className="w-3 h-3" /> Horarios individuales configurados
                        </span>
                        <span className="text-emerald-600 font-medium">Activo</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
