import React from 'react';
import type { ThermalStatus } from '@/core/types';

interface StatusBadgeProps {
  status: ThermalStatus;
  label?: string;
  size?: 'sm' | 'md';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, label, size = 'sm' }) => {
  const configs: Record<
    ThermalStatus,
    { bg: string; text: string; dot: string; defaultLabel: string }
  > = {
    optimal: {
      bg: 'bg-emerald-50 border-emerald-200',
      text: 'text-emerald-800',
      dot: 'bg-emerald-500',
      defaultLabel: 'Óptimo',
    },
    warning: {
      bg: 'bg-amber-50 border-amber-200',
      text: 'text-amber-800',
      dot: 'bg-amber-500',
      defaultLabel: 'Advertencia',
    },
    critical: {
      bg: 'bg-rose-50 border-rose-200',
      text: 'text-rose-800',
      dot: 'bg-rose-500 animate-pulse',
      defaultLabel: 'Crítico',
    },
    inactive: {
      bg: 'bg-slate-100 border-slate-200',
      text: 'text-slate-600',
      dot: 'bg-slate-400',
      defaultLabel: 'Inactivo',
    },
  };

  const current = configs[status] || configs.inactive;
  const padding = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-sm';

  return (
    <span
      className={`inline-flex items-center gap-1.5 font-medium border rounded-full ${padding} ${current.bg} ${current.text}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${current.dot}`} />
      {label || current.defaultLabel}
    </span>
  );
};
