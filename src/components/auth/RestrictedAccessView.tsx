// ==============================================================================
// TEMPERA — PANTALLA DE ACCESO RESTRINGIDO (CAMBIO OBLIGATORIO DE CONTRASEÑA)
// Bloqueo estricto conforme a sección 6 de PROMPT 03B.5C:
// El backend no cuenta aún con comando IPC de cambio de contraseña.
// ==============================================================================

import React, { useState } from 'react';
import { KeyRound, ShieldAlert, LogOut, Loader2, Info } from 'lucide-react';
import { useAuth } from '@/hooks/useAuth';

export const RestrictedAccessView: React.FC = () => {
  const { user, logout } = useAuth();
  const [isLoggingOut, setIsLoggingOut] = useState(false);

  const handleLogout = async () => {
    setIsLoggingOut(true);
    try {
      await logout();
    } finally {
      setIsLoggingOut(false);
    }
  };

  return (
    <div className="min-h-screen w-screen flex flex-col justify-center items-center bg-slate-100 px-4 py-8 select-none">
      <div className="w-full max-w-md">
        <div className="bg-white rounded-2xl border border-amber-200 shadow-lg shadow-amber-900/5 p-8 text-center">
          {/* Icono de Advertencia de Seguridad */}
          <div className="w-14 h-14 rounded-2xl bg-amber-100 border border-amber-200 flex items-center justify-center text-amber-700 mx-auto mb-4 shadow-xs">
            <KeyRound className="w-7 h-7" />
          </div>

          <h1 className="text-lg font-bold text-slate-900 tracking-tight">
            Actualización Obligatoria de Contraseña
          </h1>

          <div className="mt-2 text-xs text-slate-600 space-y-2">
            <p>
              La cuenta del operador{' '}
              <strong className="text-slate-800">
                {user?.full_name || user?.username || 'actual'}
              </strong>{' '}
              requiere un cambio obligatorio de contraseña para poder ingresar al sistema operativo.
            </p>
          </div>

          {/* Bloque Informativo del Procedimiento Institucional */}
          <div className="my-5 p-4 rounded-xl bg-amber-50/80 border border-amber-200/80 text-left text-xs text-amber-900 space-y-2">
            <div className="flex items-start gap-2 font-semibold">
              <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
              <span>Procedimiento de seguridad reglamentario:</span>
            </div>
            <p className="text-[11px] leading-relaxed text-amber-800 pl-6">
              Por política de trazabilidad y seguridad de la cadena de frío, la renovación de credenciales
              debe ser coordinada y habilitada por el <strong>Administrador de TEMPERA</strong>.
            </p>
            <div className="flex items-center gap-1.5 text-[11px] text-amber-700 pt-1 border-t border-amber-200/60">
              <Info className="w-3.5 h-3.5 shrink-0" />
              <span>El acceso a las funciones operativas permanecerá bloqueado.</span>
            </div>
          </div>

          {/* Botón de Cierre de Sesión */}
          <div className="pt-2">
            <button
              type="button"
              onClick={handleLogout}
              disabled={isLoggingOut}
              className="w-full py-2.5 px-4 bg-slate-800 hover:bg-slate-900 active:bg-slate-950 disabled:bg-slate-400 text-white font-medium text-xs rounded-lg shadow-xs flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              {isLoggingOut ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin text-white" />
                  <span>Cerrando sesión...</span>
                </>
              ) : (
                <>
                  <LogOut className="w-4 h-4" />
                  <span>Cerrar sesión</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Footer */}
        <div className="mt-4 text-center text-[11px] text-slate-400">
          TEMPERA — Control de Cadena de Frío y Farmacovigilancia
        </div>
      </div>
    </div>
  );
};
