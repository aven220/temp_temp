// ==============================================================================
// TEMPERA — VISTA DE INICIO DE SESIÓN (LOGIN VIEW)
// Identidad institucional: Cadena de frío, sobriedad industrial y rigor clínico.
// ==============================================================================

import React from 'react';
import { ThermometerSnowflake, ShieldCheck, Clock, CheckCircle2 } from 'lucide-react';
import { LoginForm } from './LoginForm';
import { useAuth } from '@/hooks/useAuth';

export interface LoginViewProps {
  onLoginSuccess?: () => void;
}

export const LoginView: React.FC<LoginViewProps> = ({ onLoginSuccess }) => {
  const { status, error, expirationReason, successMessage, login, resetError } = useAuth();

  const handleLoginSubmit = async (username: string, password: string) => {
    const result = await login(username, password);
    if (result.success) {
      onLoginSuccess?.();
    }
    return result;
  };

  const isLoading = status === 'authenticating';

  return (
    <div className="min-h-screen w-screen flex flex-col justify-center items-center bg-slate-100 px-4 py-8 select-none">
      <div className="w-full max-w-md">
        {/* Banner de Expiración Previa (si aplica) */}
        {expirationReason && status === 'session_expired' && (
          <div
            role="status"
            className="mb-4 p-3.5 rounded-xl bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-center gap-2.5 shadow-xs animate-in fade-in duration-200"
          >
            <Clock className="w-4 h-4 shrink-0 text-amber-600" />
            <div>
              <span className="font-semibold">Sesión finalizada: </span>
              <span>{expirationReason}</span>
            </div>
          </div>
        )}

        {/* Banner de Éxito de Operación (ej. cambio de contraseña) */}
        {successMessage && (
          <div
            role="status"
            className="mb-4 p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs flex items-center gap-2.5 shadow-xs animate-in fade-in duration-200"
          >
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" />
            <div>
              <span className="font-semibold">Operación exitosa: </span>
              <span>{successMessage}</span>
            </div>
          </div>
        )}

        {/* Tarjeta Principal de Autenticación */}
        <div className="bg-white rounded-2xl border border-slate-200/90 shadow-lg shadow-slate-200/50 p-8">
          {/* Cabecera Institucional y Branding */}
          <div className="flex flex-col items-center text-center mb-6">
            <div className="w-12 h-12 rounded-xl bg-blue-600 flex items-center justify-center text-white shadow-md shadow-blue-500/20 mb-3">
              <ThermometerSnowflake className="w-6 h-6" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 flex items-center gap-2">
              TEMPERA
              <span className="text-[11px] font-mono font-medium px-2 py-0.5 bg-blue-50 text-blue-700 border border-blue-200/80 rounded-full">
                Control de Acceso
              </span>
            </h1>
            <p className="text-xs text-slate-500 mt-1 max-w-xs">
              Sistema de Control de Temperaturas y Cadena de Frío
            </p>
          </div>

          {/* Formulario de Acceso */}
          <LoginForm
            onSubmit={handleLoginSubmit}
            isLoading={isLoading}
            errorMessage={error}
            onClearError={resetError}
          />

          {/* Pie de Garantía de Seguridad */}
          <div className="mt-6 pt-5 border-t border-slate-100 flex items-center justify-center gap-2 text-[11px] text-slate-400">
            <ShieldCheck className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            <span>Monopuesto Seguro — Autenticación Argon2id</span>
          </div>
        </div>

        {/* Aviso de Confidencialidad */}
        <div className="mt-4 text-center text-[11px] text-slate-400">
          Uso restringido a personal autorizado conforme a buenas prácticas de almacenamiento (GSP).
        </div>
      </div>
    </div>
  );
};
