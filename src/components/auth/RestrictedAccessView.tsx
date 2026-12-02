// ==============================================================================
// TEMPERA — PANTALLA DE CAMBIO OBLIGATORIO DE CONTRASEÑA (PROMPT 03B.5E)
// Autoservicio seguro de cambio de contraseña y resolución de must_change_password.
// ==============================================================================

import React, { useState, useRef, useEffect } from 'react';
import {
  KeyRound,
  ShieldCheck,
  LogOut,
  Loader2,
  Lock,
  Eye,
  EyeOff,
  AlertCircle,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { useAuth } from '@/hooks/useAuth';

export const RestrictedAccessView: React.FC = () => {
  const { user, changePassword, logout } = useAuth();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const isSubmittingRef = useRef(false);
  const isMountedRef = useRef(true);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  // Validaciones en tiempo real
  const hasMinLength = newPassword.length >= 8;
  const passwordsMatch = newPassword.length > 0 && newPassword === confirmPassword;
  const isDifferentFromCurrent =
    currentPassword.length > 0 && newPassword.length > 0 && newPassword !== currentPassword;
  const canSubmit =
    currentPassword.trim().length > 0 &&
    hasMinLength &&
    passwordsMatch &&
    (currentPassword === '' || isDifferentFromCurrent) &&
    !isSubmitting &&
    !isLoggingOut;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit || isSubmittingRef.current) return;

    isSubmittingRef.current = true;
    setErrorMessage(null);
    setIsSubmitting(true);

    try {
      const result = await changePassword(currentPassword, newPassword);
      if (!isMountedRef.current) return;

      if (!result.success) {
        setErrorMessage(result.error || 'No se pudo actualizar la contraseña.');
        // Limpiar contraseña actual por seguridad si fue incorrecta
        setCurrentPassword('');
      } else {
        setCurrentPassword('');
        setNewPassword('');
        setConfirmPassword('');
      }
      // Si tuvo éxito, changePassword ya purga la sesión y AuthGate transiciona a LoginView con successMessage.
    } catch (err) {
      if (!isMountedRef.current) return;
      const msg =
        typeof err === 'string'
          ? err
          : (err as Error)?.message || 'Error técnico durante la actualización de contraseña.';
      setErrorMessage(msg);
      setCurrentPassword('');
    } finally {
      isSubmittingRef.current = false;
      if (isMountedRef.current) {
        setIsSubmitting(false);
      }
    }
  };

  const handleLogout = async () => {
    setIsLoggingOut(true);
    try {
      await logout();
    } finally {
      if (isMountedRef.current) {
        setIsLoggingOut(false);
      }
    }
  };

  return (
    <div className="min-h-screen w-screen flex flex-col justify-center items-center bg-slate-100 px-4 py-8 select-none">
      <div className="w-full max-w-md">
        <div className="bg-white rounded-2xl border border-amber-200/90 shadow-lg shadow-amber-900/5 p-8">
          {/* Cabecera y Branding */}
          <div className="flex flex-col items-center text-center mb-6">
            <div className="w-14 h-14 rounded-2xl bg-amber-100 border border-amber-200 flex items-center justify-center text-amber-700 mb-3 shadow-xs">
              <KeyRound className="w-7 h-7" />
            </div>
            <h1 className="text-lg font-bold text-slate-900 tracking-tight">
              Actualización Obligatoria de Contraseña
            </h1>
            <p className="text-xs text-slate-600 mt-1">
              Operador:{' '}
              <strong className="text-slate-800 font-semibold">
                {user?.full_name || user?.username || 'actual'}
              </strong>
            </p>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Por política de seguridad institucional, debe establecer una nueva credencial antes de ingresar al sistema operativo. En caso de requerir asistencia o renovación administrativa, consulte con el <strong>Administrador de TEMPERA</strong>.
            </p>
          </div>

          {/* Alerta de Error */}
          {errorMessage && (
            <div
              role="alert"
              aria-live="polite"
              className="mb-4 p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs flex items-center gap-2.5 animate-in fade-in duration-150"
            >
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
              <span className="font-medium">{errorMessage}</span>
            </div>
          )}

          {/* Formulario de Cambio de Contraseña */}
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            {/* Campo: Contraseña Actual */}
            <div>
              <label
                htmlFor="currentPassword"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Contraseña actual
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  id="currentPassword"
                  name="currentPassword"
                  type={showCurrentPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => {
                    setCurrentPassword(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting || isLoggingOut}
                  placeholder="Ingrese su contraseña actual"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-amber-500 focus:border-amber-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrentPassword(!showCurrentPassword)}
                  disabled={isSubmitting || isLoggingOut}
                  aria-label={showCurrentPassword ? 'Ocultar contraseña actual' : 'Mostrar contraseña actual'}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
                >
                  {showCurrentPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Campo: Nueva Contraseña */}
            <div>
              <label
                htmlFor="newPassword"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Nueva contraseña
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  id="newPassword"
                  name="newPassword"
                  type={showNewPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => {
                    setNewPassword(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting || isLoggingOut}
                  placeholder="Mínimo 8 caracteres"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-amber-500 focus:border-amber-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowNewPassword(!showNewPassword)}
                  disabled={isSubmitting || isLoggingOut}
                  aria-label={showNewPassword ? 'Ocultar nueva contraseña' : 'Mostrar nueva contraseña'}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
                >
                  {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Campo: Confirmar Nueva Contraseña */}
            <div>
              <label
                htmlFor="confirmPassword"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Confirmar nueva contraseña
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  id="confirmPassword"
                  name="confirmPassword"
                  type={showConfirmPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting || isLoggingOut}
                  placeholder="Repita la nueva contraseña"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-amber-500 focus:border-amber-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  disabled={isSubmitting || isLoggingOut}
                  aria-label={showConfirmPassword ? 'Ocultar confirmación' : 'Mostrar confirmación'}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
                >
                  {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Requisitos y Políticas Visuales */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200/80 space-y-1.5 text-[11px]">
              <div className="font-semibold text-slate-700 mb-1">Requisitos de contraseña:</div>
              <div className="flex items-center gap-1.5">
                {hasMinLength ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span className={hasMinLength ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                  Longitud mínima de 8 caracteres
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {passwordsMatch ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span className={passwordsMatch ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                  Las nuevas contraseñas coinciden
                </span>
              </div>
              {currentPassword.length > 0 && newPassword.length > 0 && (
                <div className="flex items-center gap-1.5">
                  {isDifferentFromCurrent ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                  )}
                  <span
                    className={
                      isDifferentFromCurrent ? 'text-emerald-700 font-medium' : 'text-rose-600'
                    }
                  >
                    Diferente de la contraseña actual
                  </span>
                </div>
              )}
            </div>

            {/* Botón de Envío */}
            <div className="pt-2">
              <button
                type="submit"
                disabled={!canSubmit}
                className="w-full py-2.5 px-4 bg-amber-600 hover:bg-amber-700 active:bg-amber-800 disabled:bg-amber-300 text-white font-medium text-xs rounded-lg shadow-xs flex items-center justify-center gap-2 transition-colors duration-150 cursor-pointer disabled:cursor-not-allowed"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-white" />
                    <span>Actualizando contraseña...</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4" />
                    <span>Actualizar contraseña y continuar</span>
                  </>
                )}
              </button>
            </div>
          </form>

          {/* Separador y Botón de Cierre de Sesión */}
          <div className="mt-5 pt-4 border-t border-slate-100">
            <button
              type="button"
              onClick={handleLogout}
              disabled={isLoggingOut || isSubmitting}
              className="w-full py-2 px-3 bg-slate-100 hover:bg-slate-200 active:bg-slate-300 disabled:bg-slate-50 text-slate-700 font-medium text-xs rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              {isLoggingOut ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-slate-500" />
                  <span>Cerrando sesión...</span>
                </>
              ) : (
                <>
                  <LogOut className="w-3.5 h-3.5 text-slate-500" />
                  <span>Cancelar y cerrar sesión</span>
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
