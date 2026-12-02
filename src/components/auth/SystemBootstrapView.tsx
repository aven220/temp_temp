// ==============================================================================
// TEMPERA — CONFIGURACIÓN INICIAL DEL SISTEMA (BOOTSTRAP IRREVERSIBLE)
// Permite crear personalmente el primer Superadministrador en instalaciones limpias
// o heredadas sin administrador Argon2id válido (FASE 03B.5F).
// ==============================================================================

import React, { useState, useRef, useEffect } from 'react';
import {
  ThermometerSnowflake,
  ShieldCheck,
  User,
  UserCheck,
  Lock,
  Eye,
  EyeOff,
  Loader2,
  AlertCircle,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { useAuth } from '@/hooks/useAuth';

export const SystemBootstrapView: React.FC = () => {
  const { executeSystemBootstrap } = useAuth();

  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const isSubmittingRef = useRef(false);
  const isMountedRef = useRef(true);
  const usernameInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    isMountedRef.current = true;
    usernameInputRef.current?.focus();
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const trimmedUsername = username.trim();
  const trimmedFullName = fullName.trim();

  const isUsernameValid =
    trimmedUsername.length >= 3 &&
    trimmedUsername.length <= 64 &&
    !/\s/.test(trimmedUsername);
  const isFullNameValid = trimmedFullName.length >= 2 && trimmedFullName.length <= 120;
  const hasMinPasswordLength = password.trim().length > 0 && password.length >= 8;
  const passwordsMatch = password.length > 0 && password === confirmPassword;

  const canSubmit =
    isUsernameValid &&
    isFullNameValid &&
    hasMinPasswordLength &&
    passwordsMatch &&
    !isSubmitting;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit || isSubmittingRef.current) return;

    isSubmittingRef.current = true;
    setErrorMessage(null);
    setIsSubmitting(true);

    try {
      const result = await executeSystemBootstrap(trimmedUsername, trimmedFullName, password);
      if (!isMountedRef.current) return;

      if (!result.success) {
        setErrorMessage(
          result.error || 'No se pudo completar la configuración inicial del sistema.'
        );
        setPassword('');
        setConfirmPassword('');
      } else {
        setPassword('');
        setConfirmPassword('');
      }
    } catch (err) {
      if (!isMountedRef.current) return;
      const msg =
        typeof err === 'string'
          ? err
          : (err as Error)?.message || 'Error técnico durante la configuración inicial.';
      setErrorMessage(msg);
      setPassword('');
      setConfirmPassword('');
    } finally {
      isSubmittingRef.current = false;
      if (isMountedRef.current) {
        setIsSubmitting(false);
      }
    }
  };

  return (
    <div className="min-h-screen w-screen flex flex-col justify-center items-center bg-slate-100 px-4 py-8 select-none">
      <div className="w-full max-w-md">
        <div className="bg-white rounded-2xl border border-blue-200/90 shadow-lg shadow-slate-200/60 p-8">
          {/* Cabecera Institucional */}
          <div className="flex flex-col items-center text-center mb-6">
            <div className="w-12 h-12 rounded-xl bg-blue-600 flex items-center justify-center text-white shadow-md shadow-blue-500/20 mb-3">
              <ThermometerSnowflake className="w-6 h-6" />
            </div>
            <h1 className="text-lg font-bold tracking-tight text-slate-900">
              Configuración Inicial de TEMPERA
            </h1>
            <span className="mt-1 text-[11px] font-mono font-medium px-2.5 py-0.5 bg-blue-50 text-blue-700 border border-blue-200/80 rounded-full">
              Creación del Primer Superadministrador
            </span>
            <p className="text-xs text-slate-500 mt-2 leading-relaxed">
              Establezca las credenciales del administrador principal. Esta operación se ejecuta una
              sola vez y sella la inicialización del sistema.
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

          {/* Formulario de Bootstrap */}
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            {/* Nombre de usuario */}
            <div>
              <label
                htmlFor="bootstrap-username"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Nombre de usuario
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <User className="w-4 h-4" />
                </div>
                <input
                  ref={usernameInputRef}
                  id="bootstrap-username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck="false"
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting}
                  placeholder="ej. admin_principal o superadmin"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-3 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
              </div>
            </div>

            {/* Nombre completo */}
            <div>
              <label
                htmlFor="bootstrap-fullname"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Nombre completo
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <UserCheck className="w-4 h-4" />
                </div>
                <input
                  id="bootstrap-fullname"
                  name="fullName"
                  type="text"
                  autoComplete="name"
                  value={fullName}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting}
                  placeholder="ej. Dra. Laura Mendoza"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-3 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
              </div>
            </div>

            {/* Contraseña */}
            <div>
              <label
                htmlFor="bootstrap-password"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Contraseña inicial
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  id="bootstrap-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting}
                  placeholder="Mínimo 8 caracteres"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  disabled={isSubmitting}
                  aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Confirmar Contraseña */}
            <div>
              <label
                htmlFor="bootstrap-confirm-password"
                className="block text-xs font-semibold text-slate-700 mb-1"
              >
                Confirmar contraseña
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  id="bootstrap-confirm-password"
                  name="confirmPassword"
                  type={showConfirmPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  disabled={isSubmitting}
                  placeholder="Repita la contraseña"
                  aria-required="true"
                  className="w-full text-xs pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  disabled={isSubmitting}
                  aria-label={
                    showConfirmPassword
                      ? 'Ocultar confirmación de contraseña'
                      : 'Mostrar confirmación de contraseña'
                  }
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
                >
                  {showConfirmPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>

            {/* Requisitos */}
            <div className="p-3 bg-slate-50 rounded-xl border border-slate-200/80 space-y-1.5 text-[11px]">
              <div className="font-semibold text-slate-700 mb-1">Requisitos obligatorios:</div>
              <div className="flex items-center gap-1.5">
                {isUsernameValid ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span className={isUsernameValid ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                  Nombre de usuario (3–64 caracteres, sin espacios)
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {isFullNameValid ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span className={isFullNameValid ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                  Nombre completo válido
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {hasMinPasswordLength ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span
                  className={
                    hasMinPasswordLength ? 'text-emerald-700 font-medium' : 'text-slate-500'
                  }
                >
                  Contraseña de al menos 8 caracteres
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {passwordsMatch ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                ) : (
                  <XCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span className={passwordsMatch ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                  Las contraseñas coinciden
                </span>
              </div>
            </div>

            {/* Botón de envío */}
            <div className="pt-2">
              <button
                type="submit"
                disabled={!canSubmit}
                className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-700 active:bg-blue-800 disabled:bg-blue-300 text-white font-medium text-xs rounded-lg shadow-xs flex items-center justify-center gap-2 transition-colors duration-150 cursor-pointer disabled:cursor-not-allowed"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-white" />
                    <span>Creando administrador inicial...</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4" />
                    <span>Crear Superadministrador y Continuar</span>
                  </>
                )}
              </button>
            </div>
          </form>

          {/* Pie de seguridad */}
          <div className="mt-6 pt-4 border-t border-slate-100 flex items-center justify-center gap-2 text-[11px] text-slate-400">
            <ShieldCheck className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            <span>Bootstrap Irreversible — Cifrado Argon2id Local</span>
          </div>
        </div>

        <div className="mt-4 text-center text-[11px] text-slate-400">
          TEMPERA — Control de Cadena de Frío y Farmacovigilancia
        </div>
      </div>
    </div>
  );
};
