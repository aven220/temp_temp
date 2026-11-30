// ==============================================================================
// TEMPERA — FORMULARIO DE AUTENTICACIÓN (LOGIN FORM)
// Separación de responsabilidades: Presentación, accesibilidad,
// control de visibilidad de contraseña y validación local de campos.
// ==============================================================================

import React, { useState, useRef, useEffect } from 'react';
import { User, Lock, Eye, EyeOff, Loader2, AlertCircle } from 'lucide-react';

export interface LoginFormProps {
  onSubmit: (username: string, password: string) => Promise<{ success: boolean; error?: string }>;
  isLoading: boolean;
  errorMessage?: string | null;
  onClearError?: () => void;
}

export const LoginForm: React.FC<LoginFormProps> = ({
  onSubmit,
  isLoading,
  errorMessage,
  onClearError,
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const usernameInputRef = useRef<HTMLInputElement>(null);
  const passwordInputRef = useRef<HTMLInputElement>(null);

  // Auto-foco inicial en el campo de usuario
  useEffect(() => {
    usernameInputRef.current?.focus();
  }, []);

  const displayError = localError || errorMessage;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (isLoading) return;

    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setLocalError('Debe ingresar nombre de usuario y contraseña.');
      if (!trimmedUser) {
        usernameInputRef.current?.focus();
      } else {
        passwordInputRef.current?.focus();
      }
      return;
    }

    setLocalError(null);
    onClearError?.();

    const result = await onSubmit(trimmedUser, password);

    // Si falló la autenticación, limpiar el campo de contraseña por seguridad y hacer foco
    if (!result.success) {
      setPassword('');
      passwordInputRef.current?.focus();
    }
  };

  const handleUsernameChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setUsername(e.target.value);
    if (localError) setLocalError(null);
    if (errorMessage && onClearError) onClearError();
  };

  const handlePasswordChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setPassword(e.target.value);
    if (localError) setLocalError(null);
    if (errorMessage && onClearError) onClearError();
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      {/* Alerta de Error de Acceso */}
      {displayError && (
        <div
          role="alert"
          aria-live="polite"
          className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs flex items-center gap-2.5 animate-in fade-in duration-150"
        >
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
          <span className="font-medium">{displayError}</span>
        </div>
      )}

      {/* Campo: Nombre de Usuario */}
      <div>
        <label
          htmlFor="username"
          className="block text-xs font-semibold text-slate-700 mb-1.5"
        >
          Nombre de usuario
        </label>
        <div className="relative">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <User className="w-4 h-4" />
          </div>
          <input
            ref={usernameInputRef}
            id="username"
            name="username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck="false"
            value={username}
            onChange={handleUsernameChange}
            disabled={isLoading}
            placeholder="ej. operario1, auditor"
            aria-required="true"
            aria-invalid={Boolean(displayError && !username.trim())}
            className="w-full text-sm pl-9 pr-3 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
          />
        </div>
      </div>

      {/* Campo: Contraseña */}
      <div>
        <label
          htmlFor="password"
          className="block text-xs font-semibold text-slate-700 mb-1.5"
        >
          Contraseña
        </label>
        <div className="relative">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <Lock className="w-4 h-4" />
          </div>
          <input
            ref={passwordInputRef}
            id="password"
            name="password"
            type={showPassword ? 'text' : 'password'}
            autoComplete="current-password"
            value={password}
            onChange={handlePasswordChange}
            disabled={isLoading}
            placeholder="••••••••"
            aria-required="true"
            aria-invalid={Boolean(displayError && !password)}
            className="w-full text-sm pl-9 pr-10 py-2.5 bg-white border border-slate-300 rounded-lg text-slate-900 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-slate-50 disabled:text-slate-500 transition-colors"
          />
          <button
            type="button"
            onClick={() => setShowPassword(!showPassword)}
            disabled={isLoading}
            aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
            className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 disabled:opacity-50 transition-colors"
          >
            {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Botón de Envío */}
      <div className="pt-2">
        <button
          type="submit"
          disabled={isLoading}
          className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-700 active:bg-blue-800 disabled:bg-blue-400 text-white font-medium text-sm rounded-lg shadow-xs flex items-center justify-center gap-2 transition-colors duration-150 cursor-pointer disabled:cursor-not-allowed"
        >
          {isLoading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin text-white" />
              <span>Iniciando sesión...</span>
            </>
          ) : (
            <span>Iniciar sesión</span>
          )}
        </button>
      </div>
    </form>
  );
};
