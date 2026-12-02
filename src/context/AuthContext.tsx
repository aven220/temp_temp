// ==============================================================================
// TEMPERA — CONTEXTO GLOBAL DE AUTENTICACIÓN Y GESTIÓN DE SESIÓN
// Principios: Autoridad en backend, token exclusivamente en memoria,
// mitigación de ataques de concurrencia y temporización reactiva.
// ==============================================================================

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import type { VerifiedUserSummary } from '@/core/authTypes';
import {
  ApiError,
  ApiErrorKind,
  api as defaultApi,
  setSessionInvalidHandler,
  setTokenProvider,
  type ITemperaApi,
} from '@/services/apiClient';

// Tiempos canónicos del sistema de autenticación de TEMPERA
export const CANONICAL_IDLE_TIMEOUT_MS = 15 * 60 * 1000; // 15 minutos de inactividad
export const CANONICAL_ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000; // 8 horas límite absoluto
const DEFAULT_CHECK_INTERVAL_MS = 5 * 1000; // Verificación interna cada 5s
const ACTIVITY_THROTTLE_MS = 2 * 1000; // Limitar eventos de actividad a 1 cada 2s

export type AuthStatus =
  | 'initializing'
  | 'unauthenticated'
  | 'authenticating'
  | 'authenticated'
  | 'logging_out'
  | 'session_expired'
  | 'error';

export type BootstrapState = 'checking' | 'required' | 'completed' | 'error';

export interface AuthContextValue {
  status: AuthStatus;
  bootstrapState: BootstrapState;
  bootstrapError: string | null;
  user: VerifiedUserSummary | null;
  error: string | null;
  expirationReason: string | null;
  successMessage: string | null;
  isPasswordChangeRequired: boolean;
  login: (username: string, password: string) => Promise<{ success: boolean; error?: string }>;
  logout: () => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<{ success: boolean; error?: string }>;
  executeSystemBootstrap: (
    username: string,
    fullName: string,
    password: string
  ) => Promise<{ success: boolean; error?: string }>;
  refreshBootstrapStatus: () => Promise<void>;
  validateSession: () => Promise<boolean>;
  resetError: () => void;
  clearSuccessMessage: () => void;
  /**
   * Provee acceso al token activo de sesión para llamadas IPC autorizadas.
   * El token NUNCA se persiste en localStorage, sessionStorage ni cookies.
   */
  getSessionToken: () => string | null;
}

export interface AuthProviderProps {
  children: React.ReactNode;
  apiClient?: ITemperaApi;
  idleTimeoutMs?: number;
  absoluteTimeoutMs?: number;
  checkIntervalMs?: number;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<AuthProviderProps> = ({
  children,
  apiClient = defaultApi,
  idleTimeoutMs = CANONICAL_IDLE_TIMEOUT_MS,
  absoluteTimeoutMs = CANONICAL_ABSOLUTE_TIMEOUT_MS,
  checkIntervalMs = DEFAULT_CHECK_INTERVAL_MS,
}) => {
  const [status, setStatus] = useState<AuthStatus>('unauthenticated');
  const [bootstrapState, setBootstrapState] = useState<BootstrapState>('checking');
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [user, setUser] = useState<VerifiedUserSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expirationReason, setExpirationReason] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // 1. Almacenamiento seguro en memoria (NUNCA expuesto a storage ni persistido)
  const tokenRef = useRef<string | null>(null);

  // 2. Control de concurrencia y secuencias de operación (Late IPC responses protection)
  const opSeqRef = useRef<number>(0);
  const bootstrapSeqRef = useRef<number>(0);
  const isAuthenticatingRef = useRef<boolean>(false);
  const isLoggingOutRef = useRef<boolean>(false);
  const isChangingPasswordRef = useRef<boolean>(false);
  const isBootstrappingRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  // 3. Temporizadores y seguimiento de inactividad
  const lastActivityTimestampRef = useRef<number>(Date.now());
  const sessionStartTimestampRef = useRef<number>(0);
  const lastThrottleTimestampRef = useRef<number>(0);
  const checkIntervalTimerRef = useRef<NodeJS.Timeout | null>(null);

  // Función para limpiar todos los temporizadores activos
  const clearSessionTimers = useCallback(() => {
    if (checkIntervalTimerRef.current) {
      clearInterval(checkIntervalTimerRef.current);
      checkIntervalTimerRef.current = null;
    }
  }, []);

  // Función interna de purga forzada de sesión en memoria
  const purgeLocalSession = useCallback(
    (newStatus: AuthStatus, reason: string | null = null) => {
      clearSessionTimers();
      tokenRef.current = null;
      setUser(null);
      setExpirationReason(reason);
      setStatus(newStatus);
    },
    [clearSessionTimers]
  );

  // Manejador centralizado de expiración (Inactividad o Tiempo Absoluto)
  const handleExpiration = useCallback(
    (reason: string) => {
      const activeToken = tokenRef.current;
      purgeLocalSession('session_expired', reason);

      // Notificación IPC opcional (no bloqueante, fallo ignorado)
      if (activeToken) {
        apiClient.logout(activeToken).catch(() => {
          // Fallo ignorado de forma segura, la sesión local ya fue purgada
        });
      }
    },
    [apiClient, purgeLocalSession]
  );

  // Verificación periódica del estado de expiración
  useEffect(() => {
    if (status !== 'authenticated') {
      clearSessionTimers();
      return;
    }

    const checkInterval = setInterval(() => {
      const now = Date.now();

      // 1. Verificar inactividad del usuario
      const idleElapsed = now - lastActivityTimestampRef.current;
      if (idleElapsed >= idleTimeoutMs) {
        handleExpiration('Sesión expirada por inactividad.');
        return;
      }

      // 2. Verificar límite absoluto de sesión
      const absoluteElapsed = now - sessionStartTimestampRef.current;
      if (absoluteElapsed >= absoluteTimeoutMs) {
        handleExpiration('Sesión expirada por duración máxima de turno (8 horas).');
        return;
      }
    }, checkIntervalMs);

    checkIntervalTimerRef.current = checkInterval;

    return () => {
      clearInterval(checkInterval);
    };
  }, [status, idleTimeoutMs, absoluteTimeoutMs, checkIntervalMs, handleExpiration, clearSessionTimers]);

  // Registro de listeners de actividad del usuario con throttling
  useEffect(() => {
    if (status !== 'authenticated') {
      return;
    }

    const handleUserActivity = () => {
      const now = Date.now();
      if (now - lastThrottleTimestampRef.current > ACTIVITY_THROTTLE_MS) {
        lastThrottleTimestampRef.current = now;
        lastActivityTimestampRef.current = now;
      }
    };

    const activityEvents = ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'];
    activityEvents.forEach((event) => {
      window.addEventListener(event, handleUserActivity, { passive: true });
    });

    return () => {
      activityEvents.forEach((event) => {
        window.removeEventListener(event, handleUserActivity);
      });
    };
  }, [status]);

  // Limpieza integral al desmontar el componente (seguridad frente a StrictMode)
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      ++opSeqRef.current;
      ++bootstrapSeqRef.current;
      clearSessionTimers();
    };
  }, [clearSessionTimers]);

  // Consulta pública inicial del estado de bootstrap en el backend
  const refreshBootstrapStatus = useCallback(async (): Promise<void> => {
    const reqId = ++bootstrapSeqRef.current;
    setBootstrapState('checking');
    setBootstrapError(null);

    try {
      const res = await apiClient.getBootstrapStatus();
      if (!isMountedRef.current || bootstrapSeqRef.current !== reqId) {
        return;
      }
      if (res.bootstrap_completed) {
        setBootstrapState('completed');
      } else {
        setBootstrapState('required');
      }
    } catch (err) {
      if (!isMountedRef.current || bootstrapSeqRef.current !== reqId) {
        return;
      }
      const msg =
        typeof err === 'string'
          ? err
          : (err as Error)?.message || 'No se pudo verificar el estado de inicialización del sistema.';
      setBootstrapError(msg);
      setBootstrapState('error');
    }
  }, [apiClient]);

  useEffect(() => {
    refreshBootstrapStatus();
  }, [refreshBootstrapStatus]);

  // Registro global del proveedor de token e invalidación reactiva para el cliente API
  useEffect(() => {
    setTokenProvider(() => tokenRef.current);
    setSessionInvalidHandler((reason) => {
      handleExpiration(reason || 'Sesión no válida o expirada.');
    });

    return () => {
      setTokenProvider(null);
      setSessionInvalidHandler(null);
    };
  }, [handleExpiration]);

  // Operación: Iniciar Sesión (Login)
  const login = useCallback(
    async (
      username: string,
      password: string
    ): Promise<{ success: boolean; error?: string }> => {
      // 1. Prevenir envíos concurrentes o conflicto con logout en curso
      if (isAuthenticatingRef.current || isLoggingOutRef.current) {
        return {
          success: false,
          error: 'Ya existe una operación de autenticación en curso.',
        };
      }

      // 2. Validación de datos mínimos requeridos
      const trimmedUser = username.trim();
      if (!trimmedUser || !password) {
        const validationError = 'Debe ingresar nombre de usuario y contraseña.';
        setError(validationError);
        setStatus('error');
        return { success: false, error: validationError };
      }

      // 3. Establecer estado y capturar ID de secuencia de operación
      const currentOpId = ++opSeqRef.current;
      isAuthenticatingRef.current = true;
      setStatus('authenticating');
      setError(null);
      setExpirationReason(null);
      setSuccessMessage(null);

      try {
        const response = await apiClient.login(trimmedUser, password);

        // 4. Protección contra respuestas tardías o invalidación prematura
        if (opSeqRef.current !== currentOpId || isLoggingOutRef.current) {
          // Si otra operación inició o hubo un logout mientras esta llamada respondía, descartar
          return { success: false, error: 'Operación cancelada.' };
        }

        if (response.success && response.session_token && response.user) {
          // Guardar exclusivamente en memoria
          tokenRef.current = response.session_token;
          setUser(response.user);

          // Inicializar marcas de tiempo de expiración
          const now = Date.now();
          sessionStartTimestampRef.current = now;
          lastActivityTimestampRef.current = now;
          lastThrottleTimestampRef.current = now;

          setStatus('authenticated');
          setError(null);
          return { success: true };
        } else {
          // Error neutral devuelto por el backend
          const errMsg = response.error_message || 'Credenciales no válidas o acceso restringido.';
          purgeLocalSession('error');
          setError(errMsg);
          return { success: false, error: errMsg };
        }
      } catch (err) {
        if (opSeqRef.current !== currentOpId) {
          return { success: false, error: 'Operación cancelada.' };
        }
        const errMsg =
          typeof err === 'string'
            ? err
            : (err as Error)?.message || 'Error técnico durante el inicio de sesión.';
        purgeLocalSession('error');
        setError(errMsg);
        return { success: false, error: errMsg };
      } finally {
        isAuthenticatingRef.current = false;
      }
    },
    [apiClient, purgeLocalSession]
  );

  // Operación: Cerrar Sesión (Logout)
  const logout = useCallback(async (): Promise<void> => {
    // 1. Invalidar inmediatamente cualquier operación concurrente en curso
    ++opSeqRef.current;
    isLoggingOutRef.current = true;
    const tokenToRevoke = tokenRef.current;

    // 2. Purgar inmediatamente el estado y datos de memoria del cliente
    purgeLocalSession('logging_out');

    try {
      if (tokenToRevoke) {
        await apiClient.logout(tokenToRevoke);
      }
    } catch (err) {
      // Registrar de forma genérica sin reactivar la sesión
      console.warn('[TEMPERA Auth] Error en revocación remota de sesión:', err);
    } finally {
      // 3. Garantizar que la sesión local jamás se restaura ante fallo de backend
      tokenRef.current = null;
      setUser(null);
      setError(null);
      setExpirationReason(null);
      isLoggingOutRef.current = false;
      setStatus('unauthenticated');
    }
  }, [apiClient, purgeLocalSession]);

  // Operación: Validar Sesión Activa (IPC al backend)
  const validateSession = useCallback(async (): Promise<boolean> => {
    const activeToken = tokenRef.current;
    if (!activeToken || status !== 'authenticated') {
      purgeLocalSession('unauthenticated');
      return false;
    }

    try {
      const res = await apiClient.validateSession(activeToken);
      if (res.is_valid && res.user) {
        // Renovar marca de inactividad local
        lastActivityTimestampRef.current = Date.now();
        setUser(res.user);
        return true;
      } else {
        // Sesión rechazada por el backend (inactiva, revocada o en cuarentena)
        const reason = res.reason || 'Sesión no válida o expirada.';
        handleExpiration(reason);
        return false;
      }
    } catch {
      // Fallo de comunicación o rechazo backend
      handleExpiration('Error de comunicación al validar la sesión.');
      return false;
    }
  }, [apiClient, status, handleExpiration, purgeLocalSession]);

  // Operación: Cambio Seguro de Contraseña (Autoservicio)
  const changePassword = useCallback(
    async (
      currentPassword: string,
      newPassword: string
    ): Promise<{ success: boolean; error?: string }> => {
      if (isChangingPasswordRef.current || isAuthenticatingRef.current || isLoggingOutRef.current) {
        return {
          success: false,
          error: 'Ya existe una operación de seguridad en curso.',
        };
      }

      if (!currentPassword || !newPassword) {
        return {
          success: false,
          error: 'Debe ingresar la contraseña actual y la nueva contraseña.',
        };
      }

      const currentOpId = ++opSeqRef.current;
      isChangingPasswordRef.current = true;

      try {
        await apiClient.changePassword(currentPassword, newPassword);

        // Protección contra respuestas IPC tardías tras logout o desmontaje
        if (!isMountedRef.current || opSeqRef.current !== currentOpId || isLoggingOutRef.current) {
          return { success: false, error: 'Operación cancelada.' };
        }

        // Al completar exitosamente, purgar inmediatamente la sesión en memoria
        // ya que el backend revocó todas las sesiones activas del usuario.
        purgeLocalSession('unauthenticated');
        setSuccessMessage('Contraseña actualizada exitosamente. Inicie sesión con sus nuevas credenciales.');
        return { success: true };
      } catch (err) {
        if (!isMountedRef.current || opSeqRef.current !== currentOpId || isLoggingOutRef.current) {
          return { success: false, error: 'Operación cancelada.' };
        }

        const errMsg =
          typeof err === 'string'
            ? err
            : (err as Error)?.message || 'Error técnico durante el cambio de contraseña.';

        if (err instanceof ApiError && err.kind === ApiErrorKind.Authentication) {
          handleExpiration(errMsg);
        }

        return { success: false, error: errMsg };
      } finally {
        isChangingPasswordRef.current = false;
      }
    },
    [apiClient, purgeLocalSession, handleExpiration]
  );

  // Operación: Ejecución única e irreversible del Bootstrap Inicial
  const executeSystemBootstrap = useCallback(
    async (
      username: string,
      fullName: string,
      password: string
    ): Promise<{ success: boolean; error?: string }> => {
      if (isBootstrappingRef.current) {
        return {
          success: false,
          error: 'Ya existe una operación de inicialización en curso.',
        };
      }

      const currentReqId = ++bootstrapSeqRef.current;
      isBootstrappingRef.current = true;
      setBootstrapError(null);

      try {
        await apiClient.executeSystemBootstrap(username, fullName, password);

        if (!isMountedRef.current || bootstrapSeqRef.current !== currentReqId) {
          return { success: false, error: 'Operación cancelada.' };
        }

        // Nunca iniciar sesión automáticamente: exigir login explícito tras creación exitosa
        setBootstrapState('completed');
        setSuccessMessage(
          'Superadministrador inicial creado exitosamente. Inicie sesión con sus nuevas credenciales.'
        );
        return { success: true };
      } catch (err) {
        if (!isMountedRef.current || bootstrapSeqRef.current !== currentReqId) {
          return { success: false, error: 'Operación cancelada.' };
        }

        const errMsg =
          typeof err === 'string'
            ? err
            : (err as Error)?.message || 'Error técnico durante la creación del Superadministrador.';

        // Verificar con el backend si el bootstrap sigue pendiente antes de permitir reintento
        try {
          const latestStatus = await apiClient.getBootstrapStatus();
          if (!isMountedRef.current || bootstrapSeqRef.current !== currentReqId) {
            return { success: false, error: 'Operación cancelada.' };
          }
          if (latestStatus.bootstrap_completed) {
            setBootstrapState('completed');
            setError(errMsg);
          } else {
            setBootstrapState('required');
          }
        } catch (statusErr) {
          if (!isMountedRef.current || bootstrapSeqRef.current !== currentReqId) {
            return { success: false, error: 'Operación cancelada.' };
          }
          const statusMsg =
            typeof statusErr === 'string'
              ? statusErr
              : (statusErr as Error)?.message || 'No se pudo confirmar el estado del bootstrap.';
          setBootstrapError(statusMsg);
          setBootstrapState('error');
        }

        return { success: false, error: errMsg };
      } finally {
        isBootstrappingRef.current = false;
      }
    },
    [apiClient]
  );

  const clearSuccessMessage = useCallback(() => {
    setSuccessMessage(null);
  }, []);

  const resetError = useCallback(() => {
    setError(null);
    if (status === 'error') {
      setStatus('unauthenticated');
    }
  }, [status]);

  const getSessionToken = useCallback((): string | null => {
    return tokenRef.current;
  }, []);

  const isPasswordChangeRequired = user?.must_change_password === true;

  const contextValue: AuthContextValue = {
    status,
    bootstrapState,
    bootstrapError,
    user,
    error,
    expirationReason,
    successMessage,
    isPasswordChangeRequired,
    login,
    logout,
    changePassword,
    executeSystemBootstrap,
    refreshBootstrapStatus,
    validateSession,
    resetError,
    clearSuccessMessage,
    getSessionToken,
  };

  return <AuthContext.Provider value={contextValue}>{children}</AuthContext.Provider>;
};

export const useAuth = (): AuthContextValue => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth debe ser utilizado dentro de un AuthProvider');
  }
  return context;
};
