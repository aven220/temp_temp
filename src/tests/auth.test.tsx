// ==============================================================================
// TEMPERA — PRUEBAS EXHAUSTIVAS DE AUTENTICACIÓN Y GESTIÓN DE SESIÓN (03B.5B)
// ==============================================================================

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { AuthProvider, useAuth } from '@/context/AuthContext';
import { MockDevelopmentApi } from '@/services/apiClient';
import type { LoginResponse } from '@/core/authTypes';

describe('TEMPERA — Subsistema de Autenticación Frontend (AuthContext & useAuth)', () => {
  let mockApi: MockDevelopmentApi;

  beforeEach(() => {
    mockApi = new MockDevelopmentApi();
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  // 1. Login Correcto
  it('debe autenticar exitosamente con credenciales válidas y almacenar el token solo en memoria', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    expect(result.current.status).toBe('unauthenticated');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();

    let loginResult: { success: boolean; error?: string } = { success: false };
    await act(async () => {
      loginResult = await result.current.login('operario1', 'Tempera2026!');
    });

    expect(loginResult.success).toBe(true);
    expect(result.current.status).toBe('authenticated');
    expect(result.current.user).toEqual({
      username: 'operario1',
      full_name: 'Operario de Turno',
      must_change_password: false,
    });
    expect(result.current.getSessionToken()).toBeTruthy();
    expect(result.current.isPasswordChangeRequired).toBe(false);
  });

  // 2. Credenciales Incorrectas
  it('debe rechazar credenciales inválidas retornando mensaje genérico sin exponer token', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    let loginResult: { success: boolean; error?: string } = { success: false };
    await act(async () => {
      loginResult = await result.current.login('operario1', 'wrong_password');
    });

    expect(loginResult.success).toBe(false);
    expect(result.current.status).toBe('error');
    expect(result.current.error).toBe('Credenciales no válidas o acceso restringido.');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();
  });

  // 3. Login Concurrente (Doble Clic / Operaciones Simultáneas)
  it('debe bloquear envíos concurrentes mientras se ejecuta un inicio de sesión', async () => {
    const slowApi = new MockDevelopmentApi();
    slowApi.login = vi.fn(async (u: string, p: string) => {
      await new Promise((resolve) => setTimeout(resolve, 50));
      return MockDevelopmentApi.prototype.login.call(slowApi, u, p);
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={slowApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    let res1Promise: Promise<{ success: boolean; error?: string }>;
    let res2Promise: Promise<{ success: boolean; error?: string }>;

    await act(async () => {
      res1Promise = result.current.login('operario1', 'Tempera2026!');
      res2Promise = result.current.login('operario1', 'Tempera2026!');
      const [res1, res2] = await Promise.all([res1Promise, res2Promise]);
      expect(res1.success).toBe(true);
      expect(res2.success).toBe(false);
      expect(res2.error).toBe('Ya existe una operación de autenticación en curso.');
    });
  });

  // 4. Logout Correcto
  it('debe cerrar sesión correctamente y limpiar inmediatamente la memoria', async () => {
    const logoutSpy = vi.spyOn(mockApi, 'logout');
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    const activeToken = result.current.getSessionToken();
    expect(activeToken).toBeTruthy();

    await act(async () => {
      await result.current.logout();
    });

    expect(result.current.status).toBe('unauthenticated');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();
    expect(logoutSpy).toHaveBeenCalledWith(activeToken);
  });

  // 5. Logout con Error IPC (Resiliencia)
  it('debe purgar la sesión local incluso si el comando IPC de logout falla', async () => {
    const failingLogoutApi = new MockDevelopmentApi();
    failingLogoutApi.logout = vi.fn().mockRejectedValue(new Error('Fallo de conexión IPC en logout'));

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={failingLogoutApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');

    await act(async () => {
      await result.current.logout();
    });

    // La sesión local debe quedar irrevocablemente purgada
    expect(result.current.status).toBe('unauthenticated');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();
  });

  // 6. Expiración por Inactividad
  it('debe expirar la sesión automáticamente tras inactividad prolongada', async () => {
    vi.useFakeTimers();

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider
        apiClient={mockApi}
        idleTimeoutMs={1000} // 1 segundo para la prueba
        checkIntervalMs={100}
      >
        {children}
      </AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');

    // Avanzar tiempo más allá del límite de inactividad
    act(() => {
      vi.advanceTimersByTime(1100);
    });

    expect(result.current.status).toBe('session_expired');
    expect(result.current.expirationReason).toBe('Sesión expirada por inactividad.');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();

    vi.useRealTimers();
  });

  // 7. Expiración Absoluta (Límite de Turno)
  it('debe expirar la sesión cuando se alcanza el límite absoluto a pesar de la actividad continua', async () => {
    vi.useFakeTimers();

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider
        apiClient={mockApi}
        idleTimeoutMs={5000} // Inactividad larga
        absoluteTimeoutMs={1000} // Límite absoluto corto de 1s
        checkIntervalMs={100}
      >
        {children}
      </AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');

    // Simular actividad constante cada 200ms
    for (let i = 0; i < 6; i++) {
      act(() => {
        vi.advanceTimersByTime(200);
        window.dispatchEvent(new Event('mousemove'));
      });
    }

    expect(result.current.status).toBe('session_expired');
    expect(result.current.expirationReason).toContain('duración máxima de turno');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();

    vi.useRealTimers();
  });

  // 8. Protección contra Respuestas Tardías (Late IPC Race Condition)
  it('debe descartar respuestas tardías de login si se cerró sesión previamente', async () => {
    let resolveSlowLogin: (value: LoginResponse) => void;
    const slowApi = new MockDevelopmentApi();
    slowApi.login = vi.fn((_u: string, _p: string): Promise<LoginResponse> => {
      return new Promise<LoginResponse>((resolve) => {
        resolveSlowLogin = resolve;
      });
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={slowApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    let loginPromise: Promise<{ success: boolean; error?: string }>;
    act(() => {
      loginPromise = result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticating');

    // El usuario cancela o cierra sesión mientras login aún está en vuelo
    await act(async () => {
      await result.current.logout();
    });

    expect(result.current.status).toBe('unauthenticated');

    // La respuesta tardía finalmente responde con éxito
    await act(async () => {
      resolveSlowLogin!({
        success: true,
        session_token: 'late-token-123',
        user: { username: 'operario1', full_name: 'Operario', must_change_password: false },
      });
      await loginPromise;
    });

    // La sesión NO debe ser revivida por la respuesta tardía
    expect(result.current.status).toBe('unauthenticated');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();
  });

  // 9. Sesión Inválida en Backend
  it('debe purgar la sesión si validateSession indica que la sesión fue revocada', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');

    // Simular que otra sesión o administrador revocó el token en BD
    vi.spyOn(mockApi, 'validateSession').mockResolvedValueOnce({
      is_valid: false,
      reason: 'Sesión revocada o finalizada.',
    });

    let isValid = true;
    await act(async () => {
      isValid = await result.current.validateSession();
    });

    expect(isValid).toBe(false);
    expect(result.current.status).toBe('session_expired');
    expect(result.current.expirationReason).toBe('Sesión revocada o finalizada.');
    expect(result.current.user).toBeNull();
    expect(result.current.getSessionToken()).toBeNull();
  });

  // 10. Reinicio de Estado
  it('debe permitir resetear el error y volver a unauthenticated', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'wrong_password');
    });

    expect(result.current.status).toBe('error');
    expect(result.current.error).toBeTruthy();

    act(() => {
      result.current.resetError();
    });

    expect(result.current.status).toBe('unauthenticated');
    expect(result.current.error).toBeNull();
  });

  // 11. Ausencia Estricta de Almacenamiento Persistente
  it('debe garantizar que ningún token ni credencial se almacene en localStorage, sessionStorage o cookies', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');
    const token = result.current.getSessionToken();
    expect(token).toBeTruthy();

    // Verificación forense de almacenamiento web
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(localStorage.getItem('token')).toBeNull();
    expect(localStorage.getItem('session_token')).toBeNull();
    expect(sessionStorage.getItem('token')).toBeNull();
    expect(document.cookie).toBe('');
  });

  // 12. Limpieza de Temporizadores y Listeners (StrictMode Safety)
  it('debe desregistrar todos los listeners de actividad al desmontar el proveedor en sesión autenticada', async () => {
    const removeEventListenerSpy = vi.spyOn(window, 'removeEventListener');

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result, unmount } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('operario1', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');

    unmount();

    // Verificar que la limpieza se ejecutó sin errores
    expect(removeEventListenerSpy).toHaveBeenCalled();
  });

  // 13. must_change_password
  it('debe preservar must_change_password y exponer isPasswordChangeRequired fielmente', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider apiClient={mockApi}>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login('user_reset', 'Tempera2026!');
    });

    expect(result.current.status).toBe('authenticated');
    expect(result.current.user?.must_change_password).toBe(true);
    expect(result.current.isPasswordChangeRequired).toBe(true);
  });
});
