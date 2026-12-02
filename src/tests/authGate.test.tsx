// ==============================================================================
// TEMPERA — PRUEBAS DE INTEGRACIÓN DEL AUTH GATE Y ACCESO OPERATIVO (03B.5C)
// Casos cubiertos: Barrera de acceso, no-carga previa de datos, revocación,
// expiración reactiva, must_change_password e identidad real en AppLayout.
// ==============================================================================

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { AuthProvider } from '@/context/AuthContext';
import { AuthGate } from '@/App';
import { MockDevelopmentApi } from '@/services/apiClient';
import { systemService } from '@/services/systemService';
import { temperatureService } from '@/services/temperatureService';
import { getInitials } from '@/components/layout/AppLayout';

describe('TEMPERA — Auth Gate y Control de Acceso Visual', () => {
  let mockApi: MockDevelopmentApi;

  beforeEach(() => {
    mockApi = new MockDevelopmentApi();
    vi.clearAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  // 1 & 2. Estado inicial no autenticado: LoginView visible, dashboard bloqueado
  it('debe iniciar mostrando la pantalla de login sin renderizar el dashboard operativo', async () => {
    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    expect(await screen.findByLabelText(/nombre de usuario/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /tempera/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/^contraseña/i)).toBeInTheDocument();
    expect(screen.queryByText(/panel de control/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/equipos y sensores/i)).not.toBeInTheDocument();
  });

  // 4. Ningún dato del dominio se carga antes de autenticar
  it('no debe invocar llamadas de carga de datos operativos antes de que el usuario se autentique', async () => {
    const statsSpy = vi.spyOn(systemService, 'getStats');
    const recordsSpy = vi.spyOn(temperatureService, 'getRecent');

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    // Esperar un ciclo para asegurar que ningún useEffect transitorio disparó carga
    await new Promise((r) => setTimeout(r, 50));

    expect(statsSpy).not.toHaveBeenCalled();
    expect(recordsSpy).not.toHaveBeenCalled();
  });

  // 3 & 14 & 15. Acceso exitoso: Se monta el dashboard con la identidad real
  it('debe montar el dashboard y mostrar la identidad real tras una autenticación válida', async () => {
    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText(/nombre de usuario/i);
    const passwordInput = screen.getByLabelText(/^contraseña/i);
    const submitBtn = screen.getByRole('button', { name: /iniciar sesión/i });

    fireEvent.change(usernameInput, { target: { value: 'operario1' } });
    fireEvent.change(passwordInput, { target: { value: 'Tempera2026!' } });
    fireEvent.click(submitBtn);

    // Esperar que la interfaz operativa se monte
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /panel de control/i })).toBeInTheDocument();
    });

    // Validar identidad real en AppLayout (no Superadministrador hardcodeado)
    expect(screen.getByText('Operario de Turno')).toBeInTheDocument();
    expect(screen.getByText('@operario1')).toBeInTheDocument();
    expect(screen.queryByText('Superadministrador')).not.toBeInTheDocument();
  });

  // 5. Intento fallido mantiene al usuario fuera del sistema operativo
  it('debe mantener al usuario en LoginView si las credenciales son incorrectas', async () => {
    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText(/nombre de usuario/i);
    const passwordInput = screen.getByLabelText(/^contraseña/i);
    const submitBtn = screen.getByRole('button', { name: /iniciar sesión/i });

    fireEvent.change(usernameInput, { target: { value: 'operario1' } });
    fireEvent.change(passwordInput, { target: { value: 'wrong_password' } });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/credenciales no válidas/i);
    });

    expect(screen.queryByText(/panel de control/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /iniciar sesión/i })).toBeInTheDocument();
  });

  // 6 & 10. Cierre de sesión voluntario devuelve a LoginView y desmonta datos
  it('debe retornar a LoginView inmediatamente tras hacer clic en cerrar sesión', async () => {
    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    // 1. Iniciar sesión
    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), { target: { value: 'operario1' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(screen.getByText('Operario de Turno')).toBeInTheDocument();
    });

    // 2. Cerrar sesión
    const logoutBtn = screen.getByRole('button', { name: /cerrar sesión/i });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /tempera/i })).toBeInTheDocument();
      expect(screen.getByLabelText(/nombre de usuario/i)).toBeInTheDocument();
    });

    expect(screen.queryByText('Operario de Turno')).not.toBeInTheDocument();
    expect(screen.queryAllByText(/panel de control/i)).toHaveLength(0);
  });

  // 7. Expiración de sesión retira el dashboard
  it('debe retirar el dashboard automáticamente cuando la sesión expira por inactividad', async () => {
    render(
      <AuthProvider apiClient={mockApi} idleTimeoutMs={200} checkIntervalMs={50}>
        <AuthGate />
      </AuthProvider>
    );

    // Iniciar sesión
    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), { target: { value: 'operario1' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /panel de control/i })).toBeInTheDocument();
    });

    // Esperar a que transcurra el tiempo de inactividad
    await waitFor(
      () => {
        expect(screen.queryAllByText(/panel de control/i)).toHaveLength(0);
        expect(screen.getByLabelText(/nombre de usuario/i)).toBeInTheDocument();
      },
      { timeout: 1000 }
    );

    expect(screen.getByRole('status')).toHaveTextContent(/sesión expirada por inactividad/i);
  });

  // 9. Fallo en comando IPC de logout no restaura la sesión
  it('debe purgar la interfaz local incluso si el backend falla en el comando logout', async () => {
    const failingMock = new MockDevelopmentApi();
    failingMock.logout = vi.fn().mockRejectedValue(new Error('Fallo de red en logout IPC'));

    render(
      <AuthProvider apiClient={failingMock}>
        <AuthGate />
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), { target: { value: 'operario1' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(screen.getByText('Operario de Turno')).toBeInTheDocument();
    });

    const logoutBtn = screen.getByRole('button', { name: /cerrar sesión/i });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /tempera/i })).toBeInTheDocument();
    });

    expect(screen.queryByText(/panel de control/i)).not.toBeInTheDocument();
  });

  // 11, 12 & 13. must_change_password bloquea acceso al dashboard y permite logout
  it('debe mostrar pantalla de acceso restringido si el usuario tiene must_change_password = true', async () => {
    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    // Iniciar sesión con cuenta configurada con must_change_password: true
    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), { target: { value: 'user_reset' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: /actualización obligatoria de contraseña/i })
      ).toBeInTheDocument();
    });

    // El dashboard debe estar completamente bloqueado
    expect(screen.queryByText(/panel de control/i)).not.toBeInTheDocument();
    expect(screen.getByText(/administrador de tempera/i)).toBeInTheDocument();

    // El usuario puede cerrar sesión desde la pantalla restringida
    const logoutBtn = screen.getByRole('button', { name: /cerrar sesión/i });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(screen.getByLabelText(/nombre de usuario/i)).toBeInTheDocument();
    });
  });

  // 16. No quedan dependencias funcionales de usr-admin-001 en backup manual
  it('debe disparar el backup manual derivando la identidad de la sesión sin enviar usr-admin-001', async () => {
    const backupSpy = vi.spyOn(systemService, 'createBackup').mockResolvedValueOnce('backup-path-ok');

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    // Autenticar como operario
    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), { target: { value: 'operario1' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /generar backup ahora/i })).toBeInTheDocument();
    });

    // Mockear window.alert para el test
    vi.spyOn(window, 'alert').mockImplementation(() => {});

    const backupBtn = screen.getByRole('button', { name: /generar backup ahora/i });
    fireEvent.click(backupBtn);

    await waitFor(() => {
      expect(backupSpy).toHaveBeenCalledWith();
    });

    // Garantizar que no se envió 'usr-admin-001'
    expect(backupSpy).not.toHaveBeenCalledWith('usr-admin-001');
  });

  // Helper de cálculo de iniciales
  it('debe calcular las iniciales correctamente a partir del nombre completo', () => {
    expect(getInitials('Operario de Turno')).toBe('OT');
    expect(getInitials('Administrador Principal')).toBe('AP');
    expect(getInitials('Auditor')).toBe('AU');
    expect(getInitials('')).toBe('OP');
    expect(getInitials(undefined)).toBe('OP');
  });
});
