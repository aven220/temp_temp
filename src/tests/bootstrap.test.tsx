// ==============================================================================
// TEMPERA — PRUEBAS DEL BOOTSTRAP INICIAL DEL PRIMER SUPERADMINISTRADOR (03B.5F)
// ==============================================================================

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { AuthProvider } from '@/context/AuthContext';
import { useAuth } from '@/hooks/useAuth';
import { AuthGate } from '@/App';
import {
  ApiError,
  ApiErrorCode,
  ApiErrorKind,
  MockDevelopmentApi,
} from '@/services/apiClient';
import { systemService } from '@/services/systemService';

describe('TEMPERA — Bootstrap Inicial del Primer Superadministrador (SystemBootstrapView & AuthGate)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  // 1 & 2. Consulta inicial de estado y presentación de SystemBootstrapView sin acceso operativo
  it('debe consultar getBootstrapStatus al iniciar y mostrar SystemBootstrapView cuando bootstrap_required es true', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });
    const statusSpy = vi.spyOn(mockApi, 'getBootstrapStatus');
    const statsSpy = vi.spyOn(systemService, 'getStats');

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    expect(
      await screen.findByRole('heading', { name: /configuración inicial de tempera/i })
    ).toBeInTheDocument();
    expect(statusSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('heading', { name: /panel de control/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /iniciar sesión/i })).not.toBeInTheDocument();
    expect(statsSpy).not.toHaveBeenCalled();
  });

  // 3. Validaciones de formulario y visibilidad de contraseñas
  it('debe validar username, nombre completo, longitud mínima, coincidencia de contraseñas y alternancia de visibilidad', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText(/nombre de usuario/i);
    const fullNameInput = screen.getByLabelText(/nombre completo/i);
    const passwordInput = screen.getByLabelText(/contraseña inicial/i);
    const confirmInput = screen.getByLabelText(/confirmar contraseña/i);
    const submitBtn = screen.getByRole('button', { name: /crear superadministrador y continuar/i });

    expect(submitBtn).toBeDisabled();

    // Username con espacios -> inválido
    fireEvent.change(usernameInput, { target: { value: 'admin con espacio' } });
    fireEvent.change(fullNameInput, { target: { value: 'Laura Mendoza' } });
    fireEvent.change(passwordInput, { target: { value: 'ClaveSegura2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'ClaveSegura2026!' } });
    expect(submitBtn).toBeDisabled();

    // Username corto -> inválido
    fireEvent.change(usernameInput, { target: { value: 'ab' } });
    expect(submitBtn).toBeDisabled();

    // Username válido pero contraseña < 8 -> inválido
    fireEvent.change(usernameInput, { target: { value: 'admin_principal' } });
    fireEvent.change(passwordInput, { target: { value: '1234567' } });
    fireEvent.change(confirmInput, { target: { value: '1234567' } });
    expect(submitBtn).toBeDisabled();

    // Contraseñas no coincidentes -> inválido
    fireEvent.change(passwordInput, { target: { value: 'ClaveSegura2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'OtraClave2026!' } });
    expect(submitBtn).toBeDisabled();

    // Alternar visibilidad
    expect(passwordInput).toHaveAttribute('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: /^mostrar contraseña$/i }));
    expect(passwordInput).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: /^ocultar contraseña$/i }));
    expect(passwordInput).toHaveAttribute('type', 'password');

    // Todo válido -> habilitado
    fireEvent.change(confirmInput, { target: { value: 'ClaveSegura2026!' } });
    expect(submitBtn).not.toBeDisabled();
  });

  // 4. Prevención de doble envío mientras está en procesamiento
  it('debe bloquear doble clic y envíos simultáneos mientras se procesa el bootstrap', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });
    let resolveBootstrap!: () => void;
    const pendingBootstrap = new Promise<void>((resolve) => {
      resolveBootstrap = resolve;
    });
    const spyExec = vi
      .spyOn(mockApi, 'executeSystemBootstrap')
      .mockReturnValueOnce(pendingBootstrap);

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), {
      target: { value: 'laura_admin' },
    });
    fireEvent.change(screen.getByLabelText(/nombre completo/i), {
      target: { value: 'Laura Mendoza' },
    });
    fireEvent.change(screen.getByLabelText(/contraseña inicial/i), {
      target: { value: 'CadenaFrio2026!' },
    });
    fireEvent.change(screen.getByLabelText(/confirmar contraseña/i), {
      target: { value: 'CadenaFrio2026!' },
    });

    const submitBtn = screen.getByRole('button', { name: /crear superadministrador y continuar/i });
    const form = submitBtn.closest('form')!;

    fireEvent.click(submitBtn);
    fireEvent.click(submitBtn);
    fireEvent.submit(form);

    await waitFor(() => {
      expect(screen.getByText(/creando administrador inicial\.\.\./i)).toBeInTheDocument();
      expect(screen.getByLabelText(/nombre de usuario/i)).toBeDisabled();
    });

    expect(spyExec).toHaveBeenCalledTimes(1);
    expect(spyExec).toHaveBeenCalledWith('laura_admin', 'Laura Mendoza', 'CadenaFrio2026!');

    resolveBootstrap();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /iniciar sesión/i })).toBeInTheDocument();
    });
  });

  // 5. Éxito: transición al login sin auto-login y posterior ingreso operativo
  it('debe crear el Superadministrador, transicionar al login sin auto-login y permitir acceso operativo al iniciar sesión', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });
    const tokenProbe: { getToken: () => string | null } = { getToken: () => null };
    const Probe = () => {
      const { getSessionToken } = useAuth();
      tokenProbe.getToken = getSessionToken;
      return null;
    };

    render(
      <AuthProvider apiClient={mockApi}>
        <Probe />
        <AuthGate />
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), {
      target: { value: 'jgarcia' },
    });
    fireEvent.change(screen.getByLabelText(/nombre completo/i), {
      target: { value: 'Juan García' },
    });
    fireEvent.change(screen.getByLabelText(/contraseña inicial/i), {
      target: { value: 'SuperSegura2026!' },
    });
    fireEvent.change(screen.getByLabelText(/confirmar contraseña/i), {
      target: { value: 'SuperSegura2026!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /crear superadministrador y continuar/i }));

    // Transiciona a LoginView con confirmación y SIN sesión automática
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /iniciar sesión/i })).toBeInTheDocument();
      expect(
        screen.getByText(/superadministrador inicial creado exitosamente/i)
      ).toBeInTheDocument();
    });
    expect(tokenProbe.getToken()).toBeNull();
    expect(screen.queryByRole('heading', { name: /panel de control/i })).not.toBeInTheDocument();

    // Iniciar sesión con las credenciales recién creadas
    fireEvent.change(screen.getByLabelText(/nombre de usuario/i), {
      target: { value: 'jgarcia' },
    });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), {
      target: { value: 'SuperSegura2026!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /panel de control/i })).toBeInTheDocument();
      expect(screen.getByText('Juan García')).toBeInTheDocument();
      expect(screen.getByText('@jgarcia')).toBeInTheDocument();
    });
  });

  // 6. Manejo de error del backend: permite reintentar solo si sigue pendiente;
  // si ya fue completado en paralelo (ej. segunda ventana), transiciona al login
  it('debe mostrar error si falla estando pendiente, y transicionar al login si otra ventana ya completó el bootstrap', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });
    vi.spyOn(mockApi, 'executeSystemBootstrap').mockRejectedValueOnce(
      new ApiError('Error temporal de validación.', ApiErrorKind.Validation, ApiErrorCode.ValidationError)
    );

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText(/nombre de usuario/i), {
      target: { value: 'admin_ventana1' },
    });
    fireEvent.change(screen.getByLabelText(/nombre completo/i), {
      target: { value: 'Admin Uno' },
    });
    fireEvent.change(screen.getByLabelText(/contraseña inicial/i), {
      target: { value: 'ClaveValida2026!' },
    });
    fireEvent.change(screen.getByLabelText(/confirmar contraseña/i), {
      target: { value: 'ClaveValida2026!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /crear superadministrador y continuar/i }));

    // Como getBootstrapStatus sigue indicando pendiente, permanece en SystemBootstrapView con alerta
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/error temporal de validación/i);
      expect(
        screen.getByRole('heading', { name: /configuración inicial de tempera/i })
      ).toBeInTheDocument();
    });

    // Ahora simular que una segunda ventana completó el bootstrap concurrentemente
    vi.spyOn(mockApi, 'executeSystemBootstrap').mockRejectedValueOnce(
      new ApiError(
        'El sistema ya ha sido inicializado.',
        ApiErrorKind.Validation,
        ApiErrorCode.AuthBootstrapCompleted
      )
    );
    vi.spyOn(mockApi, 'getBootstrapStatus').mockResolvedValueOnce({
      bootstrap_completed: true,
      bootstrap_required: false,
    });

    fireEvent.change(screen.getByLabelText(/contraseña inicial/i), {
      target: { value: 'ClaveValida2026!' },
    });
    fireEvent.change(screen.getByLabelText(/confirmar contraseña/i), {
      target: { value: 'ClaveValida2026!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /crear superadministrador y continuar/i }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /iniciar sesión/i })).toBeInTheDocument();
    });
  });

  // 7. Cuando bootstrap_completed es true, nunca muestra pantalla de bootstrap
  it('no debe mostrar SystemBootstrapView cuando bootstrap_completed es true', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: false });

    render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    expect(await screen.findByLabelText(/nombre de usuario/i)).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: /configuración inicial de tempera/i })
    ).not.toBeInTheDocument();
  });

  // 8 & 9. Error al consultar estado inicial falla cerrado con reintento, y desmontaje seguro
  it('debe fallar cerrado con opción de reintento si getBootstrapStatus falla y manejar desmontaje seguro', async () => {
    const mockApi = new MockDevelopmentApi({ bootstrapRequired: true });
    vi.spyOn(mockApi, 'getBootstrapStatus')
      .mockRejectedValueOnce(new Error('Fallo de conexión SQLite al consultar estado'))
      .mockResolvedValueOnce({ bootstrap_completed: false, bootstrap_required: true });

    const { unmount } = render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    expect(
      await screen.findByRole('heading', { name: /error de verificación de inicialización/i })
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /iniciar sesión/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: /panel de control/i })).not.toBeInTheDocument();

    // Reintentar verificación -> recupera y muestra SystemBootstrapView
    fireEvent.click(screen.getByRole('button', { name: /reintentar verificación/i }));
    expect(
      await screen.findByRole('heading', { name: /configuración inicial de tempera/i })
    ).toBeInTheDocument();

    // Desmontaje limpio sin errores de React
    unmount();
  });
});
