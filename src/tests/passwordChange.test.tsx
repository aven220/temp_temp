// ==============================================================================
// TEMPERA — PRUEBAS DE CAMBIO DE CONTRASEÑA FRONTEND (PROMPT 03B.5E SECCIÓN 11)
// Autoservicio de cambio obligatorio de contraseña, validaciones locales,
// alternancia de visibilidad, manejo de errores y ciclo de vida de sesión.
// ==============================================================================

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { AuthProvider } from '@/context/AuthContext';
import { AuthGate } from '@/App';
import { MockDevelopmentApi } from '@/services/apiClient';

describe('TEMPERA — Cambio de Contraseña Frontend (RestrictedAccessView & Auth Gate)', () => {
  let mockApi: MockDevelopmentApi;

  beforeEach(() => {
    mockApi = new MockDevelopmentApi();
    vi.clearAllMocks();
  });

  // Helper para montar AuthGate con usuario que requiere cambio de contraseña
  const renderWithPasswordChangeRequired = async () => {
    const utils = render(
      <AuthProvider apiClient={mockApi}>
        <AuthGate />
      </AuthProvider>
    );

    // Iniciar sesión con user_reset (configurado en mock con must_change_password: true)
    fireEvent.change(screen.getByLabelText(/nombre de usuario/i), { target: { value: 'user_reset' } });
    fireEvent.change(screen.getByLabelText(/^contraseña/i), { target: { value: 'Tempera2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /iniciar sesión/i }));

    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: /actualización obligatoria de contraseña/i })
      ).toBeInTheDocument();
    });

    return utils;
  };

  // 1. Renderizado de campos y controles
  it('debe renderizar el formulario completo de cambio de contraseña con todos los campos y botones', async () => {
    await renderWithPasswordChangeRequired();

    expect(screen.getByLabelText(/^contraseña actual$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^nueva contraseña$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^confirmar nueva contraseña$/i)).toBeInTheDocument();

    const submitBtn = screen.getByRole('button', { name: /actualizar contraseña y continuar/i });
    expect(submitBtn).toBeInTheDocument();
    expect(submitBtn).toBeDisabled();

    const logoutBtn = screen.getByRole('button', { name: /cancelar y cerrar sesión/i });
    expect(logoutBtn).toBeInTheDocument();
    expect(logoutBtn).not.toBeDisabled();
  });

  // 2. Validaciones locales en tiempo real
  it('debe validar localmente longitud mínima, coincidencia y diferencia respecto a la actual', async () => {
    await renderWithPasswordChangeRequired();

    const currentInput = screen.getByLabelText(/^contraseña actual$/i);
    const newInput = screen.getByLabelText(/^nueva contraseña$/i);
    const confirmInput = screen.getByLabelText(/^confirmar nueva contraseña$/i);
    const submitBtn = screen.getByRole('button', { name: /actualizar contraseña y continuar/i });

    // 1. Campos vacíos -> botón deshabilitado
    expect(submitBtn).toBeDisabled();

    // 2. Contraseña actual ingresada pero nueva contraseña vacía -> deshabilitado
    fireEvent.change(currentInput, { target: { value: 'ClaveActual2026!' } });
    expect(submitBtn).toBeDisabled();

    // 3. Nueva contraseña de menos de 8 caracteres -> deshabilitado
    fireEvent.change(newInput, { target: { value: '1234567' } });
    fireEvent.change(confirmInput, { target: { value: '1234567' } });
    expect(submitBtn).toBeDisabled();

    // 4. Nueva contraseña de 8+ caracteres pero confirmación no coincide -> deshabilitado
    fireEvent.change(newInput, { target: { value: 'NuevaClave2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'DistintaClave2026!' } });
    expect(submitBtn).toBeDisabled();

    // 5. Nueva contraseña igual a la actual -> deshabilitado
    fireEvent.change(newInput, { target: { value: 'ClaveActual2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'ClaveActual2026!' } });
    expect(submitBtn).toBeDisabled();

    // 6. Todas las condiciones válidas -> habilitado
    fireEvent.change(newInput, { target: { value: 'NuevaClaveValida2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'NuevaClaveValida2026!' } });
    expect(submitBtn).not.toBeDisabled();
  });

  // 3. Alternancia de visibilidad de contraseñas
  it('debe alternar la visibilidad de los tres campos de contraseña individualmente', async () => {
    await renderWithPasswordChangeRequired();

    const currentInput = screen.getByLabelText(/^contraseña actual$/i);
    const newInput = screen.getByLabelText(/^nueva contraseña$/i);
    const confirmInput = screen.getByLabelText(/^confirmar nueva contraseña$/i);

    // Inicialmente todos son tipo password
    expect(currentInput).toHaveAttribute('type', 'password');
    expect(newInput).toHaveAttribute('type', 'password');
    expect(confirmInput).toHaveAttribute('type', 'password');

    // Alternar campo actual
    const toggleCurrentBtn = screen.getByRole('button', { name: /mostrar contraseña actual/i });
    fireEvent.click(toggleCurrentBtn);
    expect(currentInput).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: /ocultar contraseña actual/i }));
    expect(currentInput).toHaveAttribute('type', 'password');

    // Alternar nueva contraseña
    const toggleNewBtn = screen.getByRole('button', { name: /mostrar nueva contraseña/i });
    fireEvent.click(toggleNewBtn);
    expect(newInput).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: /ocultar nueva contraseña/i }));
    expect(newInput).toHaveAttribute('type', 'password');

    // Alternar confirmación
    const toggleConfirmBtn = screen.getByRole('button', { name: /mostrar confirmación/i });
    fireEvent.click(toggleConfirmBtn);
    expect(confirmInput).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: /ocultar confirmación/i }));
    expect(confirmInput).toHaveAttribute('type', 'password');
  });

  // 4. Contraseña actual incorrecta: muestra error, limpia campo y mantiene la sesión
  it('debe mostrar error y mantener la sesión del usuario cuando la contraseña actual es errónea', async () => {
    await renderWithPasswordChangeRequired();

    const currentInput = screen.getByLabelText(/^contraseña actual$/i);
    const newInput = screen.getByLabelText(/^nueva contraseña$/i);
    const confirmInput = screen.getByLabelText(/^confirmar nueva contraseña$/i);

    // MockDevelopmentApi rechaza 'wrong_password'
    fireEvent.change(currentInput, { target: { value: 'wrong_password' } });
    fireEvent.change(newInput, { target: { value: 'NuevaClaveValida2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'NuevaClaveValida2026!' } });

    const submitBtn = screen.getByRole('button', { name: /actualizar contraseña y continuar/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
      expect(screen.getByText(/contraseña actual incorrecta/i)).toBeInTheDocument();
    });

    // El campo de contraseña actual se limpia por seguridad
    expect(currentInput).toHaveValue('');

    // La pantalla sigue siendo RestrictedAccessView (la sesión NO se cerró)
    expect(
      screen.getByRole('heading', { name: /actualización obligatoria de contraseña/i })
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/nombre de usuario/i)).not.toBeInTheDocument();
  });

  // 5. Botón de cancelar y cerrar sesión
  it('debe permitir al usuario cerrar sesión y volver a la pantalla de login', async () => {
    await renderWithPasswordChangeRequired();

    const logoutBtn = screen.getByRole('button', { name: /cancelar y cerrar sesión/i });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(screen.getByLabelText(/nombre de usuario/i)).toBeInTheDocument();
    });
  });

  // 6. Flujo completo exitoso de cambio de contraseña y acceso posterior
  it('debe completar el cambio de contraseña, purgar sesión, mostrar alerta de éxito y permitir login con acceso pleno', async () => {
    await renderWithPasswordChangeRequired();

    const currentInput = screen.getByLabelText(/^contraseña actual$/i);
    const newInput = screen.getByLabelText(/^nueva contraseña$/i);
    const confirmInput = screen.getByLabelText(/^confirmar nueva contraseña$/i);

    fireEvent.change(currentInput, { target: { value: 'Tempera2026!' } });
    fireEvent.change(newInput, { target: { value: 'NuevaClaveRobusta2026!' } });
    fireEvent.change(confirmInput, { target: { value: 'NuevaClaveRobusta2026!' } });

    const submitBtn = screen.getByRole('button', { name: /actualizar contraseña y continuar/i });
    fireEvent.click(submitBtn);

    // 1. Debe purgar la sesión y redirigir inmediatamente a LoginView con banner de éxito
    await waitFor(() => {
      expect(screen.getByLabelText(/nombre de usuario/i)).toBeInTheDocument();
      expect(screen.getByText(/operación exitosa/i)).toBeInTheDocument();
      expect(screen.getByText(/contraseña actualizada exitosamente/i)).toBeInTheDocument();
    });

    // 2. Iniciar sesión con la nueva contraseña
    const userInput = screen.getByLabelText(/nombre de usuario/i);
    const passInput = screen.getByLabelText(/^contraseña/i);
    const loginBtn = screen.getByRole('button', { name: /iniciar sesión/i });

    fireEvent.change(userInput, { target: { value: 'user_reset' } });
    fireEvent.change(passInput, { target: { value: 'NuevaClaveRobusta2026!' } });
    fireEvent.click(loginBtn);

    // 3. Ya no tiene must_change_password: true, por lo que ingresa al entorno operativo
    await waitFor(() => {
      expect(
        screen.queryByRole('heading', { name: /actualización obligatoria de contraseña/i })
      ).not.toBeInTheDocument();
      // AppLayout / Dashboard montado
      expect(screen.getByRole('heading', { name: /panel de control/i })).toBeInTheDocument();
    });
  });
});
