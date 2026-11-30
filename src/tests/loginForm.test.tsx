// ==============================================================================
// TEMPERA — PRUEBAS DE INTERFAZ DEL FORMULARIO DE ACCESO (LoginForm)
// Casos cubiertos: Validación de campos, envío por teclado, estado de carga,
// alternancia de visibilidad de contraseña y accesibilidad básica.
// ==============================================================================

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { LoginForm } from '@/components/auth/LoginForm';

describe('TEMPERA — Componente LoginForm', () => {
  const mockOnSubmit = vi.fn();
  const mockOnClearError = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
  });

  // 18. Validación de campos vacíos
  it('debe impedir el envío si el usuario o la contraseña están vacíos', async () => {
    render(
      <LoginForm
        onSubmit={mockOnSubmit}
        isLoading={false}
        onClearError={mockOnClearError}
      />
    );

    const submitBtn = screen.getByRole('button', { name: /iniciar sesión/i });
    fireEvent.click(submitBtn);

    expect(mockOnSubmit).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent(/debe ingresar nombre de usuario y contraseña/i);
  });

  // 19. Envío con Enter
  it('debe permitir enviar el formulario presionando Enter en los campos', async () => {
    mockOnSubmit.mockResolvedValueOnce({ success: true });

    render(
      <LoginForm
        onSubmit={mockOnSubmit}
        isLoading={false}
        onClearError={mockOnClearError}
      />
    );

    const usernameInput = screen.getByLabelText(/nombre de usuario/i);
    const passwordInput = screen.getByLabelText(/^contraseña/i);

    fireEvent.change(usernameInput, { target: { value: 'operario1' } });
    fireEvent.change(passwordInput, { target: { value: 'Tempera2026!' } });

    fireEvent.submit(passwordInput.closest('form')!);

    await waitFor(() => {
      expect(mockOnSubmit).toHaveBeenCalledWith('operario1', 'Tempera2026!');
    });
  });

  // 20. Estado de carga y prevención de envíos concurrentes
  it('debe deshabilitar los campos y el botón mientras isLoading es true', () => {
    render(
      <LoginForm
        onSubmit={mockOnSubmit}
        isLoading={true}
        onClearError={mockOnClearError}
      />
    );

    const usernameInput = screen.getByLabelText(/nombre de usuario/i);
    const passwordInput = screen.getByLabelText(/^contraseña/i);
    const submitBtn = screen.getByRole('button', { name: /iniciando sesión/i });

    expect(usernameInput).toBeDisabled();
    expect(passwordInput).toBeDisabled();
    expect(submitBtn).toBeDisabled();
  });

  // 21. Mostrar y ocultar contraseña
  it('debe alternar la visibilidad de la contraseña al hacer clic en el botón de ojo', () => {
    render(
      <LoginForm
        onSubmit={mockOnSubmit}
        isLoading={false}
        onClearError={mockOnClearError}
      />
    );

    const passwordInput = screen.getByLabelText(/^contraseña/i) as HTMLInputElement;
    const toggleBtn = screen.getByLabelText(/mostrar contraseña/i);

    expect(passwordInput.type).toBe('password');

    fireEvent.click(toggleBtn);
    expect(passwordInput.type).toBe('text');
    expect(screen.getByLabelText(/ocultar contraseña/i)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/ocultar contraseña/i));
    expect(passwordInput.type).toBe('password');
  });

  // 22. Accesibilidad básica y limpieza de contraseña en fallo
  it('debe limpiar el campo de contraseña cuando la autenticación falla y conservar el usuario', async () => {
    mockOnSubmit.mockResolvedValueOnce({ success: false, error: 'Credenciales inválidas' });

    render(
      <LoginForm
        onSubmit={mockOnSubmit}
        isLoading={false}
        errorMessage="Credenciales no válidas o acceso restringido."
        onClearError={mockOnClearError}
      />
    );

    const usernameInput = screen.getByLabelText(/nombre de usuario/i) as HTMLInputElement;
    const passwordInput = screen.getByLabelText(/^contraseña/i) as HTMLInputElement;

    fireEvent.change(usernameInput, { target: { value: 'operario1' } });
    fireEvent.change(passwordInput, { target: { value: 'wrong_pass' } });

    const submitBtn = screen.getByRole('button', { name: /iniciar sesión/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(passwordInput.value).toBe('');
      expect(usernameInput.value).toBe('operario1');
    });

    expect(screen.getByRole('alert')).toHaveTextContent(/credenciales no válidas/i);
  });
});
