import '@testing-library/jest-dom';

// Mock de ResizeObserver para componentes gráficos (Recharts / ResponsiveContainer en jsdom)
class MockResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

global.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;
