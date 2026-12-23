/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        vyra: {
          bg: 'var(--vyra-bg)',
          sidebar: 'var(--vyra-sidebar)',
          card: 'var(--vyra-card)',
          cardHover: 'var(--vyra-card-hover)',
          border: 'var(--vyra-border)',
          accent: '#14b8a6',
          accentSoft: '#2dd4bf',
          text: 'var(--vyra-text)',
          muted: 'var(--vyra-muted)',
          success: '#22C55E',
          warning: '#F59E0B',
          critical: '#EF4444',
        },
      },
      fontFamily: {
        sans: [
          'Inter',
          '-apple-system',
          'BlinkMacSystemFont',
          '"Segoe UI"',
          'Roboto',
          'Helvetica',
          'Arial',
          'sans-serif',
        ],
        mono: [
          '"JetBrains Mono"',
          '"Cascadia Code"',
          'Consolas',
          '"Courier New"',
          'monospace',
        ],
      },
      boxShadow: {
        'vyra-card': '0 1px 2px rgba(0, 0, 0, 0.45), 0 8px 24px -12px rgba(0, 0, 0, 0.65)',
        'vyra-glow': '0 0 0 1px rgba(20, 184, 166, 0.30), 0 8px 24px -8px rgba(20, 184, 166, 0.25)',
      },
    },
  },
  plugins: [],
};
