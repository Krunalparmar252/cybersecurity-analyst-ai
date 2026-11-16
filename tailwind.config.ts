import type { Config } from 'tailwindcss';

const config: Config = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: {
          DEFAULT: '#070D18',
        },
        surface: {
          DEFAULT: '#0D1627',
          subtle: '#132038',
          elevated: '#1A2B49',
        },
        line: {
          DEFAULT: 'rgba(148, 163, 184, 0.12)',
          strong: 'rgba(245, 166, 35, 0.25)',
        },
        text: {
          primary: '#F1F5F9',
          secondary: '#94A3B8',
          muted: '#64748B',
        },
        signal: {
          DEFAULT: '#F5A623',
          hover: '#FFB84D',
          dim: 'rgba(245, 166, 35, 0.15)',
          dark: '#3D2604',
        },
        severity: {
          critical: '#FF4D4D',
          high: '#FF9F43',
          medium: '#F5D547',
          low: '#5BC0FF',
        },
      },
      fontFamily: {
        sans: ['var(--font-geist-sans)', 'system-ui', 'sans-serif'],
        mono: ['var(--font-geist-mono)', 'monospace'],
        serif: ['var(--font-instrument-serif)', 'serif'],
      },
      animation: {
        'pulse-subtle': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
    },
  },
  plugins: [],
};

export default config;

