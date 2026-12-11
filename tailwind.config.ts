import type { Config } from 'tailwindcss';

const config: Config = {
  content: [
    './src/pages/**/*.{js,ts,jsx,tsx,mdx}',
    './src/components/**/*.{js,ts,jsx,tsx,mdx}',
    './src/app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: {
          DEFAULT: '#0A0E0F',
        },
        surface: {
          DEFAULT: '#0F1517',
          subtle: '#131C1E',
          elevated: '#1A2628',
        },
        aurora: {
          1: '#1B9C7E',
          2: '#146B5C',
          3: '#0C3A3A',
          4: '#0A2326',
        },
        line: {
          DEFAULT: 'rgba(255, 255, 255, 0.08)',
          strong: 'rgba(47, 212, 164, 0.28)',
        },
        text: {
          primary: '#ECF5F2',
          secondary: '#9FB5B0',
          muted: '#6B817C',
        },
        signal: {
          DEFAULT: '#2FD4A4',
          hover: '#5BE3BC',
          dim: 'rgba(47, 212, 164, 0.14)',
          dark: '#07261E',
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
