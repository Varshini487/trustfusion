/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#020612',
          900: '#040b1c',
          800: '#071229',
          700: '#0b1c3d',
          600: '#102752',
        },
        cyanGlow: '#00e5ff',
        electric: '#1d9bf0',
      },
      fontFamily: {
        sans: ['"Inter"', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['"Orbitron"', '"Space Grotesk"', '"Inter"', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        neon: '0 0 22px rgba(0, 229, 255, 0.22), inset 0 0 12px rgba(0, 229, 255, 0.08)',
        neonStrong: '0 0 36px rgba(0, 212, 255, 0.45), 0 0 12px rgba(29, 155, 240, 0.5)',
        dangerGlow: '0 0 18px rgba(239, 68, 68, 0.35)',
        greenGlow: '0 0 20px rgba(34, 197, 94, 0.32)',
      },
    },
  },
  plugins: [],
}
