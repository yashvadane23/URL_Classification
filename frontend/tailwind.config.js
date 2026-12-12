/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#0D0B16',
        deeppurple: '#211A35',
        electricviolet: '#8B5CF6',
        softlavender: '#C4B5FD',
        phantom: '#F1EDFF',
        crimson: '#C75B65',
        sage: '#91B9A0',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['Space Grotesk', 'Inter', 'sans-serif'],
        brand: ['Cinzel', 'Georgia', 'serif'],
      },
      boxShadow: {
        glass: '0 8px 32px 0 rgba(13, 11, 22, 0.55), 0 0 24px rgba(139, 92, 246, 0.12)',
        'glass-sm': '0 4px 18px 0 rgba(13, 11, 22, 0.45), 0 0 14px rgba(139, 92, 246, 0.14)',
      },
    },
  },
  plugins: [],
}
