/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        charcoal: '#17191C',
        graphite: '#22252A',
        moonlight: '#C8CDD4',
        platinum: '#E5E7EB',
        coolgrey: '#9299A3',
        crimson: '#C75B65',
        sage: '#91B9A0',
      },
      fontFamily: {
        sans: ['Raleway', 'system-ui', '-apple-system', 'sans-serif'],
        serif: ['Merriweather', 'Georgia', 'serif'],
      },
      boxShadow: {
        glass: '0 8px 32px 0 rgba(0, 0, 0, 0.36)',
        'glass-sm': '0 4px 18px 0 rgba(0, 0, 0, 0.28)',
      },
    },
  },
  plugins: [],
}
