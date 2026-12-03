import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    proxy: {
      // Forwards /api/* to the ShopNest Flask backend (webapp/app.py) so
      // the browser only ever talks to one origin -- this is what makes
      // the Flask session cookie (login/cart state) work without any
      // cross-origin cookie headaches.
      '/api': {
        target: 'http://127.0.0.1:5000',
        changeOrigin: true,
      },
    },
  },
})
