import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
        xfwd: true, // lets the API tell local requests from remote ones
        proxyTimeout: 0,
        timeout: 0,
      }
    }
  }
})
