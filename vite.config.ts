import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  build: { chunkSizeWarningLimit: 800 },
  server: { host: '127.0.0.1', port: 4690, proxy: { '/api': `http://127.0.0.1:${process.env.PORT || 4680}` } },
});
