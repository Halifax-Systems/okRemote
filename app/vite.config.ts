import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  // The bundle is loaded from disk by the desktop shell, so one large chunk is fine.
  build: { target: ['es2022', 'chrome105', 'safari15'], minify: 'esbuild', sourcemap: false, chunkSizeWarningLimit: 2000 },
});
