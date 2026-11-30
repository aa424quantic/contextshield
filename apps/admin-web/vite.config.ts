import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';
export default defineConfig({ root: 'apps/admin-web', plugins: [react(), tailwind()], server: { host: 'localhost', port: 5173, strictPort: true, proxy: { '/api': process.env.CONTEXTSHIELD_PROXY_TARGET ?? 'http://localhost:5080' } }, build: { outDir: 'dist' } });
