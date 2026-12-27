import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  base: '/',
  plugins: [react(), tailwindcss()],
  build: {
    outDir: path.resolve(__dirname, '../../site'),
    emptyOutDir: false,
    assetsDir: 'assets/app',
    rollupOptions: {
      input: {
        main: path.resolve(__dirname, 'index.html'),
        features: path.resolve(__dirname, 'features/index.html'),
        security: path.resolve(__dirname, 'security/index.html'),
        privacy: path.resolve(__dirname, 'privacy/index.html'),
        terms: path.resolve(__dirname, 'terms/index.html'),
        dataDeletion: path.resolve(__dirname, 'data-deletion/index.html'),
        support: path.resolve(__dirname, 'support/index.html'),
        notFound: path.resolve(__dirname, '404.html'),
      },
    },
  },
});
