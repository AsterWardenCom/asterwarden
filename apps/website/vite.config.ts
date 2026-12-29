import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteOutDir = path.resolve(__dirname, '../../site');

function cleanAppAssetsPlugin(outDir: string): Plugin {
  return {
    name: 'clean-site-app-assets',
    buildStart() {
      const appAssetsDir = path.join(outDir, 'assets', 'app');
      if (fs.existsSync(appAssetsDir)) {
        fs.rmSync(appAssetsDir, { recursive: true, force: true });
      }
    },
  };
}

export default defineConfig({
  base: '/',
  plugins: [cleanAppAssetsPlugin(siteOutDir), react(), tailwindcss()],
  build: {
    outDir: siteOutDir,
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
