import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

/** Electron loads the renderer over file://, where ES module scripts are blocked by CORS.
 *  Bundle as a classic IIFE script and rewrite the injected script tag accordingly. */
const classicScriptForFileProtocol = {
  name: 'classic-script-for-file-protocol',
  transformIndexHtml: {
    order: 'post' as const,
    handler(html: string) {
      return html.replace(/<script type="module" crossorigin src=/g, '<script defer src=');
    },
  },
};

export default defineConfig({
  root: 'renderer',
  base: './',
  plugins: [react(), classicScriptForFileProtocol],
  build: {
    outDir: '../dist/renderer',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: false,
    rollupOptions: { output: { format: 'iife' } },
  },
});
