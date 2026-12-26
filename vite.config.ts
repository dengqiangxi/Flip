/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  // The contrast tests inspect the shipped rules. Vitest otherwise replaces CSS with an empty string.
  test: { css: { include: [/\.css\?raw$/] } },
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
  },
  build: {
    target: 'safari16',
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined;
          if (id.includes('/react/') || id.includes('/react-dom/') || id.includes('/scheduler/')) {
            return 'vendor-react';
          }
          if (id.includes('/@xterm/addon-image/')) {
            // Keep optional Sixel/iTerm2 image addon lazily split so it never loads until enabled
            return undefined;
          }
          if (id.includes('/@xterm/')) {
            return 'vendor-xterm';
          }
          if (id.includes('/lucide-react/')) {
            return 'vendor-icons';
          }
          if (id.includes('/@tauri-apps/')) {
            return 'vendor-tauri';
          }
          if (id.includes('/@codemirror/') || id.includes('/@lezer/')) {
            return 'vendor-codemirror';
          }
          return undefined;
        },
      },
    },
  },
});
