import { defineConfig } from 'vite';
import solid from 'vite-plugin-solid';
import { fileURLToPath, URL } from 'node:url';

export default defineConfig({
  base: './',
  plugins: [solid()],
  resolve: {
    alias: {
      '@toloo-wasm': fileURLToPath(new URL('./src/generated/toloo_wasm.js', import.meta.url)),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
  },
  server: {
    fs: { allow: ['..'] },
  },
});
