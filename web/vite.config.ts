import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8080",
    },
  },
  build: {
    // The lazy-loaded Three.js graph chunk is ~150 KB gzip; keep it isolated
    // from the main console bundle while allowing its raw size.
    chunkSizeWarningLimit: 650,
  },
});
