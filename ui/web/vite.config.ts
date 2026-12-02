import path from "path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src")
    }
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:4173",
        changeOrigin: true
      },
      "/brand": {
        target: "http://127.0.0.1:4173",
        changeOrigin: true
      }
    }
  },
  build: {
    outDir: path.resolve(__dirname, "../public"),
    // CRITICAL: Preserve legacy ui/public/app.js during incremental migration
    emptyOutDir: false,
    assetsDir: "react-assets",
    sourcemap: false
  }
});
