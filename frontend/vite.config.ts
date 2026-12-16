import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "0.0.0.0",
    port: 5173,
    strictPort: true,
    watch: {
      usePolling: Boolean(process.env.BACKEND_URL),
    },
    proxy: {
      "/api": process.env.BACKEND_URL ?? "http://127.0.0.1:8080",
    },
  },
});
