import react from "@vitejs/plugin-react";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const backendUrl = process.env.BACKEND_URL ?? "http://127.0.0.1:8080";
const allowedBackends = new Set(["http://127.0.0.1:8080", "http://backend:8080"]);
if (!allowedBackends.has(backendUrl)) {
  throw new Error("BACKEND_URL must point to the reviewed local backend.");
}

export default defineConfig({
  plugins: [react()],
  envDir: false,
  cacheDir: join(tmpdir(), "quilter-vite-cache"),
  server: {
    host: "127.0.0.1",
    allowedHosts: ["localhost"],
    cors: false,
    port: 5173,
    strictPort: true,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
    fs: {
      strict: true,
      allow: [fileURLToPath(new URL(".", import.meta.url))],
      deny: [
        "**/.env",
        "**/.env.*",
        "**/*.{crt,pem,key,p12,pfx,cer,der}",
        "**/.git/**",
        "**/.npmrc",
        "**/.yarnrc.yml",
      ],
    },
    watch: {
      usePolling: backendUrl === "http://backend:8080",
    },
    proxy: {
      "/api": {
        target: backendUrl,
        changeOrigin: false,
      },
    },
  },
});
