import react from "@vitejs/plugin-react";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const previewHost = "quilter-g47g5944r53vgqp-5173.app.github.dev";
const previewOrigin = `https://${previewHost}`;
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
    allowedHosts: ["localhost", previewHost],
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
        configure(proxy) {
          proxy.on("proxyReq", (outgoing, request) => {
            // Only the exact private preview may use the HTTPS-to-HTTP bridge.
            // Codespaces can replace Host with the loopback forwarding address.
            const host = request.headers.host;
            if (host === previewHost && request.headers.origin === undefined) {
              // Browser navigation to /api and non-browser API clients.
              outgoing.setHeader("host", "127.0.0.1:5173");
            }
            if (
              request.headers.origin === previewOrigin &&
              (host === previewHost || host === "localhost:5173" || host === "127.0.0.1:5173")
            ) {
              outgoing.setHeader("host", "127.0.0.1:5173");
              outgoing.setHeader("origin", "http://127.0.0.1:5173");
            }
            outgoing.removeHeader("cookie");
            outgoing.removeHeader("authorization");
            outgoing.removeHeader("x-github-token");
          });
        },
      },
    },
  },
});
