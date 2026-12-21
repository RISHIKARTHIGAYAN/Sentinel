import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Strict production CSP (matches backend SecurityHeadersMiddleware; no unsafe-inline).
const STRICT_PRODUCTION_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self' http://127.0.0.1:8000",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

// Development-only CSP for Vite HMR and @vitejs/plugin-react Fast Refresh preamble.
const DEV_ONLY_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self' http://127.0.0.1:8000 ws://127.0.0.1:5173",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    headers: {
      "Content-Security-Policy": DEV_ONLY_CSP,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    },
    proxy: {
      "/health": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    strictPort: true,
    headers: {
      "Content-Security-Policy": STRICT_PRODUCTION_CSP,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    },
  },
});
