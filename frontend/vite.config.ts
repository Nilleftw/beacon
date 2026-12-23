import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";

const key = process.env.BEACON_DEMO_TLS_KEY ?? process.env.FORTIWATCH_DEMO_TLS_KEY;
const cert = process.env.BEACON_DEMO_TLS_CERT ?? process.env.FORTIWATCH_DEMO_TLS_CERT;
const tls = key && cert ? { key: readFileSync(key), cert: readFileSync(cert) } : undefined;
const target = process.env.BEACON_API_TARGET ?? process.env.FORTIWATCH_API_TARGET ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    host: (process.env.BEACON_DEMO_BIND_HOST ?? process.env.FORTIWATCH_DEMO_BIND_HOST) ?? "127.0.0.1",
    https: tls,
    proxy: {
      "/api": target,
      "/auth": target,
    },
  },
});
