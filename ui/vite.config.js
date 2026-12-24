import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5183, strictPort: true },
  // Inlined assets would need data: URLs, which the CSP forbids. Keeping
  // light-dark() as written needs a target that supports it.
  build: { target: "chrome123", assetsInlineLimit: 0, modulePreload: { polyfill: false } },
});
