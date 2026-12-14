import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

/** @brief Configuration Vite 6 ciblant un bundle initial < 100 KB gzipped pour PaySwitch OSS. */
export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    strictPort: true,
  },
  build: {
    target: "es2022",
    sourcemap: false,
  },
});
