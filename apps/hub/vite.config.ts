import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import laravel from "laravel-vite-plugin";
import { defineConfig } from "vite";

// Built assets are served from this origin only: no third-party host, no inline script (CSP script-src 'self').
export default defineConfig({
  plugins: [laravel({ input: ["resources/js/app.tsx"], refresh: false }), react(), tailwindcss()],
  resolve: { alias: { "@": new URL("./resources/js", import.meta.url).pathname } },
  build: { sourcemap: false },
});
