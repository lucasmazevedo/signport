import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": new URL("./resources/js", import.meta.url).pathname } },
  test: { environment: "jsdom", include: ["tests/web/**/*.test.{ts,tsx,mjs}"], setupFiles: ["tests/web/setup.ts"] },
});
