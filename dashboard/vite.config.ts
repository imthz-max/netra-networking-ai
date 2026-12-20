import { defineConfig } from "vite";

export default defineConfig({
  base: "/static/",
  build: { outDir: "../netra/static", emptyOutDir: true },
});
