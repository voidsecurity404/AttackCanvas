import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vitest/config";

// Unit tests cover the TypeScript modules (layout, i18n, state, actions); they
// run in Node, no browser needed. The plugin compiles the runes of *.svelte.ts.
export default defineConfig({
  plugins: [svelte()],
  test: { include: ["src/**/*.test.ts"], environment: "node" },
});
