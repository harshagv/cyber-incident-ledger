// @ts-check
import { defineConfig } from "astro/config";
import { fileURLToPath } from "node:url";
import { satteri } from "@astrojs/markdown-satteri";
import { docsPlugin } from "./src/lib/docs-plugin.mjs";

export default defineConfig({
  site: "https://cyber-incident-ledger.harshagv.me",
  output: "static",
  trailingSlash: "always",
  build: {
    format: "directory",
    // The CSP allows only same-origin files: no inline <style> or <script>.
    inlineStylesheets: "never",
  },
  devToolbar: { enabled: false },
  markdown: {
    // Shiki writes style attributes, which the CSP forbids; the docs have no code blocks anyway.
    syntaxHighlight: false,
    processor: satteri({ hastPlugins: [docsPlugin] }),
  },
  vite: {
    build: { assetsInlineLimit: 0 },
    server: { fs: { allow: [fileURLToPath(new URL("..", import.meta.url))] } },
  },
});
