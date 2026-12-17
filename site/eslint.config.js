import js from "@eslint/js";
import globals from "globals";

export default [
  { ignores: ["dist/", ".astro/", "node_modules/", "public/"] },
  js.configs.recommended,
  {
    files: ["src/scripts/**/*.js"],
    languageOptions: { globals: globals.browser, sourceType: "module" },
    rules: {
      // fetched or indexed text must never be parsed as HTML
      "no-restricted-properties": [
        "error",
        { property: "innerHTML", message: "Use textContent or DOM nodes." },
        { property: "outerHTML", message: "Use textContent or DOM nodes." },
        { property: "insertAdjacentHTML", message: "Use DOM nodes." },
      ],
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    files: ["scripts/**/*.mjs", "src/lib/**/*.mjs", "astro.config.mjs", "eslint.config.js"],
    languageOptions: { globals: globals.node, sourceType: "module" },
  },
];
