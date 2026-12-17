// Sätteri hast plugin for repository docs rendered on the site (docs/*.md):
// - demote headings one level, because the page supplies its own <h1>
// - point relative links at the file on GitHub, since docs/ is not part of the site
// - turn table alignment styles into classes, because the CSP forbids style attributes
const REPO_BLOB = "https://github.com/harshagv/cyber-incident-ledger/blob/main/docs/";

export const docsPlugin = (ctx) => {
  if (!ctx.fileURL || !ctx.fileURL.pathname.includes("/docs/")) return null;
  return {
    name: "repo-docs",
    element: {
      filter: ["h1", "h2", "h3", "h4", "h5", "a", "td", "th"],
      visit(node, v) {
        if (node.tagName === "td" || node.tagName === "th") {
          const style = node.properties?.style;
          if (style !== undefined && style !== null) {
            if (/right/.test(String(style))) v.setProperty(node, "className", ["num"]);
            v.setProperty(node, "style", null);
          }
          return;
        }
        if (node.tagName === "a") {
          const href = node.properties?.href;
          if (typeof href === "string" && !/^(https?:|mailto:|#)/i.test(href)) {
            v.setProperty(node, "href", new URL(href, REPO_BLOB).href);
          }
          return;
        }
        v.setField(node, "tagName", `h${Number(node.tagName[1]) + 1}`);
      },
    },
  };
};
