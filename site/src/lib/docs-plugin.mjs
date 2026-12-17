// Sätteri hast plugin for repository docs rendered on the site (docs/**/*.md):
// - demote headings one level, because the page supplies its own <h1>
// - in the incident response guide, hide the document's own title (the page shows it) and
//   point links between guide documents at their pages under /response/
// - send links to the inclusion criteria to /about/, and other relative links to the file on
//   GitHub, since the repository itself is not part of the site
// - make absolute links to this site relative, so they also work in previews
// - turn table alignment styles into classes, because the CSP forbids style attributes
const REPO_BLOB = "https://github.com/harshagv/cyber-incident-ledger/blob/main/";
const SITE = "https://cyber-incident-ledger.harshagv.me";
const GUIDE_DIR = "/docs/incident-response/";

// docs/incident-response/templates/status-update.md -> /response/templates/status-update/
// docs/incident-response/README.md -> /response/
export function guideRoute(pathname) {
  const at = pathname.indexOf(GUIDE_DIR);
  if (at < 0 || !pathname.endsWith(".md")) return null;
  const rel = pathname.slice(at + GUIDE_DIR.length, -3);
  if (rel === "README") return "/response/";
  return `/response/${rel.replace(/(^|\/)README$/, "")}/`.replace(/\/+$/, "/");
}

export const docsPlugin = (ctx) => {
  if (!ctx.fileURL || !ctx.fileURL.pathname.includes("/docs/")) return null;
  const inGuide = ctx.fileURL.pathname.includes(GUIDE_DIR);
  const repoRoot = ctx.fileURL.pathname.slice(0, ctx.fileURL.pathname.lastIndexOf("/docs/") + 1);
  let titleSeen = false;
  return {
    name: "repo-docs",
    element: {
      filter: ["h1", "h2", "h3", "h4", "h5", "a", "td", "th"],
      visit(node, v) {
        if (node.tagName === "td" || node.tagName === "th") {
          const style = node.properties?.style;
          if (style !== undefined && style !== null) {
            if (/right|center/.test(String(style))) v.setProperty(node, "className", [/right/.test(String(style)) ? "num" : "center"]);
            v.setProperty(node, "style", null);
          }
          return;
        }
        if (node.tagName === "a") {
          const href = node.properties?.href;
          if (typeof href !== "string") return;
          if (href === SITE || href.startsWith(`${SITE}/`)) {
            v.setProperty(node, "href", href.slice(SITE.length) || "/");
            return;
          }
          if (/^(https?:|mailto:|#)/i.test(href)) return;
          const target = new URL(href, ctx.fileURL);
          const route = inGuide ? guideRoute(target.pathname) : null;
          const fromRoot = target.pathname.startsWith(repoRoot) ? target.pathname.slice(repoRoot.length) : null;
          if (route) {
            v.setProperty(node, "href", route + target.hash);
          } else if (fromRoot === "docs/INCLUSION_CRITERIA.md") {
            v.setProperty(node, "href", `/about/${target.hash || "#inclusion-criteria"}`);
          } else if (fromRoot !== null) {
            v.setProperty(node, "href", REPO_BLOB + fromRoot + target.hash);
          }
          return;
        }
        if (inGuide && node.tagName === "h1" && !titleSeen) {
          titleSeen = true;
          v.setProperty(node, "hidden", true);
        }
        v.setField(node, "tagName", `h${Number(node.tagName[1]) + 1}`);
      },
    },
  };
};
