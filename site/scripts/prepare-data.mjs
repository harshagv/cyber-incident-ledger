// Copy the generated dataset files into public/ so the footer download links work, and the
// incident response templates so their guide pages can offer them as downloads.
import { copyFileSync, existsSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const site = dirname(dirname(fileURLToPath(import.meta.url)));
const root = dirname(site);
const files = [
  ["data/incidents.json", "incidents.json"],
  ["INCIDENTS.md", "INCIDENTS.md"],
  ["feed.xml", "feed.xml"],
  ["CNAME", "CNAME"],
];
mkdirSync(join(site, "public"), { recursive: true });
for (const [from, to] of files) {
  const src = join(root, from);
  if (!existsSync(src)) {
    console.error(`missing ${from}: run "python -m pipeline.render" first`);
    process.exit(1);
  }
  copyFileSync(src, join(site, "public", to));
}
// the incident response templates, offered as Markdown downloads on their guide pages
const templates = join(root, "docs", "incident-response", "templates");
const out = join(site, "public", "response", "templates");
mkdirSync(out, { recursive: true });
const names = readdirSync(templates).filter((f) => f.endsWith(".md"));
for (const name of names) copyFileSync(join(templates, name), join(out, name));
console.log(`copied ${files.length} data files and ${names.length} templates into public/`);
