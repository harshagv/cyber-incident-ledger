// Copy the generated dataset files into public/ so the footer download links work.
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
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
console.log(`copied ${files.length} files into public/`);
