// Fail the build if any page breaks the Content Security Policy's assumptions (no inline scripts,
// no inline styles, no style attributes, nothing loaded off-site), links to a page, file or
// #anchor on this site that does not exist, or if an old incident address does not forward.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const dist = new URL("../dist/", import.meta.url).pathname;
const problems = [];
const walk = (dir) =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });

const pages = walk(dist).filter((f) => f.endsWith(".html"));
const idCache = new Map();
const idsOf = (file) => {
  if (!idCache.has(file)) {
    const html = readFileSync(file, "utf8");
    idCache.set(file, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
  }
  return idCache.get(file);
};
let internalLinks = 0;

for (const file of pages) {
  const html = readFileSync(file, "utf8");
  const rel = file.slice(dist.length);
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html.replace(/<script[^>]*type="application\/ld\+json"[^>]*>/gi, "")))
    problems.push(`${rel}: inline <script>`);
  if (/<style[\s>]/i.test(html)) problems.push(`${rel}: inline <style>`);
  if (/\sstyle="/i.test(html)) problems.push(`${rel}: style attribute`);
  for (const m of html.matchAll(/\s(?:src|href)="(https?:)?\/\/(?!cyber-incident-ledger\.harshagv\.me)[^"]*"/gi)) {
    // outbound <a href> links to sources are fine; loading resources off-site is not
    const tag = html.slice(html.lastIndexOf("<", m.index), m.index);
    if (!/^<a\b/i.test(tag)) problems.push(`${rel}: off-site resource ${m[0].trim()}`);
  }
  if (!html.includes('http-equiv="Content-Security-Policy"')) problems.push(`${rel}: no CSP meta tag`);

  // internal links: href="/path/", "/file.json" or "/path/#anchor" must resolve inside dist
  for (const m of html.matchAll(/\shref="(\/(?!\/)[^"]*)"/g)) {
    internalLinks += 1;
    const url = new URL(m[1].replaceAll("&amp;", "&"), "https://site.invalid");
    const path = decodeURIComponent(url.pathname);
    const target = join(dist, path.endsWith("/") ? `${path}index.html` : path);
    if (!existsSync(target)) {
      problems.push(`${rel}: broken link ${m[1]}`);
    } else if (url.hash && target.endsWith(".html") && !idsOf(target).has(decodeURIComponent(url.hash.slice(1)))) {
      problems.push(`${rel}: missing anchor ${m[1]}`);
    }
  }
  // same-page anchors
  for (const m of html.matchAll(/\shref="#([^"]+)"/g)) {
    internalLinks += 1;
    if (!idsOf(file).has(decodeURIComponent(m[1]))) problems.push(`${rel}: missing anchor #${m[1]}`);
  }
}
// every incident address that changed must lead straight to the entry's own page
const movedFile = new URL("../../data/moved_incidents.json", import.meta.url);
const moved = Object.entries(JSON.parse(readFileSync(movedFile, "utf8")).moved);
const forwards = (html) => /<meta http-equiv="refresh" content="0;url=([^"]+)"/.exec(html)?.[1];
for (const [old, id] of moved) {
  const [from, to] = [old, id].map((i) => join(dist, "incidents", i, "index.html"));
  if (!existsSync(from) || forwards(readFileSync(from, "utf8")) !== `/incidents/${id}/`)
    problems.push(`incidents/${old}: does not forward to /incidents/${id}/`);
  if (!existsSync(to) || forwards(readFileSync(to, "utf8"))) problems.push(`incidents/${id}: not an entry's page`);
}
if (problems.length) {
  console.error(problems.slice(0, 40).join("\n"));
  console.error(`${problems.length} problem(s)`);
  process.exit(1);
}
console.log(
  `dist check: ${pages.length} pages, ${internalLinks} internal links resolve, ${moved.length} old addresses forward; ` +
    "no inline scripts or styles, no off-site resources, CSP on every page",
);
