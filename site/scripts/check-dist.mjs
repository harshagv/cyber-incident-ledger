// Fail the build if any page breaks the Content Security Policy's assumptions:
// no inline scripts, no inline styles, no style attributes, nothing loaded off-site.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const dist = new URL("../dist/", import.meta.url).pathname;
const problems = [];
const walk = (dir) =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });

for (const file of walk(dist).filter((f) => f.endsWith(".html"))) {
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
}
if (problems.length) {
  console.error(problems.slice(0, 40).join("\n"));
  console.error(`${problems.length} problem(s)`);
  process.exit(1);
}
console.log("dist check: no inline scripts or styles, no off-site resources, CSP on every page");
