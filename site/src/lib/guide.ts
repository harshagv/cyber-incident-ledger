// Build-time index of the incident response guide in docs/incident-response/.
// The Markdown files are the single source; the site renders them under /response/.
import type { MarkdownInstance } from "astro";
import { guideRoute } from "./docs-plugin.mjs";

const modules = import.meta.glob<MarkdownInstance<Record<string, never>>>("../../../docs/incident-response/**/*.md", {
  eager: true,
});
const raw = import.meta.glob<string>("../../../docs/incident-response/**/*.md", {
  eager: true,
  query: "?raw",
  import: "default",
});

export type GuideGroup = "guide" | "templates" | "examples";
export type GuideDoc = {
  key: string; // path inside docs/incident-response, without .md
  route: string; // /response/... with a trailing slash
  title: string;
  description: string;
  group: GuideGroup;
  source: string; // path in the repository
  Content: MarkdownInstance<Record<string, never>>["Content"];
  headings: { depth: number; slug: string; text: string }[];
};

// reading order; anything not listed sorts after, alphabetically
const ORDER = [
  "README",
  "policy",
  "roles",
  "classification",
  "lifecycle",
  "evidence",
  "communications",
  "playbooks",
  "agentic-intrusions",
  "post-incident-review",
  "preparation-checklist",
  "templates/incident-report",
  "templates/incident-record",
  "templates/status-update",
  "templates/chain-of-custody",
  "templates/post-incident-review",
  "examples/example-incident-record",
];

const plain = (md: string) =>
  md
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[*_`>]/g, "")
    .replace(/\s+/g, " ")
    .trim();

function describe(text: string): { title: string; description: string } {
  // template titles carry placeholders ("Incident record: [short title]"); the page title drops them
  const title = plain(/^#\s+(.+)$/m.exec(text)?.[1] ?? "Untitled").replace(/\s*[:·]\s*\[[^\]]*\].*$/, "");
  const body = text.replace(/^#\s+.+$/m, "");
  const para = body.split(/\n\s*\n/).find((p) => p.trim() && !/^\s*([#|>-]|\d+\.)/.test(p)) ?? "";
  const sentence = plain(para).split(/(?<=\.)\s/)[0] ?? "";
  return { title, description: sentence.length > 200 ? `${sentence.slice(0, 197)}…` : sentence };
}

export const guide: GuideDoc[] = Object.entries(modules)
  .map(([path, mod]) => {
    const key = path.split("/docs/incident-response/")[1].replace(/\.md$/, "");
    const group: GuideGroup = key.startsWith("templates/") ? "templates" : key.startsWith("examples/") ? "examples" : "guide";
    return {
      key,
      route: guideRoute(`/docs/incident-response/${key}.md`) ?? "/response/",
      group,
      source: `docs/incident-response/${key}.md`,
      Content: mod.Content,
      headings: mod.getHeadings?.() ?? [],
      ...describe(raw[path] ?? ""),
    };
  })
  .sort((a, b) => {
    const ia = ORDER.indexOf(a.key);
    const ib = ORDER.indexOf(b.key);
    return (ia < 0 ? ORDER.length : ia) - (ib < 0 ? ORDER.length : ib) || a.key.localeCompare(b.key);
  });

export const guideIndex = guide.find((d) => d.key === "README");

// the playbook section for each incident type in the ledger
export const PLAYBOOK: Record<string, { label: string; anchor: string }> = {
  ransomware: { label: "Ransomware", anchor: "ransomware" },
  wiper: { label: "Ransomware and destructive attacks", anchor: "ransomware" },
  "data-breach": { label: "Data theft and exposure", anchor: "data-theft-and-exposure" },
  misconfiguration: { label: "Data theft and exposure", anchor: "data-theft-and-exposure" },
  "exploited-vulnerability": { label: "Exploited vulnerability", anchor: "exploited-vulnerability" },
  "zero-day-exploitation": { label: "Exploited vulnerability", anchor: "exploited-vulnerability" },
  "supply-chain": { label: "Supply-chain compromise", anchor: "supply-chain-compromise" },
  "financial-theft": {
    label: "Account takeover and business email compromise",
    anchor: "account-takeover-and-business-email-compromise",
  },
  ddos: { label: "Denial of service", anchor: "denial-of-service" },
};
