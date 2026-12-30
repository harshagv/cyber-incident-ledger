// Build-time access to the dataset. Nothing here ships to the browser.
import dataset from "../../../data/incidents.json";
import movedFile from "../../../data/moved_incidents.json";

export type Victim = { name: string; sector: string; country_iso2: string | null };
export type Actor = { name: string; aliases: string[]; attribution_source_url: string; confidence: string };
export type Source = { name: string; url: string; tier: number; kind: string; retrieved_at: string; title?: string };
export type CveMetric = {
  id: string;
  cvss?: number | null;
  cvss_version?: string | null;
  epss?: number | null;
  epss_percentile?: number | null;
  kev?: boolean;
  kev_date_added?: string | null;
  kev_ransomware_use?: string | null;
};
export type Incident = {
  id: string;
  title: string;
  date_disclosed: string;
  date_occurred: string | null;
  date_precision: "day" | "month" | "year";
  victims: Victim[];
  affected_products?: { vendor: string; product: string }[];
  incident_types: string[];
  threat_actors: Actor[];
  cves: string[];
  cve_metrics?: CveMetric[];
  mitre_attack?: string[];
  records_affected: number | null;
  funds_stolen_usd?: number | null;
  impact_summary: string;
  severity: "critical" | "high" | "notable";
  severity_override_reason?: string | null;
  malicious?: boolean;
  status: "confirmed" | "alleged" | "disputed";
  criteria_met: string[];
  sources: Source[];
  first_seen: string;
  last_updated: string;
};

export const meta = {
  generatedAt: dataset.generated_at as string,
  count: dataset.count as number,
};

/** Oldest first. */
export const incidents: Incident[] = (dataset.incidents as Incident[])
  .slice()
  .sort((a, b) => a.date_disclosed.localeCompare(b.date_disclosed) || a.id.localeCompare(b.id));

/** Old incident ids and where each entry is now. */
export const moved: Record<string, string> = movedFile.moved;

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];

export function displayDate(inc: Pick<Incident, "date_disclosed" | "date_precision">): string {
  const [y, m, d] = inc.date_disclosed.split("-").map(Number);
  if (inc.date_precision === "year") return String(y);
  if (inc.date_precision === "month") return `${MONTHS[m - 1]} ${y}`;
  return `${d} ${MONTHS[m - 1]} ${y}`;
}

export function shortDate(inc: Pick<Incident, "date_disclosed" | "date_precision">): string {
  const [y, m, d] = inc.date_disclosed.split("-").map(Number);
  if (inc.date_precision === "year") return String(y);
  if (inc.date_precision === "month") return `${MONTHS[m - 1].slice(0, 3)} ${y}`;
  return `${d} ${MONTHS[m - 1].slice(0, 3)}`;
}

export const label = (s: string) => s.replace(/-/g, " ").replace(/^\w/, (c) => c.toUpperCase());
export const sectorLabel = (s: string) => (s === "multiple" ? "Several sectors" : label(s));
const TYPE_LABELS: Record<string, string> = { ddos: "DDoS", "zero-day-exploitation": "Zero-day exploitation" };
export const typeLabel = (t: string) => TYPE_LABELS[t] ?? label(t);

const regionNames = new Intl.DisplayNames(["en"], { type: "region" });
export const countryName = (code: string) => {
  try {
    return regionNames.of(code) ?? code;
  } catch {
    return code;
  }
};

export const SEVERITIES = ["critical", "high", "notable"] as const;
export const STATUSES = ["confirmed", "alleged", "disputed"] as const;

export const CRITERIA: Record<string, string> = {
  C1: "Data breach affecting 1 million or more people or records",
  C2: "CISA KEV vulnerability with CVSS 9.0 or more in a widely deployed product",
  C3: "Government advisory about an active campaign or compromise",
  C4: "Supply-chain compromise",
  C5: "Destructive attack causing a public outage at a critical target",
  C6: "Nation-state activity attributed by a government or major vendor",
  C7: "Material incident disclosed to a regulator",
  C8: "Landmark historical incident",
  C9: "Theft of US$100 million or more, confirmed by an official source",
  C10: "Confirmed compromise of a national government body or a multi-government public service",
};

export const TIER_LABEL: Record<number, string> = {
  1: "Tier 1: government or official vulnerability data",
  2: "Tier 2: regulator, victim, vendor or dataset",
  3: "Tier 3: news",
};

export const formatNumber = (n: number) => n.toLocaleString("en-GB");

export function uniqueSorted<T>(values: T[], key: (v: T) => string = String as (v: T) => string): T[] {
  const seen = new Map<string, T>();
  for (const v of values) if (!seen.has(key(v))) seen.set(key(v), v);
  return [...seen.values()].sort((a, b) => key(a).localeCompare(key(b)));
}

/** True for plain http(s) URLs; anything else is never rendered as a link. */
export const isWebUrl = (u: string) => {
  try {
    const p = new URL(u);
    return p.protocol === "https:" || p.protocol === "http:";
  } catch {
    return false;
  }
};

// Days from first activity to public disclosure, only where both dates are known to the day.
export function disclosureGap(inc: Pick<Incident, "date_occurred" | "date_disclosed" | "date_precision">): number | null {
  if (inc.date_precision !== "day" || inc.date_occurred?.length !== 10) return null;
  const days = Math.round((Date.parse(inc.date_disclosed) - Date.parse(inc.date_occurred)) / 86_400_000);
  return days >= 0 ? days : null;
}
const gaps = incidents.map(disclosureGap).filter((g): g is number => g !== null).sort((a, b) => a - b);
export const gapStats = {
  count: gaps.length,
  median: gaps.length ? Math.round(gaps.length % 2 ? gaps[(gaps.length - 1) / 2] : (gaps[gaps.length / 2 - 1] + gaps[gaps.length / 2]) / 2) : 0,
};
