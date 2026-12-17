// Client-side filtering of the statically rendered incident list.
// Filter values are read from and written to the URL query string.
const form = document.getElementById("filters");
const list = document.getElementById("results");
const count = document.getElementById("count");
const empty = document.getElementById("empty");
const items = Array.from(list.children);
const FIELDS = ["q", "year", "type", "sector", "country", "severity", "status", "actor", "cve", "sort"];
const MAX_PARAM = 200;
let lastSort = "newest";

const field = (name) => form.elements.namedItem(name);
const has = (value, sep, wanted) => (value ? value.split(sep).includes(wanted) : false);

function readUrl() {
  const params = new URLSearchParams(window.location.search);
  for (const name of FIELDS) {
    const el = field(name);
    const value = params.get(name);
    if (!el || value === null) continue;
    el.value = value.slice(0, MAX_PARAM);
    // a select ignores values it has no option for; that is the safe outcome
  }
}

function values() {
  return Object.fromEntries(FIELDS.map((name) => [name, (field(name)?.value ?? "").trim()]));
}

function matches(li, v) {
  const d = li.dataset;
  if (v.year && d.year !== v.year) return false;
  if (v.type && !has(d.types, " ", v.type)) return false;
  if (v.sector && !has(d.sectors, "|", v.sector)) return false;
  if (v.country && !has(d.countries, "|", v.country)) return false;
  if (v.severity && d.severity !== v.severity) return false;
  if (v.status && d.status !== v.status) return false;
  if (v.actor && !has(d.actors, "|", v.actor)) return false;
  if (v.cve) {
    const want = v.cve.toUpperCase();
    if (!d.cves.split(" ").some((c) => c.includes(want))) return false;
  }
  if (v.q && !li.textContent.toLowerCase().includes(v.q.toLowerCase())) return false;
  return true;
}

function apply() {
  const v = values();
  if (v.sort !== lastSort) {
    const ordered = [...items].sort((a, b) => {
      const k = a.dataset.date.localeCompare(b.dataset.date) || a.dataset.id.localeCompare(b.dataset.id);
      return v.sort === "oldest" ? k : -k;
    });
    list.append(...ordered);
    lastSort = v.sort;
  }
  let shown = 0;
  for (const li of items) {
    const ok = matches(li, v);
    li.hidden = !ok;
    if (ok) shown += 1;
  }
  count.textContent =
    shown === items.length ? `Showing all ${items.length} incidents` : `Showing ${shown} of ${items.length} incidents`;
  empty.hidden = shown !== 0;

  const params = new URLSearchParams();
  for (const name of FIELDS) {
    if (v[name] && !(name === "sort" && v[name] === "newest")) params.set(name, v[name]);
  }
  const query = params.toString();
  window.history.replaceState(null, "", query ? `?${query}` : window.location.pathname);
}

let timer;
form.addEventListener("input", () => {
  clearTimeout(timer);
  timer = setTimeout(apply, 120);
});
form.addEventListener("change", apply);
form.addEventListener("submit", (event) => {
  event.preventDefault();
  apply();
});
form.addEventListener("reset", () => setTimeout(apply));

readUrl();
apply();
