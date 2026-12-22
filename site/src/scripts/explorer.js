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
let firstRun = true;
const motion = window.matchMedia("(prefers-reduced-motion: no-preference)").matches;

// Rows that a filter change brings into view settle in, a few at a time (Web Animations: CSP-safe).
function settle(rows) {
  if (!motion || firstRun || !Element.prototype.animate) return;
  rows.slice(0, 16).forEach((li, i) => {
    li.animate(
      [
        { opacity: 0, transform: "translateY(10px) scale(0.99)" },
        { opacity: 1, transform: "none" },
      ],
      { duration: 420, delay: i * 25, easing: "cubic-bezier(0.16, 1, 0.3, 1)", fill: "backwards" },
    );
  });
}

// Rows already on screen glide to their new places when a filter or the sort order changes.
// Only on-screen rows get a view-transition name, so the cost stays small with hundreds of rows.
const inView = (el) => {
  const r = el.getBoundingClientRect();
  return r.bottom > 0 && r.top < window.innerHeight;
};
function glide(update) {
  if (!motion || !document.startViewTransition) return update();
  const moving = items.filter((li) => !li.hidden && inView(li)).slice(0, 40);
  for (const li of moving) {
    li.style.viewTransitionName = `r-${li.dataset.id}`; // ids are slugs; the prefix makes them valid names
    li.classList.add("vt-row");
  }
  document.documentElement.classList.add("vt-list");
  const done = () => {
    for (const li of moving) {
      li.style.viewTransitionName = "";
      li.classList.remove("vt-row");
    }
    document.documentElement.classList.remove("vt-list");
  };
  document.startViewTransition(update).finished.then(done, done);
}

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
  const resorted = v.sort !== lastSort;
  if (resorted) {
    const ordered = [...items].sort((a, b) => {
      const k = a.dataset.date.localeCompare(b.dataset.date) || a.dataset.id.localeCompare(b.dataset.id);
      return v.sort === "oldest" ? k : -k;
    });
    list.append(...ordered);
    lastSort = v.sort;
  }
  let shown = 0;
  const arriving = [];
  for (const li of items) {
    const ok = matches(li, v);
    if (ok && li.hidden) arriving.push(li);
    li.hidden = !ok;
    if (ok) shown += 1;
  }
  // in list order, so the stagger runs top to bottom; a new sort order replays the top of the list
  const inOrder = [...list.children].filter((li) => !li.hidden);
  settle(resorted ? inOrder : inOrder.filter((li) => arriving.includes(li)));
  firstRun = false;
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
form.addEventListener("input", (event) => {
  if (event.target instanceof HTMLSelectElement) return; // selects are handled on change
  clearTimeout(timer);
  timer = setTimeout(apply, 120);
});
form.addEventListener("change", () => {
  clearTimeout(timer);
  glide(apply);
});
form.addEventListener("submit", (event) => {
  event.preventDefault();
  apply();
});
form.addEventListener("reset", () => setTimeout(() => glide(apply)));

readUrl();
apply();
