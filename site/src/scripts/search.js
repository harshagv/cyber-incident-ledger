// Pagefind search. Results are built with DOM nodes; excerpt text is never parsed as HTML.
const form = document.getElementById("search-form");
const input = document.getElementById("search-q");
const statusEl = document.getElementById("search-status");
const results = document.getElementById("search-results");
const LIMIT = 25;
let pagefind = null;

const ENTITIES = { "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&#x27;": "'", "&amp;": "&" };
const decode = (s) => s.replace(/&(lt|gt|quot|#39|#x27|amp);/g, (m) => ENTITIES[m]);

/** Turn Pagefind's excerpt (text with <mark> tags) into safe DOM nodes. */
function excerptNodes(excerpt) {
  const frag = document.createDocumentFragment();
  let marked = false;
  for (const part of String(excerpt).split(/(<mark>|<\/mark>)/)) {
    if (part === "<mark>") marked = true;
    else if (part === "</mark>") marked = false;
    else if (part) {
      const text = decode(part.replace(/<[^>]*>/g, ""));
      if (marked) {
        const m = document.createElement("mark");
        m.textContent = text;
        frag.append(m);
      } else frag.append(document.createTextNode(text));
    }
  }
  return frag;
}

/** Only same-site incident paths are linked. */
const safePath = (url) => (typeof url === "string" && /^\/incidents\/[a-z0-9-]+\/$/.test(url) ? url : null);

async function load() {
  if (pagefind) return pagefind;
  const url = new URL("/pagefind/pagefind.js", window.location.origin).href;
  pagefind = await import(/* @vite-ignore */ url);
  await pagefind.options({ excerptLength: 26 });
  return pagefind;
}

async function run(query) {
  const q = query.trim().slice(0, 200);
  const params = new URLSearchParams(q ? { q } : {});
  window.history.replaceState(null, "", params.size ? `?${params}` : window.location.pathname);
  results.replaceChildren();
  if (!q) {
    statusEl.textContent = "";
    return;
  }
  statusEl.textContent = "Searching…";
  let pf;
  try {
    pf = await load();
  } catch {
    statusEl.textContent = "Search is not available here: the index is built with the published site.";
    return;
  }
  const search = await pf.debouncedSearch(q, {}, 150);
  if (search === null) return; // superseded by a newer query
  const data = await Promise.all(search.results.slice(0, LIMIT).map((r) => r.data()));
  for (const d of data) {
    const href = safePath(d.url);
    if (!href) continue;
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = href;
    a.textContent = d.meta?.title ?? href;
    const p = document.createElement("p");
    p.append(excerptNodes(d.excerpt ?? ""));
    li.append(a, p);
    results.append(li);
  }
  const n = search.results.length;
  statusEl.textContent =
    n === 0 ? `No incidents match “${q}”.` : `${n} ${n === 1 ? "incident matches" : "incidents match"}${n > LIMIT ? `; showing the first ${LIMIT}` : ""}.`;
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  run(input.value);
});
input.addEventListener("input", () => run(input.value));

const initial = new URLSearchParams(window.location.search).get("q");
if (initial) {
  input.value = initial.slice(0, 200);
  run(input.value);
}
