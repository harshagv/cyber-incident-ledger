// Motion layer: count-ups, chart draw-in, the year scroll-spy and the card spotlight.
// All of it is decoration. Without this script, or with reduced motion, every page is complete
// and still: nothing is hidden until this script has marked the page as live.
const root = document.documentElement;
const motion = window.matchMedia("(prefers-reduced-motion: no-preference)").matches;
const io = "IntersectionObserver" in window;

if (motion && io) root.classList.add("motion-live");

// Call back once for each element the first time it is far enough into view.
function onFirstSight(elements, callback, threshold = 0.25) {
  if (!io) return elements.forEach(callback);
  const seen = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        seen.unobserve(e.target);
        callback(e.target);
      }
    },
    { threshold, rootMargin: "0px 0px -8% 0px" },
  );
  elements.forEach((el) => seen.observe(el));
}

// ---------- Reveal fallback (browsers without scroll-driven animations) ----------

if (motion && io && !CSS.supports("animation-timeline: view()")) {
  root.classList.add("reveal-js");
  onFirstSight([...document.querySelectorAll(".reveal")], (el) => el.classList.add("is-visible"), 0.1);
}

// ---------- Key figures: count up from zero ----------

const easeOutExpo = (t) => (t >= 1 ? 1 : 1 - 2 ** (-10 * t));

function countUp(el) {
  const text = el.textContent.trim();
  if (!/^\d[\d,]*$/.test(text)) return;
  const target = Number(text.replace(/,/g, ""));
  const grouped = text.includes(",");
  const format = (n) => (grouped ? n.toLocaleString("en-GB") : String(n));
  // screen readers get the final number at once; the moving one is hidden from them
  const spoken = document.createElement("span");
  spoken.className = "visually-hidden";
  spoken.textContent = text;
  const shown = document.createElement("span");
  shown.setAttribute("aria-hidden", "true");
  shown.textContent = format(0);
  el.replaceChildren(spoken, shown);

  const duration = Math.min(1800, 700 + target * 2);
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    shown.textContent = format(Math.round(target * easeOutExpo(t)));
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

const figureGroups = [...document.querySelectorAll(".figures")];
if (motion) {
  onFirstSight(figureGroups, (group) => {
    group.classList.add("is-visible");
    group.querySelectorAll(".figure-num").forEach(countUp);
  });
} else {
  figureGroups.forEach((g) => g.classList.add("is-visible"));
}

// ---------- Charts: draw in when first seen ----------

for (const chart of document.querySelectorAll(".chart")) {
  // stagger index; a CSSOM write, which the CSP allows (style attributes in markup it does not)
  chart.querySelectorAll(".col-bar, .hbar").forEach((bar, i) => bar.style.setProperty("--i", String(i)));
}
if (motion) {
  onFirstSight([...document.querySelectorAll(".chart")], (c) => c.classList.add("is-drawn"), 0.3);
} else {
  document.querySelectorAll(".chart").forEach((c) => c.classList.add("is-drawn"));
}

// ---------- Timeline: which year is being read ----------

const jump = document.querySelector(".year-jump ol");
const years = [...document.querySelectorAll(".timeline .year")];
if (jump && years.length && io) {
  const links = new Map([...jump.querySelectorAll("a")].map((a) => [a.hash.slice(1), a]));
  const pill = document.createElement("li");
  pill.className = "jump-pill";
  pill.setAttribute("aria-hidden", "true");
  jump.prepend(pill);
  let current = null;

  const place = (a) => {
    pill.style.width = `${a.offsetWidth}px`;
    pill.style.transform = `translateX(${a.offsetLeft}px)`;
    // keep the chip in view inside the bar, without scrolling the page
    const left = a.offsetLeft - jump.clientWidth / 2 + a.offsetWidth / 2;
    jump.scrollTo({ left, behavior: motion ? "smooth" : "auto" });
    requestAnimationFrame(() => pill.classList.add("is-placed"));
  };

  const activate = (section) => {
    if (section === current) return;
    current?.classList.remove("is-current");
    links.get(current?.id)?.removeAttribute("aria-current");
    current = section;
    if (!section) {
      pill.classList.remove("is-placed");
      return;
    }
    section.classList.add("is-current");
    const a = links.get(section.id);
    if (a) {
      a.setAttribute("aria-current", "location");
      place(a);
    }
  };

  // the year that crosses a line a third of the way down the screen is the current one
  const visible = new Set();
  const spy = new IntersectionObserver(
    (entries) => {
      for (const e of entries) (e.isIntersecting ? visible.add(e.target) : visible.delete(e.target));
      const first = years.find((y) => visible.has(y)) ?? null;
      activate(first);
    },
    { rootMargin: "-33% 0px -66% 0px" },
  );
  years.forEach((y) => spy.observe(y));
  window.addEventListener("resize", () => current && place(links.get(current.id)), { passive: true });
}

// ---------- Cards: a soft spotlight that follows the pointer ----------

if (window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
  let frame = 0;
  let last = null;
  document.addEventListener(
    "pointermove",
    (event) => {
      last = event;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const card = last.target instanceof Element && last.target.closest(".row, .figure, .panel, .chart");
        if (!card) return;
        const r = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${last.clientX - r.left}px`);
        card.style.setProperty("--my", `${last.clientY - r.top}px`);
      });
    },
    { passive: true },
  );
}
