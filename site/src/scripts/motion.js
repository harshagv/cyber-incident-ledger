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

const easeOutExpo = (t) => (t >= 1 ? 1 : 1 - 2 ** (-10 * t));

// ---------- Key figures: digits roll into place like an odometer ----------

const ROLL_EASE = "cubic-bezier(0.16, 1, 0.3, 1)";

function rollDigits(el, order) {
  const text = el.textContent.trim();
  if (!/^\d[\d,]*$/.test(text)) return;
  // screen readers get the final number at once; the rolling one is hidden from them
  const spoken = document.createElement("span");
  spoken.className = "visually-hidden";
  spoken.textContent = text;
  const shown = document.createElement("span");
  shown.className = "odometer";
  shown.setAttribute("aria-hidden", "true");

  const rolls = [];
  let place = 0; // from the left: each digit further right turns once more, as on a real odometer
  for (const char of text) {
    const cell = document.createElement("span");
    if (char === ",") {
      cell.textContent = char;
      shown.append(cell);
      continue;
    }
    cell.className = "odometer-digit";
    const reel = document.createElement("span");
    reel.className = "odometer-reel";
    const last = Number(char) + 10 * Math.min(place, 3);
    for (let n = 0; n <= last; n += 1) {
      const digit = document.createElement("span");
      digit.textContent = String(n % 10);
      reel.append(digit);
    }
    cell.append(reel);
    shown.append(cell);
    if (last > 0) rolls.push({ reel, last, place });
    place += 1;
  }
  el.replaceChildren(spoken, shown);

  const done = rolls.map(({ reel, last, place: at }) =>
    // the reel is as tall as its digits, so a share of its height lands exactly on the last one
    reel.animate(
      [{ transform: "translateY(0)" }, { transform: `translateY(${(-100 * last) / (last + 1)}%)` }],
      { duration: 1300 + at * 260, delay: order * 90, easing: ROLL_EASE, fill: "both" },
    ).finished,
  );
  // back to plain text, so that the number can be selected, copied and printed
  const settle = () => {
    el.textContent = text;
  };
  Promise.all(done).then(settle, settle);
}

const figureGroups = [...document.querySelectorAll(".figures")];
if (motion) {
  onFirstSight(figureGroups, (group) => {
    group.classList.add("is-visible");
    group.querySelectorAll(".figure-num").forEach(rollDigits);
  });
} else {
  figureGroups.forEach((g) => g.classList.add("is-visible"));
}

// ---------- Charts: draw in when first seen ----------

for (const chart of document.querySelectorAll(".chart, .dwell")) {
  // stagger index; a CSSOM write, which the CSP allows (style attributes in markup it does not)
  chart.querySelectorAll(".col-bar, .hbar, .map-dot").forEach((bar, i) => bar.style.setProperty("--i", String(i)));
}
if (motion) {
  onFirstSight([...document.querySelectorAll(".chart, .dwell")], (c) => c.classList.add("is-drawn"), 0.3);
} else {
  document.querySelectorAll(".chart, .dwell").forEach((c) => c.classList.add("is-drawn"));
}

// ---------- Home: the story's stage follows the step being read ----------

const story = document.querySelector(".story");
if (story && io) {
  const yearEl = story.querySelector(".story-year");
  const scaleEl = story.querySelector(".story-scale");
  const dot = story.querySelector(".story-dot");
  const marks = [...story.querySelectorAll(".story-mark")];
  const steps = [...story.querySelectorAll(".story-step")];
  const easing = "cubic-bezier(0.16, 1, 0.3, 1)";
  let shownYear = Number(yearEl.textContent);
  let active = null;
  root.classList.add("story-live");

  const rollYear = (to) => {
    const from = shownYear;
    shownYear = to;
    if (!motion || from === to) {
      yearEl.textContent = String(to);
      return;
    }
    const start = performance.now();
    const tick = (now) => {
      const t = Math.min(1, (now - start) / 900);
      yearEl.textContent = String(Math.round(from + (to - from) * easeOutExpo(t)));
      if (t < 1 && shownYear === to) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };

  const show = (step) => {
    if (step === active) return;
    active?.classList.remove("is-active");
    step.classList.add("is-active");
    active = step;
    const k = Number(step.dataset.step);
    marks.forEach((m, i) => m.classList.toggle("is-active", i <= k));
    rollYear(Number(step.dataset.year));
    scaleEl.textContent = step.dataset.scale;
    // the dot glides along the axis (Web Animations write no style attribute, so the CSP allows them)
    dot.animate([{ left: `${step.dataset.at}%` }], { duration: motion ? 900 : 0, easing, fill: "forwards" });
    if (motion) {
      scaleEl.animate(
        [
          { opacity: 0, transform: "translateY(8px)" },
          { opacity: 1, transform: "none" },
        ],
        { duration: 500, easing },
      );
    }
  };

  show(steps[0]);
  const spy = new IntersectionObserver(
    (entries) => {
      for (const e of entries) if (e.isIntersecting) show(e.target);
    },
    { rootMargin: "-45% 0px -45% 0px" },
  );
  steps.forEach((s) => spy.observe(s));
}

// ---------- Timeline: which year is being read ----------

const jump = document.querySelector(".year-jump ol");

// fade whichever edge of the year bar has more years beyond it
if (jump) {
  const edges = () => {
    const max = jump.scrollWidth - jump.clientWidth;
    jump.classList.toggle("more-left", jump.scrollLeft > 2);
    jump.classList.toggle("more-right", jump.scrollLeft < max - 2);
  };
  jump.addEventListener("scroll", edges, { passive: true });
  window.addEventListener("resize", edges, { passive: true });
  edges();
}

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

// ---------- Response guide: "On this page" follows the section being read ----------

const toc = document.querySelector(".guide-toc");
if (toc) {
  const links = new Map([...toc.querySelectorAll("a")].map((a) => [decodeURIComponent(a.hash.slice(1)), a]));
  const heads = [...links.keys()].map((id) => document.getElementById(id)).filter(Boolean);
  // the current section is the last heading that has passed a line a third of the way down
  const mark = () => {
    const line = window.innerHeight / 3;
    const current = heads.filter((h) => h.getBoundingClientRect().top <= line).pop() ?? heads[0];
    for (const [id, a] of links) {
      if (id === current?.id) a.setAttribute("aria-current", "location");
      else a.removeAttribute("aria-current");
    }
  };
  let pending = 0;
  window.addEventListener(
    "scroll",
    () => {
      if (!pending) pending = requestAnimationFrame(() => ((pending = 0), mark()));
    },
    { passive: true },
  );
  mark();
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
