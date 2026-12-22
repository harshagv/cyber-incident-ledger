// Light/dark toggle. Without a saved choice the page follows the system setting.
// Where view transitions exist, the new theme spreads out in a circle from the button.
const button = document.querySelector(".theme-toggle");
const root = document.documentElement;
const media = window.matchMedia("(prefers-color-scheme: dark)");
const motion = window.matchMedia("(prefers-reduced-motion: no-preference)");

const effective = () => root.dataset.theme || (media.matches ? "dark" : "light");

function sync() {
  const next = effective() === "dark" ? "light" : "dark";
  button.setAttribute("aria-label", `Switch to ${next} theme`);
}

function apply(next) {
  root.dataset.theme = next;
  try {
    localStorage.setItem("theme", next);
  } catch {
    /* storage unavailable: the choice lasts for this page only */
  }
  sync();
}

if (button) {
  button.hidden = false;
  sync();
  button.addEventListener("click", () => {
    const next = effective() === "dark" ? "light" : "dark";
    if (!document.startViewTransition || !motion.matches) {
      apply(next);
      return;
    }
    // the circle starts at the button and grows to the farthest corner (CSSOM writes: CSP-safe)
    const r = button.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    root.style.setProperty("--vt-x", `${x}px`);
    root.style.setProperty("--vt-y", `${y}px`);
    root.style.setProperty("--vt-r", `${radius}px`);
    root.classList.add("theme-vt");
    const transition = document.startViewTransition(() => apply(next));
    transition.finished.finally(() => root.classList.remove("theme-vt"));
  });
  media.addEventListener("change", sync);
}
