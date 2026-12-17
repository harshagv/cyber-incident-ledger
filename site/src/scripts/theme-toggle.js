// Light/dark toggle. Without a saved choice the page follows the system setting.
const button = document.querySelector(".theme-toggle");
const root = document.documentElement;
const media = window.matchMedia("(prefers-color-scheme: dark)");

const effective = () => root.dataset.theme || (media.matches ? "dark" : "light");

function sync() {
  const next = effective() === "dark" ? "light" : "dark";
  button.setAttribute("aria-label", `Switch to ${next} theme`);
}

if (button) {
  button.hidden = false;
  sync();
  button.addEventListener("click", () => {
    const next = effective() === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    try {
      localStorage.setItem("theme", next);
    } catch {
      /* storage unavailable: the choice lasts for this page only */
    }
    sync();
  });
  media.addEventListener("change", sync);
}
