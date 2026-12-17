// One tooltip per chart, shown on hover and keyboard focus. Text is set with textContent.
for (const chart of document.querySelectorAll(".chart")) {
  const tip = document.createElement("div");
  tip.className = "tooltip";
  tip.setAttribute("role", "presentation");
  tip.hidden = true;
  chart.append(tip);

  const show = (el) => {
    const box = chart.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    tip.textContent = el.dataset.tip;
    tip.hidden = false;
    const x = Math.min(Math.max(r.left + r.width / 2 - box.left, 70), box.width - 70);
    // CSSOM writes are allowed by the CSP; style attributes in markup are not
    tip.style.left = `${x}px`;
    tip.style.top = `${r.top - box.top}px`;
  };
  const hide = () => {
    tip.hidden = true;
  };

  for (const el of chart.querySelectorAll("[data-tip]")) {
    el.addEventListener("pointerenter", () => show(el));
    el.addEventListener("pointerleave", hide);
    el.addEventListener("focus", () => show(el));
    el.addEventListener("blur", hide);
  }
  chart.addEventListener("keydown", (event) => {
    if (event.key === "Escape") hide();
  });
}
