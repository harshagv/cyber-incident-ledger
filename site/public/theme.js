// Runs before first paint (blocking, same-origin) so the saved theme applies without a flash.
(function () {
  try {
    var t = localStorage.getItem("theme");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) {
    /* storage unavailable: follow the system setting */
  }
})();
