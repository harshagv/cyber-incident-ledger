// Cross-document view transitions: an incident's title glides from the list into its own page,
// and back again. Loaded blocking in <head> so the incoming page can name its heading before it
// first paints (the <link rel="expect"> in the layout holds that paint until all of <main> is parsed).
// Browsers without view transitions ignore all of this and navigate normally.
(function () {
  var NAME = "incident-title";
  var named = [];

  function isIncident(path) {
    return /^\/incidents\/[^/]+\/$/.test(path);
  }
  function inView(el) {
    var r = el.getBoundingClientRect();
    return r.bottom > 0 && r.top < window.innerHeight && r.height > 0;
  }
  function rowLink(path) {
    var links = document.querySelectorAll(".row-title a");
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute("href") === path && links[i].offsetParent !== null) return links[i];
    }
    return null;
  }
  function heading() {
    return document.querySelector(".incident-head h1");
  }
  function clear() {
    while (named.length) named.pop().style.viewTransitionName = "";
  }
  function name(el, transition) {
    if (!el || !inView(el)) return;
    el.style.viewTransitionName = NAME;
    named.push(el);
    if (transition && transition.finished) transition.finished.then(clear, clear);
  }
  function path(url) {
    try {
      var u = new URL(url, location.href);
      return u.origin === location.origin ? u.pathname : null;
    } catch (e) {
      return null;
    }
  }

  // the page being left
  window.addEventListener("pageswap", function (event) {
    clear();
    if (!event.viewTransition || !event.activation || !event.activation.entry) return;
    var to = path(event.activation.entry.url);
    if (!to) return;
    if (isIncident(to) && !isIncident(location.pathname)) name(rowLink(to), null);
    else if (isIncident(location.pathname) && !isIncident(to)) name(heading(), null);
  });

  // the page arriving (also fires when a page comes back from the back/forward cache)
  window.addEventListener("pagereveal", function (event) {
    clear();
    if (!event.viewTransition) return;
    var nav = window.navigation;
    var from = nav && nav.activation && nav.activation.from ? path(nav.activation.from.url) : null;
    if (!from) return;
    if (isIncident(location.pathname) && !isIncident(from)) {
      var h = heading();
      // the heading arrives by gliding, so it skips its usual fade-up entrance
      if (h) h.classList.add("arrived");
      name(h, event.viewTransition);
    } else if (isIncident(from) && !isIncident(location.pathname)) name(rowLink(from), event.viewTransition);
  });
})();
