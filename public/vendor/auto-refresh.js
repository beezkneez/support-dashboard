// Pages that keep themselves up to date (Jud 2026-12-23), the dashboard's
// version of what the studio app does:
//
//  - Lists redraw every 30 s while their page is on screen, so new tickets,
//    businesses, emails and the like show up without pressing refresh.
//    Never while someone is typing, has just tapped or scrolled, has text
//    selected, or has a popup / side panel open; it waits for the next quiet
//    moment instead.
//  - A new version of the app is noticed within a minute and switches over on
//    the next page change (the page picked is kept), when the window comes
//    back into view, or after 5 quiet minutes. Never in the middle of typing.
//
// The same file runs in the Kronara dashboard (public/auto-refresh.js) and the
// support desk inside it (support-dashboard public/vendor/auto-refresh.js);
// keep the two copies identical. Each page wires it up with
//   AutoRefresh.start({ page, refresh, buildUrl, busySelector })
(function () {
  "use strict";
  if (window.AutoRefresh) return;
  var REFRESH_MS = 30000, VERSION_MS = 60000, IDLE_SWITCH_MS = 5 * 60000, QUIET_MS = 8000;
  var lastInput = Date.now(), O = null, build = null, pending = false, busyRefresh = false;

  ["keydown", "pointerdown", "wheel", "input", "touchstart"].forEach(function (ev) {
    window.addEventListener(ev, function () { lastInput = Date.now(); }, { capture: true, passive: true });
  });

  function visible(el) { return !!(el && (el.offsetParent !== null || getComputedStyle(el).position === "fixed") && getComputedStyle(el).display !== "none" && getComputedStyle(el).visibility !== "hidden"); }
  function busy() {
    if (Date.now() - lastInput < QUIET_MS) return true;
    var a = document.activeElement;
    if (a && (a.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))) return true;
    try { if (String(window.getSelection() || "").trim()) return true; } catch (e) {}
    var sel = "dialog[open], [role='dialog'], [aria-modal='true']" + (O && O.busySelector ? ", " + O.busySelector : "");
    var open = document.querySelectorAll(sel);
    for (var i = 0; i < open.length; i++) if (visible(open[i])) return true;
    return false;
  }

  function tick() {
    if (!O || document.visibilityState !== "visible" || busyRefresh || busy()) return;
    var page = O.page();
    if (!page) return;
    var p;
    try { p = O.refresh(page); } catch (e) { return; }
    if (p && typeof p.then === "function") { busyRefresh = true; p.then(done, done); }
    function done() { busyRefresh = false; }
  }

  // ── New version ──
  function switchNow() { if (pending) location.reload(); }
  function checkBuild() {
    if (!O || pending) return;
    fetch(O.buildUrl, { cache: "no-store", credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
      var b = j && j.build;
      if (!b) return;
      if (build == null) { build = b; return; }
      if (b !== build) pending = true;
    }).catch(function () {});
  }

  window.AutoRefresh = {
    start: function (opts) {
      if (O) return;
      O = opts;
      checkBuild();
      setInterval(tick, REFRESH_MS);
      setInterval(checkBuild, VERSION_MS);
      // Switch over on a page change, on coming back to the window, or after
      // a quiet spell, never mid-typing.
      window.addEventListener("hashchange", function () { if (pending) setTimeout(switchNow, 0); });
      document.addEventListener("visibilitychange", function () { if (document.visibilityState === "visible" && pending && !busy()) switchNow(); });
      setInterval(function () { if (pending && Date.now() - lastInput > IDLE_SWITCH_MS && !busy()) switchNow(); }, 30000);
    },
    busy: busy,
    pending: function () { return pending; },
  };
})();
