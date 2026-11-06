/* Student Support Service: small progressive enhancements.
 *
 * Security notes
 * - This is the ONLY script in the app. The Content-Security-Policy allows
 *   scripts from our own origin only (script-src 'self'), so inline scripts
 *   and scripts from other websites are still blocked. An attacker who manages
 *   to inject a <script> tag into a page still cannot run it.
 * - Everything here is optional. Without this file the app works exactly the
 *   same with plain forms (search on Enter, password fields hidden).
 * - No user data is ever written with innerHTML. Search results come from our
 *   own server, which escapes all text before sending it.
 */
(function () {
  "use strict";

  var MIN_CHARS = 3;     // start searching from 3 letters
  var WAIT_MS = 400;     // wait this long after the last key press (debounce)

  document.documentElement.classList.add("js");

  // ------------------------------------------------------ live search ---
  var form = document.querySelector("form.search");
  var input = form && form.querySelector("input[name=q]");
  var results = document.getElementById("results");

  if (form && input) {
    var timer = null;
    var controller = null;
    var lastSent = input.value.trim();

    // Results are shown on this page only if it is the page the search form
    // points to (for example "My requests"). Elsewhere we open that page.
    var actionPath = new URL(form.action, location.href).pathname;
    var liveHere = results && actionPath === location.pathname;

    var buildUrl = function (q) {
      var url = new URL(form.action, location.href);
      if (q) url.searchParams.set("q", q);
      return url;
    };

    var runSearch = function () {
      var q = input.value.trim();
      if (q === lastSent) return;
      if (q.length > 0 && q.length < MIN_CHARS) return;  // too short: wait
      lastSent = q;
      var url = buildUrl(q);

      if (!liveHere) {
        location.assign(url.toString());
        return;
      }
      if (controller) controller.abort();  // a newer search replaces an older one
      controller = new AbortController();
      form.classList.add("busy");

      fetch(url.toString(), { credentials: "same-origin", signal: controller.signal })
        .then(function (response) {
          // If the session expired we get the sign-in page instead: load it normally.
          if (!response.ok || new URL(response.url).pathname !== actionPath) {
            location.assign(url.toString());
            return null;
          }
          return response.text();
        })
        .then(function (html) {
          if (html === null || html === undefined) return;
          var doc = new DOMParser().parseFromString(html, "text/html");
          var fresh = doc.getElementById("results");
          if (!fresh) { location.assign(url.toString()); return; }
          // Copy the node list first: adopting a node removes it from the parsed
          // document, which would make a live list skip every other node.
          var nodes = Array.prototype.slice.call(fresh.childNodes);
          results.replaceChildren.apply(results, nodes.map(function (node) {
            return document.adoptNode(node);
          }));
          history.replaceState(null, "", url.pathname + url.search);
        })
        .catch(function (err) {
          if (err && err.name === "AbortError") return;
          location.assign(url.toString());  // network problem: fall back to a normal page load
        })
        .finally(function () { form.classList.remove("busy"); });
    };

    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(runSearch, WAIT_MS);
    });

    form.addEventListener("submit", function (event) {
      // Enter still works. On a results page it searches without reloading.
      if (!liveHere) return;
      var q = input.value.trim();
      if (q.length > 0 && q.length < MIN_CHARS) return;  // the browser shows the 3-letter hint
      event.preventDefault();
      clearTimeout(timer);
      lastSent = null;
      runSearch();
    });

    // Arriving from another page with a search: keep typing where you left off.
    if (input.value && liveHere) {
      input.focus();
      var end = input.value.length;
      input.setSelectionRange(end, end);
    }
  }

  // --------------------------------------------- show / hide password ---
  var EYE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path class="eye-open" d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/>' +
    '<circle class="eye-open" cx="12" cy="12" r="3"/>' +
    '<path class="eye-shut" d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1' +
    'M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';

  document.querySelectorAll("input[type=password]").forEach(function (field) {
    var wrap = document.createElement("span");
    wrap.className = "pw-wrap";
    field.parentNode.insertBefore(wrap, field);
    wrap.appendChild(field);

    var button = document.createElement("button");
    button.type = "button";
    button.className = "pw-toggle";
    button.innerHTML = EYE;  // fixed icon markup, never user data
    button.setAttribute("aria-label", "Show password");
    button.setAttribute("aria-pressed", "false");
    wrap.appendChild(button);

    button.addEventListener("click", function () {
      var show = field.type === "password";
      field.type = show ? "text" : "password";
      button.setAttribute("aria-pressed", String(show));
      button.setAttribute("aria-label", show ? "Hide password" : "Show password");
      wrap.classList.toggle("shown", show);
      field.focus();
    });
  });

  // Never submit a password field as visible text left on screen: hide all
  // fields again just before a form is sent.
  document.querySelectorAll("form").forEach(function (f) {
    f.addEventListener("submit", function () {
      f.querySelectorAll(".pw-wrap.shown").forEach(function (wrap) {
        wrap.classList.remove("shown");
        var field = wrap.querySelector("input");
        if (field) field.type = "password";
        var btn = wrap.querySelector(".pw-toggle");
        if (btn) { btn.setAttribute("aria-pressed", "false"); btn.setAttribute("aria-label", "Show password"); }
      });
    });
  });
})();
