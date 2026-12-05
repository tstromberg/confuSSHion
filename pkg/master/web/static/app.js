(function () {
  "use strict";

  // Retro theme persistence
  var root = document.documentElement;
  var saved = "";
  try { saved = localStorage.getItem("bots_theme") || ""; } catch (e) {}
  if (saved) root.setAttribute("data-theme", saved);

  function markActiveTheme(name) {
    var btns = document.querySelectorAll("[data-set-theme]");
    for (var i = 0; i < btns.length; i++) {
      var active = btns[i].getAttribute("data-set-theme") === name;
      btns[i].classList.toggle("active", active);
      btns[i].setAttribute("aria-pressed", active ? "true" : "false");
    }
  }
  markActiveTheme(saved || "solaris");

  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t || !t.getAttribute) return;
    var theme = t.getAttribute("data-set-theme");
    if (theme) {
      root.setAttribute("data-theme", theme);
      try { localStorage.setItem("bots_theme", theme); } catch (e) {}
      markActiveTheme(theme);
    }
  });

  // Toggle timestamps in terminal dump
  var tsBtn = document.getElementById("toggle-ts");
  var dumpEl = document.getElementById("terminal-dump");
  if (tsBtn && dumpEl) {
    tsBtn.addEventListener("click", function () {
      var hidden = dumpEl.classList.toggle("hide-ts");
      tsBtn.textContent = hidden ? "Show times" : "Hide times";
    });
  }

  // Live SSE police scanner (/live)
  var scanner = document.getElementById("live-scanner");
  if (scanner && typeof EventSource !== "undefined") {
    var pauseBtn = document.getElementById("live-pause");
    var paused = false;
    if (pauseBtn) {
      pauseBtn.addEventListener("click", function () {
        paused = !paused;
        pauseBtn.textContent = paused ? "▶ Resume" : "⏸ Pause";
      });
    }
    var es = new EventSource("/events");
    es.onmessage = function (ev) {
      if (paused) return;
      var line = document.createElement("div");
      line.textContent = ev.data;
      scanner.appendChild(line);
      while (scanner.childNodes.length > 250) {
        scanner.removeChild(scanner.firstChild);
      }
      scanner.scrollTop = scanner.scrollHeight;
    };
    es.onerror = function () {
      var line = document.createElement("div");
      line.className = "muted";
      line.textContent = "--- scanner reconnecting... ---";
      scanner.appendChild(line);
    };
  }
})();
