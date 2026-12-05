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
      tsBtn.textContent = hidden ? "[show timestamps]" : "[hide timestamps]";
    });
  }

  // [▶ Replay] player for session terminal dumps
  var replayBtn = document.getElementById("replay-btn");
  var replayDataEl = document.getElementById("replay-data");
  var replaySpeedEl = document.getElementById("replay-speed");
  if (replayBtn && replayDataEl && dumpEl) {
    var originalHTML = dumpEl.innerHTML;
    var timers = [];
    var playing = false;

    function stopReplay(restore) {
      for (var i = 0; i < timers.length; i++) clearTimeout(timers[i]);
      timers = [];
      playing = false;
      replayBtn.textContent = "[▶ replay]";
      if (restore) dumpEl.innerHTML = originalHTML;
    }

    replayBtn.addEventListener("click", function () {
      if (playing) {
        stopReplay(true);
        return;
      }
      var steps = [];
      try { steps = JSON.parse(replayDataEl.textContent || "[]"); } catch (e) { return; }
      if (!steps.length) return;

      var speed = Number(replaySpeedEl ? replaySpeedEl.value : 5) || 5;
      playing = true;
      replayBtn.textContent = "[■ stop]";
      dumpEl.textContent = "";

      var cursor = 0;
      var lastOffset = 0;
      for (var i = 0; i < steps.length; i++) {
        (function (step, isLast) {
          var gap = Math.max(0, step.t - lastOffset);
          lastOffset = step.t;
          // Cap awkward bot pauses to 2.5s real-time so replay stays snappy.
          cursor += Math.min(gap / speed, 2500);
          var wait = cursor;
          timers.push(setTimeout(function () {
            if (step.k === "login") {
              dumpEl.appendChild(document.createTextNode(step.o || ""));
              if (step.o && step.o.slice(-1) !== "\n") dumpEl.appendChild(document.createTextNode("\n"));
            } else {
              if (step.i) {
                var pSpan = document.createElement("span");
                pSpan.className = "term-prompt";
                pSpan.textContent = step.p || "$ ";
                var cSpan = document.createElement("span");
                cSpan.className = "term-cmd";
                cSpan.textContent = step.i + "\n";
                dumpEl.appendChild(pSpan);
                dumpEl.appendChild(cSpan);
              }
              if (step.o) {
                dumpEl.appendChild(document.createTextNode(step.o));
                if (step.o.slice(-1) !== "\n") dumpEl.appendChild(document.createTextNode("\n"));
              }
              if (step.e) {
                var eSpan = document.createElement("span");
                eSpan.className = "term-exit";
                eSpan.textContent = "[exit " + step.e + "]\n";
                dumpEl.appendChild(eSpan);
              }
            }
            if (isLast) {
              playing = false;
              replayBtn.textContent = "[▶ replay]";
            }
          }, wait));
        })(steps[i], i === steps.length - 1);
      }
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
        pauseBtn.textContent = paused ? "[▶ resume]" : "[⏸ pause]";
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
