(function () {
  "use strict";

  // Format UTC <time datetime="..." data-fmt="..."> elements into browser-local time
  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function localTZLabel(d) {
    try {
      var parts = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(d);
      for (var i = 0; i < parts.length; i++) {
        if (parts[i].type === "timeZoneName" && parts[i].value) {
          return parts[i].value;
        }
      }
    } catch (e) {}
    var offMin = -d.getTimezoneOffset();
    if (offMin === 0) return "UTC";
    var sign = offMin > 0 ? "+" : "-";
    var abs = Math.abs(offMin);
    var hh = pad2(Math.floor(abs / 60));
    var mm = pad2(abs % 60);
    return mm === "00" ? "UTC" + sign + hh : "UTC" + sign + hh + ":" + mm;
  }

  function formatLocalTime(d, fmt) {
    var y = d.getFullYear();
    var mo = pad2(d.getMonth() + 1);
    var day = pad2(d.getDate());
    var hh = pad2(d.getHours());
    var mi = pad2(d.getMinutes());
    var ss = pad2(d.getSeconds());
    switch (fmt) {
      case "datetime":
        return y + "-" + mo + "-" + day + " " + hh + ":" + mi + ":" + ss;
      case "datetime-tz":
        return y + "-" + mo + "-" + day + " " + hh + ":" + mi + ":" + ss + " " + localTZLabel(d);
      case "datetime-short":
        return y + "-" + mo + "-" + day + " " + hh + ":" + mi;
      case "datetime-short-tz":
        return y + "-" + mo + "-" + day + " " + hh + ":" + mi + " " + localTZLabel(d);
      case "md-time":
        return mo + "-" + day + " " + hh + ":" + mi + ":" + ss;
      case "time":
        return hh + ":" + mi + ":" + ss;
      case "term-time":
        return "[" + hh + ":" + mi + ":" + ss + "]";
      case "date":
        return y + "-" + mo + "-" + day;
      case "date-tz":
        return y + "-" + mo + "-" + day + " " + localTZLabel(d);
      default:
        return y + "-" + mo + "-" + day + " " + hh + ":" + mi + ":" + ss;
    }
  }

  // ago renders a compact age ("38s", "7m", "2h", "3d"), matching the
  // server's rendering so cached pages stay truthful.
  function ago(d) {
    var sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (sec < 60) return sec + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m";
    if (sec < 86400) return Math.floor(sec / 3600) + "h";
    return Math.floor(sec / 86400) + "d";
  }

  function ageClass(d) {
    var sec = (Date.now() - d.getTime()) / 1000;
    return sec < 3600 ? "age-new" : sec < 86400 ? "age-hours" : "age-days";
  }

  var timeEls = document.querySelectorAll("time[datetime][data-fmt]");
  for (var ti = 0; ti < timeEls.length; ti++) {
    var el = timeEls[ti];
    var fmt = el.getAttribute("data-fmt");
    var parsed = new Date(el.getAttribute("datetime"));
    if (isNaN(parsed.getTime())) continue;
    if (fmt === "ago") {
      el.textContent = ago(parsed);
      el.className = "age " + ageClass(parsed);
      el.title = formatLocalTime(parsed, "datetime-tz");
    } else {
      el.textContent = formatLocalTime(parsed, fmt);
    }
  }

  var tzName = localTZLabel(new Date());
  var tzEls = document.querySelectorAll(".tz-label");
  for (var zi = 0; zi < tzEls.length; zi++) {
    tzEls[zi].textContent = tzName;
  }

  function localizeLiveLine(raw) {
    return raw.replace(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\b/, function (m) {
      var d = new Date(m);
      return isNaN(d.getTime()) ? m : formatLocalTime(d, "time");
    });
  }

  // Live SSE retro monitor (/live)
  var scanner = document.getElementById("live-scanner");
  var stage = document.getElementById("live-stage");
  if (scanner && stage && typeof EventSource !== "undefined") {
    var pauseBtn = document.getElementById("live-pause");
    var clearBtn = document.getElementById("live-clear");
    var fsBtn = document.getElementById("live-fullscreen");
    var jumpBtn = document.getElementById("live-jump");
    var stateEl = document.getElementById("live-state");
    var dotEl = document.getElementById("live-dot");
    var countEl = document.getElementById("live-count");
    var rateEl = document.getElementById("live-rate");
    var clockEl = document.getElementById("live-clock");
    var modeTagEl = document.getElementById("live-mode-tag");
    var filterBtns = stage.querySelectorAll("[data-live-filter]");
    var styleBtns = stage.querySelectorAll("[data-live-style]");

    var paused = false;
    var activeFilter = "all";
    var totalLines = 0;
    var recentHits = [];
    var autoScroll = true;
    var idleTimer = null;
    var maxLines = 400;

    function filterMatches(kind, filter) {
      if (filter === "all" || kind === "sys") return true;
      if (filter === "net") return kind === "conn" || kind === "req";
      if (filter === "auth") return kind === "login" || kind === "reject";
      if (filter === "cmds") return kind === "cmd" || kind === "sql" || kind === "styx";
      if (filter === "loot") return kind === "file" || kind === "canary" || kind === "sess";
      return true;
    }

    function updateMetrics() {
      var now = Date.now();
      while (recentHits.length && now - recentHits[0] > 60000) {
        recentHits.shift();
      }
      if (countEl) countEl.textContent = totalLines + " lines";
      if (rateEl) rateEl.textContent = recentHits.length + "/min";
    }

    function updateClock() {
      if (clockEl) clockEl.textContent = formatLocalTime(new Date(), "time");
      updateMetrics();
    }
    updateClock();
    setInterval(updateClock, 1000);

    function applyTheme(name) {
      var valid = name === "vt220-green" || name === "openlook" ? name : "vt220-amber";
      stage.setAttribute("data-live-theme", valid);
      if (modeTagEl) {
        modeTagEl.textContent = valid === "openlook" ? "OpenWindows 3.0" : "VT220 9600-8-N-1";
      }
      for (var i = 0; i < styleBtns.length; i++) {
        var isSel = styleBtns[i].getAttribute("data-live-style") === valid;
        styleBtns[i].classList.toggle("is-active", isSel);
      }
      try { localStorage.setItem("liveTheme", valid); } catch (e) {}
    }

    try {
      var saved = localStorage.getItem("liveTheme");
      if (saved) applyTheme(saved);
    } catch (e) {}

    for (var si = 0; si < styleBtns.length; si++) {
      styleBtns[si].addEventListener("click", function () {
        applyTheme(this.getAttribute("data-live-style"));
      });
    }

    function applyFilter(name) {
      activeFilter = name || "all";
      for (var i = 0; i < filterBtns.length; i++) {
        var match = filterBtns[i].getAttribute("data-live-filter") === activeFilter;
        filterBtns[i].classList.toggle("is-active", match);
      }
      var rows = scanner.children;
      for (var r = 0; r < rows.length; r++) {
        var rk = rows[r].getAttribute("data-kind") || "sys";
        rows[r].classList.toggle("is-hidden", !filterMatches(rk, activeFilter));
      }
      if (autoScroll) scanner.scrollTop = scanner.scrollHeight;
    }

    for (var fi = 0; fi < filterBtns.length; fi++) {
      filterBtns[fi].addEventListener("click", function () {
        applyFilter(this.getAttribute("data-live-filter"));
      });
    }

    function setPaused(next) {
      paused = !!next;
      if (pauseBtn) {
        pauseBtn.textContent = paused ? "resume" : "pause";
        pauseBtn.classList.toggle("is-active", paused);
      }
      if (stateEl) stateEl.textContent = paused ? "PAUSED" : "ONLINE";
      if (dotEl) dotEl.classList.toggle("is-paused", paused);
    }
    if (pauseBtn) {
      pauseBtn.addEventListener("click", function () { setPaused(!paused); });
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        while (scanner.firstChild) scanner.removeChild(scanner.firstChild);
        totalLines = 0;
        updateMetrics();
      });
    }

    function isMaximized() {
      return document.fullscreenElement === stage || stage.classList.contains("is-max");
    }

    function syncMaxState() {
      var on = isMaximized();
      if (fsBtn) {
        fsBtn.textContent = on ? "restore" : "maximize";
        fsBtn.classList.toggle("is-active", on);
      }
      if (!on) {
        stage.classList.remove("is-idle");
        if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
      } else {
        resetIdle();
      }
      if (autoScroll) scanner.scrollTop = scanner.scrollHeight;
    }

    function resetIdle() {
      stage.classList.remove("is-idle");
      if (idleTimer) clearTimeout(idleTimer);
      if (isMaximized()) {
        idleTimer = setTimeout(function () {
          if (isMaximized()) stage.classList.add("is-idle");
        }, 3500);
      }
    }

    function toggleFullscreen() {
      if (document.fullscreenElement === stage) {
        if (document.exitFullscreen) document.exitFullscreen();
        stage.classList.remove("is-max");
        syncMaxState();
        return;
      }
      if (stage.classList.contains("is-max")) {
        stage.classList.remove("is-max");
        syncMaxState();
        return;
      }
      if (stage.requestFullscreen) {
        var p = stage.requestFullscreen();
        if (p && typeof p.catch === "function") {
          p.catch(function () {
            stage.classList.add("is-max");
            syncMaxState();
          });
        }
      } else {
        stage.classList.add("is-max");
        syncMaxState();
      }
    }

    if (fsBtn) fsBtn.addEventListener("click", toggleFullscreen);
    document.addEventListener("fullscreenchange", syncMaxState);
    stage.addEventListener("mousemove", resetIdle);

    scanner.addEventListener("scroll", function () {
      var gap = scanner.scrollHeight - scanner.scrollTop - scanner.clientHeight;
      autoScroll = gap < 36;
      if (jumpBtn) jumpBtn.hidden = autoScroll;
    });
    if (jumpBtn) {
      jumpBtn.addEventListener("click", function () {
        autoScroll = true;
        jumpBtn.hidden = true;
        scanner.scrollTop = scanner.scrollHeight;
      });
    }

    document.addEventListener("keydown", function (ev) {
      var tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea" || ev.metaKey || ev.ctrlKey || ev.altKey) return;
      if (ev.key === "f" || ev.key === "F") {
        ev.preventDefault();
        toggleFullscreen();
      } else if (ev.key === " ") {
        ev.preventDefault();
        setPaused(!paused);
      } else if (ev.key === "c" || ev.key === "C") {
        if (clearBtn) clearBtn.click();
      } else if (ev.key === "1") {
        applyTheme("vt220-amber");
      } else if (ev.key === "2") {
        applyTheme("vt220-green");
      } else if (ev.key === "3") {
        applyTheme("openlook");
      } else if (ev.key === "Escape" && stage.classList.contains("is-max")) {
        stage.classList.remove("is-max");
        syncMaxState();
      }
    });

    function tagLabel(ev) {
      switch (ev.kind) {
        case "login": return "LOGIN";
        case "reject": return "REJECT";
        case "cmd": return "CMD";
        case "sql": return "PGSQL";
        case "styx": return "STYX";
        case "file": return "FILE";
        case "canary": return "CANARY";
        case "sess": return ev.alert ? "NEW-BOT" : "SESSION";
        case "conn": return ev.proto ? ev.proto + " IN" : "TCP";
        case "sys": return "SYS";
        default: return ev.proto || "REQ";
      }
    }

    function appendStructuredRow(ev, countRate) {
      var kind = ev.kind || "req";
      var row = document.createElement("div");
      row.className = "lv-row lv-kind-" + kind + (ev.alert ? " lv-alert" : "");
      row.setAttribute("data-kind", kind);
      if (!filterMatches(kind, activeFilter)) row.classList.add("is-hidden");

      var tsEl = document.createElement("span");
      tsEl.className = "lv-ts";
      var d = ev.ts ? new Date(ev.ts) : new Date();
      tsEl.textContent = isNaN(d.getTime()) ? "--:--:--" : formatLocalTime(d, "time");
      row.appendChild(tsEl);

      var tagEl = document.createElement("span");
      tagEl.className = "lv-tag";
      tagEl.textContent = tagLabel(ev);
      row.appendChild(tagEl);

      if (ev.ip) {
        var ipEl = document.createElement("a");
        ipEl.className = "lv-ip";
        ipEl.href = "/ip/" + encodeURIComponent(ev.ip);
        ipEl.textContent = ev.ip;
        row.appendChild(ipEl);
      } else {
        var ipBlank = document.createElement("span");
        ipBlank.className = "lv-ip";
        ipBlank.textContent = "-";
        row.appendChild(ipBlank);
      }

      var hostEl = document.createElement("span");
      hostEl.className = "lv-host";
      hostEl.textContent = ev.host || "";
      if (ev.os) hostEl.title = ev.os;
      row.appendChild(hostEl);

      var msgEl;
      if (ev.href && ev.href.charAt(0) === "/") {
        msgEl = document.createElement("a");
        msgEl.href = ev.href;
      } else {
        msgEl = document.createElement("span");
      }
      msgEl.className = "lv-msg";
      msgEl.textContent = ev.summary || "";
      row.appendChild(msgEl);

      scanner.appendChild(row);
      totalLines++;
      if (countRate && kind !== "sys") recentHits.push(Date.now());
      while (scanner.childNodes.length > maxLines) {
        scanner.removeChild(scanner.firstChild);
      }
      if (autoScroll) scanner.scrollTop = scanner.scrollHeight;
      updateMetrics();
    }

    var es = new EventSource("/events");
    var liveReady = false;
    es.onopen = function () {
      if (dotEl) dotEl.classList.remove("is-lost");
      if (stateEl && !paused) stateEl.textContent = "ONLINE";
    };
    es.onmessage = function (ev) {
      if (paused) return;
      var raw = ev.data || "";
      if (raw.charAt(0) === "{") {
        try {
          var parsed = JSON.parse(raw);
          if (parsed.kind === "sys") liveReady = true;
          appendStructuredRow(parsed, liveReady);
          return;
        } catch (e) {}
      }
      appendStructuredRow({
        ts: new Date().toISOString(),
        kind: "sys",
        proto: "SYS",
        summary: localizeLiveLine(raw)
      }, false);
    };
    es.onerror = function () {
      if (dotEl) dotEl.classList.add("is-lost");
      if (stateEl) stateEl.textContent = "REDIALING";
      appendStructuredRow({
        ts: new Date().toISOString(),
        kind: "sys",
        proto: "SYS",
        summary: "carrier lost — redialing..."
      }, false);
    };
  }
})();
