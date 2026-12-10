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
    var scopeEl = document.getElementById("live-scope");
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
    var activeIP = "";
    var activeHost = "";
    var totalLines = 0;
    var recentHits = [];
    var autoScroll = true;
    var idleTimer = null;
    var maxLines = 400;

    try {
      var initParams = new URLSearchParams(window.location.search);
      if (initParams.get("ip")) activeIP = initParams.get("ip");
      if (initParams.get("host")) activeHost = initParams.get("host");
    } catch (e) {}

    function filterMatches(kind, scope, filter, ip, host) {
      if (kind === "sys") return !activeIP && !activeHost;
      if (activeIP && ip !== activeIP) return false;
      if (activeHost && host !== activeHost) return false;
      if (filter === "all") return true;
      if (kind === "resp") return scope === filter || (!scope && filter === "net");
      if (filter === "net") return kind === "conn" || kind === "req";
      if (filter === "auth") return kind === "login" || kind === "reject";
      if (filter === "cmds") return kind === "cmd" || kind === "sql" || kind === "redis" || kind === "styx";
      if (filter === "loot") return kind === "file" || kind === "canary" || kind === "sess";
      return true;
    }

    function updateMetrics() {
      var now = Date.now();
      while (recentHits.length && now - recentHits[0] > 60000) {
        recentHits.shift();
      }
      if (countEl) {
        if (activeIP || activeHost || activeFilter !== "all") {
          var vis = 0;
          var rows = scanner.children;
          for (var i = 0; i < rows.length; i++) {
            if (!rows[i].classList.contains("is-hidden")) vis++;
          }
          countEl.textContent = vis + " / " + totalLines + " lines";
        } else {
          countEl.textContent = totalLines + " lines";
        }
      }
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

    function renderScopeBar() {
      if (!scopeEl) return;
      while (scopeEl.firstChild) scopeEl.removeChild(scopeEl.firstChild);
      if (!activeIP && !activeHost) {
        scopeEl.hidden = true;
        return;
      }
      scopeEl.hidden = false;
      var lbl = document.createElement("span");
      lbl.textContent = "FILTERED:";
      scopeEl.appendChild(lbl);

      if (activeIP) {
        var ipChip = document.createElement("span");
        ipChip.className = "lv-chip";
        var ipTxt = document.createElement("span");
        ipTxt.textContent = "ip=" + activeIP;
        ipChip.appendChild(ipTxt);
        var ipLink = document.createElement("a");
        ipLink.href = "/ip/" + encodeURIComponent(activeIP);
        ipLink.target = "_blank";
        ipLink.rel = "noopener";
        ipLink.textContent = "profile ↗";
        ipChip.appendChild(ipLink);
        var ipX = document.createElement("button");
        ipX.type = "button";
        ipX.setAttribute("aria-label", "Clear IP filter");
        ipX.textContent = "×";
        ipX.addEventListener("click", function () { setScope("", activeHost); });
        ipChip.appendChild(ipX);
        scopeEl.appendChild(ipChip);
      }

      if (activeHost) {
        var hostChip = document.createElement("span");
        hostChip.className = "lv-chip";
        var hostTxt = document.createElement("span");
        hostTxt.textContent = "host=" + activeHost;
        hostChip.appendChild(hostTxt);
        var hostLink = document.createElement("a");
        hostLink.href = "/host/" + encodeURIComponent(activeHost);
        hostLink.target = "_blank";
        hostLink.rel = "noopener";
        hostLink.textContent = "host ↗";
        hostChip.appendChild(hostLink);
        var hostX = document.createElement("button");
        hostX.type = "button";
        hostX.setAttribute("aria-label", "Clear host filter");
        hostX.textContent = "×";
        hostX.addEventListener("click", function () { setScope(activeIP, ""); });
        hostChip.appendChild(hostX);
        scopeEl.appendChild(hostChip);
      }

      var clrAll = document.createElement("button");
      clrAll.type = "button";
      clrAll.className = "lv-scope-clear";
      clrAll.textContent = "show all";
      clrAll.addEventListener("click", function () { setScope("", ""); });
      scopeEl.appendChild(clrAll);
    }

    function refreshRowVisibility() {
      var rows = scanner.children;
      for (var r = 0; r < rows.length; r++) {
        var row = rows[r];
        var rk = row.getAttribute("data-kind") || "sys";
        var rscope = row.getAttribute("data-scope") || "";
        var rip = row.getAttribute("data-ip") || "";
        var rhost = row.getAttribute("data-host") || "";
        row.classList.toggle("is-hidden", !filterMatches(rk, rscope, activeFilter, rip, rhost));
        var ipBtn = row.querySelector(".lv-ip");
        if (ipBtn) ipBtn.classList.toggle("is-scoped", !!activeIP && rip === activeIP);
        var hostBtn = row.querySelector(".lv-host");
        if (hostBtn) hostBtn.classList.toggle("is-scoped", !!activeHost && rhost === activeHost);
      }
      renderScopeBar();
      updateMetrics();
      if (autoScroll) scanner.scrollTop = scanner.scrollHeight;
    }

    function setScope(nextIP, nextHost) {
      activeIP = nextIP || "";
      activeHost = nextHost || "";
      refreshRowVisibility();
    }

    function applyFilter(name) {
      activeFilter = name || "all";
      for (var i = 0; i < filterBtns.length; i++) {
        var match = filterBtns[i].getAttribute("data-live-filter") === activeFilter;
        filterBtns[i].classList.toggle("is-active", match);
      }
      refreshRowVisibility();
    }
    renderScopeBar();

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
      } else if (ev.key === "Escape") {
        if (stage.classList.contains("is-max")) {
          stage.classList.remove("is-max");
          syncMaxState();
        } else if (activeIP || activeHost) {
          setScope("", "");
        }
      }
    });

    function eventDir(ev) {
      if (ev.dir === "in" || ev.dir === "out") return ev.dir;
      if (ev.kind === "resp") return "out";
      if (ev.kind === "sys" || ev.kind === "sess") return "";
      return "in";
    }

    function tagLabel(ev) {
      switch (ev.kind) {
        case "login": return "LOGIN";
        case "reject": return "REJECT";
        case "cmd": return "CMD";
        case "sql": return "PGSQL";
        case "styx": return "STYX";
        case "redis": return "REDIS";
        case "resp": return ev.proto || "RESP";
        case "file": return "FILE";
        case "canary": return "CANARY";
        case "sess": return ev.alert ? "NEW-BOT" : "SESSION";
        case "conn": return ev.proto || "TCP";
        case "sys": return "SYS";
        default: return ev.proto || "REQ";
      }
    }

    function examineLabel(href) {
      if (href.indexOf("/file/") === 0) return "file ↗";
      if (href.indexOf("/canaries") === 0) return "canary ↗";
      return "examine ↗";
    }

    function appendStructuredRow(ev, countRate) {
      var kind = ev.kind || "req";
      var dir = eventDir(ev);
      var scope = ev.scope || "";
      var evIP = ev.ip || "";
      var evHost = ev.host || "";
      var row = document.createElement("div");
      row.className = "lv-row lv-kind-" + kind + (dir ? " lv-dir-" + dir : "") + (ev.alert ? " lv-alert" : "");
      row.setAttribute("data-kind", kind);
      if (dir) row.setAttribute("data-dir", dir);
      if (scope) row.setAttribute("data-scope", scope);
      if (evIP) row.setAttribute("data-ip", evIP);
      if (evHost) row.setAttribute("data-host", evHost);
      if (!filterMatches(kind, scope, activeFilter, evIP, evHost)) row.classList.add("is-hidden");

      var tsEl = document.createElement("span");
      tsEl.className = "lv-ts";
      var d = ev.ts ? new Date(ev.ts) : new Date();
      tsEl.textContent = isNaN(d.getTime()) ? "--:--:--" : formatLocalTime(d, "time");
      row.appendChild(tsEl);

      var tagEl = document.createElement("span");
      tagEl.className = "lv-tag";
      tagEl.textContent = tagLabel(ev);
      row.appendChild(tagEl);

      if (evIP) {
        var ipBtn = document.createElement("button");
        ipBtn.type = "button";
        ipBtn.className = "lv-ip" + (activeIP === evIP ? " is-scoped" : "");
        ipBtn.textContent = evIP;
        ipBtn.title = "Filter live stream to IP " + evIP;
        ipBtn.addEventListener("click", function () {
          setScope(activeIP === evIP ? "" : evIP, activeHost);
        });
        row.appendChild(ipBtn);
      } else {
        var ipBlank = document.createElement("span");
        ipBlank.className = "lv-ip lv-ip-none";
        ipBlank.textContent = "-";
        row.appendChild(ipBlank);
      }

      var dirEl = document.createElement("span");
      dirEl.className = "lv-dir" + (dir ? " lv-dir-" + dir : " lv-dir-none");
      dirEl.textContent = dir === "in" ? "\u2192" : dir === "out" ? "\u2190" : "\u00b7";
      var dirLabel = dir === "in" ? "Incoming (client to honeypot)" : dir === "out" ? "Outgoing (honeypot to client)" : "Session or system event";
      dirEl.title = dirLabel;
      dirEl.setAttribute("aria-label", dirLabel);
      row.appendChild(dirEl);

      if (evHost) {
        var hostBtn = document.createElement("button");
        hostBtn.type = "button";
        hostBtn.className = "lv-host" + (activeHost === evHost ? " is-scoped" : "");
        hostBtn.textContent = evHost;
        hostBtn.title = (ev.os ? ev.os + " — " : "") + "Filter live stream to host " + evHost;
        hostBtn.addEventListener("click", function () {
          setScope(activeIP, activeHost === evHost ? "" : evHost);
        });
        row.appendChild(hostBtn);
      } else {
        var hostBlank = document.createElement("span");
        hostBlank.className = "lv-host lv-host-none";
        hostBlank.textContent = "";
        row.appendChild(hostBlank);
      }

      var msgEl = document.createElement("span");
      msgEl.className = "lv-msg";
      msgEl.textContent = ev.summary || "";
      row.appendChild(msgEl);

      if (ev.href && ev.href.charAt(0) === "/") {
        var exEl = document.createElement("a");
        exEl.className = "lv-examine";
        exEl.href = ev.href;
        exEl.target = "_blank";
        exEl.rel = "noopener";
        exEl.textContent = examineLabel(ev.href);
        exEl.title = "Open " + ev.href + " in new tab";
        row.appendChild(exEl);
      }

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
