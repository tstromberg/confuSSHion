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

  // Live SSE police scanner (/live)
  var scanner = document.getElementById("live-scanner");
  if (scanner && typeof EventSource !== "undefined") {
    var pauseBtn = document.getElementById("live-pause");
    var paused = false;
    if (pauseBtn) {
      pauseBtn.addEventListener("click", function () {
        paused = !paused;
        pauseBtn.textContent = paused ? "resume" : "pause";
      });
    }
    var es = new EventSource("/events");
    es.onmessage = function (ev) {
      if (paused) return;
      var line = document.createElement("div");
      line.className = "tl tl-out";
      line.textContent = localizeLiveLine(ev.data);
      scanner.appendChild(line);
      while (scanner.childNodes.length > 250) {
        scanner.removeChild(scanner.firstChild);
      }
      scanner.scrollTop = scanner.scrollHeight;
    };
    es.onerror = function () {
      var line = document.createElement("div");
      line.className = "tl tl-note";
      line.textContent = "--- carrier lost, redialing ---";
      scanner.appendChild(line);
    };
  }
})();
