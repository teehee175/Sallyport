/* Analytics and dashboard: one time-series chart (vendored Chart.js) and ranked tables. */
(function () {
  "use strict";
  var esc = window.spEsc;
  var css = getComputedStyle(document.documentElement);
  function v(name, fallback) { return (css.getPropertyValue(name) || fallback).trim(); }
  // Colour follows the series, never its rank.
  var C = {
    humans: v("--series-1", "#2a78d6"), bots: v("--series-2", "#eda100"), blocked: v("--status-critical", "#d03b3b"),
    surface: v("--panel", "#ffffff"), ink: v("--muted", "#64748b"), grid: v("--grid", "#e8ecf1"),
  };
  if (window.Chart) {
    Chart.defaults.color = C.ink;
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    Chart.defaults.plugins.legend.labels.boxWidth = 10;
    Chart.defaults.plugins.legend.labels.boxHeight = 10;
  }
  var charts = {};

  function fmt(n) {
    n = Number(n || 0);
    if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
    if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
    return n.toLocaleString();
  }
  function compact(n) { return n >= 1000 ? (n / 1000).toFixed(n % 1000 ? 1 : 0) + "K" : String(n); }
  function bytes(n) {
    n = Number(n || 0);
    var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n.toFixed(0)) + " " + u[i];
  }
  function label(t, bucket) {
    var d = new Date(t);
    if (bucket >= 43200) return d.toLocaleDateString([], { month: "short", day: "numeric" }) + (bucket < 86400 ? " " + d.getHours() + "h" : "");
    if (bucket >= 3600) return d.toLocaleDateString([], { weekday: "short" }) + " " + String(d.getHours()).padStart(2, "0") + ":00";
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  function cc(code, full) {
    if (!code) return '<span class="cc cc-none">--</span>';
    var name = window.spCountryName ? window.spCountryName(code) : "";
    return '<span class="cc" title="' + esc(name) + '">' + esc(code) + "</span>" + (full ? " " + esc(name || code) : "");
  }

  var KEYS = ["humans", "bots", "blocked"];
  function seriesChart(id, series, bucket) {
    var el = document.getElementById(id);
    if (!el || !window.Chart) return;
    if (charts[id]) charts[id].destroy();
    function isTop(ctx) {
      // Round only the topmost non-empty segment of each stack (square at the baseline).
      var row = series[ctx.dataIndex];
      if (!row) return false;
      for (var k = ctx.datasetIndex + 1; k < KEYS.length; k++) if (row[KEYS[k]]) return false;
      return true;
    }
    var datasets = KEYS.map(function (key) {
      return {
        label: key.charAt(0).toUpperCase() + key.slice(1),
        data: series.map(function (r) { return r[key]; }),
        backgroundColor: C[key],
        borderColor: C.surface,
        borderWidth: { top: 2, right: 0, bottom: 0, left: 0 },   // 2px surface gap between segments
        borderSkipped: false,
        borderRadius: function (ctx) { return isTop(ctx) ? { topLeft: 4, topRight: 4 } : 0; },
        maxBarThickness: 24,
        stack: "s",
      };
    });
    charts[id] = new Chart(el, {
      type: "bar",
      data: { labels: series.map(function (r) { return label(r.t, bucket); }), datasets: datasets },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        interaction: { mode: "index", intersect: false },
        scales: {
          x: { stacked: true, grid: { display: false }, border: { color: C.grid }, ticks: { maxTicksLimit: 12, maxRotation: 0 } },
          y: { stacked: true, beginAtZero: true, grid: { color: C.grid }, border: { display: false },
               ticks: { maxTicksLimit: 6, callback: function (val) { return compact(val); } } },
        },
        plugins: { legend: { position: "top", align: "end" }, tooltip: { mode: "index", intersect: false } },
      },
    });
    var tbl = document.querySelector('[data-series-table="' + id + '"]');
    if (tbl) {
      tbl.innerHTML = '<table class="table-compact"><thead><tr><th>Period</th><th class="num">Humans</th><th class="num">Bots</th>' +
        '<th class="num">Blocked</th><th class="num">5xx</th></tr></thead><tbody>' +
        series.map(function (r) {
          return "<tr><td>" + esc(label(r.t, bucket)) + '</td><td class="num">' + fmt(r.humans) + '</td><td class="num">' +
            fmt(r.bots) + '</td><td class="num">' + fmt(r.blocked) + '</td><td class="num">' + fmt(r.errors) + "</td></tr>";
        }).join("") + "</tbody></table>";
    }
  }

  // cols: [{h, f(row) -> html, num, title(row)}]; the first column is the truncating one.
  function rank(id, rows, cols) {
    var el = document.getElementById(id);
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = '<div class="rank-empty">No data in this range</div>'; return; }
    var max = Math.max.apply(null, rows.map(function (r) { return r.n || 0; })) || 1;
    var head = "<tr>" + cols.map(function (c, i) {
      return '<th class="' + (c.num ? "num" : "") + '">' + esc(c.h) + "</th>";
    }).join("") + '<th class="barcell"><span class="sr-only">Share</span></th></tr>';
    var body = rows.map(function (r) {
      return "<tr>" + cols.map(function (c, i) {
        var html = c.f ? c.f(r) : esc(r.key);
        var title = i === 0 ? ' title="' + esc(String(c.title ? c.title(r) : (r.key == null ? "" : r.key))) + '"' : "";
        return '<td class="' + (c.num ? "num" : (i === 0 ? "truncate" : "nowrap")) + '"' + title + ">" + html + "</td>";
      }).join("") + '<td class="barcell"><div class="bar"><span data-w="' + Math.round(100 * (r.n || 0) / max) + '"></span></div></td></tr>';
    }).join("");
    el.innerHTML = '<div class="table-wrap"><table class="table-compact"><thead>' + head + "</thead><tbody>" + body + "</tbody></table></div>";
    // Inline style attributes are blocked by the CSP; set widths through the CSSOM.
    el.querySelectorAll("[data-w]").forEach(function (b) { b.style.width = b.dataset.w + "%"; });
  }
  var N = { h: "Requests", num: true, f: function (r) { return fmt(r.n); } };
  var IPS = { h: "IPs", num: true, f: function (r) { return fmt(r.ips); } };
  function col(h, f, title) { return { h: h, f: f, title: title }; }
  function ipLink(r) { return '<a href="/traffic/ip/' + encodeURIComponent(r.ip) + '">' + esc(r.ip) + "</a>"; }
  var STATUS = { 200: "2xx success", 300: "3xx redirect", 400: "4xx client error", 500: "5xx server error", 100: "1xx", 0: "no response" };

  function renderAnalytics(d) {
    var s = d.summary || {};
    function set(id, text) { var el = document.getElementById(id); if (el) el.textContent = text; }
    set("k-requests", fmt(s.requests));
    set("k-visitors", fmt(s.visitors));
    set("k-bots", s.requests ? Math.round(100 * s.bot_requests / s.requests) + "%" : "0%");
    set("k-blocked", fmt(s.blocked));
    set("k-errors", s.requests ? (100 * s.errors_5xx / s.requests).toFixed(2) + "%" : "0%");
    set("k-p95", s.p95 != null ? Math.round(s.p95 * 1000) + " ms" : "—");
    set("k-bytes", bytes(s.bytes) + " served");
    set("k-ips", fmt(s.unique_ips) + " unique IPs");
    seriesChart("c-series", d.series || [], d.bucket);

    rank("t-status", d.status || [], [col("Status", function (r) { return esc(STATUS[r.key] || r.key); }), N]);
    rank("t-blocked", d.blocked || [], [col("Reason"), N]);
    rank("t-devices", d.devices || [], [col("Device"), N]);
    rank("t-browsers", d.browsers || [], [col("Browser"), N]);
    rank("t-os", d.os || [], [col("Operating system"), N]);
    rank("t-countries", d.countries || [], [col("Country", function (r) { return cc(r.key, true); },
      function (r) { return (window.spCountryName && window.spCountryName(r.key)) || r.key; }), N, IPS]);
    rank("t-cities", d.cities || [], [col("City", function (r) { return cc(r.country) + " " + esc(r.key); }), N, IPS]);
    rank("t-paths", d.paths || [], [col("Page"), N]);
    rank("t-referrers", d.referrers || [], [col("Referrer"), N]);
    rank("t-hosts", d.hosts || [], [col("Host"), N, IPS]);
    rank("t-asns", d.asns || [], [col("Network"), N, IPS]);
    rank("t-bots", d.bots || [], [col("Bot"), N]);
    rank("t-botcats", d.bot_categories || [], [col("Category"), N]);
    rank("t-langs", d.languages || [], [col("Language"), N]);
    rank("t-entry", d.entry || [], [col("Entry point", function (r) { return r.key === "tunnel" ? "Cloudflare Tunnel" : "Direct"; }), N, IPS]);
    rank("t-tls", d.tls || [], [col("TLS version"), N]);
    rank("t-ips", d.ips || [], [
      col("Client", function (r) { return ipLink(r) + ' <span class="muted">' + esc(r.as_org || "") + "</span>"; },
        function (r) { return r.ip + " " + (r.as_org || ""); }),
      { h: "Country", f: function (r) { return cc(r.country); } },
      { h: "Bot score", num: true, f: function (r) { return r.bot ? '<span class="badge warn">' + r.score + "</span>" : String(r.score || 0); } },
      N,
    ]);
    rank("t-latency", d.latency || [], [
      col("Host"),
      { h: "p50", num: true, f: function (r) { return r.p50 != null ? Math.round(r.p50 * 1000) + " ms" : "—"; } },
      { h: "p95", num: true, f: function (r) { return r.p95 != null ? Math.round(r.p95 * 1000) + " ms" : "—"; } },
      N,
    ]);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var root = document.querySelector("[data-analytics]");
    if (root) {
      var form = document.getElementById("analytics-filter");
      var load = function () {
        var q = new URLSearchParams(new FormData(form)).toString();
        history.replaceState(null, "", "/analytics?" + q);
        root.classList.add("loading");   // hold the previous render while refetching
        fetch("/api/analytics?" + q, { credentials: "same-origin" }).then(function (r) { return r.json(); })
          .then(function (d) { renderAnalytics(d); root.classList.remove("loading"); })
          .catch(function (e) { root.classList.remove("loading"); root.insertAdjacentHTML("afterbegin", '<div class="alert error">Failed to load: ' + esc(e) + "</div>"); });
      };
      form.addEventListener("change", load);
      load();
    }
    var dash = document.getElementById("dash-data");
    if (dash) {
      var d = JSON.parse(dash.textContent);
      seriesChart("c-dash-series", d.series || [], 3600);
    }
  });
})();
