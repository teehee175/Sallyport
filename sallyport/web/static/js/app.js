/* Sallyport admin panel behaviour (no inline scripts; strict CSP). */
(function () {
  "use strict";

  // Confirmation prompts: <form data-confirm="..."> or <button data-confirm="...">
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    var btn = ev.submitter;
    var msg = (btn && btn.dataset.confirm) || form.dataset.confirm;
    if (msg && !window.confirm(msg)) ev.preventDefault();
  }, true);

  // Conditional sections: <div data-show-when="field=value1|value2">
  function syncConditional() {
    document.querySelectorAll("[data-show-when]").forEach(function (el) {
      var spec = el.dataset.showWhen.split("=");
      var name = spec[0], values = (spec[1] || "").split("|");
      var inputs = document.querySelectorAll('[name="' + name + '"]');
      var current = null;
      inputs.forEach(function (i) {
        if (i.type === "checkbox") { if (i.checked) current = "on"; else if (current === null) current = "off"; }
        else if (i.type === "radio") { if (i.checked) current = i.value; }
        else current = i.value;
      });
      el.hidden = values.indexOf(current) === -1;
    });
  }
  document.addEventListener("change", syncConditional);
  document.addEventListener("change", function (ev) {
    if (ev.target.matches && ev.target.matches("[data-autosubmit]")) ev.target.form.requestSubmit();
  });
  document.addEventListener("DOMContentLoaded", syncConditional);

  // Repeating rows (upstream servers): <div data-rows> ... <template> ... <button data-add-row>
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var box = document.querySelector(add.dataset.addRow);
      var tpl = box.querySelector("template");
      box.insertBefore(tpl.content.cloneNode(true), tpl);
      ev.preventDefault();
    }
    var del = ev.target.closest("[data-del-row]");
    if (del) {
      var row = del.closest(".row");
      var box2 = row.parentNode;
      if (box2.querySelectorAll(".row:not(.head)").length > 1) row.remove();
      else row.querySelectorAll("input").forEach(function (i) { i.value = ""; });
      ev.preventDefault();
    }
    var tab = ev.target.closest(".tabs a[href^='#']");
    if (tab) {
      ev.preventDefault();
      showTab(tab.getAttribute("href").slice(1));
      history.replaceState(null, "", tab.getAttribute("href"));
    }
  });

  // Hash tabs: <div class="tabs"><a href="#x"> + <section data-tab="x">
  function showTab(name) {
    var panes = document.querySelectorAll("[data-tab]");
    if (!panes.length) return;
    var found = false;
    panes.forEach(function (p) { if (p.dataset.tab === name) found = true; });
    if (!found) name = panes[0].dataset.tab;
    panes.forEach(function (p) { p.hidden = p.dataset.tab !== name; });
    document.querySelectorAll(".tabs a[href^='#']").forEach(function (a) {
      a.classList.toggle("active", a.getAttribute("href") === "#" + name);
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    showTab((location.hash || "").slice(1));
  });

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  window.spEsc = esc;

  // Job output polling: <pre data-job="ID">
  document.addEventListener("DOMContentLoaded", function () {
    var pre = document.querySelector("[data-job]");
    if (!pre) return;
    var id = pre.dataset.job, badge = document.querySelector("[data-job-status]");
    function tick() {
      fetch("/api/jobs/" + id, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        pre.textContent = j.output || "(waiting for output…)";
        pre.scrollTop = pre.scrollHeight;
        if (badge) {
          badge.textContent = j.status;
          badge.className = "badge " + (j.status === "success" ? "ok" : j.status === "failed" ? "err" : "info");
        }
        if (!j.finished) setTimeout(tick, 1500);
        else document.querySelectorAll("[data-job-done]").forEach(function (e) { e.hidden = false; });
      }).catch(function () { setTimeout(tick, 4000); });
    }
    tick();
  });

  // Update progress: <pre data-update-log data-running> follows the runner, then reloads the page.
  document.addEventListener("DOMContentLoaded", function () {
    var pre = document.querySelector("[data-update-log][data-running]");
    if (!pre) return;
    function tick() {
      fetch("/api/update/status", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        if (j.log && j.log.length) { pre.textContent = j.log.join("\n"); pre.scrollTop = pre.scrollHeight; }
        if (j.running) setTimeout(tick, 2000);
        else window.location.reload();
      }).catch(function () { setTimeout(tick, 4000); });
    }
    setTimeout(tick, 2000);
  });

  // Config preview: <div data-preview>
  function colourDiff(text) {
    return text.split("\n").map(function (l) {
      var c = l.startsWith("+++") || l.startsWith("---") ? "hunk" : l.startsWith("+") ? "add" :
        l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : "";
      return c ? '<span class="' + c + '">' + esc(l) + "</span>" : esc(l);
    }).join("\n");
  }
  document.addEventListener("DOMContentLoaded", function () {
    var box = document.querySelector("[data-preview]");
    if (!box) return;
    fetch("/api/config/preview", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (p) {
      if (!p.ok) { box.innerHTML = '<div class="alert error">' + esc(p.error) + "</div>"; return; }
      var html = "";
      var pending = box.dataset.pending === "1";
      var heading = document.querySelector("[data-preview-heading]");
      if (heading) {
        heading.textContent = pending ? "Pending changes" :
          (p.changed.length ? "No pending edits — the live files differ from a fresh render" : "Live configuration is up to date");
      }
      html += '<p><span class="badge ' + (p.test_ok ? "ok" : "err") + '">nginx -t ' + (p.test_ok ? "passes" : "fails") +
        "</span> &nbsp;" + (p.changed.length ? p.changed.length + " file(s) differ from the live config" : "no differences") + "</p>";
      if (!pending && p.changed.length) {
        html += '<p class="muted">Usually an expired ban or a refreshed geo table that has not been reloaded yet. Applying is safe.</p>';
      }
      if (!p.test_ok) html += '<pre class="out">' + esc(p.test_output) + "</pre>";
      if (p.warnings.length) {
        html += '<div class="alert warning"><strong>Warnings</strong><ul>' +
          p.warnings.map(function (w) { return "<li>" + esc(w) + "</li>"; }).join("") + "</ul></div>";
      }
      if (p.diff) html += '<pre class="out diff">' + colourDiff(p.diff) + "</pre>";
      box.innerHTML = html;
      var btn = document.querySelector("[data-apply-btn]");
      if (btn && !p.test_ok) { btn.disabled = true; btn.title = "Fix the errors above first"; }
    }).catch(function (e) { box.innerHTML = '<div class="alert error">Preview failed: ' + esc(e) + "</div>"; });
  });

  // System status widget: <div data-status>
  document.addEventListener("DOMContentLoaded", function () {
    var box = document.querySelector("[data-status]");
    if (!box) return;
    fetch("/api/status", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (res) {
      if (!res.ok) { box.innerHTML = '<span class="badge err">agent unreachable</span> <small>' + esc(res.error) + "</small>"; return; }
      var s = res.status;
      function item(label, ok, text) {
        return '<div><span class="dot ' + (ok ? "ok" : "err") + '"></span> <strong>' + esc(label) + "</strong> " +
          '<small class="muted">' + esc(text) + "</small></div>";
      }
      var conflicts = (s.conflicting_services || []).filter(function (c) { return c.active === "active"; });
      box.innerHTML = [
        item("nginx", s.nginx.active, s.nginx.version),
        item("SELinux", s.selinux === "Enforcing", s.selinux),
        item("firewalld", s.firewalld, s.firewalld ? "running" : "not running"),
        item("Geo database", s.geo.available, s.geo.available ? ((s.geo.meta.country_csv || {}).month || "") : "not downloaded"),
        item("Conflicting services", conflicts.length === 0, conflicts.length ? conflicts.map(function (c) { return c.name; }).join(", ") + " running" : "none running"),
        item("SELinux denials (today)", (s.denials || []).length === 0, String((s.denials || []).length)),
      ].join("");
    }).catch(function () { box.innerHTML = '<span class="badge err">status unavailable</span>'; });
  });

  // Mobile navigation toggle.
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest("[data-nav-toggle]");
    if (!t) return;
    var side = document.getElementById("side");
    var open = side.classList.toggle("open");
    t.setAttribute("aria-expanded", open ? "true" : "false");
  });

  // Country chips: <span data-cc="AU"> gets a tooltip, <span data-ccname="AU"> the full name.
  var regionNames = null;
  try { regionNames = new Intl.DisplayNames([navigator.language || "en"], { type: "region" }); } catch (e) { regionNames = null; }
  function countryName(cc) {
    if (!regionNames || !cc || cc.length !== 2) return "";
    try { return regionNames.of(cc.toUpperCase()) || ""; } catch (e) { return ""; }
  }
  window.spCountryName = countryName;
  function fillCountries(root) {
    (root || document).querySelectorAll("[data-cc]").forEach(function (el) {
      if (!el.title) el.title = countryName(el.dataset.cc);
    });
    (root || document).querySelectorAll("[data-ccname]").forEach(function (el) {
      if (!el.textContent) el.textContent = countryName(el.dataset.ccname) || el.dataset.ccname;
    });
  }
  window.spFillCountries = fillCountries;
  document.addEventListener("DOMContentLoaded", function () { fillCountries(document); });

  // Expandable log rows: <tr class="row-main" data-detail="id"> toggles <tr id="id" hidden>.
  document.addEventListener("click", function (ev) {
    var row = ev.target.closest("tr[data-detail]");
    if (!row || ev.target.closest("a, button, input, select")) return;
    var detail = document.getElementById(row.dataset.detail);
    if (!detail) return;
    detail.hidden = !detail.hidden;
    row.classList.toggle("open", !detail.hidden);
  });

  // Width bars rendered server-side: <span data-w="42">
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll(".bar [data-w]").forEach(function (b) { b.style.width = b.dataset.w + "%"; });
  });

  // Copy buttons: <button data-copy="#selector">
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("[data-copy]");
    if (!b) return;
    var el = document.querySelector(b.dataset.copy);
    if (el && navigator.clipboard) navigator.clipboard.writeText(el.textContent.trim());
    b.textContent = "Copied";
  });
})();
