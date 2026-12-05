// The docs site's search: a fuzzy match over search.json, ranked as
// Lantern's database search ranks (a contiguous match beats a scattered one,
// a name beats a brief, the kinds the project's vocabulary boosts first).
(function () {
  "use strict";
  var root = window.DOC_ROOT || "";
  var input = document.getElementById("search");
  var list = document.getElementById("results");
  var index = null;
  var active = -1;

  function score(query, text) {
    if (!query) return 1;
    var q = query.toLowerCase(), t = text.toLowerCase();
    var at = t.indexOf(q);
    if (at >= 0) {
      var s = 1000 - Math.min(at, 200) - Math.min(t.length, 200) / 4;
      if (at === 0 || !/[a-z0-9]/.test(t[at - 1])) s += 300;
      if (t.length === q.length) s += 500;
      return s;
    }
    var s2 = 0, ti = 0;
    for (var i = 0; i < q.length; i++) {
      var found = t.indexOf(q[i], ti);
      if (found < 0) return 0;
      s2 += found === ti ? 8 : 2;
      if (found === 0 || !/[a-z0-9]/.test(t[found - 1])) s2 += 6;
      ti = found + 1;
    }
    return Math.max(1, s2);
  }

  var boost = { page: 400, module: 200, "export": 100, namespace: 100, type: 300, "class": 300, method: 50, "function": 150, macro: 50, "enum": 100, enumerator: -200, command: 300 };

  function search(query) {
    var out = [];
    for (var i = 0; i < index.length; i++) {
      var e = index[i];
      var s = Math.max(score(query, e.n) * 4, score(query, e.d) * 4);
      if (!s && query.length >= 3 && score(query, e.b) > 900) s = 300;
      if (!s) continue;
      s += boost[e.c] || 0;
      if (!e.b) s -= 100;
      out.push([s, e]);
    }
    out.sort(function (a, b) { return b[0] - a[0]; });
    return out.slice(0, 40).map(function (p) { return p[1]; });
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
  }

  function render(results) {
    active = -1;
    list.innerHTML = results.map(function (e) {
      return '<li><a href="' + root + e.p + '"><span class="kind">' + escapeHtml(e.k) + "</span>" + escapeHtml(e.d) +
        (e.b ? '<span class="brief">' + escapeHtml(e.b) + "</span>" : "") + "</a></li>";
    }).join("");
    list.hidden = results.length === 0;
  }

  function load(then) {
    if (index) return then();
    fetch(root + "search.json").then(function (r) { return r.json(); }).then(function (data) { index = data; then(); })
      .catch(function () { index = []; then(); });
  }

  input.addEventListener("input", function () {
    var q = input.value.trim();
    if (!q) { list.hidden = true; return; }
    load(function () { render(search(q)); });
  });
  input.addEventListener("keydown", function (ev) {
    var items = list.querySelectorAll("li");
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      if (!items.length) return;
      ev.preventDefault();
      if (active >= 0) items[active].classList.remove("active");
      active = (active + (ev.key === "ArrowDown" ? 1 : items.length - 1)) % items.length;
      items[active].classList.add("active");
      items[active].scrollIntoView({ block: "nearest" });
    } else if (ev.key === "Enter") {
      var pick = items[Math.max(active, 0)];
      if (pick) window.location.href = pick.querySelector("a").href;
    } else if (ev.key === "Escape") {
      list.hidden = true;
      input.blur();
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "/" && document.activeElement !== input) { ev.preventDefault(); input.focus(); }
  });
  document.addEventListener("click", function (ev) {
    if (!list.contains(ev.target) && ev.target !== input) list.hidden = true;
  });
})();
