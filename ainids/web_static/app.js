/* AI-NIDS dashboard.
 *
 * SECURITY RULE: alert text comes from network packets, so an attacker controls it. This file never builds
 * HTML from data: every value is inserted with textContent / createTextNode / setAttribute on SVG, never
 * innerHTML, insertAdjacentHTML, document.write or eval. (A unit test checks that.) The Content-Security-Policy
 * also forbids inline scripts, so a hostile payload cannot run even if it slipped through.
 *
 * Two modes (set on <body data-mode>): "live" talks to /api/* of the local server, "static" reads data/*.json
 * from a snapshot (used for the GitHub Pages demo).
 */
"use strict";
(function () {
  var STATIC = document.body.getAttribute("data-mode") === "static";
  var TOKEN = new URLSearchParams(location.search).get("token");
  var SVGNS = "http://www.w3.org/2000/svg";
  var state = { timeline: null, run: "", paused: false, sev: "all", search: "", expanded: {}, alerts: [], runsSig: "", alertsSig: "", live: false };
  var SRC_LABEL = { signature: "signature", behavior: "behaviour", ml_rf: "ML forest", ml_iforest: "ML anomaly" };

  // ---------------------------------------------------------------- small helpers
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function svg(tag, attrs) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, String(attrs[k]));
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function fmt(n) { return Number(n || 0).toLocaleString(); }
  function bytes(n) {
    var u = ["B", "KB", "MB", "GB", "TB"], i = 0; n = Number(n || 0);
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : String(n)) + " " + u[i];
  }
  function clock(ts) { return new Date(ts * 1000).toLocaleTimeString([], { hour12: false }); }
  function when(ts) { return new Date(ts * 1000).toLocaleString([], { hour12: false }); }
  function pct(x) { return (100 * Number(x || 0)).toFixed(1) + "%"; }
  function num4(x) { return x === null || x === undefined ? "n/a" : Number(x).toFixed(4); }

  function getJson(name, query) {
    var url = "data/" + name + ".json";
    if (!STATIC) {
      var q = new URLSearchParams(query || {}).toString();
      url = "api/" + name + (q ? "?" + q : "");
    }
    return fetch(url, { headers: TOKEN ? { "X-Token": TOKEN } : {}, cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(name + ": HTTP " + r.status);
      return r.json();
    });
  }

  // ---------------------------------------------------------------- charts
  function stackedBars(container, tl, series, label) {
    clear(container);
    var b = tl.buckets;
    if (!b || !b.length) { container.appendChild(el("p", "empty", "No data yet.")); return; }
    var W = Math.max(280, Math.floor(container.clientWidth || 760)), H = 112, L = 34, B = 16, T = 6, max = 1;  // real pixel width: text stays readable on phones
    b.forEach(function (x) {
      var s = 0; series.forEach(function (k) { s += x[k.key]; });
      if (s > max) max = s;
    });
    var root = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": label });
    root.appendChild(svg("line", { x1: L, x2: W, y1: H - B, y2: H - B, "class": "grid-line" }));
    root.appendChild(svg("line", { x1: L, x2: W, y1: T, y2: T, "class": "grid-line" }));
    [[String(max), T + 8], ["0", H - B]].forEach(function (a) {
      var t = svg("text", { x: L - 4, y: a[1], "text-anchor": "end", "class": "axis" });
      t.textContent = a[0];
      root.appendChild(t);
    });
    var bw = (W - L - 2) / b.length;
    b.forEach(function (x, i) {
      var y = H - B, tip = [];
      series.forEach(function (k) {
        var v = x[k.key];
        tip.push(k.key + ": " + v);
        if (v <= 0) return;
        var h = (v / max) * (H - B - T);
        y -= h;
        var r = svg("rect", { x: L + i * bw + 1, y: y, width: Math.max(bw - 2, 1), height: h, "class": k.cls });
        var title = svg("title", {});
        title.textContent = clock(x.t) + "  " + tip.join(", ");
        r.appendChild(title);
        root.appendChild(r);
      });
    });
    [[L, "start", clock(tl.start)], [W, "end", clock(tl.end)]].forEach(function (a) {
      var t = svg("text", { x: a[0], y: H - 3, "text-anchor": a[1], "class": "axis" });
      t.textContent = a[2];
      root.appendChild(t);
    });
    container.appendChild(root);
  }

  function barList(container, entries, emptyText) {
    clear(container);
    entries = entries.filter(function (e) { return e.value > 0; });
    if (!entries.length) { container.appendChild(el("p", "empty", emptyText || "Nothing yet.")); return; }
    var total = 0, max = 0;
    entries.forEach(function (e) { total += e.value; if (e.value > max) max = e.value; });
    var grid = el("div", "bl");
    entries.forEach(function (e) {
      grid.appendChild(el("span", "name", e.name));
      var s = svg("svg", { "class": "hbar", viewBox: "0 0 100 9", preserveAspectRatio: "none", "aria-hidden": "true" });
      s.appendChild(svg("rect", { "class": "bg", x: 0, y: 0, width: 100, height: 9, rx: 2 }));
      s.appendChild(svg("rect", { "class": e.cls || "c-accent", x: 0, y: 0, width: Math.max(1.5, 100 * e.value / max), height: 9, rx: 2 }));
      grid.appendChild(s);
      grid.appendChild(el("span", "val", fmt(e.value) + (e.showPct ? "  " + (100 * e.value / total).toFixed(0) + "%" : "")));
    });
    container.appendChild(grid);
  }

  // ---------------------------------------------------------------- sections
  function renderKpis(s) {
    var box = $("kpis"); clear(box);
    var t = s.totals, v = s.verdicts || {};
    var cards = [
      ["Packets analysed", fmt(t.packets), s.live ? fmt(Math.round(t.pps)) + " packets/s now" : bytes(t.bytes), ""],
      ["Flows tracked", fmt(t.flows), s.live ? fmt(t.active_flows) + " active" : "finished conversations", ""],
      ["Alerts", fmt(t.alert_rows), fmt(t.alert_events) + " events (repeats merged)", ""],
      ["High severity", fmt(s.by_severity.high), "needs attention first", s.by_severity.high ? "high" : ""],
      ["ML flagged flows", fmt((v.attack || 0) + (v.anomaly || 0)), fmt(v.attack || 0) + " attack, " + fmt(v.anomaly || 0) + " anomaly", ""],
      ["Dropped packets", fmt(t.dropped), "ring buffer + kernel", t.dropped ? "high" : "ok"]
    ];
    cards.forEach(function (c) {
      var k = el("div", "kpi " + c[3]);
      k.appendChild(el("div", "label", c[0]));
      k.appendChild(el("div", "value", c[1]));
      k.appendChild(el("div", "note", c[2]));
      box.appendChild(k);
    });
  }

  function renderBars(s) {
    barList($("bars-severity"), [
      { name: "high", value: s.by_severity.high, cls: "c-high" }, { name: "medium", value: s.by_severity.medium, cls: "c-medium" },
      { name: "low", value: s.by_severity.low, cls: "c-low" }], "No alerts yet.");
    var srcs = [];
    Object.keys(s.by_source).forEach(function (k) { srcs.push({ name: SRC_LABEL[k] || k, value: s.by_source[k], cls: "c-accent" }); });
    barList($("bars-source"), srcs, "No alerts yet.");
    var pr = [], p = s.protocols || {};
    [["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP"], ["other", "Other IP"], ["non_ip", "Non-IP"]].forEach(function (a) {
      if (p[a[0]]) pr.push({ name: a[1], value: p[a[0]], cls: "c-accent", showPct: true });
    });
    barList($("bars-proto"), pr, "No traffic yet.");
    var vd = s.verdicts || {};
    barList($("bars-verdict"), [
      { name: "attack", value: vd.attack || 0, cls: "c-high" }, { name: "anomaly", value: vd.anomaly || 0, cls: "c-medium" },
      { name: "normal", value: vd.normal || 0, cls: "c-ok" }], "No scored flows (train the models to enable ML).");
  }

  function matches(a) {
    if (state.sev !== "all" && a.severity !== state.sev) return false;
    if (!state.search) return true;
    var hay = [a.rule_id, a.name, a.src_ip, a.dst_ip, a.detail, a.source, a.severity].join(" ").toLowerCase();
    return hay.indexOf(state.search) !== -1;
  }

  function renderAlerts() {
    var body = document.querySelector("#alerts tbody"); clear(body);
    var rows = state.alerts.filter(matches), shown = rows.slice(0, 250);
    if (!rows.length) {
      var tr = el("tr"), td = el("td", "empty", state.alerts.length ? "No alerts match this filter." : "No alerts in this run.");
      td.colSpan = 7; tr.appendChild(td); body.appendChild(tr);
    }
    shown.forEach(function (a) {
      var tr = el("tr", "row"); tr.setAttribute("data-id", a.id);
      var lvl = el("td"); lvl.appendChild(el("span", "tag tag-" + a.severity, a.severity));
      tr.appendChild(lvl);
      tr.appendChild(el("td", "mono", clock(a.last_ts)));
      tr.appendChild(el("td", "", SRC_LABEL[a.source] || a.source));
      tr.appendChild(el("td", "mono", a.rule_id));
      tr.appendChild(el("td", "mono", a.src_ip + " \u2192 " + a.dst_ip + ":" + a.dst_port));
      tr.appendChild(el("td", "num", a.count));
      tr.appendChild(el("td", "detail-cell", a.detail));
      body.appendChild(tr);
      if (state.expanded[a.id]) {
        var more = el("tr", "more"), mc = el("td");
        mc.colSpan = 7;
        mc.textContent = a.name + "\n" + a.detail + "\n\nfirst seen " + when(a.ts) + "   last seen " + when(a.last_ts) +
          "\n" + a.proto + " " + a.src_ip + ":" + a.src_port + " \u2192 " + a.dst_ip + ":" + a.dst_port +
          (a.score !== null && a.score !== undefined ? "   score " + Number(a.score).toFixed(3) : "") + "   events " + a.count;
        more.appendChild(mc); body.appendChild(more);
      }
    });
    $("alerts-hint").textContent = rows.length > shown.length
      ? "Showing the newest " + shown.length + " of " + rows.length + " matching alerts. Click a row for details."
      : "Showing " + rows.length + " alert row" + (rows.length === 1 ? "" : "s") + ". Click a row for details.";
  }

  function renderTops(s) {
    barList($("top-sources"), s.top_sources.map(function (r) { return { name: r[0], value: r[1], cls: "c-high" }; }), "No alerts yet.");
    barList($("top-rules"), s.top_rules.map(function (r) { return { name: r[0], value: r[1], cls: "c-medium" }; }), "No alerts yet.");
    barList($("top-talkers"), (s.top_talkers || []).map(function (r) { return { name: r.ip, value: r.packets, cls: "c-accent" }; }),
      s.live ? "Waiting for packets..." : "Only recorded while a run is live.");
  }

  function renderFlows(list) {
    var body = document.querySelector("#flows tbody"); clear(body);
    if (!list.length) {
      var tr = el("tr"), td = el("td", "empty", "No flows recorded in this run."); td.colSpan = 9; tr.appendChild(td); body.appendChild(tr);
    }
    list.forEach(function (f) {
      var tr = el("tr"), v = el("td");
      v.appendChild(el("span", "tag tag-" + f.verdict, f.verdict.replace("_", " ")));
      tr.appendChild(v);
      tr.appendChild(el("td", "mono", f.src_ip + ":" + f.src_port + " \u2192 " + f.dst_ip + ":" + f.dst_port));
      tr.appendChild(el("td", "", f.proto));
      tr.appendChild(el("td", "", f.rf_label || "-"));
      tr.appendChild(el("td", "num", f.rf_attack_prob === null ? "-" : pct(f.rf_attack_prob)));
      tr.appendChild(el("td", "num", fmt(f.fwd_packets + f.bwd_packets)));
      tr.appendChild(el("td", "num", bytes(f.bytes)));
      tr.appendChild(el("td", "num", f.duration_ms + " ms"));
      tr.appendChild(el("td", "", f.end_reason));
      body.appendChild(tr);
    });
  }

  function metricTable(title, m) {
    var wrap = el("div");
    wrap.appendChild(el("h2", "sub", title));
    var t = el("table", "mtable"), tb = el("tbody");
    [["Accuracy", num4(m.accuracy)], ["Precision", num4(m.precision)], ["Recall", num4(m.recall)], ["F1-score", num4(m.f1)],
     ["False positive rate", num4(m.false_positive_rate)], ["ROC-AUC", num4(m.roc_auc)]].forEach(function (r) {
      var tr = el("tr"); tr.appendChild(el("td", "", r[0])); tr.appendChild(el("td", "mono", r[1])); tb.appendChild(tr);
    });
    t.appendChild(tb); wrap.appendChild(t);
    var c = m.confusion_matrix, cm = el("div", "cm");
    wrap.appendChild(el("p", "hint", "Confusion matrix (rows = truth)"));
    ["", "predicted normal", "predicted attack",
     "actually normal", fmt(c.tn), fmt(c.fp), "actually attack", fmt(c.fn), fmt(c.tp)].forEach(function (x, i) {
      var cell = el("div", i === 0 || i === 1 || i === 2 || i === 3 || i === 6 ? "hd" : (i === 4 || i === 8 ? "good" : "bad"), x);
      cm.appendChild(cell);
    });
    wrap.appendChild(cm);
    return wrap;
  }

  function renderModels(m) {
    var box = $("models"); clear(box);
    if (!m) { box.appendChild(el("p", "empty", "No trained models yet. Run: python main.py train --source sim")); return; }
    box.appendChild(el("p", "hint", "Trained on: " + m.data_source + " \u00b7 " + m.trained_at + " \u00b7 " + fmt(m.n_train) + " training flows, " + fmt(m.n_test) + " test flows"));
    if (m.simulated) box.appendChild(el("p", "banner banner-warn", "These scores come from SIMULATED traffic made by our own generator, so they are optimistic. They show the pipeline works, not that real attacks will be caught."));
    var g = el("div", "mgrid");
    g.appendChild(metricTable("Random Forest (supervised)", m.random_forest));
    g.appendChild(metricTable("Isolation Forest (anomaly)", m.isolation_forest));
    box.appendChild(g);
  }

  function renderBanners(s) {
    var box = $("banners"); clear(box);
    function add(kind, text) { box.appendChild(el("div", "banner banner-" + kind, text)); }
    if (STATIC) add("info", "Static demo snapshot of SIMULATED traffic. This is not a live system and no real network was monitored.");
    if (s.model && s.model.simulated && !STATIC) add("warn", "Machine-learning models were trained on simulated traffic: their scores are optimistic and real attacks may be missed.");
    if (!s.model) add("warn", "No trained models: only signature and behaviour rules are active. Train them with: python main.py train --source sim");
    if (s.totals.dropped) add("error", fmt(s.totals.dropped) + " packets were dropped: the analysis could not keep up, so some traffic was not inspected.");
  }

  function renderStatus(s) {
    var p = $("status");
    p.className = "pill " + (STATIC ? "pill-demo" : s.live ? "pill-live" : "pill-done");
    p.textContent = STATIC ? "demo" : s.live ? "live" : "finished";
    state.live = !!s.live;
  }

  function renderRuns(runs) {
    var sig = JSON.stringify(runs.map(function (r) { return [r.id, r.live]; }));
    if (sig === state.runsSig) return;
    state.runsSig = sig;
    var sel = $("run"); clear(sel);
    sel.appendChild(new Option("Latest run (follows new runs)", ""));
    runs.forEach(function (r) {
      var label = "#" + r.id + " \u00b7 " + r.mode + " \u00b7 " + r.source + (r.live ? " \u00b7 LIVE" : "");
      sel.appendChild(new Option(label, String(r.id)));
    });
    sel.value = state.run;
  }

  function renderEmpty() {
    $("kpis").textContent = "";
    var box = $("banners"); clear(box);
    box.appendChild(el("div", "banner banner-info",
      "No monitoring runs yet. Start one in a terminal, for example:  python main.py replay data/demo.pcap   (or: python main.py web --demo)"));
    $("status").className = "pill pill-idle"; $("status").textContent = "no data";
  }

  function showError(e) {
    var box = $("banners"); clear(box);
    box.appendChild(el("div", "banner banner-error", "Cannot load data: " + (e && e.message ? e.message : e) +
      (TOKEN === null && !STATIC ? " (if the server was started with --token, open the full link it printed)" : "")));
    $("status").className = "pill pill-idle"; $("status").textContent = "offline";
  }

  function renderCharts() {
    if (!state.timeline) return;
    stackedBars($("chart-flows"), state.timeline, [{ key: "flows", cls: "c-flows" }], "Flows per time slice");
    stackedBars($("chart-alerts"), state.timeline, [{ key: "high", cls: "c-high" }, { key: "medium", cls: "c-medium" }, { key: "low", cls: "c-low" }], "Alerts per time slice");
  }

  // ---------------------------------------------------------------- main loop
  function refresh() {
    var q = state.run ? { run: state.run } : {};
    return Promise.all([
      getJson("summary", q), getJson("alerts", Object.assign({ limit: 500 }, q)), getJson("timeline", q),
      getJson("flows", Object.assign({ limit: 40 }, q)), getJson("runs")
    ]).then(function (r) {
      var s = r[0];
      renderRuns(r[4]);
      if (!s) { renderEmpty(); return; }
      renderStatus(s); renderBanners(s); renderKpis(s); renderBars(s); renderTops(s); renderModels(s.model);
      state.timeline = r[2];
      renderCharts();
      var sig = r[1].length + ":" + (r[1][0] ? r[1][0].id : 0) + ":" + r[1].reduce(function (a, x) { return a + x.count; }, 0);
      if (sig !== state.alertsSig) { state.alertsSig = sig; state.alerts = r[1]; renderAlerts(); }
      renderFlows(r[3]);
    }).catch(showError);
  }

  function loop() {
    if (STATIC) return;
    setTimeout(function () {
      var go = (state.paused || document.hidden) ? Promise.resolve() : refresh();
      go.then(loop, loop);
    }, state.live ? 2000 : 5000);
  }

  function init() {
    if (STATIC) { $("run-wrap").hidden = true; $("pause").hidden = true; }
    $("run").addEventListener("change", function (e) { state.run = e.target.value; state.alertsSig = ""; refresh(); });
    $("reload").addEventListener("click", function () { state.alertsSig = ""; refresh(); });
    $("pause").addEventListener("click", function (e) { state.paused = !state.paused; e.target.textContent = state.paused ? "Resume" : "Pause"; });
    $("search").addEventListener("input", function (e) { state.search = e.target.value.trim().toLowerCase(); renderAlerts(); });
    $("sev-filters").addEventListener("click", function (e) {
      var b = e.target.closest("button[data-sev]");
      if (!b) return;
      state.sev = b.getAttribute("data-sev");
      document.querySelectorAll("#sev-filters .chip").forEach(function (c) { c.classList.toggle("on", c === b); });
      renderAlerts();
    });
    document.querySelector("#alerts tbody").addEventListener("click", function (e) {
      var tr = e.target.closest("tr.row");
      if (!tr) return;
      var id = tr.getAttribute("data-id");
      state.expanded[id] = !state.expanded[id];
      renderAlerts();
    });
    var resizeTimer = null;
    window.addEventListener("resize", function () { clearTimeout(resizeTimer); resizeTimer = setTimeout(renderCharts, 150); });
    refresh().then(loop);
  }
  init();
})();
