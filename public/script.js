"use strict";
/* Vibe Shield — frontend logic: upload, scan animation, report, history. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const delay = (ms) => new Promise((r) => setTimeout(r, ms));

  /* ───────── helpers ───────── */
  const escapeHtml = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escapeAttr = escapeHtml;
  const fmtDate = (iso) => {
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso || "";
    }
  };
  async function api(path, opts = {}) {
    const res = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts));
    const txt = await res.text();
    let data;
    try {
      data = txt ? JSON.parse(txt) : {};
    } catch {
      throw new Error("Invalid server response");
    }
    if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
    return data;
  }
  function download(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* ───────── severity / grade meta ───────── */
  const SEV = {
    critical: { label: "Critical", bar: "bar-critical", bg: "bg-sev-critical" },
    high: { label: "High", bar: "bar-high", bg: "bg-sev-high" },
    medium: { label: "Medium", bar: "bar-medium", bg: "bg-sev-medium" },
    low: { label: "Low", bar: "bar-low", bg: "bg-sev-low" },
  };
  const SEV_ORDER = ["critical", "high", "medium", "low"];
  const gradeClass = (g) => "grade-" + (g || "f").toString().toLowerCase();
  function posture(g) {
    switch (g) {
      case "A":
        return { title: "Hardened", desc: "No high-impact issues detected.", cls: "ptone-a" };
      case "B":
        return { title: "Resilient", desc: "Minor weaknesses remain.", cls: "ptone-b" };
      case "C":
        return { title: "At Risk", desc: "Several exploitable issues found.", cls: "ptone-c" };
      case "D":
        return { title: "Vulnerable", desc: "Multiple serious exposures — treat as urgent.", cls: "ptone-d" };
      default:
        return { title: "Critical Exposure", desc: "Critical, easily exploitable issues present. Do not ship this code.", cls: "ptone-f" };
    }
  }
  const postureLabel = (g) => ({ A: "Hardened", B: "Resilient", C: "At Risk", D: "Vulnerable", F: "Critical Exposure" }[g] || "Critical Exposure");
  const gradeTerm = (g) => ({ A: "term-ok", B: "term-accent", C: "term-medium", D: "term-high", F: "term-critical" }[g] || "term-critical");

  /* ───────── syntax highlight ───────── */
  const KW = new Set([
    "const", "let", "var", "function", "return", "if", "else", "for", "while", "do",
    "switch", "case", "break", "import", "from", "export", "default", "require", "new",
    "await", "async", "class", "def", "elif", "in", "not", "and", "or", "try", "except",
    "raise", "with", "as", "public", "private", "echo", "print", "true", "false", "null",
    "undefined", "None", "True", "False", "SELECT", "INSERT", "UPDATE", "DELETE", "DROP",
    "FROM", "WHERE", "AND", "OR", "INTO", "VALUES", "func", "package", "include",
  ]);
  function highlight(raw) {
    const re = /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b(0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b|([A-Za-z_$][A-Za-z0-9_$]*)/g;
    let out = "";
    let m;
    let last = 0;
    while ((m = re.exec(raw)) !== null) {
      if (m.index > last) out += escapeHtml(raw.slice(last, m.index));
      let cls = "";
      if (m[1]) cls = "tok-com";
      else if (m[2]) cls = "tok-str";
      else if (m[3]) cls = "tok-num";
      else if (m[4]) cls = KW.has(m[4]) ? "tok-kw" : "";
      const piece = escapeHtml(m[0]);
      out += cls ? '<span class="' + cls + '">' + piece + "</span>" : piece;
      last = m.index + m[0].length;
    }
    if (last < raw.length) out += escapeHtml(raw.slice(last));
    return out;
  }

  /* ───────── state ───────── */
  const state = { view: "scan", mode: "drop", code: "", filename: "snippet.txt", historyCache: [], lastReport: null };

  /* ───────── sample code ───────── */
  const SAMPLES = [
    { id: "node", label: "Node.js", filename: "server.js", code: 'const express = require("express");\nconst crypto = require("crypto");\nconst { exec } = require("child_process");\n\nconst AWS_KEY = "AKIAIOSFODNN7EXAMPLE";\nconst DB_PASSWORD = "super_secret_admin_123";\n\nconst app = express();\napp.use(require("cors")({ origin: "*" }));\n\napp.get("/u", (req, res) => {\n  const name = req.query.name;\n  const sql = "SELECT * FROM users WHERE name = \'" + name + "\'";\n  const token = Math.random().toString(36);\n  eval(req.query.expr);\n  exec("nslookup " + req.query.host);\n  res.send("<h1>" + name + "</h1>");\n});\napp.listen(3000);' },
    { id: "python", label: "Python", filename: "app.py", code: 'import os, pickle, yaml, hashlib\nfrom flask import Flask, request\n\nAPI_TOKEN = "sk-proj-abcdef1234567890ABCDEFGH"\nDEBUG = True\n\n@app.route("/u")\ndef user():\n    name = request.args.get("name")\n    q = "SELECT * FROM accounts WHERE owner = \'%s\'" % name\n    payload = yaml.load(request.data)\n    archive = pickle.loads(request.files["f"].read())\n    os.system("whoami " + name)\n    h = hashlib.md5(name.encode()).hexdigest()\n    return name' },
    { id: "php", label: "PHP", filename: "search.php", code: '<?php\n$key = "AIzaSyAaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQq";\n$id = $_GET["id"];\n$sql = "SELECT * FROM products WHERE id = " . $id;\nmysqli_query($conn, $sql);\necho "<h2>" . $_GET["name"] . "</h2>";\nsystem($_GET["cmd"]);\neval("\\$x = " . $_GET["x"] . ";");\n$data = unserialize($_COOKIE["payload"]);\nphpinfo();\n?>' },
  ];

  /* ───────── code blocks / findings ───────── */
  function codeBlockHTML(code, title, opts) {
    opts = opts || {};
    const highlightFirst = !!opts.highlightFirst;
    const copyable = opts.copyable !== false;
    const startLine = opts.startLine || 1;
    const attr = escapeAttr(code);
    const lines = String(code).replace(/\n$/, "").split("\n");
    const body = lines
      .map((ln, i) => {
        const n = startLine + i;
        const hi = highlightFirst && i === 0 ? " code-hi" : "";
        const tx = ln.length ? highlight(ln) : "&nbsp;";
        return '<div class="code-row' + hi + '"><span class="code-ln">' + n + '</span><span class="code-tx">' + tx + "</span></div>";
      })
      .join("");
    const head =
      '<div class="code-head"><span class="code-title mono">' +
      escapeHtml(title || "") +
      "</span>" +
      (copyable ? '<button class="copy-btn" data-copy data-code="' + attr + '">Copy</button>' : "") +
      "</div>";
    return '<div class="codeblock">' + head + '<pre class="code-pre">' + body + "</pre></div>";
  }

  function findingHTML(f, open) {
    return (
      '<div class="finding ' + (open ? "open" : "") + " sev-border-" + f.severity + '">' +
      '<button type="button" class="finding-head">' +
      '<span class="sev-dot dot-' + f.severity + '"></span>' +
      '<span class="finding-title-wrap">' +
      "<span><span class=\"finding-title\">" + escapeHtml(f.title) + '</span> <span class="sev-badge ' + SEV[f.severity].bg + " txt-" + f.severity + '">' + SEV[f.severity].label + "</span></span>" +
      '<span class="finding-meta"><span class="mono">L ' + f.line + "</span><span>" + escapeHtml(f.category) + '</span><span class="mono">' + escapeHtml(f.cwe) + "</span></span>" +
      "</span>" +
      '<span class="chev">▾</span>' +
      "</button>" +
      '<div class="finding-body">' +
      '<p class="finding-desc">' + escapeHtml(f.description) + "</p>" +
      '<p class="eyebrow" style="margin:1rem 0 .5rem">Offending line</p>' +
      codeBlockHTML(f.snippet, "line " + f.line, { highlightFirst: true, startLine: f.line }) +
      '<div class="finding-grid"><span class="eyebrow">OWASP</span><span>' + escapeHtml(f.owasp) + "</span>" +
      '<span class="eyebrow">Impact</span><span>' + escapeHtml(f.impact) + "</span></div>" +
      '<p class="finding-explain">' + escapeHtml((f.remediation || {}).explanation || "") + "</p>" +
      '<div class="grid-2">' +
      '<div><p class="eyebrow txt-critical" style="margin-bottom:.5rem">Before · vulnerable</p>' + codeBlockHTML((f.remediation || {}).before, "before") + "</div>" +
      '<div><p class="eyebrow txt-accent2" style="margin-bottom:.5rem">After · patched</p>' + codeBlockHTML((f.remediation || {}).after, "after") + "</div>" +
      "</div></div></div>"
    );
  }

  function scoreRingHTML(score, grade) {
    const size = 168;
    const stroke = 12;
    const r = (size - stroke) / 2;
    const c = 2 * Math.PI * r;
    const off = c * (1 - (score || 0) / 100);
    return (
      '<div class="ring-wrap" style="width:' + size + "px;height:" + size + 'px">' +
      '<svg width="' + size + '" height="' + size + '" class="ring-svg">' +
      '<circle cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="var(--line)" stroke-width="' + stroke + '"></circle>' +
      '<circle cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="currentColor" stroke-width="' + stroke + '" stroke-linecap="round" stroke-dasharray="' + c.toFixed(2) + '" stroke-dashoffset="' + c.toFixed(2) + '" data-off="' + off.toFixed(2) + '" class="ring-prog ' + gradeClass(grade) + '"></circle>' +
      "</svg>" +
      '<div class="ring-center"><span class="ring-grade ' + gradeClass(grade) + '">' + grade + '</span><span class="ring-score">' + (score || 0) + "/100</span></div>" +
      "</div>"
    );
  }

  function exportJSON(data) {
    if (!data) return;
    const payload = {
      _id: data._id,
      filename: data.filename,
      language: data.language,
      lines: data.lines,
      score: data.score,
      grade: data.grade,
      severityCounts: data.severityCounts,
      scannedAt: data.scannedAt,
      findings: (data.findings || []).map((f) => ({
        ruleId: f.ruleId, title: f.title, category: f.category, severity: f.severity,
        line: f.line, cwe: f.cwe, owasp: f.owasp, snippet: f.snippet, remediation: f.remediation,
      })),
    };
    download((data.filename || "snippet").replace(/\.[^.]+$/, "") + "-vibeshield-report.json", JSON.stringify(payload, null, 2), "application/json");
  }

  function renderReport(container, data) {
    state.lastReport = data;
    const findings = data.findings || [];
    const total = findings.length;
    const sc = data.severityCounts || {};
    const maxCount = Math.max(1, SEV_ORDER.reduce((m, s) => Math.max(m, sc[s] || 0), 0));
    const langLabel = (data.language || "generic").charAt(0).toUpperCase() + (data.language || "generic").slice(1);
    const p = posture(data.grade);

    const breakdown = SEV_ORDER.map((sev) => {
      const n = sc[sev] || 0;
      return (
        '<div class="bd-row"><span class="bd-label txt-' + sev + '">' + SEV[sev].label + '</span><div class="bd-track"><div class="bd-fill ' +
        SEV[sev].bar + '" style="width:' + (n / maxCount) * 100 + '%"></div></div><span class="bd-num">' + n + "</span></div>"
      );
    }).join("");

    const groups = SEV_ORDER.filter((s) => (sc[s] || 0) > 0)
      .map((sev) => {
        const items = findings.filter((f) => f.severity === sev);
        const cards = items.map((f) => findingHTML(f, sev === "critical" || sev === "high")).join("");
        return (
          '<div class="find-group"><div class="find-group-head"><span class="sev-dot dot-' + sev + '"></span>' +
          '<span class="find-group-title txt-' + sev + '">' + SEV[sev].label + '</span><span class="find-group-count">' + items.length + "</span></div>" +
          '<div class="find-list">' + cards + "</div></div>"
        );
      })
      .join("");

    const findingsSection = total === 0
      ? '<div class="posture ptone-a"><strong>No signatures matched.</strong> The AST pass found nothing in this file — stay vigilant.</div>'
      : groups;

    container.innerHTML =
      '<div class="report">' +
      '<div class="report-head"><div>' +
      '<p class="eyebrow txt-accent">Diagnostic report</p>' +
      '<h1 class="report-title">' + escapeHtml(data.filename || "snippet") + "</h1>" +
      '<div class="report-meta"><span>' + langLabel + "</span><span>·</span><span>" + (data.lines || 0) + ' lines</span><span>·</span><span>' + fmtDate(data.scannedAt) + '</span><span>·</span><span class="mono">' + (data.durationMs || 0) + ' ms</span>' + (data._id ? '<span>·</span><span class="txt-accent2">saved to history</span>' : "") + "</div>" +
      "</div>" +
      '<div class="report-actions no-print">' +
      '<button class="btn-ghost" data-action="export-json">↓ JSON</button>' +
      '<button class="btn-ghost" data-action="print">↓ PDF</button>' +
      '<button class="btn-accent" data-action="new-scan">New scan</button>' +
      "</div></div>" +
      '<div class="posture ' + p.cls + '"><strong>' + p.title + ".</strong> " + p.desc + "</div>" +
      '<div class="report-summary">' +
      '<div class="panel ring-card">' + scoreRingHTML(data.score, data.grade) + '<p class="eyebrow center">' + postureLabel(data.grade) + " posture</p></div>" +
      '<div class="panel bd-card"><div class="bd-head"><span>Vulnerability breakdown</span><span class="mono" style="font-size:.75rem;color:var(--faint)">' + total + ' total</span></div><div class="bd-list">' + breakdown + "</div></div>" +
      "</div>" +
      '<div class="report-findings"><h2 class="section-h">Findings &amp; remediation</h2>' + findingsSection + "</div>" +
      '<p class="report-foot">Source processed ephemerally. Report references OWASP Top 10 and CWE. Saved to MongoDB Scan History.</p>' +
      "</div>";

    const prog = container.querySelector(".ring-prog");
    if (prog) requestAnimationFrame(() => requestAnimationFrame(() => { prog.style.strokeDashoffset = prog.getAttribute("data-off"); }));
  }

  /* ───────── scanning animation ───────── */
  function buildFeed(data) {
    const out = [];
    const findings = data.findings || [];
    out.push({ text: "vibe-shield engine v2.4.0 — initializing", cls: "term-mute" });
    out.push({ text: "loading detection signatures …… 35 rules", cls: "term-mute" });
    out.push({ text: "target: " + data.filename + " · " + data.language + " · " + data.lines + " LOC", cls: "term-ink" });
    out.push({ text: "parsing AST tokens and normalizing input …", cls: "term-mute" });
    findings.slice(0, 14).forEach((f) => {
      out.push({ text: "[!] L" + String(f.line).padStart(4, "0") + "  " + String(f.ruleId || "").padEnd(26, " ") + "  " + f.severity, cls: "term-" + f.severity });
    });
    if (findings.length > 14) out.push({ text: "… and " + (findings.length - 14) + " more flagged", cls: "term-faint" });
    if (findings.length === 0) out.push({ text: "[ok] no signature matches in AST pass", cls: "term-ok" });
    out.push({ text: data._id ? "persisting report to MongoDB … saved" : "finalizing report …", cls: "term-mute" });
    out.push({ text: "security score computed … " + data.score + "/100 · grade " + data.grade, cls: gradeTerm(data.grade) });
    out.push({ text: "scan complete — assembling report", cls: "term-ok" });
    return out;
  }

  function resetScanner() {
    $("#scanner-feed").innerHTML = "";
    $("#scanner-progress").style.width = "0%";
    $("#scanner-pct").textContent = "0%";
    $("#scanner-meta").textContent = "initializing…";
  }

  function playScannerAnimation(data) {
    return new Promise((resolve) => {
      const feed = $("#scanner-feed");
      const box = feed.parentElement;
      const bar = $("#scanner-progress");
      const pct = $("#scanner-pct");
      const meta = $("#scanner-meta");
      const lines = buildFeed(data);
      const total = data.lines || 0;
      let i = 0;
      function step() {
        if (i >= lines.length) return resolve();
        const l = lines[i++];
        const div = document.createElement("div");
        div.className = "term-line " + l.cls;
        div.innerHTML = '<span class="term-prompt">$</span>' + escapeHtml(l.text);
        feed.appendChild(div);
        if (box) box.scrollTop = box.scrollHeight;
        const progress = Math.round((i / lines.length) * 100);
        bar.style.width = progress + "%";
        pct.textContent = progress + "%";
        meta.textContent = "inspecting " + Math.min(i * Math.max(1, Math.round(total / lines.length)), total) + "/" + total;
        setTimeout(step, i <= 4 ? 230 : 55);
      }
      step();
    });
  }

  /* ───────── scan flow ───────── */
  async function runScan() {
    if (!state.code || !state.code.trim()) return;
    $("#upload").classList.add("hidden");
    $("#report").classList.add("hidden");
    const scanner = $("#scanner");
    scanner.classList.remove("hidden");
    scanner.scrollIntoView({ behavior: "smooth", block: "start" });
    resetScanner();

    let data;
    try {
      data = await api("/api/scan", { method: "POST", body: JSON.stringify({ filename: state.filename, code: state.code }) });
    } catch (e) {
      scanner.classList.add("hidden");
      $("#upload").classList.remove("hidden");
      setUploadError(e.message || "Scan failed");
      return;
    }

    await playScannerAnimation(data);
    await delay(450);
    scanner.classList.add("hidden");
    const rep = $("#report");
    rep.classList.remove("hidden");
    renderReport(rep, data);
    refreshHistoryCount();
    rep.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function newScan() {
    $("#report").classList.add("hidden");
    $("#scanner").classList.add("hidden");
    $("#upload").classList.remove("hidden");
    state.code = "";
    $("#code-input").value = "";
    $("#file-chip").classList.add("hidden");
    setReady();
    $("#upload").scrollIntoView({ behavior: "smooth", block: "center" });
  }

  /* ───────── views ───────── */
  function setActiveTab(which) {
    $("#tab-scan").classList.toggle("active", which === "scan");
    $("#tab-history").classList.toggle("active", which === "history");
  }
  function showScan() {
    $("#view-history").classList.add("hidden");
    $("#view-scan").classList.remove("hidden");
    setActiveTab("scan");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  function showHistory() {
    $("#view-scan").classList.add("hidden");
    $("#view-history").classList.remove("hidden");
    setActiveTab("history");
    loadHistory();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /* ───────── history ───────── */
  async function refreshHistoryCount() {
    try {
      const r = await api("/api/history");
      $("#hist-count").textContent = r.count || 0;
    } catch {
      /* ignore */
    }
  }

  async function loadHistory() {
    const list = $("#history-list");
    const empty = $("#history-empty");
    list.innerHTML = '<div class="hist-loading">Loading history…</div>';
    empty.classList.add("hidden");
    try {
      const r = await api("/api/history");
      state.historyCache = r.items || [];
      $("#hist-count").textContent = r.count || 0;
      if (!r.db) {
        list.innerHTML = "";
        $("#empty-title").textContent = "Database unavailable";
        empty.classList.remove("hidden");
        empty.classList.add("flex");
        return;
      }
      if (!r.count) {
        list.innerHTML = "";
        $("#empty-title").textContent = "No scans yet";
        empty.classList.remove("hidden");
        empty.classList.add("flex");
        return;
      }
      list.innerHTML = state.historyCache.map(historyCardHTML).join("");
    } catch (e) {
      list.innerHTML = "";
      $("#empty-title").textContent = "Could not load history";
      empty.classList.remove("hidden");
      empty.classList.add("flex");
    }
  }

  function historyCardHTML(it) {
    const sc = it.severityCounts || {};
    const total = (it.findings || []).length;
    const sevs = SEV_ORDER.filter((s) => (sc[s] || 0) > 0)
      .map((s) => '<span class="hist-sev ' + SEV[s].bg + " txt-" + s + '"><span class="sev-dot dot-' + s + '"></span>' + sc[s] + "</span>")
      .join("");
    return (
      '<div class="hist-card panel">' +
      '<div class="hist-main">' +
      '<div class="hist-info">' +
      '<p class="hist-file mono">' + escapeHtml(it.filename) + "</p>" +
      '<p class="hist-sub">' + escapeHtml(it.language) + " · " + it.lines + " lines · " + total + " findings · " + fmtDate(it.scannedAt) + "</p>" +
      '<div class="hist-sevs">' + sevs + "</div>" +
      "</div>" +
      '<div class="hist-grade"><span class="grade-chip ' + gradeClass(it.grade) + '">' + it.grade + '</span><span class="hist-score">' + it.score + "/100</span></div>" +
      "</div>" +
      '<div class="hist-actions no-print">' +
      '<button class="btn-ghost btn-sm" data-view="' + it._id + '">View report</button>' +
      '<button class="btn-ghost btn-sm" data-del="' + it._id + '">Delete</button>' +
      "</div></div>"
    );
  }

  async function openDetail(id) {
    let data = state.historyCache.find((x) => x._id === id);
    if (!data) {
      try {
        data = await api("/api/history/" + encodeURIComponent(id));
      } catch (e) {
        alert(e.message || "Could not load report");
        return;
      }
    }
    renderReport($("#modal-body"), data);
    $("#modal").classList.remove("hidden");
    document.body.style.overflow = "hidden";
  }
  function closeModal() {
    $("#modal").classList.add("hidden");
    document.body.style.overflow = "";
  }
  async function deleteItem(id) {
    if (!confirm("Delete this scan from history?")) return;
    try {
      await api("/api/history/" + encodeURIComponent(id), { method: "DELETE" });
    } catch (e) {
      alert(e.message || "Delete failed");
      return;
    }
    loadHistory();
  }

  /* ───────── upload zone ───────── */
  function buildUpload() {
    const sampleBtns = SAMPLES.map((s) => '<button class="sample-btn" data-sample="' + s.id + '">' + s.label + "</button>").join("");
    $("#upload").innerHTML =
      '<div class="upload-panel">' +
      '<div class="uz-head"><div class="uz-toggle">' +
      '<button id="m-drop" class="active">Upload file</button><button id="m-paste">Paste code</button>' +
      "</div>" +
      '<span id="ready-status" class="eyebrow">awaiting input</span></div>' +
      '<div id="dropzone" class="dropzone" tabindex="0">' +
      '<div class="dz-border"></div>' +
      '<div class="dz-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" class="h-6 w-6"><path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5"/><path d="M4 16v2.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V16"/></svg></div>' +
      '<div><p id="dz-title" style="font-size:.95rem;font-weight:500">Drop a file to scan</p>' +
      '<p class="mt-1 text-sm text-mute">or <span class="text-accent">browse</span> — processed in-memory, saved to history</p></div>' +
      '<span id="file-chip" class="hidden mono" style="align-items:center;gap:.4rem;border:1px solid var(--line);background:var(--surface);border-radius:999px;padding:.25rem .7rem;font-size:.75rem;color:var(--mute)"></span>' +
      '<input id="file-input" type="file" class="hidden" accept=".html,.htm,.js,.mjs,.cjs,.jsx,.ts,.tsx,.py,.php,.rb,.java,.go,.txt,text/*" />' +
      "</div>" +
      '<div id="pastezone" class="hidden" style="padding:.75rem"><textarea id="code-input" class="code-input" spellcheck="false" placeholder="// Paste your source code here — Vibe Shield inspects every line…"></textarea></div>' +
      '<p id="upload-error" class="uz-error hidden"></p>' +
      '<div class="uz-foot"><div class="samples"><span class="eyebrow" style="margin-right:.25rem">Try</span>' + sampleBtns + "</div>" +
      '<button id="scan-btn" class="btn-accent" disabled>Run Security Scan</button></div>' +
      '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .75rem;border-top:1px solid rgba(31,31,41,.7);padding:.6rem 1rem">' +
      '<span class="eyebrow">Supports</span>' +
      ["HTML", "JavaScript", "TypeScript", "Python", "PHP", "Ruby", "Java", "Go"].map((f) => '<span class="mono" style="font-size:.68rem;color:var(--faint)">' + f + "</span>").join("") +
      "</div>" +
      "</div>";

    const dz = $("#dropzone");
    const input = $("#file-input");
    const codeInput = $("#code-input");

    $("#m-drop").addEventListener("click", () => setMode("drop"));
    $("#m-paste").addEventListener("click", () => setMode("paste"));
    dz.addEventListener("click", () => input.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        input.click();
      }
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("drag");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("drag");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
    });
    input.addEventListener("change", (e) => {
      if (e.target.files && e.target.files[0]) handleFile(e.target.files[0]);
      e.target.value = "";
    });
    codeInput.addEventListener("input", (e) => {
      state.code = e.target.value;
      setReady();
    });
    $$(".sample-btn").forEach((b) => b.addEventListener("click", () => loadSample(b.getAttribute("data-sample"))));
    $("#scan-btn").addEventListener("click", runScan);
  }

  function setMode(mode) {
    state.mode = mode;
    const drop = mode === "drop";
    $("#m-drop").classList.toggle("active", drop);
    $("#m-paste").classList.toggle("active", !drop);
    $("#dropzone").classList.toggle("hidden", !drop);
    $("#pastezone").classList.toggle("hidden", drop);
    if (!drop) $("#code-input").focus();
  }

  function handleFile(file) {
    if (!file) return;
    if (file.size > 512 * 1024) {
      setUploadError("File exceeds the 512 KB limit. Try a smaller file or paste a snippet.");
      return;
    }
    setUploadError("");
    const r = new FileReader();
    r.onload = () => {
      state.code = String(r.result || "");
      state.filename = file.name;
      $("#code-input").value = state.code;
      showFileChip(file.name);
      setReady();
    };
    r.onerror = () => setUploadError("Could not read that file. Try pasting the code instead.");
    r.readAsText(file);
  }

  function loadSample(id) {
    const s = SAMPLES.find((x) => x.id === id);
    if (!s) return;
    state.code = s.code;
    state.filename = s.filename;
    $("#code-input").value = s.code;
    setMode("paste");
    showFileChip(s.filename);
    setReady();
    setUploadError("");
  }

  function showFileChip(name) {
    const chip = $("#file-chip");
    chip.classList.remove("hidden");
    chip.style.display = "inline-flex";
    chip.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" class="h-3.5 w-3.5" style="color:rgba(94,234,212,.7)"><path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z"/><path d="M14 3v5h5"/></svg>' + escapeHtml(name);
  }

  function setReady() {
    const ready = !!(state.code && state.code.trim());
    $("#scan-btn").disabled = !ready;
    const lines = state.code ? state.code.split("\n").length : 0;
    $("#ready-status").textContent = ready ? lines + " lines ready" : "awaiting input";
  }

  function setUploadError(msg) {
    const el = $("#upload-error");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
    } else {
      el.classList.remove("hidden");
      el.textContent = msg;
    }
  }

  /* ───────── capabilities ───────── */
  function renderCapabilities() {
    const ICON = (p) => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" class="h-5 w-5">' + p + "</svg>";
    const caps = [
      { i: ICON('<path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z"/><path d="M14 3v5h5M10 12l-2 2 2 2M14 12l2 2-2 2"/>'), t: "Application Security Testing", d: "Deep static analysis walks every line to surface XSS, injection, insecure crypto and leaked secrets across JS, Python, PHP and more." },
      { i: ICON('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'), t: "Persistent Scan History", d: "Every report is saved to MongoDB — revisit past scans, watch your score evolve, and keep a real audit trail." },
      { i: ICON('<path d="M9 8a3 3 0 0 1 6 0v1H9V8Z"/><path d="M7 9a5 5 0 0 0 10 0M5 11H3m18 0h-2M5.5 6.5 4 5m14.5 1.5L20 5M7 16l-2 2m12-2 2 2"/>'), t: "Bug Bounty Automation", d: "Each issue is triaged by severity with CWE and OWASP references, mirroring a professional bounty report." },
      { i: ICON('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>'), t: "CI/CD Integration", d: "Wire scans into GitHub Actions or any pipeline via CLI or REST. Fail builds on critical issues before they ship." },
    ];
    $("#cap-grid").innerHTML = caps
      .map(
        (c) =>
          '<div class="cap-card"><div class="cap-icon">' + c.i + '</div><h3 class="font-display text-lg font-semibold">' + c.t + "</h3>" +
          '<p class="mt-2 text-sm leading-relaxed text-mute">' + c.d + "</p></div>"
      )
      .join("");
  }

  /* ───────── global delegation ───────── */
  document.addEventListener("click", (e) => {
    const t = e.target.closest("[data-copy],[data-action],[data-view],[data-del],.finding-head");
    if (!t) return;
    if (t.hasAttribute("data-copy")) {
      const btn = t;
      navigator.clipboard
        .writeText(btn.getAttribute("data-code") || "")
        .then(() => {
          btn.textContent = "Copied";
          btn.classList.add("copied");
          setTimeout(() => {
            btn.textContent = "Copy";
            btn.classList.remove("copied");
          }, 1600);
        })
        .catch(() => {});
      return;
    }
    if (t.dataset.action === "export-json") return exportJSON(state.lastReport);
    if (t.dataset.action === "print") return window.print();
    if (t.dataset.action === "new-scan") {
      closeModal();
      return newScan();
    }
    if (t.dataset.view) return openDetail(t.dataset.view);
    if (t.dataset.del) return deleteItem(t.dataset.del);
    if (t.classList.contains("finding-head")) {
      t.parentElement.classList.toggle("open");
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  /* ───────── init ───────── */
  function init() {
    buildUpload();
    renderCapabilities();
    setActiveTab("scan");
    refreshHistoryCount();
  }

  window.vs = { showScan, showHistory, runScan, loadHistory, closeModal, newScan };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
