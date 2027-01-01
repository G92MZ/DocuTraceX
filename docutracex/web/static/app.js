"use strict";

// --- Sign-in: every change carries X-DTX (CSRF guard); a lost session goes back to /login
(() => {
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : (input && input.url) || "";
    const sameOrigin = url.startsWith("/") || url.startsWith(location.origin);
    if (sameOrigin) {
      const h = new Headers(init.headers || (typeof input !== "string" && input.headers) || {});
      h.set("X-DTX", "1");
      init = { ...init, headers: h };
    }
    const r = await nativeFetch(input, init);
    if (sameOrigin && r.status === 401 && url.includes("/api/") && !url.includes("/api/auth/")) {
      location.href = "/login";
    }
    return r;
  };
})();

// --- Supported formats grid (upload section only) ----------------------------
const FORMATS = [
  { name: "Word", color: "#2b7cd3", glyph: "W",
    exts: [".doc", ".dot", ".docx", ".docm", ".dotx", ".dotm"] },
  { name: "Excel", color: "#1f9e5f", glyph: "X",
    exts: [".xls", ".xlt", ".xla", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam", ".xlsb"] },
  { name: "PowerPoint", color: "#d35230", glyph: "P",
    exts: [".ppt", ".pot", ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam", ".sldx", ".sldm"] },
  { name: "PDF", color: "#c0392b", glyph: "PDF", exts: [".pdf"] },
  { name: "Email", color: "#7f93ad", glyph: "mail", exts: [".eml", ".emlx", ".msg"] },
  { name: "RTF", color: "#6c5ce7", glyph: "RTF", exts: [".rtf"] },
  { name: "Archive", color: "#9a7b4f", glyph: "ZIP",
    exts: [".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso", ".img", ".rpa"],
    title: "Archives and containers — ZIP/7z/RAR, tar(.gz), Microsoft Cabinet, ISO/disk images (a Mark-of-the-Web bypass) and Ren'Py games: extracted and scanned recursively" },
  { name: "OneNote", color: "#7719aa", glyph: "ONE",
    exts: [".one", ".onepkg"],
    title: "OneNote notebooks: embedded-file lures (fake 'click to view' hiding an .hta/.vbs/.exe) carved out and scanned recursively" },
  { name: "Scripting files", color: "#d9a441", glyph: "SH",
    exts: [".js", ".jse", ".vbs", ".vbe", ".ps1", ".psm1", ".bat", ".cmd", ".hta", ".wsf", ".sct", ".html", ".svg", ".mht", ".py", ".pyc"],
    title: "JavaScript, VBScript, PowerShell, batch, HTA/WSF/HTML and Python (.py/.pyc: decompiled/disassembled): deobfuscated and scanned for malicious behaviour" },
  { name: "Shortcuts", color: "#2aa198", glyph: "LNK",
    exts: [".lnk", ".url", ".website", ".rdp", ".library-ms", ".settingcontent-ms", ".appinstaller", ".iqy", ".ics"],
    title: "Windows shortcuts: target, arguments and metadata parsed; the launched command runs through the scripting engine (LOLBins, hidden windows, UNC icon NTLM leaks, remote-file URLs). Also the small files that act like one: Remote Desktop, Explorer libraries and searches, themes, app installers, Excel web queries" },
  { name: "Java", color: "#e76f51", glyph: "JAR",
    exts: [".jar", ".war", ".ear", ".class", ".jsp"],
    title: "Java archives and classes: MANIFEST, web.xml, signing, nested jars, and .class/JSP scanned for malicious behaviour (constant pool, or decompiled with Kuna); JSP webshells, JNDI/Log4Shell, deserialization" },
  { name: "Binaries / PE", color: "#b58900", glyph: "MSI",
    exts: [".msi", ".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl"],
    title: "MSI installers get real analysis (CustomAction/sequence/Binary tables, string mining, embedded CABs); PyInstaller EXEs are unpacked and their Python recovered; other PE images get static triage (sections/entropy, imports, resources, signing, packer detection) with pefile" },
  { name: "Registry", color: "#0f7b8a", glyph: "REG",
    exts: [".reg", "NTUSER.DAT", "UsrClass.dat", "SYSTEM", "SOFTWARE", "SAM", "SECURITY", "Amcache.hve", ".LOG1/2"],
    title: "Registry hives (by content, whatever the name; with their transaction logs) and .reg exports: loaded into a per-case database to browse, search and query with SQL; persistence / evasion / hiding rules, deleted keys recovered, artifacts decoded (UserAssist, ShimCache, BAM, ShellBags, USB…), the machine behind SYSTEM + SOFTWARE, RECmd bookmarks, timeline and .reg / bodyfile exports" },
  { name: "Memory dumps", color: "#8e44ad", glyph: "DMP", exts: [".dmp", ".mdmp"],
    title: "Windows process minidumps (MDMP: procdump, Task Manager, WinDbg): the PE images in memory rebuilt and carved, so a payload a crypter only decrypts at run time is analysed like any other binary" },
  { name: "Any other file", color: "#5f6b7a", glyph: "BIN", exts: [".img", ".iso", ".bin", "…"],
    title: "Anything else (disk images, data...): YARA, marks and the report" },
];

// Playful document "character": page + eyes + smile, colored band + letter.
function docIcon(color, glyph) {
  const fontSize = glyph.length > 1 ? 6 : 8.5;
  const y = glyph.length > 1 ? 40.5 : 41.5;
  return `<svg viewBox="0 0 40 48" class="fmt-ico" aria-hidden="true">
    <path d="M6 2h18l10 10v32a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z" fill="#eef3f8" stroke="#cfd9e4" stroke-width="1"/>
    <path d="M24 2l10 10h-8a2 2 0 0 1-2-2z" fill="#cfd9e4"/>
    <circle cx="14" cy="20" r="3.2" fill="#fff" stroke="${color}" stroke-width="1.4"/>
    <circle cx="24" cy="20" r="3.2" fill="#fff" stroke="${color}" stroke-width="1.4"/>
    <circle cx="14.6" cy="20.6" r="1.3" fill="#1b2431"/>
    <circle cx="24.6" cy="20.6" r="1.3" fill="#1b2431"/>
    <path d="M14 26 q5 4 10 0" fill="none" stroke="${color}" stroke-width="1.5" stroke-linecap="round"/>
    <rect x="4" y="33" width="30" height="11" rx="2" fill="${color}"/>
    <text x="19" y="${y}" text-anchor="middle" font-size="${fontSize}" font-weight="700" fill="#fff" font-family="Segoe UI, sans-serif">${glyph}</text>
  </svg>`;
}

// Email envelope with a little face.
// sJkzUVgDiA
function mailIcon(color) {
  return `<svg viewBox="0 0 40 48" class="fmt-ico" aria-hidden="true">
    <rect x="3" y="11" width="34" height="26" rx="4" fill="#eef3f8" stroke="${color}" stroke-width="1.6"/>
    <path d="M4 13l16 12 16-12" fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round"/>
    <circle cx="14" cy="29" r="3" fill="#fff" stroke="#5c6f87" stroke-width="1.3"/>
    <circle cx="26" cy="29" r="3" fill="#fff" stroke="#5c6f87" stroke-width="1.3"/>
    <circle cx="14.5" cy="29.5" r="1.2" fill="#1b2431"/>
    <circle cx="26.5" cy="29.5" r="1.2" fill="#1b2431"/>
  </svg>`;
}

function renderFormats() {
  const grid = document.getElementById("formats-grid");
  if (!grid) return;
  grid.innerHTML = FORMATS.map((f) => {
    const icon = f.glyph === "mail" ? mailIcon(f.color) : docIcon(f.color, f.glyph);
    const chips = f.exts.map((e) => `<span class="ext-chip">${e}</span>`).join("");
    return `<div class="fmt-card"${f.title ? ` title="${f.title}"` : ""}>
      ${icon}
      <div class="fmt-name">${f.name}</div>
      <div class="fmt-exts">${chips}</div>
    </div>`;
  }).join("");
}

function fmtSize(bytes) {
  if (bytes == null) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = bytes, i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
}

function shortHash(h) {
  return h ? h.slice(0, 12) + "…" : "";
}

function discrepancyBadge(status) {
  const map = {
    match: ["ok", "match"],
    mismatch: ["bad", "mismatch"],
    inconclusive: ["warn", "container"],
    unknown: ["warn", "unknown"],
  };
  const [cls, label] = map[status] || ["warn", status || "—"];
  return `<span class="badge badge-${cls}">${escapeHtml(label)}</span>`;
}

// --- Cases tab ---------------------------------------------------------------
// The list is filtered and paged client-side; the filter state lives here so the
// task poller can refresh the data without resetting what the user is looking at.
const CASES_PAGE = 10;
const _casesView = { all: [], q: "", status: "all", limit: CASES_PAGE };

// Display status = case state (cases.py) + the live state of its analysis task
// (tasks.py). A case still "created"/"analyzing" with no task queued or running
// was interrupted (server restart, cancelled, worker crash): "stuck".
const CASE_STATUS = {
  queued:    { label: "queued",    cls: "muted", tip: "Waiting in the analysis queue." },
  running:   { label: "running",   cls: "warn",  tip: "Being analysed now." },
  completed: { label: "completed", cls: "ok",    tip: "Analysis finished." },
  partial:   { label: "partial",   cls: "warn",  tip: "Analysis finished with some modules failing or skipped." },
  error:     { label: "error",     cls: "bad",   tip: "Analysis failed." },
  stuck:     { label: "stuck",     cls: "bad",   tip: "Not analysed and nothing queued (interrupted, cancelled or the server restarted). Re-run it." },
};
const CASE_FILTERS = [
  ["all", "All"], ["active", "Running"], ["completed", "Completed"],
  ["partial", "Partial"], ["error", "Error"], ["stuck", "Stuck"],
];
const _ANALYSIS_TASKS = new Set(["analyze", "rerun", "rerun_module"]);

function caseStatus(c, tasksByCase, tasksKnown) {
  const tasks = tasksByCase.get(c.analysis_id) || [];
  if (tasks.some((t) => t.state === "running" || t.state === "cancelling")) return "running";
  if (tasks.some((t) => t.state === "queued")) return "queued";
  const s = c.state || "";
  if (s === "completed" || s === "partial" || s === "error") return s;
  // created / analyzing with no live task. If the task list could not be read
  // we can't tell queued from stuck: keep it neutral rather than alarming.
  return tasksKnown ? "stuck" : "queued";
}

function caseMatches(c, q) {
  if (!q) return true;
  const name = (c.filename || "").toLowerCase();
  const sha = (c.sha256 || "").toLowerCase();
  return name.includes(q) || (/^[0-9a-f]{4,64}$/.test(q) && sha.startsWith(q));
}

async function loadCases(tasksData) {
  const body = document.getElementById("cases-body");
  try {
    const [cases, tdata] = await Promise.all([
      fetch("/api/cases").then((r) => r.json()),
      tasksData ? Promise.resolve(tasksData)
        : fetch("/api/tasks").then((r) => r.json()).catch(() => null),
    ]);
    const byCase = new Map();
    const bgByCase = new Map();                       // FLOSS / capa of a large binary still running
    for (const t of (tdata && tdata.tasks) || []) {
      if (t.background && TASK_ACTIVE.has(t.state))
        bgByCase.set(t.analysis_id, [...(bgByCase.get(t.analysis_id) || []), t]);
      if (!_ANALYSIS_TASKS.has(t.type)) continue;      // netcheck etc. don't change the case state
      if (!byCase.has(t.analysis_id)) byCase.set(t.analysis_id, []);
      byCase.get(t.analysis_id).push(t);
    }
    const known = !!(tdata && Array.isArray(tdata.tasks) && !tdata.failed);
    _casesView.all = cases.map((c) => ({ ...c, _status: caseStatus(c, byCase, known), _bg: bgByCase.get(c.analysis_id) || [] }));
    renderCases();
    // e.g. after a page reload while analyses are still queued/running
    if (known && tdata.active) startTaskPoller();
  } catch (err) {
    body.innerHTML = '<tr><td colspan="9" class="empty">Could not load cases.</td></tr>';
  }
}

function renderCases() {
  const body = document.getElementById("cases-body");
  const all = _casesView.all;
  const q = _casesView.q;
  const bySearch = all.filter((c) => caseMatches(c, q));
  const inFilter = (c, f) => f === "all" || (f === "active"
    ? c._status === "running" || c._status === "queued" : c._status === f);

  // Status chips with counts (counts follow the search box).
  const chips = document.getElementById("cases-filters");
  chips.innerHTML = CASE_FILTERS.map(([id, label]) => {
    const n = bySearch.filter((c) => inFilter(c, id)).length;
    return `<button class="subtab${id === _casesView.status ? " is-active" : ""}" type="button" data-filter="${id}">${subtabLabel(`${label} (${n})`)}</button>`;
  }).join("");
  chips.querySelectorAll("[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      _casesView.status = btn.getAttribute("data-filter");
      _casesView.limit = CASES_PAGE;
      renderCases();
    });
  });

  // Tab indicator: something queued or running.
  const dot = document.getElementById("cases-active-dot");
  if (dot) dot.hidden = !all.some((c) => c._status === "running" || c._status === "queued" || (c._bg || []).length);

  const shown = bySearch.filter((c) => inFilter(c, _casesView.status));
  const page = shown.slice(0, _casesView.limit);
  const count = document.getElementById("cases-count");
  count.textContent = shown.length
    ? `Showing ${page.length} of ${shown.length}${shown.length !== all.length ? ` (${all.length} total)` : ""}`
    : "";
  const more = document.getElementById("cases-more");
  more.hidden = page.length >= shown.length;
  const left = shown.length - page.length;
  document.getElementById("cases-more-btn").textContent = `Show ${Math.min(CASES_PAGE, left)} more`;
  document.getElementById("cases-all-btn").textContent = `Show all (${shown.length})`;

  if (!page.length) {
    const msg = all.length ? "No cases match this filter." : "No cases yet.";
    body.innerHTML = `<tr><td colspan="10" class="empty">${msg}</td></tr>`;
    return;
  }
  body.innerHTML = page.map((c) => {
    const vd = CASE_VERDICT[c.verdict];
    const st = CASE_STATUS[c._status] || { label: c._status, cls: "muted", tip: "" };
    const rerun = c._status === "stuck" || c._status === "error"
      ? `<button class="btn btn-ghost btn-sm" type="button" data-rerun="${escapeHtml(c.analysis_id)}" title="Queue the full analysis again (marks are kept)">Re-run</button>` : "";
    const live = c._status === "running" || c._status === "queued" || (c._bg || []).length > 0;
    return `
      <tr class="case-row" data-id="${escapeHtml(c.analysis_id)}" title="Open components">
        <td>${escapeHtml(c.created_utc || "")}</td>
        <td class="file">${c.quick ? `${quickIconSvg(c.quick)} ` : ""}${escapeHtml(c.filename || "")}${c.pasted ? ` <span class="badge badge-muted" title="A text pasted in New analysis, taken for: ${escapeHtml(c.pasted)}">pasted</span>` : ""}${c.quick ? ` <span class="badge badge-muted" title="Quick analysis from the ${escapeHtml(QUICK_NAMES[c.quick] || c.quick)} tab: only that engine ran">quick</span>` : ""}</td>
        <td>${vd && c._status !== "running" && c._status !== "queued" ? `<span class="badge badge-${vd[0]}">${vd[1]}</span>` : ""}</td>
        <td>${escapeHtml(c.declared_extension || "")}</td>
        <td class="mono" title="${escapeHtml(c.detected_name || "")}">${escapeHtml(c.detected_mime || "")}</td>
        <td>${discrepancyBadge(c.discrepancy)}</td>
        <td>${fmtSize(c.size_bytes)}</td>
        <td class="mono" title="${escapeHtml(c.sha256 || "")}">${shortHash(c.sha256)}</td>
        <td><span class="badge badge-${st.cls}" title="${escapeHtml(st.tip)}${c.state && c.state !== st.label ? ` (case state: ${escapeHtml(c.state)})` : ""}">${escapeHtml(st.label)}</span>${(c._bg || []).length && c._status !== "running" && c._status !== "queued"
          ? ` <span class="badge badge-warn" data-case-bg title="${escapeHtml(`Still running in the background: ${c._bg.map((b) => `${b.id} · ${b.target}`).join(", ")} — its results are added to the case when it ends`)}">+ ${c._bg.length} in background</span>` : ""}</td>
        <td class="case-actions">${rerun} <button class="btn btn-ghost btn-sm btn-del" type="button" data-case-del="${escapeHtml(c.analysis_id)}"
          ${live ? 'disabled title="A task of this case is waiting or running"' : 'title="Delete the case and its folder, for good (admin only)"'}>Delete</button></td>
      </tr>`;
  }).join("");
  body.querySelectorAll(".case-row").forEach((row) => {
    row.addEventListener("click", () => openComponents(row.getAttribute("data-id")));
  });
  body.querySelectorAll(".case-actions").forEach((td) => td.addEventListener("click", (e) => e.stopPropagation()));
  body.querySelectorAll("[data-case-del]").forEach((btn) => {
    btn.addEventListener("click", () => deleteCase(page.find((c) => c.analysis_id === btn.dataset.caseDel), btn));
  });
  body.querySelectorAll("[data-rerun]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();                       // don't open the case
      btn.disabled = true;
      btn.textContent = "Queuing…";
      try {
        const resp = await fetch(`/api/cases/${encodeURIComponent(btn.getAttribute("data-rerun"))}/rerun`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
        });
        if (!resp.ok) throw new Error("rerun failed");
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Re-run failed";
        return;
      }
      loadCases();
      startTaskPoller();
    });
  });
}

// Admin only: the button is hidden for the rest (app.css) and the server refuses it (authmw.py).
async function deleteCase(c, btn) {
  if (!c || !confirm(`Delete the case of "${c.filename || ""}" (${c.created_utc || ""})?\n\n`
    + "Its folder is deleted from the disk: the file, the results, the marks and comments, the reports. It cannot be recovered.")) return;
  const msg = document.getElementById("cases-msg");
  btn.disabled = true;
  try {
    await jsonOrError(await fetch(`/api/cases/${encodeURIComponent(c.analysis_id)}`, { method: "DELETE" }));
  } catch (err) {
    btn.disabled = false;
    msg.textContent = `${c.filename || ""}: ${err.message}`;
    return;
  }
  msg.textContent = `${c.filename || ""} deleted.`;
  if (_openCaseId === c.analysis_id) {           // it was the one open in Components
    _openCaseId = null;
    _openViewId = null;
    document.getElementById("comp-case").textContent = "The case that was open here has been deleted. Open another one in Cases.";
    document.getElementById("comp-summary").textContent = "";
    document.getElementById("comp-body").innerHTML = "";
  }
  loadCases();
}

function setupCases() {
  const search = document.getElementById("cases-search");
  let t = null;
  search.addEventListener("input", () => {
    clearTimeout(t);
    t = setTimeout(() => {
      _casesView.q = search.value.trim().toLowerCase();
      _casesView.limit = CASES_PAGE;
      renderCases();
    }, 150);
  });
  document.getElementById("cases-more-btn").addEventListener("click", () => {
    _casesView.limit += CASES_PAGE;
    renderCases();
  });
  document.getElementById("cases-all-btn").addEventListener("click", () => {
    _casesView.limit = Infinity;
    renderCases();
  });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

const fileInput = document.getElementById("file-input");
const fileName = document.getElementById("file-name");

fileInput.addEventListener("change", () => {
  const n = fileInput.files.length;
  if (n) {
    fileName.textContent = n === 1 ? fileInput.files[0].name : `${n} files selected`;
    fileName.classList.add("has-file");
  } else {
    fileName.textContent = "No file selected";
    fileName.classList.remove("has-file");
  }
});

// New analysis is the only place that starts an analysis: "Full analysis" or one engine alone (a quick
// case, opened in that engine's tab). The YARA / ML / C2 / Hex tabs only pick a case to show.
const QUICK_DONE = {};
const uploadKind = document.getElementById("upload-kind");
if (uploadKind) uploadKind.addEventListener("change", () => {
  const w = document.getElementById("upload-extract-wrap");
  if (w) w.hidden = uploadKind.value === "full" || uploadKind.value === "standard";
  const u = document.getElementById("upload-unwrap-wrap");      // unwrap: full / standard analyses only
  if (u) u.hidden = !(uploadKind.value === "full" || uploadKind.value === "standard");
});
document.getElementById("upload-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const kind = uploadKind ? uploadKind.value : "full";
  if (kind !== "full" && kind !== "standard") {
    await quickAnalyse(kind, e.target, async (id) => {
      const tab = document.querySelector(`.tab[data-view="${kind}"]`);
      if (tab) tab.click();
      if (QUICK_DONE[kind]) await QUICK_DONE[kind](id);
    });
    return;
  }
  const status = document.getElementById("upload-status");
  const files = Array.from(fileInput.files || []);
  if (!files.length) return;
  const pwInput = document.getElementById("upload-password");
  const pw = pwInput && pwInput.value ? pwInput.value : "";
  const submitBtn = e.target.querySelector('button[type="submit"]');
  if (submitBtn) submitBtn.disabled = true;

  let ok = 0;
  const failed = [];
  // Upload sequentially so the browser isn't flooded; the backend queue then
  // analyses them a couple at a time (see the Tasks tab).
  for (let i = 0; i < files.length; i++) {
    status.textContent = files.length === 1
      ? "Uploading…" : `Uploading ${i + 1}/${files.length}: ${files[i].name}`;
    const data = new FormData();
    data.append("file", files[i]);
    if (pw) data.append("password", pw);
    if (kind === "full") data.append("engines", "all");      // + YARA, ML and C2 in the same analysis
    const unwrap = document.getElementById("upload-unwrap");
    try {
      // Unwrap: the archive only carries the samples — one case per file inside it
      const resp = await fetch(unwrap && unwrap.checked ? "/api/cases/unwrap" : "/api/cases", { method: "POST", body: data });
      if (!resp.ok) {
        let why = "upload failed";
        try { why = (await resp.json()).detail || why; } catch (_e) { /* not JSON */ }
        throw new Error(why);
      }
      const body = await resp.json();
      ok += body.cases ? body.cases.length : 1;
      if (body.skipped && body.skipped.length) failed.push(...body.skipped.map((x) => `${x.name} (${x.why || "skipped"})`));
      loadCases();
    } catch (err) {
      failed.push(`${files[i].name}${err && err.message && err.message !== "upload failed" ? ` (${err.message})` : ""}`);
    }
  }

  if (failed.length) {
    status.textContent = `${ok} queued, ${failed.length} failed (${failed.slice(0, 3).join(", ")}${failed.length > 3 ? "…" : ""}).`;
  } else if (ok === 1) {
    status.textContent = "Case queued for analysis (see Cases).";
  } else {
    status.textContent = `${ok} files queued — analysed a couple at a time (see Cases / Tasks).`;
  }
  fileInput.value = "";
  if (pwInput) pwInput.value = "";
  fileName.textContent = "No file selected";
  fileName.classList.remove("has-file");
  if (submitBtn) submitBtn.disabled = false;
  loadCases();
  startTaskPoller();
});

// --- Paste text: a command, a script, the headers of a message, a block of base64 → a case ---
const pasteForm = document.getElementById("paste-form");
if (pasteForm) pasteForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = document.getElementById("paste-text");
  const status = document.getElementById("paste-status");
  const btn = pasteForm.querySelector('button[type="submit"]');
  if (!box.value.trim()) { status.textContent = "Paste something first."; return; }
  const engine = uploadKind ? uploadKind.value : "full";
  const body = { text: box.value, kind: document.getElementById("paste-kind").value, name: document.getElementById("paste-name").value };
  if (engine === "full") body.engines = "all";
  else if (engine !== "standard") body.tool = engine;
  btn.disabled = true;
  status.textContent = "Creating the case…";
  try {
    const r = await fetch("/api/cases/text", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const m = await r.json();
    if (!r.ok) throw new Error(m.detail || r.statusText);
    const p = m.pasted || {};
    status.textContent = `Queued as ${p.label}${p.decoded ? `, decoded from ${p.decoded}` : ""}: ${m.original.filename} (see Cases).` +
      (p.guessed ? " Wrong kind? Pick it and analyse again." : "");
    if (p.url) {                    // an address: nothing has visited it, and nothing does until this button is pressed
      const go = document.createElement("button");
      go.type = "button";
      go.className = "btn btn-ghost btn-sm";
      go.textContent = "Check it (visits the page through your proxy)";
      go.addEventListener("click", () => runNetCheck(m.analysis_id, { kind: "url", target: p.url }, go));
      status.append(" Nothing has visited it. ", go);
    }
    box.value = "";
    loadCases();
    startTaskPoller();
  } catch (err) {
    status.textContent = `Could not create the case: ${err.message || err}`;
  } finally {
    btn.disabled = false;
  }
});
// Ctrl + V in New analysis: a copied file or a screenshot (a QR code) goes to the file box, a text to the text box
document.addEventListener("paste", (e) => {
  const view = document.querySelector('.view[data-view="new"]');
  if (!view || view.hidden || !e.clipboardData || /^(INPUT|TEXTAREA|SELECT)$/.test((e.target || {}).tagName || "")) return;
  const files = Array.from(e.clipboardData.files || []);
  if (files.length) {
    const dt = new DataTransfer();
    files.forEach((f) => dt.items.add(f));
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new Event("change"));
    e.preventDefault();
    return;
  }
  const text = e.clipboardData.getData("text/plain");
  if (!text) return;
  document.getElementById("paste-box").open = true;
  document.getElementById("paste-text").value = text;
  e.preventDefault();
});

// --- concurrency control (how many files analysed at once) -------------------
const concInput = document.getElementById("conc-input");
const concStatus = document.getElementById("conc-status");

// The Tasks tab says how many analyses run at once (the live setting).
function showConcurrency(n) {
  const el = document.getElementById("tasks-conc");
  if (el && n) el.textContent = n;
}

async function loadConcurrency() {
  if (!concInput) return;
  try {
    const d = await fetch("/api/settings/analysis").then((r) => r.json());
    concInput.value = d.concurrency;
    concInput.min = d.min;
    concInput.max = d.max;
    showConcurrency(d.concurrency);
    const sb = document.getElementById("sandbox-mode");
    if (sb && d.sandbox) sb.value = d.sandbox;
  } catch (err) { /* leave the input as-is */ }
}

const sandboxSel = document.getElementById("sandbox-mode");
if (sandboxSel) {
  sandboxSel.addEventListener("change", async () => {
    const st = document.getElementById("sandbox-status");
    st.textContent = "Saving…";
    try {
      const d = await fetch("/api/settings/analysis", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sandbox: sandboxSel.value }),
      }).then((r) => r.json());
      sandboxSel.value = d.sandbox;
      st.textContent = { always: "Saved — obfuscated scripts are also emulated (APIs faked, nothing executed on the machine).",
                         fallback: "Saved — scripts are emulated only where static evaluation stops.",
                         off: "Saved — static evaluation only: no script is emulated." }[d.sandbox] || "Saved.";
      setTimeout(() => { st.textContent = ""; }, 3500);
    } catch (err) {
      st.textContent = "Could not save.";
    }
  });
}

if (concInput) {
  concInput.addEventListener("change", async () => {
    const n = Math.max(1, Math.min(8, parseInt(concInput.value, 10) || 1));
    concInput.value = n;
    concStatus.textContent = "Saving…";
    try {
      const d = await fetch("/api/settings/analysis", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ concurrency: n }),
      }).then((r) => r.json());
      concInput.value = d.concurrency;
      showConcurrency(d.concurrency);
      concStatus.textContent = `Saved — ${d.concurrency} at a time.`;
      setTimeout(() => { concStatus.textContent = ""; }, 2500);
    } catch (err) {
      concStatus.textContent = "Could not save.";
    }
  });
}

const STATUS_CLASS = { ok: "ok", warn: "warn", fail: "bad" };

// --- Diagnostics: retry one component's installation -------------------------
let diagRetryBusy = "";      // component being installed ("" = none)
let diagRetryTimer = null;

function showDiagRetry(st) {
  const box = document.getElementById("diag-retry");
  if (!box || !st || st.state === "idle") return;
  box.hidden = false;
  const title = document.getElementById("diag-retry-title");
  const label = { running: "Installing", done: "Installed", failed: "Installation failed:" }[st.state] || st.state;
  title.textContent = `${label} ${st.component}` + (st.state === "running" ? "…" : "");
  title.className = st.state === "done" ? "ok-text" : (st.state === "failed" ? "bad-text" : "");
  const log = document.getElementById("diag-retry-log");
  log.textContent = (st.log || []).join("\n") || "(waiting for output…)";
  log.scrollTop = log.scrollHeight;
  document.getElementById("diag-retry-close").hidden = st.state === "running";
}

async function pollDiagRetry() {
  clearTimeout(diagRetryTimer);
  let st;
  try { st = await fetch("/api/diagnostics/retry").then((r) => r.json()); } catch { st = null; }
  if (!st) { diagRetryTimer = setTimeout(pollDiagRetry, 3000); return; }
  showDiagRetry(st);
  if (st.state === "running") {
    if (diagRetryBusy !== st.component) { diagRetryBusy = st.component; loadDiagnostics(); }
    diagRetryTimer = setTimeout(pollDiagRetry, 1500);
  } else if (diagRetryBusy) {
    diagRetryBusy = "";
    loadDiagnostics();   // refresh the checks with the result
  }
}

async function startDiagRetry(component) {
  if (!component || diagRetryBusy) return;
  const r = await fetch("/api/diagnostics/retry", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ component }),
  });
  const st = await r.json().catch(() => ({}));
  if (!r.ok) {
    showDiagRetry({ state: "failed", component, log: [st.error || `HTTP ${r.status}`] });
    return;
  }
  diagRetryBusy = component;
  showDiagRetry(st);
  loadDiagnostics();
  pollDiagRetry();
}

async function loadDiagnostics() {
  const summary = document.getElementById("diag-summary");
  const groupsEl = document.getElementById("diag-groups");
  const dot = document.getElementById("diag-dot");
  try {
    const d = await fetch("/api/diagnostics").then((r) => r.json());
    const app = d.app_interpreter || {};
    const tools = d.tools_interpreter;
    const c = d.counts || { ok: 0, warn: 0, fail: 0 };

    summary.textContent = `${c.ok} ok · ${c.warn} warning · ${c.fail} failed`;
    summary.className = "status " + (d.ok ? "ok-text" : "bad-text");
    const toolsLine = tools
      ? `Tools: portable · Python ${tools.python_version || "?"} · ${tools.executable || ""}`
      : "Tools: portable not provisioned yet";
    document.getElementById("diag-interp").innerHTML =
      `App: Python ${app.python_version || "?"} · ${escapeHtml(app.executable || "")}<br>` +
      `${escapeHtml(toolsLine)}`;

    // Nav dot: red if any failure, amber if warnings, hidden otherwise.
    if (dot) {
      dot.className = "diag-dot" + (c.fail ? " dot-bad" : (c.warn ? " dot-warn" : ""));
    }

    // Group checks by category.
    const groups = {};
    (d.checks || []).forEach((ch) => { (groups[ch.category] ||= []).push(ch); });
    groupsEl.innerHTML = Object.entries(groups).map(([cat, items]) => {
      const rows = items.map((ch) => {
        const cls = STATUS_CLASS[ch.status] || "warn";
        const remedy = (ch.status !== "ok" && ch.remedy)
          ? `<div class="hint-line">${escapeHtml(ch.remedy)}</div>` : "";
        const retry = (ch.status !== "ok" && ch.retry)
          ? `<button class="btn btn-ghost btn-sm diag-retry-btn" type="button" data-component="${escapeHtml(ch.retry)}"
               title="Run this component's installation again"${diagRetryBusy ? " disabled" : ""}>${
               diagRetryBusy === ch.retry ? "Installing…" : "Retry"}</button>` : "";
        return `<tr>
          <td class="file">${escapeHtml(ch.name)}
            ${ch.purpose ? `<div class="hint-line">${escapeHtml(ch.purpose)}</div>` : ""}</td>
          <td>${escapeHtml(ch.detail || "")}${remedy}</td>
          <td><span class="badge badge-${cls}">${escapeHtml(ch.status)}</span></td>
          <td class="diag-action">${retry}</td>
        </tr>`;
      }).join("");
      return `<h3 class="formats-title">${escapeHtml(cat)}</h3>
        <table class="cases"><thead>
          <tr><th>Check</th><th>Detail</th><th>Status</th><th></th></tr>
        </thead><tbody>${rows}</tbody></table>`;
    }).join("");
    groupsEl.querySelectorAll(".diag-retry-btn").forEach((b) =>
      b.addEventListener("click", () => startDiagRetry(b.dataset.component)));
  } catch (err) {
    summary.textContent = "Could not load diagnostics.";
  }
}

// --- Components view (sub-tabbed) --------------------------------------------
const ANOMALY_SEVERITY = {
  external_relationship: "high",
  broken_relationship_target: "medium",
  malformed_xml: "medium",
  dangerous_path: "high",
  duplicate_zip_entry: "medium",
  no_content_type: "low",
  not_a_zip: "high",
  missing_content_types: "medium",
};
const SEV_CLASS = { high: "bad", medium: "warn", low: "warn", info: "ok" };
const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };
const IOC_TYPE_LABEL = {
  url: "URL", domain: "Domain", ipv4: "IPv4", ipv6: "IPv6", hash_like: "Hash-like",
  email: "Email", filepath: "File path", registry_key: "Registry key",
  named_pipe: "Named pipe", mac_address: "MAC address", command: "Command",
  user_agent: "User agent", ms_tenant: "M365 tenant",
};
// Group order and plural labels in the IOCs tab.
const INTEL_TYPES = ["ipv4", "ipv6", "domain", "url", "hash_like"];
const IOC_GROUPS = [
  ["ipv4", "IPv4"], ["ipv6", "IPv6"], ["domain", "Domains"], ["url", "URLs"],
  ["email", "Emails"], ["user_agent", "User agents"], ["filepath", "File paths"],
  ["registry_key", "Registry keys"], ["named_pipe", "Named pipes"],
  ["command", "Commands"], ["mac_address", "MAC addresses"], ["ms_tenant", "Microsoft 365 tenants"], ["hash_like", "Hash-like"],
];

// Manual classification (Marks). Order shown in selectors.
const MARK_STATES = [
  { id: "unreviewed", label: "Unreviewed", cls: "muted" },
  { id: "true_positive", label: "True positive", cls: "bad" },
  { id: "suspicious", label: "Suspicious", cls: "warn" },
  { id: "false_positive", label: "False positive", cls: "ok" },
  { id: "informational", label: "Informational", cls: "muted" },
];
const MARK_LABEL = Object.fromEntries(MARK_STATES.map((s) => [s.id, s.label]));
const MARK_CLS = Object.fromEntries(MARK_STATES.map((s) => [s.id, s.cls]));

// The currently open case (shared by Components and Marks views).
let _openCaseId = null;

function markBadge(state) {
  const cls = MARK_CLS[state] || "muted";
  return `<span class="badge badge-${cls} mark-badge">${escapeHtml(MARK_LABEL[state] || state)}</span>`;
}

function markControlsHtml(f) {
  const m = f.mark || { state: "unreviewed", comment: "", reviewed_utc: null };
  if (!f.id) return markBadge(m.state);
  const opts = MARK_STATES.map((s) =>
    `<option value="${s.id}"${s.id === m.state ? " selected" : ""}>${escapeHtml(s.label)}</option>`).join("");
  const date = m.reviewed_utc
    ? `<span class="hint-line mark-date">reviewed ${escapeHtml(m.reviewed_utc)}</span>` : "";
  return `<div class="mark-cell" data-fid="${escapeHtml(f.id)}">
    ${markBadge(m.state)}
    <select class="mark-select">${opts}</select>
    <input class="mark-comment" type="text" placeholder="comment…" value="${escapeHtml(m.comment || "")}" />
    ${date}
  </div>`;
}

async function saveMark(cell, analysisId, onSaved) {
  const fid = cell.getAttribute("data-fid");
  const sel = cell.querySelector(".mark-select");
  const comment = cell.querySelector(".mark-comment");
  const state = sel ? sel.value : "unreviewed";
  try {
    const resp = await fetch(
      `/api/cases/${encodeURIComponent(analysisId)}/marks/${encodeURIComponent(fid)}`,
      { method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ state, comment: comment ? comment.value : "" }) });
    if (!resp.ok) throw new Error("save failed");
    const data = await resp.json();
    const badge = cell.querySelector(".mark-badge");
    if (badge) badge.outerHTML = markBadge(data.mark.state);
    let date = cell.querySelector(".mark-date");
    const txt = data.mark.reviewed_utc ? `reviewed ${data.mark.reviewed_utc}` : "";
    if (date) date.textContent = txt;
    else if (txt) cell.insertAdjacentHTML("beforeend", `<span class="hint-line mark-date">${escapeHtml(txt)}</span>`);
    if (onSaved) onSaved(fid, data.mark, data.verdict);
  } catch (err) {
    const badge = cell.querySelector(".mark-badge");
    if (badge) badge.insertAdjacentHTML("afterend", ' <span class="bad-text">save failed</span>');
  }
}

// File actions for extracted items: open the containing folder / download.
function fileActions(rel) {
  if (!rel) return "";
  const r = escapeHtml(rel);
  return `<span class="file-actions">
    <button class="btn btn-ghost btn-sm" data-reveal="${r}" title="Open containing folder">📁 Folder</button>
    <button class="btn btn-ghost btn-sm" data-download="${r}" title="Download">↓</button>
    <button class="btn btn-ghost btn-sm" data-hex="${r}" title="Open in the Hex tab">Hex</button>
  </span>`;
}

// A "Hex" jump (any file, optionally at an offset with a highlighted length).
function hexJump(rel, offset, length) {
  return `<button class="btn btn-ghost btn-sm" data-hex="${escapeHtml(rel)}" data-hex-offset="${Number(offset) || 0}"
    data-hex-len="${Number(length) || 0}" title="Open in the Hex tab at 0x${(Number(offset) || 0).toString(16)}">Hex ⤷</button>`;
}

function wireFileActions(root, analysisId) {
  if (!analysisId) return;
  root.querySelectorAll("[data-reveal]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const label = btn.textContent;
      btn.textContent = "Opening…";
      try {
        const resp = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/reveal`,
          { method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: btn.getAttribute("data-reveal") }) });
        btn.textContent = resp.ok ? label : "unavailable here";
      } catch (err) { btn.textContent = "unavailable here"; }
    });
  });
  root.querySelectorAll("[data-hex]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      hexOpen(btn.getAttribute("data-hex"), Number(btn.getAttribute("data-hex-offset") || 0),
              Number(btn.getAttribute("data-hex-len") || 0), analysisId || _openCaseId);
    });
  });
  root.querySelectorAll("[data-download]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rel = encodeURIComponent(btn.getAttribute("data-download"));
      window.open(`/api/cases/${encodeURIComponent(analysisId)}/file?path=${rel}`, "_blank");
    });
  });
}

function wireMarks(root, analysisId, onSaved) {
  if (!analysisId) return;
  root.querySelectorAll(".mark-cell").forEach((cell) => {
    const sel = cell.querySelector(".mark-select");
    const comment = cell.querySelector(".mark-comment");
    if (sel) sel.addEventListener("change", () => saveMark(cell, analysisId, onSaved));
    if (comment) {
      comment.addEventListener("keydown", (e) => { if (e.key === "Enter") saveMark(cell, analysisId, onSaved); });
      comment.addEventListener("blur", () => saveMark(cell, analysisId, onSaved));
    }
  });
}

function showTab(view) {
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("is-active", t.getAttribute("data-view") === view));
  document.querySelectorAll(".view").forEach((v) =>
    { v.hidden = v.getAttribute("data-view") !== view; });
}

// "Findings (12)" -> name + count badge.
function subtabLabel(label) {
  const m = /^(.*?) \((.+)\)$/.exec(label || "");
  return m ? `${escapeHtml(m[1])}<span class="subtab-count">${escapeHtml(m[2])}</span>` : escapeHtml(label || "");
}

function table(headers, rowsHtml, cls = "") {
  const head = headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("");
  return `<table class="cases${cls ? ` ${cls}` : ""}"><thead><tr>${head}</tr></thead><tbody>${rowsHtml}</tbody></table>`;
}

// Collect all findings (anomalies + semantic + VBA) into one list with source.
function collectFindings(mods, ooxml) {
  const out = [];
  (ooxml && ooxml.anomalies || []).forEach((a) => out.push({
    severity: a.severity || ANOMALY_SEVERITY[a.kind] || "medium",
    source: "ooxml",
    rule: a.kind,
    detail: a.detail || a.target || "",
    location: a.part || a.rels_file || a.target || "",
  }));
  ["word", "excel", "powerpoint"].forEach((name) => {
    const mod = mods[name];
    if (!mod) return;
    (mod.findings || []).forEach((f) => out.push({
      severity: f.severity, source: name, rule: f.rule,
      detail: f.detail || "", location: f.location || "",
    }));
  });
  // oletools suite: findings carry their own tool (olevba/oleid/mraptor/...).
  const ole = mods.oletools;
  if (ole) (ole.findings || []).forEach((f) => out.push({
    severity: f.severity, source: f.tool || "oletools", rule: f.rule,
    detail: f.detail || "", location: f.location || "",
  }));
  const cr = mods.msoffcrypto;
  if (cr) (cr.findings || []).forEach((f) => out.push({
    severity: f.severity, source: "msoffcrypto", rule: f.rule,
    detail: f.detail || "", location: f.location || "document",
  }));
  const xlm = mods.xlmdeobf;
  if (xlm) (xlm.findings || []).forEach((f) => out.push({
    severity: f.severity, source: "xlmdeobf", rule: f.rule,
    detail: f.detail || "", location: f.location || "xlm",
  }));
  const emb = mods.embedscan || mods.officemalscanner;     // the second: analyses made before 1.414.0
  if (emb) (emb.findings || []).forEach((f) => out.push({
    severity: f.severity, source: "embedscan", rule: f.rule,
    detail: f.detail || "", location: f.location || "document",
  }));
  out.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  return out;
}

// Which Components sub-tab holds the fuller evidence for a finding. Uses the
// finding's location + rule + source, and only returns a tab that actually
// exists for this case (ids), so "view" never lands on an empty/absent pane.
function pivotTarget(f, ids) {
  const has = (id) => ids.includes(id);
  const src = f.source || "";
  const loc = (f.location || "").toLowerCase();
  const rule = f.rule || "";
  // A child-scan finding (attachment / embedded) lives in the Nested tree.
  if (loc.startsWith("nested")) return has("nested") ? "nested" : null;
  // Email: route by what the finding is about, not just the source.
  if (src === "email") {
    if (loc.startsWith("attachment") || /attachment|double_extension/.test(rule)) return has("attachments") ? "attachments" : null;
    if (loc === "body" || rule === "url_display_mismatch") return has("body") ? "body" : null;
    return has("auth") ? "auth" : null;
  }
  if (["olevba", "oleid", "mraptor", "msodde", "oleobj", "oletools", "msoffcrypto"].includes(src)) return has("tools") ? "tools" : null;
  if (src === "embedscan" || src === "officemalscanner") return has("embed") ? "embed" : null;
  if (src === "vipermonkey" || src === "vbatools" || src === "vba_deobf") {
    if (/xlm_very_hidden/.test(rule)) return has("tools") ? "tools" : null;
    return has("vba") ? "vba" : null;
  }
  if (src === "officerules") {
    if (/author_local_path|custom_property|remote_template_name/.test(rule)) return has("metadata") ? "metadata" : null;
    if (/xlm_/.test(rule)) return has("content") ? "content" : null;
    if (/remote_template|external_ole|mshtml|follina|subdocument|remote_image|search_ms|protocol_handler|unc_file/.test(rule)
        && !/field/.test(loc)) return has("relationships") ? "relationships" : null;
    return null;
  }
  if (src === "archive") return has("archive") ? "archive" : null;
  if (src === "yara") return has("yara") ? "yara" : null;
  if (src === "netcheck" || loc.startsWith("netcheck:")) return has("checks") ? "checks" : null;
  if (src === "ole") return has("ole") ? "ole" : null;
  if (src === "pdf") return has("pdf") ? "pdf" : null;
  if (src === "pdftools") return has("pdftools") ? "pdftools" : null;
  if (src === "javascript") return has("javascript") ? "javascript" : null;
  if (src === "powershell" || src === "boxps") return has("powershell") ? "powershell" : null;
  if (src === "vbscript") return has("vbscript") ? "vbscript" : null;
  if (src === "batch") return has("batch") ? "batch" : null;
  if (src === "script") return has("script") ? "script" : null;
  // The Binary tab's id is "msi" (MSI and PE share it; label "Binary" for a PE).
  if (src === "python" || src === "pyinstaller") return has("python") ? "python" : (has("msi") ? "msi" : null);
  if (src === "pe" || src === "msi") return has("msi") ? "msi" : null;
  if (src === "java") return has("java") ? "java" : null;
  if (src === "onenote") return has("onenote") ? "onenote" : null;
  if (src === "rtf") {
    if (loc.startsWith("object")) return has("rtfobjects") ? "rtfobjects" : null;
    if (loc.startsWith("field") || loc.includes("template") || loc.includes("docvar")) return has("rtftext") ? "rtftext" : null;
    if (loc.includes("info") || loc.includes("userprops")) return has("rtfmeta") ? "rtfmeta" : null;
    return has("rtfstructure") ? "rtfstructure" : null;
  }
  if (src === "mailrules") {
    if (loc.startsWith("attachment")) return has("attachments") ? "attachments" : null;
    if (/dkim|lookalike|idn_domain|homoglyph|mass_mailer|messageid|missing_message/.test(rule)) return has("auth") ? "auth" : null;
    if (/received|date_header/.test(rule)) return has("headers") ? "headers" : null;
    if (/^qr_code/.test(rule)) return has("body") ? "body" : null;
    return has("body") ? "body" : null;
  }
  if (src === "xlmdeobf") return has("content") ? "content" : null;
  // excel formulas / word field codes are shown in Content; hidden-sheet info in Metadata.
  if (src === "excel") {
    if (/hidden_sheet|external_workbook|unhidden/.test(rule)) return has("metadata") ? "metadata" : null;
    return has("content") ? "content" : (has("metadata") ? "metadata" : null);
  }
  if (src === "word" || src === "powerpoint") return has("content") ? "content" : null;
  if (src === "ooxml") return has("relationships") ? "relationships" : (has("parts") ? "parts" : null);
  return null;
}

// --- Manual marks on component items -------------------------------------------
// Any row of the components (IOC, attachment, header, hop, relationship, part,
// ...) can be added by hand as a finding and marked (TP/FP/...), so something
// the tools missed still reaches the report.
let _manualByKey = {};

function manualKey(kind, location, detail) { return `${kind}\u001f${location}\u001f${detail}`; }

function addMarkCell(kind, detail, location, evidence) {
  const f = _manualByKey[manualKey(kind, location || "", detail)];
  if (f) {
    const st = (f.mark && f.mark.state) || "unreviewed";
    return `<span class="manual-marked">${markBadge(st)}
      <button class="btn btn-ghost btn-sm" data-unmark="${escapeHtml(f.id)}" title="Remove this manual finding">✕</button></span>`;
  }
  const states = MARK_STATES.filter((x) => x.id !== "unreviewed").map((x) =>
    `<option value="${x.id}">${escapeHtml(x.label)}</option>`).join("");
  return `<details class="add-mark" data-kind="${escapeHtml(kind)}" data-detail="${escapeHtml(detail)}"
      data-location="${escapeHtml(location || "")}" data-evidence="${escapeHtml(evidence || "")}">
    <summary title="Add this item as a finding and mark it">＋ mark</summary>
    <div class="add-mark-form">
      <select class="am-state">${states}</select>
      <select class="am-sev"><option value="high">high</option><option value="medium" selected>medium</option><option value="low">low</option><option value="info">info</option></select>
      <input class="am-comment" type="text" placeholder="comment…" />
      <button class="btn btn-primary btn-sm am-add" type="button">Add</button>
    </div>
  </details>`;
}

function wireAddMarks(root, analysisId) {
  if (!analysisId) return;
  const reload = () => openComponents(analysisId, _compState.active, _openViewId);
  root.querySelectorAll("details.add-mark").forEach((d) => {
    const btn = d.querySelector(".am-add");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const body = {
        kind: d.dataset.kind, detail: d.dataset.detail, location: d.dataset.location,
        evidence: d.dataset.evidence, state: d.querySelector(".am-state").value,
        severity: d.querySelector(".am-sev").value, comment: d.querySelector(".am-comment").value,
      };
      const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/manual-findings`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (r.ok) reload(); else { btn.disabled = false; btn.textContent = "failed"; }
    });
  });
  root.querySelectorAll("[data-unmark]").forEach((b) => {
    b.addEventListener("click", async () => {
      await fetch(`/api/cases/${encodeURIComponent(analysisId)}/manual-findings/${encodeURIComponent(b.dataset.unmark)}`,
        { method: "DELETE" });
      reload();
    });
  });
}

function findingRowsHtml(findings, ids) {
  return [...findings.filter((f) => !f.silenced), ...findings.filter((f) => f.silenced)].map((f) => {
    const ev = f.evidence
      ? `<div class="evidence mono" title="Matched content that produced this finding">${escapeHtml(f.evidence)}</div>` : "";
    const target = pivotTarget(f, ids);
    const pivot = target
      ? `<button class="btn btn-ghost btn-sm" data-pivot="${target}" title="Go to the ${target} evidence">↗ view</button>` : "";
    const hay = [f.severity, f.source, f.rule, f.detail, f.evidence, f.location, (f.mark && f.mark.state) || ""]
      .join(" ").toLowerCase();
    const quiet = f.silenced
      ? `<div class="hint-line silenced-why">Silenced by an exception: ${escapeHtml(f.silenced.why)} · <a href="#set-exceptions" data-exc-edit="${escapeHtml(f.silenced.id)}">edit</a></div>`
      : (f.id && f.source !== "manual" && !_openViewId ? `<button class="btn btn-ghost btn-sm" type="button" data-exc-new="${escapeHtml(f.id)}" title="An exception: this rule stops counting here, for a signer, a file or always">Silence…</button>` : "");
    return `<tr data-frow data-fid="${escapeHtml(f.id || "")}"${f.silenced ? ' data-silenced class="silenced"' : ""} data-hay="${escapeHtml(hay)}">
      <td><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span></td>
      <td>${escapeHtml(f.source)}</td>
      <td class="mono">${escapeHtml(f.rule)}</td>
      <td>${escapeHtml(f.detail)}${ev}</td>
      <td class="mono">${escapeHtml(f.location)}<div>${pivot}</div></td>
      <td>${markControlsHtml(f)}${quiet}</td>
    </tr>`;
  }).join("");
}

const FINDING_HEADERS = ["Severity", "Source", "Rule", "Detail", "Location", "Mark"];
// Findings always open grouped by what they say the file does; the other views last until the page reloads.
let _findingsView = "behaviour";
let _fgOnly = null;          // {ids, label}: the findings behind a line of the story
try { localStorage.removeItem("dtx.findingsView"); } catch (e) { /* old saved choice, no longer used */ }

// ctx: { filename, kind, tree } — the case file and its nested tree, so the
// findings can be shown per file (default) or as one flat list.
function paneFindings(findings, ids, ctx) {
  if (!findings.length) return `<p class="hint-line">No findings.</p>`;
  ids = ids || (_compState.sections || []).map((s) => s.id);
  ctx = ctx || {};
  const toggle = `<div class="findings-toolbar">
      <span class="seg"><button type="button" class="btn btn-ghost btn-sm${_findingsView === "behaviour" ? " is-on" : ""}" data-fview="behaviour" title="One line for each thing the file does, with the rules that saw it inside">By behaviour</button><button type="button" class="btn btn-ghost btn-sm${_findingsView === "source" ? " is-on" : ""}" data-fview="source">By source</button><button type="button" class="btn btn-ghost btn-sm${_findingsView === "tree" ? " is-on" : ""}" data-fview="tree">By file</button><button type="button" class="btn btn-ghost btn-sm${_findingsView === "list" ? " is-on" : ""}" data-fview="list">List</button></span>
      ${_findingsView === "tree" ? `<button class="btn btn-ghost btn-sm" type="button" data-details-open="details.ftree-findings" data-within=".subpane">Expand all</button>
      <button class="btn btn-ghost btn-sm" type="button" data-details-close="details.ftree-findings" data-within=".subpane">Collapse all</button>` : ""}
    </div>`;
  if (_findingsView === "behaviour") return toggle + paneFindingsGrouped(findings, ids, behaviourGroups(findings, ctx.behaviours));
  if (_findingsView === "source") return toggle + paneFindingsGrouped(findings, ids, sourceGroups(findings));
  if (_findingsView !== "tree" || !(ctx.tree || []).length) {
    return toggle + table(FINDING_HEADERS, findingRowsHtml(findings, ids), "findings-table");
  }
  // group: "nested:<a › b › c>" -> that child; everything else -> the case file
  const byChain = {};
  const root = [];
  findings.forEach((f) => {
    const loc = String(f.location || "");
    if (loc.startsWith("nested:")) {
      const chain = loc.slice(7).split(" › ").filter(Boolean);
      // longest known chain prefix (a location may add a sub-part after the file)
      for (let i = chain.length; i > 0; i--) {
        const key = chain.slice(0, i).join(" › ");
        if (_ftreeChains.has(key)) { (byChain[key] = byChain[key] || []).push(f); return; }
      }
    }
    root.push(f);
  });
  const worst = (fs) => fs.some((f) => f.severity === "high") ? "bad" : (fs.length ? "warn" : "ok");
  const card = (name, kind, fs, childrenHtml, open, extra) => {
    const body = fs.length
      ? `<details class="ftree-findings"${open ? " open" : ""}><summary><span class="badge badge-${worst(fs)}">${fs.length} finding(s)</span></summary>
          ${table(FINDING_HEADERS, findingRowsHtml(fs, ids), "findings-table")}</details>`
      : `<span class="badge badge-ok">no findings</span>`;
    return `<div class="nested-card nested-${worst(fs)}">
      <div class="nested-row"><b class="mono nested-name">${escapeHtml(name)}</b>
        ${kind ? `<span class="badge badge-muted">${escapeHtml(kind)}</span>` : ""}${extra || ""}</div>
      ${body}${childrenHtml ? `<div class="nested-children">${childrenHtml}</div>` : ""}</div>`;
  };
  const subtreeCount = (n, chain) => (byChain[chain] || []).length
    + (n.children || []).reduce((a, c) => a + subtreeCount(c, `${chain} › ${c.filename}`), 0);
  const node = (n, chain) => {
    if (!subtreeCount(n, chain)) return "";       // files with nothing found below them stay in Nested
    const kids = (n.children || []).map((c) => node(c, `${chain} › ${c.filename}`)).join("");
    const extra = (n.decrypted_from ? originBadge(n) : "")
      + (n.view_id ? `<button class="btn btn-sm nested-open" type="button" data-open-view="${escapeHtml(n.view_id)}" title="Open this file's own analysis (its tabs)">Open analysis ↗</button>` : "")
      + fileActions(n.stored_path);
    return card(n.filename, n.kind, byChain[chain] || [], kids, false, extra);
  };
  const kids = (ctx.tree || []).map((n) => node(n, n.filename)).join("");
  return toggle + `<div class="nested-tree">${card(ctx.filename || "case file", ctx.kind ? `${ctx.kind} · case file` : "case file", root, kids, true)}</div>`;
}

// --- Findings by source (like the IOC tab: one collapsible group per tool) --------
const FINDING_SOURCE_LABEL = {
  pe: "PE (pefile)", lief: "LIEF", capa: "capa", floss: "FLOSS", unpack: "Unpacking", debloat: "Debloat",
  msi: "MSI / binary", yara: "YARA", ml: "Machine Learning", javascript: "JavaScript", powershell: "PowerShell",
  boxps: "PowerShell (box-ps)", vbscript: "VBScript", batch: "Batch", python: "Python", pyinstaller: "PyInstaller",
  java: "Java", pdf: "PDF", pdftools: "PDF tools", officerules: "Office rules", oletools: "oletools",
  olevba: "olevba", oleid: "oleid", mraptor: "mraptor", msodde: "msodde", oleobj: "oleobj",
  msoffcrypto: "msoffcrypto", vipermonkey: "ViperMonkey", vbatools: "VBA tools", vba_deobf: "VBA deobfuscation",
  embedscan: "Shellcode / embedded files", officemalscanner: "OfficeMalScanner", xlmdeobf: "XLM deobfuscator", mailrules: "Email rules", email: "Email",
  archive: "Archive", rtf: "RTF", onenote: "OneNote", shortcut: "Shortcut", netcheck: "Network checks",
  manual: "Manual", hex: "Hex extracts", ole: "OLE", ooxml: "OOXML", memdump: "Memory dump", registry: "Registry",
};
const MARK_SHORT = { true_positive: "TP", false_positive: "FP", suspicious: "suspicious",
                     informational: "info", unreviewed: "unreviewed" };
const _fgClosed = (() => { try { return new Set(JSON.parse(localStorage.getItem("dtx.findingGroupsClosed") || "[]")); } catch (e) { return new Set(); } })();

function groupFindings(findings, key) {
  const by = {};
  findings.forEach((f) => { const k = key(f); (by[k] = by[k] || []).push(f); });
  return by;
}

function sourceGroups(findings) {
  const by = groupFindings(findings, (f) => f.source || "other");
  const worstRank = (fs) => Math.min(...fs.map((f) => SEV_RANK[f.severity] ?? 4));
  const keys = Object.keys(by).sort((a, b) => worstRank(by[a]) - worstRank(by[b]) || by[b].length - by[a].length
                                              || a.localeCompare(b));
  return { by, keys, label: (k) => FINDING_SOURCE_LABEL[k] || k, what: "source" };
}

// One line for each thing the file does (docutracex/behaviours.py says which and in what order).
const _fbOpen = new Set();        // the ones left open, until the page reloads

function behaviourGroups(findings, titles) {
  const by = groupFindings(findings, (f) => f.behaviour || "other");
  const name = Object.fromEntries((titles || []).map((t) => [t.id, t.title]));
  const keys = [...(titles || []).map((t) => t.id).filter((k) => by[k]), ...Object.keys(by).filter((k) => !name[k])];
  return { by, keys, label: (k) => name[k] || "Other signs", what: "behaviour" };
}

// The files a group speaks of: the first level inside the case file (an attachment, an entry of the archive)
function findingFiles(fs) {
  const names = [...new Set(fs.map((f) => String(f.location || "")).filter((l) => l.startsWith("nested:"))
    .map((l) => l.slice(7).split(" › ")[0]).filter(Boolean))];
  return names.slice(0, 3).join(", ") + (names.length > 3 ? ` +${names.length - 3}` : "");
}

function paneFindingsGrouped(findings, ids, { by, keys, label, what }) {
  const lines = what === "behaviour";
  const sevChips = (fs) => ["high", "medium", "low", "info"].map((sv) => {
    const n = fs.filter((f) => f.severity === sv && !f.silenced).length;
    return n ? `<span class="badge badge-${SEV_CLASS[sv] || "muted"}">${n} ${sv}</span>` : "";
  }).join(" ");
  const markLine = (fs) => {
    const c = {};
    fs.forEach((f) => { const m = (f.mark && f.mark.state) || "unreviewed"; c[m] = (c[m] || 0) + 1; });
    return Object.entries(c).sort((a, b) => (a[0] === "unreviewed") - (b[0] === "unreviewed") || b[1] - a[1])
      .map(([m, n]) => `${n} ${MARK_SHORT[m] || m}`).join(" · ");
  };
  const opts = `<option value="">All ${what}s (${findings.length})</option>` +
    keys.map((k) => `<option value="${escapeHtml(k)}">${escapeHtml(label(k))} (${by[k].length})</option>`).join("");
  const chips = keys.map((k) =>
    `<button type="button" class="ioc-chip" data-fg-chip="${escapeHtml(k)}">${escapeHtml(label(k))} <b data-fg-count="${escapeHtml(k)}">${by[k].length}</b></button>`).join("");
  const groups = keys.map((k) => {
    const fs = by[k].slice().sort((a, b) => (SEV_RANK[a.severity] ?? 4) - (SEV_RANK[b.severity] ?? 4));
    if (lines) {
      const loud = fs.filter((f) => !f.silenced), worst = loud.length ? loud[0].severity : "info";
      return `<details class="ioc-group fgroup fgroup-line" data-fg-group="${escapeHtml(k)}"${_fbOpen.has(k) ? " open" : ""}>
        <summary><span class="badge badge-${SEV_CLASS[worst] || "muted"}">${escapeHtml(worst)}</span> <b>${escapeHtml(label(k))}</b>
          <span class="muted fgroup-files">${escapeHtml(findingFiles(fs))}</span>
          <span class="hint-line fgroup-marks">${escapeHtml(markLine(fs.filter((f) => f.mark && f.mark.state !== "unreviewed")))}</span>
          <span class="muted fgroup-n"><span data-fg-gcount="${escapeHtml(k)}">${fs.length}</span> <span class="fgroup-w">${fs.length === 1 ? "finding" : "findings"}</span></span></summary>
        ${table(FINDING_HEADERS, findingRowsHtml(fs, ids), "findings-table")}
      </details>`;
    }
    return `<details class="ioc-group fgroup" data-fg-group="${escapeHtml(k)}"${_fgClosed.has(k) ? "" : " open"}>
      <summary><b>${escapeHtml(label(k))}</b> <span class="muted">· <span data-fg-gcount="${escapeHtml(k)}">${fs.length}</span></span>
        <span class="fgroup-sev">${sevChips(fs)}</span> <span class="hint-line fgroup-marks">${escapeHtml(markLine(fs))}</span></summary>
      ${table(FINDING_HEADERS, findingRowsHtml(fs, ids), "findings-table")}
    </details>`;
  }).join("");
  return `<div class="fg-pane" data-fg-what="${what}">
    <div class="ioc-toolbar">
      <select class="fg-source" aria-label="Show one ${what}">${opts}</select>
      <input class="fg-q" type="search" placeholder="filter findings…" aria-label="Filter findings">
      <select class="fg-sev" aria-label="Minimum severity"><option value="">any severity</option>
        <option value="0">high</option><option value="1">medium or higher</option><option value="2">low or higher</option></select>
      <select class="fg-mark" aria-label="Mark"><option value="">any mark</option><option value="unreviewed">unreviewed</option>
        <option value="true_positive">True positive</option><option value="false_positive">False positive</option>
        <option value="suspicious">Suspicious</option><option value="informational">Informational</option>
        ${findings.some((f) => f.silenced) ? '<option value="silenced">Silenced by an exception</option><option value="loud">Not silenced</option>' : ""}</select>
      <button class="btn btn-ghost btn-sm fg-reset" type="button">Reset</button>
      <button class="btn btn-ghost btn-sm fg-expand" type="button">Expand all</button>
      <button class="btn btn-ghost btn-sm fg-collapse" type="button">Collapse all</button>
    </div>
    <p class="hint-line fg-summary">${findings.length} finding(s) ${lines ? "in" : "from"} ${keys.length} ${what}(s)</p>
    ${lines ? "" : `<div class="ioc-chips">${chips}</div>`}
    ${groups}
    <p class="hint-line fg-empty" hidden>No finding matches the filter.</p>
  </div>`;
}

function wireFindingGroups(root) {
  const pane = root.querySelector(".fg-pane");
  if (!pane) return;
  const src = pane.querySelector(".fg-source"), q = pane.querySelector(".fg-q");
  const sev = pane.querySelector(".fg-sev"), mark = pane.querySelector(".fg-mark");
  const groups = [...pane.querySelectorAll("[data-fg-group]")];
  const what = pane.dataset.fgWhat, lines = what === "behaviour";
  let only1 = _fgOnly; _fgOnly = null;                       // coming from the story: only its findings, until Reset
  const save = () => { try { localStorage.setItem("dtx.findingGroupsClosed", JSON.stringify([..._fgClosed])); } catch (e) { /* per-viewer only */ } };
  const apply = () => {
    const only = src.value, needle = q.value.trim().toLowerCase();
    const maxRank = sev.value === "" ? 9 : Number(sev.value), mk = mark.value;
    let shown = 0, nsrc = 0;
    groups.forEach((g) => {
      const k = g.dataset.fgGroup;
      let n = 0;
      g.querySelectorAll("[data-frow]").forEach((r) => {
        const h = r.dataset.hay;
        const rank = SEV_RANK[h.split(" ", 1)[0]] ?? 4;
        const msel = r.querySelector(".mark-select");      // live value: marks changed after load count
        const state = msel ? msel.value : "unreviewed";
        const quiet = "silenced" in r.dataset;
        const ok = (!only1 || only1.has(r.dataset.fid)) && (!needle || h.includes(needle)) && rank <= maxRank && (!mk || (mk === "silenced" ? quiet : mk === "loud" ? !quiet : state === mk));
        r.hidden = !ok; if (ok) n++;
      });
      pane.querySelector(`[data-fg-gcount="${CSS.escape(k)}"]`).textContent = n;
      const word = g.querySelector(".fgroup-w");
      if (word) word.textContent = n === 1 ? "finding" : "findings";
      const chip = pane.querySelector(`[data-fg-chip="${CSS.escape(k)}"]`);
      if (chip) {
        pane.querySelector(`[data-fg-count="${CSS.escape(k)}"]`).textContent = n;
        chip.classList.toggle("active", only === k);
        chip.classList.toggle("empty", n === 0);
      }
      const vis = n > 0 && (!only || only === k);
      g.hidden = !vis;
      if (vis) { shown += n; nsrc++; }
    });
    const filtered = only || needle || sev.value || mk || only1;
    pane.querySelector(".fg-summary").textContent = `${shown} finding(s) ${lines ? "in" : "from"} ${nsrc} ${what}(s)` + (only1 ? " — the ones behind that line. Reset shows them all" : filtered ? " (filtered)" : "");
    pane.querySelector(".fg-empty").hidden = shown > 0;
  };
  [src, sev, mark].forEach((el) => el.addEventListener("change", apply));
  q.addEventListener("input", apply);
  pane.querySelector(".fg-reset").addEventListener("click", () => { src.value = ""; q.value = ""; sev.value = ""; mark.value = ""; only1 = null; apply(); });
  groups.forEach((g) => g.addEventListener("toggle", () => {
    if (lines) { _fbOpen[g.open ? "add" : "delete"](g.dataset.fgGroup); return; }
    if (g.open) _fgClosed.delete(g.dataset.fgGroup); else _fgClosed.add(g.dataset.fgGroup);
    save();
  }));
  pane.querySelector(".fg-expand").addEventListener("click", () => groups.forEach((g) => { g.open = true; }));
  pane.querySelector(".fg-collapse").addEventListener("click", () => groups.forEach((g) => { g.open = false; }));
  pane.querySelectorAll("[data-fg-chip]").forEach((c) => c.addEventListener("click", () => {
    const k = c.dataset.fgChip;
    src.value = src.value === k ? "" : k;
    apply();
    const g = pane.querySelector(`[data-fg-group="${CSS.escape(k)}"]`);
    if (g && src.value) { g.open = true; g.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
  }));
  if (only1) { apply(); if (groups.filter((g) => !g.hidden).length < 3) groups.forEach((g) => { if (!g.hidden) g.open = true; }); }
}

// chains present in the current nested tree (set while building the pane)
let _ftreeChains = new Set();
function collectChains(tree) {
  const out = new Set();
  const walk = (ns, prefix) => (ns || []).forEach((n) => {
    const c = prefix ? `${prefix} › ${n.filename}` : n.filename;
    out.add(c);
    walk(n.children, c);
  });
  walk(tree, "");
  return out;
}

function wirePivots(root) {
  root.querySelectorAll("[data-pivot]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-pivot");
      if ((_compState.sections || []).some((s) => s.id === target)) {
        _compState.active = target;
        renderSubtabs();
      }
    });
  });
}

// k: MH22fELbKP
// One-click lookups in public services (opened in the browser: the indicator
// leaves the app only when the analyst clicks).
function intelLinks(type, value) {
  const e = encodeURIComponent(value);
  const a = (href, label, title) => `<a class="btn btn-ghost btn-sm intel-link" href="${href}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(title)}">${label}</a>`;
  const vt = (kind) => a(`https://www.virustotal.com/gui/${kind}/${kind === "url" ? encodeURIComponent(btoaUrl(value)) : e}`, "VT", "VirusTotal");
  if (type === "ipv4" || type === "ipv6")
    return vt("ip-address") + a(`https://www.abuseipdb.com/check/${e}`, "AbuseIPDB", "AbuseIPDB")
      + a(`https://urlscan.io/search/#page.ip:${e}`, "urlscan", "urlscan.io");
  if (type === "domain")
    return vt("domain") + a(`https://urlscan.io/search/#domain:${e}`, "urlscan", "urlscan.io");
  if (type === "url")
    return vt("url") + a(`https://urlscan.io/search/#page.url:${encodeURIComponent(JSON.stringify(value))}`, "urlscan", "urlscan.io");
  if (type === "hash_like" && /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value))
    return vt("file");
  return "";
}

// VirusTotal's URL id: base64url of the URL, without padding.
function btoaUrl(s) {
  try { return btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  catch (_) { return s; }
}

function paneIocs(iocs, net) {
  if (!iocs || !iocs.iocs || !iocs.iocs.length) return `<p class="hint-line">No IOCs.</p>`;
  const checked = {};
  ((net && net.checks) || []).forEach((c) => { checked[`${c.kind}|${c.target}`] = c; });
  const safe = iocs.iocs.filter((i) => ["domain", "ipv4", "ipv6"].includes(i.type)).map((i) => [netKindOf(i.type), i.value]);
  const row = (i) => {
    const kind = netKindOf(i.type);
    const done = kind && checked[`${kind}|${i.value}`];
    const nf = done ? (done.findings || []).length : 0;
    const netCell = kind ? netButton(kind, i.value, done ? "Re-check" : "Check")
      + (done ? ` <button class="btn btn-ghost btn-sm" type="button" data-pivot="checks"><span class="badge badge-${nf ? "bad" : "ok"}">${nf} finding(s)</span></button>` : "") : "";
    const where = (i.occurrences || []).map((o) => `${o.module}/${o.location}`);
    const uniq = [...new Set(where)].slice(0, 4).join(", ");
    const hay = `${i.value} ${where.join(" ")}`.toLowerCase();
    const rmmTag = i.rmm ? ` <span class="badge badge-warn" title="${escapeHtml(`Remote-access / RMM tool (${i.rmm.category}): ${i.rmm.why}${i.rmm.lolrmm ? ` — LOLRMM: ${i.rmm.lolrmm}` : ""}. Context only: legitimate software, judged by who deployed it.`)}">RMM: ${escapeHtml(i.rmm.product)}</span>` : "";
    const victimTag = i.victim ? ` <span class="badge badge-ok" title="${escapeHtml(`Prefilled in a page (${i.victim.where}): the user's own mailbox, the person the page was made for — context, not an address to block.${i.victim.recipient === true ? " It is a recipient of the email: a page made for that person." : i.victim.recipient === false ? " It is not a recipient of the email: the page was reused or the email forwarded." : ""}`)}">victim${i.victim.recipient === true ? " · recipient" : i.victim.recipient === false ? " · not the recipient" : ""}</span>` : "";
    const tenantTag = i.tenant ? ` <span class="badge badge-warn" title="${escapeHtml(`Microsoft 365 tenant ${i.tenant.name} (${i.tenant.role}): ${i.tenant.why}${(i.tenant.names || []).length ? ` — names: ${i.tenant.names.join(", ")}` : ""}`)}">tenant: ${escapeHtml(i.tenant.why)}</span>` : "";
    return `<tr data-ioc-row data-kind="${escapeHtml(i.type)}" data-value="${escapeHtml(i.value)}" data-hay="${escapeHtml(hay + (i.rmm ? " rmm " + i.rmm.product.toLowerCase() : "") + (i.tenant ? ` tenant ${(i.tenant.names || []).join(" ").toLowerCase()}` : "") + (i.victim ? " victim" : ""))}">
      <td class="mono">${escapeHtml(i.value)}${rmmTag}${tenantTag}${victimTag}</td>
      <td>${i.count}</td>
      <td class="mono" title="${escapeHtml(where.join(", "))}">${escapeHtml(uniq)}</td>
      <td>${addMarkCell("ioc", `${IOC_TYPE_LABEL[i.type] || i.type}: ${i.value}`, "iocs",
        (i.occurrences || []).slice(0, 5).map((o) => `${o.module}/${o.location}: ${o.context || ""}`).join("\n"))}</td>
      ${kind ? `<td>${netCell}</td>` : ""}
      ${INTEL_TYPES.includes(i.type) ? `<td class="intel-cell">${intelLinks(i.type, i.value)}</td>` : ""}
    </tr>`;
  };
  // group by type, known types first in a fixed order, then any new type
  const byType = {};
  iocs.iocs.forEach((i) => { (byType[i.type] = byType[i.type] || []).push(i); });
  const order = IOC_GROUPS.filter(([t]) => byType[t]);
  Object.keys(byType).filter((t) => !IOC_GROUPS.some(([g]) => g === t)).sort()
    .forEach((t) => order.push([t, IOC_TYPE_LABEL[t] || t]));
  const total = iocs.iocs.length;
  const opts = `<option value="">All types (${total})</option>` +
    order.map(([t, l]) => `<option value="${escapeHtml(t)}">${escapeHtml(l)} (${byType[t].length})</option>`).join("");
  const chips = order.map(([t, l]) =>
    `<button type="button" class="ioc-chip" data-ioc-chip="${escapeHtml(t)}">${escapeHtml(l)} <b data-ioc-count="${escapeHtml(t)}">${byType[t].length}</b></button>`).join("");
  const groups = order.map(([t, l]) => `<details class="ioc-group" data-ioc-group="${escapeHtml(t)}" open>
      <summary><b>${escapeHtml(l)}</b> <span class="muted">· <span data-ioc-gcount="${escapeHtml(t)}">${byType[t].length}</span></span></summary>
      ${table(["Value", "Count", "Provenance", "Mark"].concat(netKindOf(t) ? ["Network"] : []).concat(INTEL_TYPES.includes(t) ? ["Look up"] : []), byType[t].map(row).join(""))}
    </details>`).join("");
  const allBtn = safe.length ? `<button class="btn btn-ghost btn-sm" type="button" data-net-all='${escapeHtml(JSON.stringify(safe))}' title="Domains: DNS, RDAP, certificates and a visit to the website (screenshot, page). IPs: owner, ASN, Tor. Through the proxy.">Check all domains &amp; IPs</button>` : "";
  return `<div class="ioc-pane">
    <div class="ioc-toolbar">
      <select class="ioc-type">${opts}</select>
      <input class="ioc-q" type="search" placeholder="filter values…" aria-label="Filter IOC values">
      <button class="btn btn-ghost btn-sm ioc-reset" type="button">Reset</button>
      ${allBtn}
    </div>
    <p class="hint-line ioc-summary">${total} distinct IOC(s) across ${order.length} type(s)</p>
    <div class="ioc-chips">${chips}</div>
    <div class="ioc-toolbar">
      <button class="btn btn-ghost btn-sm ioc-expand" type="button">Expand all</button>
      <button class="btn btn-ghost btn-sm ioc-collapse" type="button">Collapse all</button>
    </div>
    <div class="ioc-toolbar ioc-export">
      <label>Take out <select class="ioc-scope" title="Shown: the rows below, with the type and the filter you chose. Marked: the ones you marked True positive, Suspicious or Informational. Marked and all also carry the hashes of the file and the servers of its C2 configurations. A false positive never goes out.">
        <option value="shown">the ones shown</option><option value="marked">the ones marked</option><option value="all">all of them</option></select></label>
      <label title="hxxps://visor[.]example: so that nobody opens it by accident. STIX files are for machines and always keep the real address."><input type="checkbox" class="ioc-defang" checked> defanged</label>
      <button class="btn btn-ghost btn-sm" type="button" data-ioc-out="copy">Copy</button>
      <button class="btn btn-ghost btn-sm" type="button" data-ioc-out="csv">CSV</button>
      <button class="btn btn-ghost btn-sm" type="button" data-ioc-out="txt">Text</button>
      <button class="btn btn-ghost btn-sm" type="button" data-ioc-out="stix">STIX 2.1</button>
      <span class="status ioc-out-status" role="status"></span>
    </div>
    ${groups}
    <p class="hint-line ioc-empty" hidden>No IOC matches the filter.</p>
  </div>`;
}

// What the case adds up to (docutracex/verdict.py): the level, its proofs, what the file does and what could not be read
const CASE_VERDICT = { malicious: ["bad", "Malicious"], suspicious: ["warn", "Suspicious"], inconclusive: ["muted", "Inconclusive"], none: ["ok", "No signs"] };
function verdictCard(v) {
  if (!v || !CASE_VERDICT[v.level]) return "";
  const e = (x) => escapeHtml(String(x ?? ""));
  const sev = { high: "bad", medium: "warn" };
  const st = v.story || {}, told = st.steps || [], missing = st.missing || [];
  const proofs = v.proofs.map((p) => `<li><span class="badge badge-${sev[p.severity] || "muted"}">${e(p.severity)}</span> ${e(p.text)}${p.confirmed ? ' <span class="badge badge-bad">confirmed</span>' : ""}
      <span class="hint-line">${e(FINDING_SOURCE_LABEL[p.source] || p.source)}${p.location ? ` · ${e(p.location)}` : ""}${p.times > 1 ? ` · ${p.times} times` : ""}</span></li>`).join("");
  const steps = told.length ? "" : v.steps.map((s) => `<li><b>${e(s.title)}</b>${s.items.map((i) => `<div class="verdict-item">${e(i.text)}</div>`).join("")}${s.more ? `<div class="hint-line">and ${s.more} more in Findings</div>` : ""}</li>`).join("");
  const whyList = proofs ? `<ul class="verdict-list">${proofs}</ul>` : "";
  return `<section class="case-verdict case-verdict-${v.level}" data-case-verdict>
      <div class="verdict-head"><span class="badge badge-${CASE_VERDICT[v.level][0]} verdict-level">${CASE_VERDICT[v.level][1]}</span> <b>${e(told.length ? v.why : v.summary)}</b></div>
      ${told.length ? `<h3 class="formats-title">What happened here</h3><ol class="story">${told.map(storyLine).join("")}</ol>` : `<div class="hint-line">${e(v.why)}</div>`}
      ${missing.length ? `<div class="story-missing"><h3 class="formats-title">What could not be seen</h3><ul>${missing.map((m) => `<li>${storyText(m.text)} ${m.go
        ? `<button type="button" class="linklike" data-story-go="${e(m.go)}">${e(m.do)}</button>` : `<span class="hint-line">${e(m.do)}.</span>`}</li>`).join("")}</ul></div>` : ""}
      ${told.length ? (whyList ? `<details class="disclose"><summary>The findings that weigh most (${v.proofs.length})</summary>${whyList}</details>` : "")
        : `<div class="verdict-cols">${whyList ? `<div><h3 class="formats-title">Why</h3>${whyList}</div>` : ""}${steps ? `<div><h3 class="formats-title">What it does</h3><ol class="verdict-list">${steps}</ol></div>` : ""}</div>`}
      <div class="hint-line">Worked out from the findings with fixed rules, without AI. It changes when you mark them.${v.story && !_openViewId ? ' <button type="button" class="linklike" data-one-page>One page for a ticket</button>.' : ""}${(st.not_run || []).length ? ` Not launched in this case: ${e(st.not_run.join(", "))}.` : ""}</div>
    </section>`;
}
// The story (docutracex/story.py): the values of the case come between two \x02 and are shown apart, always as text
function storyText(t) {
  return String(t || "").split("\x02").map((x, n) => (n % 2 ? `<span class="story-value">${escapeHtml(x)}</span>` : escapeHtml(x))).join("");
}
function storyLine(s) {
  const proof = (x) => (x.ids && x.ids.length ? ` <button type="button" class="linklike" data-story-ids="${escapeHtml(x.ids.join(" "))}">${x.ids.length} finding${x.ids.length === 1 ? "" : "s"}</button>` : "");
  const also = s.also || [], n = s.others || also.length;
  return `<li>${s.deduced ? '<span class="badge badge-muted" title="Worked out from the lines above, not seen in the file">Deduced</span> ' : ""}${storyText(s.text)}${s.deduced ? ` <span class="hint-line">${escapeHtml(s.source || "")}</span>` : proof(s)}
      ${also.length ? `<details class="disclose"><summary>${n === 1 ? "And another file" : `And ${n} more files`}</summary><ul>${also.map((a) => `<li>${storyText(a.text)}${proof(a)}</li>`).join("")}${n > also.length ? `<li class="hint-line">and ${n - also.length} more in Findings</li>` : ""}</ul></details>` : ""}</li>`;
}
document.addEventListener("click", (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-story-ids], [data-story-go]");
  if (!b) return;
  const go = b.dataset.storyGo || "findings";
  if (b.dataset.storyIds) { _fgOnly = new Set(b.dataset.storyIds.split(" ")); _findingsView = "behaviour"; }
  if (!(_compState.sections || []).some((s) => s.id === go)) return;
  _compState.active = go;
  renderSubtabs();
  const bar = document.querySelector("#comp-body .subtabs");
  if (bar) bar.scrollIntoView({ block: "start" });
});
function refreshVerdict(v) {
  const now = document.querySelector("#comp-body [data-case-verdict]");
  if (!v || !now || _openViewId) return;
  _compState.header = _compState.header.replace(/<section class="case-verdict[\s\S]*?<\/section>/, () => verdictCard(v));
  now.outerHTML = verdictCard(v);
}

// --- Exceptions (docutracex/exceptions.py): from a finding, and the list in Settings -------
const EXC_WHEN = { signer: "the file is signed by", sha256: "the file is this one (SHA-256)", file: "the file is called", text: "the finding says", always: "always" };
function exceptionForm(e, o) {
  const v = (x) => escapeHtml(String(x ?? ""));
  const opts = ["signer", "sha256", "file", "text", "always"].map((w) => `<option value="${w}"${e.when === w ? " selected" : ""}>${EXC_WHEN[w]}</option>`).join("");
  const known = o ? [...(o.signers || []).map((s) => ["signer", s]), ...(o.sha256 ? [["sha256", o.sha256]] : []), ...(o.file ? [["file", o.file]] : [])] : [];
  return `<div class="exc-form">
      <label>Rule <input type="text" class="exc-rule" spellcheck="false" value="${v(e.rule)}" title="* stands for anything: js_* are all the JavaScript rules"></label>
      <label>From <input type="text" class="exc-source" spellcheck="false" value="${v(e.source)}" placeholder="any analyser"></label>
      <label>When <select class="exc-when">${opts}</select></label>
      <label class="exc-value-row">Which <input type="text" class="exc-value" spellcheck="false" value="${v(e.value)}"></label>
      ${known.length ? `<div class="hint-line">This file: ${known.map(([w, x]) => `<button type="button" class="btn btn-ghost btn-sm" data-exc-use="${w}" data-exc-value="${v(x)}">${w === "signer" ? "signed by " : ""}${v(x.length > 40 ? `${x.slice(0, 16)}…` : x)}</button>`).join(" ")}</div>` : ""}
      ${o && !(o.signers || []).length ? '<div class="hint-line">No valid signature was read for this file.</div>' : ""}
      <label>Why <input type="text" class="exc-note" value="${v(e.note)}" placeholder="so that you know in six months"></label>
      <p class="hint-line">Applies to every case, also those already analysed. The finding stays in the list, in grey, and stops counting.</p></div>`;
}
async function askException(title, e, o) {
  const answer = showModal(title, exceptionForm(e, o), [{ label: "Cancel", value: null }, { label: "Save", value: 1, primary: true }]);
  const box = document.getElementById("modal-body");
  const when = box.querySelector(".exc-when"), value = box.querySelector(".exc-value");
  const show = () => { box.querySelector(".exc-value-row").hidden = when.value === "always"; };
  when.addEventListener("change", show);
  box.querySelectorAll("[data-exc-use]").forEach((b) => b.addEventListener("click", () => { when.value = b.dataset.excUse; value.value = b.dataset.excValue; show(); }));
  show();
  if (!(await answer)) return null;
  const get = (c) => box.querySelector(c).value.trim();
  return { rule: get(".exc-rule"), source: get(".exc-source"), when: when.value, value: get(".exc-value"), note: get(".exc-note") };
}
async function sendException(method, id, body) {
  const r = await fetch(`/api/settings/exceptions${id ? `/${encodeURIComponent(id)}` : ""}`, { method, headers: { "Content-Type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { await showModal("The exception was not saved", `<p>${escapeHtml(j.detail || r.statusText)}</p>`, [{ label: "OK", value: 1 }]); return null; }
  return j;
}
async function loadExceptions(focus) {
  const box = document.getElementById("exc-list");
  if (!box) return;
  const j = await fetch("/api/settings/exceptions").then((r) => r.json()).catch(() => ({}));
  const items = j.exceptions || [];
  box.innerHTML = items.length ? table(["Rule", "When", "Why", "Added", ""], items.map((e) => `<tr data-exc="${escapeHtml(e.id)}"${e.enabled ? "" : ' class="silenced"'}>
      <td class="mono">${escapeHtml(e.source ? `${e.source}: ` : "")}${escapeHtml(e.rule)}</td>
      <td>${escapeHtml(EXC_WHEN[e.when])} <span class="mono">${escapeHtml(e.value)}</span></td><td>${escapeHtml(e.note)}</td>
      <td>${escapeHtml((e.created_utc || "").slice(0, 10))}${e.by ? ` · ${escapeHtml(e.by)}` : ""}</td>
      <td><button class="btn btn-ghost btn-sm" type="button" data-exc-change>Edit</button>
        <button class="btn btn-ghost btn-sm" type="button" data-exc-toggle>${e.enabled ? "Turn off" : "Turn on"}</button>
        <button class="btn btn-ghost btn-sm" type="button" data-exc-remove>Remove</button></td></tr>`).join("")) : '<p class="hint-line">None yet. Add one here, or with <b>Silence…</b> beside a finding.</p>';
  box.querySelectorAll("[data-exc]").forEach((row) => {
    const e = items.find((x) => x.id === row.dataset.exc);
    row.querySelector("[data-exc-change]").addEventListener("click", async () => {
      const body = await askException("Edit the exception", e);
      if (body && await sendException("PUT", e.id, body)) loadExceptions();
    });
    row.querySelector("[data-exc-toggle]").addEventListener("click", async () => { if (await sendException("PUT", e.id, { enabled: !e.enabled })) loadExceptions(); });
    row.querySelector("[data-exc-remove]").addEventListener("click", async () => { if (await sendException("DELETE", e.id)) loadExceptions(); });
    if (focus === e.id) row.scrollIntoView({ block: "center" });
  });
}
document.getElementById("exc-add")?.addEventListener("click", async () => {
  const body = await askException("New exception", { when: "signer" });
  if (body && await sendException("POST", "", body)) loadExceptions();
});
document.addEventListener("click", async (ev) => {
  const add = ev.target.closest && ev.target.closest("[data-exc-new]");
  if (add) {
    const o = await fetch(`/api/cases/${encodeURIComponent(_openCaseId)}/exception-options/${encodeURIComponent(add.dataset.excNew)}`).then((r) => (r.ok ? r.json() : {})).catch(() => ({}));
    const first = (o.signers || []).length ? ["signer", o.signers[0]] : o.sha256 ? ["sha256", o.sha256] : ["text", ""];
    const body = await askException("Silence this finding", { rule: o.rule || "", source: o.source || "", when: first[0], value: first[1] }, o);
    if (body && await sendException("POST", "", body)) openComponents(_openCaseId, _compState.active, _openViewId);
    return;
  }
  const edit = ev.target.closest && ev.target.closest("[data-exc-edit]");
  if (edit) { ev.preventDefault(); gotoSettings("set-exceptions"); await loadExceptions(edit.dataset.excEdit); }
});

// An extension or a package (docutracex/devpkg.py): what it is, what runs by itself and what it is allowed to do
function paneDevpkg(p) {
  const e = (x) => escapeHtml(String(x ?? ""));
  const sev = (s) => `<span class="badge badge-${SEV_CLASS[s] || "muted"}">${e(s)}</span>`;
  const facts = [["What", p.label + (p.format ? ` (${p.format})` : "")], ["Name", p.name], ["Version", p.version], ["Publisher", p.publisher], ["Id", p.id], ["Main program", p.entry], ["Manifest", p.manifest],
    ["Starts with", (p.activation || []).join(", ")], ["Updates from", p.update_url]].filter(([, v]) => v)
    .map(([k, v]) => `<tr><th>${e(k)}</th><td class="mono">${e(v)}</td></tr>`).join("");
  const runs = (p.autorun || []).map((a) => `<tr><td>${sev(a.severity)}</td><td class="mono">${e(a.file)}</td><td>${e(a.when)}</td><td>${e(a.said)}</td></tr>`).join("");
  const perms = (p.permissions || []).map((a) => `<tr><td>${sev(a.severity)}</td><td class="mono">${e(a.name)}${a.optional ? ' <span class="hint-line">asked later</span>' : ""}</td><td>${e(a.said)}</td></tr>`).join("");
  return `<table class="cases kv"><tbody>${facts}</tbody></table>
    <h3 class="formats-title">What runs by itself</h3>
    ${runs ? table(["", "File", "When", "What it does"], runs) : '<p class="hint-line">Nothing: its code only runs when a program uses it.</p>'}
    ${perms ? `<h3 class="formats-title">What it is allowed to do</h3>${table(["", "Permission", "What it means"], perms)}` : ""}
    ${(p.remote || []).length ? `<h3 class="formats-title">What it takes from outside</h3><ul>${p.remote.map((x) => `<li class="mono">${e(x)}</li>`).join("")}</ul>` : ""}
    ${p.light ? `<p class="hint-line">${p.light} library file(s) (node_modules…) were only looked at quickly, because nothing in them stood out: they are listed in Nested.</p>` : ""}
    <p class="hint-line">Read from the manifest and the files, without installing it. What each file does is in Nested and in the code tabs.</p>`;
}

// ATT&CK techniques of the case by tactic (docutracex/attackview.py); a technique opens the findings behind it
const ATTACK_SEV = { high: "bad", medium: "warn", low: "muted", info: "muted" };
function paneAttack(a, caseId) {
  const e = (x) => escapeHtml(String(x ?? ""));
  const by = Object.fromEntries(a.techniques.map((t) => [t.id, t]));
  const cols = a.tactics.map((c) => `<div class="atk-col"><div class="atk-tactic">${e(c.name)} <span class="hint-line">${c.techniques.length}</span></div>
      ${c.techniques.map((id) => `<button type="button" class="atk-cell atk-${e(by[id].severity)}" data-atk="${e(id)}" title="${e(by[id].name)}: ${by[id].count} finding(s), highest ${e(by[id].severity)}">
        <span class="mono">${e(id)}</span> ${e(by[id].name)}</button>`).join("")}</div>`).join("");
  const list = a.techniques.map((t) => `<details class="disclose" data-atk-row="${e(t.id)}">
      <summary><span class="badge badge-${ATTACK_SEV[t.severity]}">${e(t.severity)}</span> <span class="mono">${e(t.id)}</span> <b>${e(t.name)}</b>
        ${t.confirmed ? '<span class="badge badge-bad">confirmed</span>' : ""}
        <span class="hint-line">${t.count} finding(s) · <a href="https://attack.mitre.org/techniques/${e(t.id.replace(".", "/"))}/" target="_blank" rel="noopener noreferrer">attack.mitre.org ↗</a></span></summary>
      <table class="cases"><thead><tr><th>Severity</th><th>Source</th><th>What was found</th><th>Where</th></tr></thead><tbody>
      ${t.proofs.map((p) => `<tr><td><span class="badge badge-${ATTACK_SEV[p.severity] || "muted"}">${e(p.severity)}</span></td><td>${e(FINDING_SOURCE_LABEL[p.source] || p.source)}</td>
        <td>${e(p.detail)}</td><td class="mono">${e(p.location)}</td></tr>`).join("")}</tbody></table></details>`).join("");
  return `<div class="atk-pane"><div class="ioc-toolbar">
      <span class="hint-line">ATT&amp;CK ${e(a.version)} · ${a.techniques.length} technique(s) in ${a.tactics.length} tactic(s). A technique with several tactics is in each of them. The colour is the highest severity of its findings; a false positive does not count.</span>
      ${caseId ? `<a class="btn btn-ghost btn-sm" href="/api/cases/${encodeURIComponent(caseId)}/attack.json" title="Open it in ATT&amp;CK Navigator: Open Existing Layer → Upload from local">Navigator layer</a>` : ""}</div>
    <div class="atk-grid">${cols}</div>${list}</div>`;
}
document.addEventListener("click", (ev) => {
  const cell = ev.target.closest && ev.target.closest("[data-atk]");
  if (!cell) return;
  const row = cell.closest(".atk-pane").querySelector(`[data-atk-row="${CSS.escape(cell.dataset.atk)}"]`);
  if (row) { row.open = true; row.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
});

// Copy or download the IOCs: the rows shown, the marked ones or all (docutracex/iocexport.py writes them)
async function takeIocsOut(pane, btn) {
  const how = btn.dataset.iocOut;
  const scope = pane.querySelector(".ioc-scope").value;
  const say = pane.querySelector(".ioc-out-status");
  const items = scope !== "shown" ? [] : [...pane.querySelectorAll("[data-ioc-group]:not([hidden]) [data-ioc-row]")]
    .filter((r) => !r.hidden).map((r) => [r.dataset.kind, r.dataset.value]);
  btn.disabled = true;
  try {
    const r = await fetch(`/api/cases/${_openCaseId}/iocs/export`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format: how === "copy" ? "txt" : how, scope, items, defang: pane.querySelector(".ioc-defang").checked }),
    });
    if (!r.ok) throw new Error(((await r.json().catch(() => ({}))).detail) || r.statusText);
    const n = Number(r.headers.get("X-Count")) || 0;
    if (!n) { say.textContent = scope === "marked" ? "Nothing marked yet: use + mark in the rows." : "Nothing to take out."; return; }
    if (how === "copy") {
      await navigator.clipboard.writeText(await r.text());
      say.textContent = `${n} copied.`;
    } else {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await r.blob());
      a.download = ((r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1] || `iocs.${how}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10000);
      say.textContent = `${n} in ${a.download}.`;
    }
  } catch (err) {
    say.textContent = `Could not do it: ${err.message || err}`;
  } finally {
    btn.disabled = false;
  }
}

function wireIocs(root) {
  const pane = root.querySelector(".ioc-pane");
  if (!pane) return;
  const sel = pane.querySelector(".ioc-type"), q = pane.querySelector(".ioc-q");
  const groups = [...pane.querySelectorAll("[data-ioc-group]")];
  const apply = () => {
    const type = sel.value, needle = q.value.trim().toLowerCase();
    let shown = 0, types = 0;
    groups.forEach((g) => {
      const t = g.dataset.iocGroup;
      let n = 0;
      g.querySelectorAll("[data-ioc-row]").forEach((r) => {
        const ok = !needle || r.dataset.hay.includes(needle);
        r.hidden = !ok; if (ok) n++;
      });
      pane.querySelector(`[data-ioc-gcount="${CSS.escape(t)}"]`).textContent = n;
      pane.querySelector(`[data-ioc-count="${CSS.escape(t)}"]`).textContent = n;
      const chip = pane.querySelector(`[data-ioc-chip="${CSS.escape(t)}"]`);
      chip.classList.toggle("active", type === t);
      chip.classList.toggle("empty", n === 0);
      const vis = n > 0 && (!type || type === t);
      g.hidden = !vis;
      if (vis) { shown += n; types++; }
    });
    pane.querySelector(".ioc-summary").textContent =
      `${shown} distinct IOC(s) across ${types} type(s)` + (type || needle ? " (filtered)" : "");
    pane.querySelector(".ioc-empty").hidden = shown > 0;
  };
  pane.querySelectorAll("[data-ioc-out]").forEach((b) => b.addEventListener("click", () => takeIocsOut(pane, b)));
  sel.addEventListener("change", apply);
  q.addEventListener("input", apply);
  pane.querySelector(".ioc-reset").addEventListener("click", () => { sel.value = ""; q.value = ""; apply(); });
  pane.querySelector(".ioc-expand").addEventListener("click", () => groups.forEach((g) => { g.open = true; }));
  pane.querySelector(".ioc-collapse").addEventListener("click", () => groups.forEach((g) => { g.open = false; }));
  pane.querySelectorAll("[data-ioc-chip]").forEach((c) => c.addEventListener("click", () => {
    const t = c.dataset.iocChip;
    sel.value = sel.value === t ? "" : t;   // click again to show all
    apply();
    const g = pane.querySelector(`[data-ioc-group="${CSS.escape(t)}"]`);
    if (g && sel.value) { g.open = true; g.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
  }));
}

function paneMetadata(sem, ole, rules) {
  let html = "";
  const meta = (sem && sem.metadata) || {};
  const keys = Object.keys(meta);
  if (keys.length) {
    const rows = keys.map((k) =>
      `<tr><td class="file">${escapeHtml(k)}</td><td>${escapeHtml(String(meta[k]))}</td>
       <td>${addMarkCell("metadata", `${k}: ${meta[k]}`, "metadata", "")}</td></tr>`).join("");
    html += table(["Property", "Value", "Mark"], rows);
  }
  // Attribution extras from the own Office rules (what the table above lacks).
  const att = (rules && rules.attribution) || {};
  const seen = new Set(keys.map((k) => k.toLowerCase()));
  const attRows = Object.entries(att)
    .filter(([k]) => !["custom_properties", "local_paths"].includes(k) && !seen.has(k.toLowerCase()))
    .map(([k, v]) => `<tr><td class="file">${escapeHtml(k)}</td><td class="mono">${escapeHtml(String(v))}</td>
      <td>${addMarkCell("metadata", `${k}: ${v}`, "attribution", "")}</td></tr>`).join("");
  if (attRows) html += `<h3 class="formats-title">Attribution</h3>` + table(["Field", "Value", "Mark"], attRows);
  html += fingerprintsTable(rules && rules.fingerprints, "office fingerprint");
  if ((att.local_paths || []).length) {
    html += `<p class="hint-line">Local paths of the author's machine</p><pre class="text-sample">${escapeHtml(att.local_paths.join("\n"))}</pre>`;
  }
  const cp = att.custom_properties || {};
  if (Object.keys(cp).length) {
    html += `<p class="hint-line">Custom document properties</p>` + table(["Name", "Value"],
      Object.entries(cp).map(([k, v]) => `<tr><td class="file">${escapeHtml(k)}</td><td class="mono">${escapeHtml(v)}</td></tr>`).join(""));
  }
  const bits = [];
  if (sem && sem.format === "excel") {
    bits.push(`${sem.sheet_count} sheets`);
    if (sem.hidden_sheets && sem.hidden_sheets.length) bits.push(`hidden: ${sem.hidden_sheets.join(", ")}`);
    bits.push(`${sem.formula_count} formulas`);
    if (sem.external_links) bits.push(`${sem.external_links} external link parts`);
  }
  if (sem && sem.format === "powerpoint") bits.push(`${sem.slide_count} slides · ${sem.notes_count} notes`);
  if (sem && typeof sem.text_length === "number") bits.push(`${sem.text_length} chars of text`);
  const olevba = ole && ole.tools && ole.tools.olevba;
  if (olevba) bits.push(`VBA: ${olevba.macros ? "macros extracted" : "no macros"}`);
  if (bits.length) html += `<p class="hint-line">${escapeHtml(bits.join(" · "))}</p>`;
  return html || `<p class="hint-line">No metadata.</p>`;
}

function paneContent(sem, ole, xlm) {
  let html = "";
  if (sem && sem.text_sample) {
    html += `<p class="hint-line">Reconstructed text (sample)</p>
      <pre class="text-sample">${escapeHtml(sem.text_sample.slice(0, 8000))}</pre>`;
  }
  // Excel: show the formulas (the evidence behind WEBSERVICE/FILTERXML/… findings).
  if (sem && sem.format === "excel" && (sem.formulas || []).length) {
    const SUS = /WEBSERVICE|FILTERXML|HYPERLINK/i;
    const rows = sem.formulas.map((f) => {
      const sus = SUS.test(f);
      return `<tr><td class="mono"${sus ? ' style="color:#e8795a"' : ""}>=${escapeHtml(f)}</td></tr>`;
    }).join("");
    html += `<p class="hint-line">Formulas (${sem.formulas.length}${sem.formula_count > sem.formulas.length ? " of " + sem.formula_count : ""})</p>`
      + table(["Formula"], rows);
  }
  if (sem && (sem.field_codes || []).length) {
    html += `<p class="hint-line">Field codes (${sem.field_codes.length})</p>`
      + table(["Field code"], sem.field_codes.map((f) => `<tr><td class="mono">${escapeHtml(f)}</td></tr>`).join(""));
  }
  const olevba = ole && ole.tools && ole.tools.olevba;
  if (olevba && olevba.macros) {
    html += `<p class="hint-line">VBA source: see the <strong>VBA</strong> tab (${(olevba.modules || []).length} module(s)).</p>`;
  }
  if (xlm && xlm.xlm_macros) html += xlmSection(xlm);
  return html || `<p class="hint-line">No reconstructed content.</p>`;
}

// Excel 4.0 (XLM): DocuTraceX's own evaluator (executed cells, deobfuscated),
// what the macro does, and XLMMacroDeobfuscator beside it while it still runs.
function xlmSection(xlm) {
  const own = xlm.own;
  const files = xlm.code_file ? " " + fileActions(xlm.code_file) : "";
  if (!own) {
    const formulas = xlm.formulas || [];
    return `<p class="hint-line">Excel 4.0 (XLM) macros — ${formulas.length} deobfuscated formula(s) (XLMMacroDeobfuscator)${files}</p>
      <pre class="text-sample">${escapeHtml(formulas.join("\n").slice(0, 8000))}</pre>`;
  }
  const lines = own.trace && own.trace.length ? own.trace : (own.formulas || []);
  let html = `<p class="hint-line">Excel 4.0 (XLM) macros — DocuTraceX evaluator (${escapeHtml(own.format || "")}):
    ${(own.macro_sheets || []).length} macro sheet(s) · entry ${escapeHtml((own.entry_points || []).join(", ") || "none")}
    · ${own.steps || 0} step(s) · ${escapeHtml(own.stopped || "")}${files}</p>
    <pre class="text-sample">${escapeHtml(lines.join("\n").slice(0, 12000))}</pre>`;
  const rows = [];
  (own.exec || []).forEach((c) => rows.push(["EXEC", c]));
  (own.calls || []).forEach((c) => rows.push([c.via || "CALL", `${c.dll}!${c.function}(${(c.args || []).join(", ")})`]));
  (own.files || []).forEach((f) => rows.push(["file written", `${f.path} (${f.size} bytes)${f.data ? "\n" + f.data.slice(0, 400) : ""}`]));
  (own.deleted || []).forEach((p) => rows.push(["file deleted", p]));
  (own.alerts || []).forEach((t) => rows.push(["ALERT", t]));
  (own.probes || []).forEach((t) => rows.push(["environment probe", t]));
  if (rows.length) {
    html += `<p class="hint-line">What the macro does (recorded, never performed)</p>`
      + table(["Action", "Detail"], rows.map(([a, d]) => `<tr><td>${escapeHtml(a)}</td><td class="mono">${escapeHtml(d)}</td></tr>`).join(""));
  }
  if ((own.written || []).length) {
    html += `<details class="disclose"><summary>Cells written by the macro (${own.written.length})</summary>
      <pre class="text-sample">${escapeHtml(own.written.join("\n").slice(0, 8000))}</pre></details>`;
  }
  const un = Object.keys(own.unsupported || {});
  if (un.length) html += `<p class="hint-line">Functions not evaluated: ${escapeHtml(un.join(", "))}</p>`;
  const cmp = xlm.compare;
  if (cmp) {
    const part = (k, label) => `${label} — both: ${cmp[k].both.length}, only DocuTraceX: ${cmp[k].only_docutracex.length}, only XLMMacroDeobfuscator: ${cmp[k].only_xlmdeobfuscator.length}`;
    const diff = [...cmp.urls.only_xlmdeobfuscator, ...cmp.exec.only_xlmdeobfuscator];
    html += `<p class="hint-line">Compared with XLMMacroDeobfuscator: ${escapeHtml(part("urls", "URLs"))}; ${escapeHtml(part("exec", "EXEC"))}${diff.length ? ` (only theirs: ${escapeHtml(diff.join(" · "))})` : ""}</p>`;
  }
  if ((xlm.tool_formulas || []).length) {
    html += `<details class="disclose"><summary>XLMMacroDeobfuscator (${xlm.tool_formulas.length} formula(s))</summary>
      <pre class="text-sample">${escapeHtml(xlm.tool_formulas.join("\n").slice(0, 8000))}</pre></details>`;
  }
  return html;
}

// Collapsible raw output of one external tool run (command, rc, output).
// tag: 9qwDpeYpKo
function toolOutputBlock(name, o, open) {
  if (!o || (!o.output && !o.error)) return "";
  const rc = o.returncode != null ? ` · rc ${o.returncode}` : "";
  const cmd = o.command ? ` · <span class="mono">${escapeHtml(o.command)}</span>` : "";
  const dur = o.duration_s != null ? ` · ${o.duration_s}s` : "";
  const trunc = o.output_truncated ? '<p class="hint-line">(output truncated)</p>' : "";
  return `<details class="disclose"${open ? " open" : ""}><summary>${escapeHtml(name)}${cmd}${rc}${dur}</summary>
    <pre class="text-sample">${escapeHtml(o.output || o.error || "")}</pre>${trunc}</details>`;
}

// VBA: source modules, project status (hidden modules / locked), ViperMonkey
// emulation, code rebuilt from p-code and the oledump VBA plugins.
// rev: pzFQkCWMlr
function paneVba(ole, vt, vm) {
  const olevba = (ole && ole.tools && ole.tools.olevba) || {};
  const modules = olevba.modules || [];
  const proj = (vt && vt.project) || {};
  const tools = (vt && vt.tools) || {};
  const chips = [`${modules.length} module(s)`];
  if ((proj.hidden_modules || []).length) chips.push(`<span class="bad-text">hidden: ${escapeHtml(proj.hidden_modules.join(", "))}</span>`);
  if (proj.locked) chips.push('<span class="bad-text">project locked</span>');
  const stomp = (olevba.analysis || []).some((a) => /stomping/i.test(a.keyword || ""));
  if (stomp) chips.push('<span class="bad-text">VBA stomping</span>');
  let html = `<p class="hint-line">${chips.join(" · ")}</p>`;

  if (vm) {
    const acts = vm.actions || [];
    html += `<h3 class="formats-title">Emulation (ViperMonkey) — ${acts.length} action(s)</h3>`;
    if (vm.error) html += `<p class="hint-line">${escapeHtml(vm.error)}</p>`;
    if (acts.length) {
      const danger = /execute|shell|run|download|http|write|powershell|cmd|createobject|registry/i;
      html += table(["Action", "Parameters", "Description"], acts.map((a) => `<tr>
        <td${danger.test(a.action + " " + a.parameters) ? ' class="bad-text"' : ""}>${escapeHtml(a.action)}</td>
        <td class="mono">${escapeHtml(a.parameters)}</td><td>${escapeHtml(a.description || "")}</td></tr>`).join(""));
    }
    if ((vm.potential_iocs || []).length) {
      html += `<p class="hint-line">Values assembled in VBA variables during emulation</p>
        <pre class="text-sample">${escapeHtml(vm.potential_iocs.join("\n"))}</pre>`;
    }
    if ((vm.artifacts || []).length) {
      html += `<p class="hint-line">Files the emulated macro dropped</p>` + table(["File", "Actions"],
        vm.artifacts.map((a) => `<tr><td class="mono">${escapeHtml(a)}</td><td>${fileActions(a)}</td></tr>`).join(""));
    }
    html += toolOutputBlock("ViperMonkey output", vm.tool, false);
  }

  if (olevba.deobfuscated) {
    const dTrunc = olevba.deob_truncated ? (ole.code_file_deob ? ` (preview truncated — download has the full source)` : " (truncated)") : "";
    html += `<h3 class="formats-title">Deobfuscated VBA (static string resolver)${ole && ole.code_file_deob ? " " + fileActions(ole.code_file_deob) : ""}</h3>`;
    html += `<p class="hint-line"><span class="badge badge-warn">deobfuscated</span> ${escapeHtml((olevba.deob_methods || []).join(", ") || "string resolver")}${escapeHtml(dTrunc)}</p>`;
    html += `<pre class="text-sample js-code">${escapeHtml(olevba.deobfuscated)}</pre>`;
  }
  html += `<h3 class="formats-title">VBA source (olevba)${ole && ole.code_file ? " " + fileActions(ole.code_file) : ""}</h3>`;
  modules.forEach((m) => {
    const name = m.vba_filename || m.stream || "module";
    const hidden = (proj.hidden_modules || []).some((h) => (m.stream || "").endsWith("/" + h));
    const trunc = m.code_truncated ? ` — truncated at ${(m.code || "").length} of ${m.code_length} chars` : "";
    html += `<details class="disclose" open><summary><span class="mono">${escapeHtml(name)}</span>
        <span class="hint-line">${escapeHtml(m.stream || "")} · ${m.code_length} chars${escapeHtml(trunc)}</span>
        ${hidden ? '<span class="badge badge-bad">hidden from the VBA editor</span>' : ""}${m.from_pcode ? '<span class="badge badge-bad">compiled code: not what the source shows</span>' : ""}</summary>
      <pre class="text-sample">${escapeHtml(m.code || "")}</pre></details>`;
  });
  if (!modules.length) html += `<p class="hint-line">No VBA source extracted.</p>`;

  html += `<h3 class="formats-title">Compiled p-code</h3>`;
  const pcode = (vt && vt.pcode) || {};
  if ((pcode.modules || []).length) {
    html += `<p class="hint-line">What Office runs when the document comes from its same version. Read by DocuTraceX and written back as source (${escapeHtml(pcode.version || "")}, ${escapeHtml(String(pcode.bits || 32))}-bit)</p>`;
    pcode.modules.forEach((m) => {
      if (!m.lines && !m.error) return;
      const n = m.only_pcode_count || 0, gone = m.only_source_count || 0;
      const same = m.lines && m.source_lines && !n && !gone && !m.unread;
      const badge = !m.lines ? `<span class="badge badge-muted">not read</span>`
        : !m.source_lines ? '<span class="badge badge-bad">no source</span>'
        : n ? `<span class="badge badge-bad">${n} line(s) not in the source</span>`
        : same ? '<span class="badge badge-ok">same as the source</span>' : "";
      const only = n ? `<p class="hint-line">Only in the compiled code</p><pre class="text-sample">${escapeHtml((m.only_pcode || []).join("\n"))}</pre>` : "";
      const lost = gone ? `<p class="hint-line">Only in the source (${gone})</p><pre class="text-sample">${escapeHtml((m.only_source || []).join("\n"))}</pre>` : "";
      html += `<details class="disclose"${n || (m.lines && !m.source_lines) ? " open" : ""}><summary><span class="mono">${escapeHtml(m.name)}</span>
          <span class="hint-line">${m.lines} line(s)${m.unread ? ` · ${m.unread} shown as instructions` : ""}${m.error ? " · " + escapeHtml(m.error) : ""}</span> ${badge}</summary>
        ${only}${lost}
        ${m.code ? `<p class="hint-line">Source written back from the p-code${m.code_truncated ? " (truncated)" : ""}</p><pre class="text-sample">${escapeHtml(m.code)}</pre>` : ""}
        ${m.listing ? `<details class="disclose"><summary>Instructions${m.listing_truncated ? " (truncated)" : ""}</summary><pre class="text-sample">${escapeHtml(m.listing)}</pre></details>` : ""}</details>`;
    });
    if (pcode.compare) html += `<p class="hint-line">Compared with pcodedmp, instruction by instruction: ${pcode.compare.both_count} in both, ${pcode.compare.only_pcodedmp.length} kind(s) only there, ${pcode.compare.only_docutracex.length} only here</p>`;
  } else if ((pcode.errors || []).length) {
    html += `<p class="hint-line">${escapeHtml(pcode.errors.join("; "))}</p>`;
  }
  html += toolOutputBlock("VBA rebuilt from p-code (pcode2code)", tools.pcode2code, false);
  html += toolOutputBlock("p-code disassembly (pcodedmp)", tools.pcodedmp, false);
  const plugins = Object.keys(tools).filter((k) => k.startsWith("oledump plugin_vba") || k.includes("http_heuristics"));
  if (plugins.length) {
    html += `<h3 class="formats-title">oledump plugins</h3>`;
    plugins.forEach((k) => { html += toolOutputBlock(k, tools[k], false); });
  }
  return html;
}

function paneTools(ole, crypto, xlm, vt) {
  const rows = [];
  const add = (name, status, detail) => rows.push(`<tr>
    <td class="file">${escapeHtml(name)}</td>
    <td>${status}</td>
    <td>${escapeHtml(detail)}</td></tr>`);

  if (ole && ole.available) {
    const t = ole.tools || {};
    if (t.olevba) add("olevba", t.olevba.error ? '<span class="badge badge-warn">error</span>' : (t.olevba.macros ? '<span class="badge badge-bad">macros</span>' : '<span class="badge badge-ok">no macros</span>'),
      t.olevba.error || `${(t.olevba.modules || []).length} module(s)`);
    if (t.oleid) {
      const inds = t.oleid.indicators || [];
      const risky = inds.filter((i) => ["low", "medium", "high"].includes(i.risk));
      add("oleid", `<span class="badge badge-${risky.length ? "warn" : "ok"}">${inds.length} indicators</span>`,
        risky.map((i) => `${i.name}=${i.value}`).join(", ") || t.oleid.error || "nothing risky");
    }
    if (t.mraptor) add("mraptor", t.mraptor.suspicious ? '<span class="badge badge-bad">suspicious</span>' : '<span class="badge badge-ok">clean</span>',
      t.mraptor.error || `flags ${t.mraptor.flags || ""} ${(t.mraptor.matches || []).join(", ")}`);
    if (t.msodde) { const dde = t.msodde.dde_links || []; add("msodde", `<span class="badge badge-${dde.length ? "bad" : "ok"}">${dde.length} DDE</span>`, t.msodde.error || dde.join(" | ")); }
    if (t.oleobj) { const objs = t.oleobj.objects || []; add("oleobj", `<span class="badge badge-${objs.length ? "warn" : "ok"}">${objs.length} objects</span>`, t.oleobj.error || `${objs.length} embedded OLE object(s)`); }
  }
  if (crypto && crypto.available) {
    const st = crypto.encrypted
      ? (crypto.decrypted ? '<span class="badge badge-bad">encrypted (default pw)</span>' : '<span class="badge badge-warn">encrypted</span>')
      : '<span class="badge badge-ok">not encrypted</span>';
    const detail = crypto.encrypted
      ? (crypto.decrypted ? `decrypted with '${crypto.decrypted_password}'` : "encrypted; no default password worked")
      : (crypto.error ? "not applicable" : "");
    add("msoffcrypto", st, detail);
  }
  if (xlm && xlm.own) {
    const o = xlm.own;
    add("XLM evaluator (DocuTraceX)", '<span class="badge badge-bad">XLM macros</span>',
      `${(o.formulas || []).length} formula(s), ${o.steps || 0} evaluated step(s) — ${o.stopped || ""}`);
  }
  if (xlm && (xlm.tool_available || (xlm.available && !xlm.own))) {
    const st = (xlm.tool_formulas || []).length || (!xlm.own && xlm.xlm_macros)
      ? '<span class="badge badge-bad">XLM macros</span>'
      : '<span class="badge badge-ok">no XLM</span>';
    const n = (xlm.tool_formulas || []).length || (xlm.own ? 0 : (xlm.formulas || []).length);
    const detail = xlm.error
      ? xlm.error
      : (n ? `${n} deobfuscated formula(s)` : "no Excel 4.0 macros");
    add("XLMMacroDeobfuscator", st, detail);
  }
  if (!rows.length) return `<p class="hint-line">No external tools run.</p>`;
  // Raw output of each tool as it ran, so every finding can be traced back.
  const outs = [];
  const t = (ole && ole.tools) || {};
  ["olevba", "oleid", "mraptor", "msodde", "oleobj"].forEach((n) => { if (t[n]) outs.push([n, t[n]]); });
  if (crypto && crypto.available) outs.push(["msoffcrypto", crypto]);
  if (xlm && xlm.tool_available) outs.push(["XLMMacroDeobfuscator", xlm]);
  // OLE structure tools (timeline, metadata, directory, BIFF records).
  const vtools = (vt && vt.tools) || {};
  ["oletimes", "olemeta", "oledir", "oledump plugin_biff -x"].forEach((n) => { if (vtools[n]) outs.push([n, vtools[n]]); });
  let html = table(["Tool", "Status", "Detail"], rows.join(""));
  outs.forEach(([name, o]) => {
    if (!o.output && !o.error) return;
    const rc = o.returncode != null ? ` · rc ${o.returncode}` : "";
    const cmd = o.command ? ` · <span class="mono">${escapeHtml(o.command)}</span>` : "";
    const trunc = o.output_truncated ? '<p class="hint-line">(output truncated)</p>' : "";
    html += `<details class="disclose"><summary>${escapeHtml(name)} output${cmd}${rc}</summary>
      <pre class="text-sample">${escapeHtml(o.output || o.error || "")}</pre>${trunc}</details>`;
  });
  return html;
}

function paneDidier(didier) {
  if (!didier || !didier.available) return `<p class="hint-line">Didier Stevens scripts not provisioned.</p>`;
  const tools = didier.tools || {};
  let html = "";
  Object.keys(tools).forEach((name) => {
    const t = tools[name];
    html += `<p class="hint-line">${escapeHtml(name)}${t.returncode != null ? ` (rc ${t.returncode})` : ""}</p>`;
    if (t.error) html += `<p class="hint-line">${escapeHtml(t.error)}</p>`;
    if (t.output) html += `<pre class="text-sample">${escapeHtml(t.output.slice(0, 8000))}</pre>`;
  });
  return html || `<p class="hint-line">No output.</p>`;
}

// trace: 9qwDpeYpKo
// Shellcode patterns, API names and embedded (encoded) files found by the own scan.
function paneEmbed(emb) {
  const kinds = { code: "Shellcode pattern", api: "API name", executable: "Executable", ole: "OLE file" };
  const hex = (n) => `0x${Number(n).toString(16).toUpperCase()}`;
  const rows = Object.entries(emb.targets || {}).flatMap(([name, t]) => (t.hits || []).map((h) => `<tr>
      <td>${escapeHtml(kinds[h.kind] || h.kind)}</td>
      <td>${escapeHtml(h.what || "")}${h.count > 1 ? ` ×${escapeHtml(String(h.count))}` : ""}</td>
      <td class="mono">${escapeHtml(hex(h.offset))}</td>
      <td>${h.method ? `<span class="badge badge-warn">${escapeHtml(h.method.toUpperCase())} ${escapeHtml(hex(h.key))}</span>` : ""}</td>
      <td class="mono">${escapeHtml(name)}</td></tr>`));
  if (!rows.length) return `<p class="hint-line">Nothing found.</p>`;
  const n = (emb.carved || []).length;
  return `<p class="hint-line">Byte patterns of shellcode, API names it resolves by name, and executables or OLE files hidden in the document, in clear or encoded with a one-byte key.${
    n ? ` ${n} executable${n === 1 ? "" : "s"} decoded: see Nested.` : ""}</p>`
    + table(["What", "Detail", "Offset", "Encoding (key)", "In"], rows.join(""));
}
const embedHits = (emb) => !!emb && Object.values(emb.targets || {}).some((t) => (t.hits || []).length);

function paneRelationships(rels) {
  if (!rels || !rels.length) return `<p class="hint-line">No relationships.</p>`;
  const rows = rels.map((r) => {
    const ext = r.mode === "External";
    const typeShort = (r.type || "").split("/").pop();
    return `<tr>
      <td class="mono">${escapeHtml(r.id || "")}</td>
      <td title="${escapeHtml(r.type || "")}">${escapeHtml(typeShort || "")}</td>
      <td class="mono">${escapeHtml(r.target || "")}</td>
      <td>${ext ? '<span class="badge badge-bad">external</span>' : '<span class="badge badge-ok">internal</span>'}</td>
      <td>${addMarkCell("relationship", `${typeShort} ${r.mode || ""} → ${r.target || ""}`, r.rels_file || "relationships", r.type || "")}</td>
    </tr>`;
  }).join("");
  return table(["Id", "Type", "Target", "Mode", "Mark"], rows);
}

function paneParts(parts) {
  if (!parts || !parts.length) return `<p class="hint-line">No parts.</p>`;
  const sorted = [...parts].sort((a, b) => (a.path > b.path ? 1 : -1));
  const rows = sorted.map((p) => {
    const flag = p.xml_malformed ? ' <span class="badge badge-warn">malformed</span>' : "";
    const ct = (p.content_type || "").split("+")[0].split(".").pop();
    return `<tr>
      <td class="mono">${escapeHtml(p.path)}</td>
      <td title="${escapeHtml(p.content_type || "")}">${escapeHtml(ct || "")}</td>
      <td>${fmtSize(p.size_bytes)}</td>
      <td class="mono" title="${escapeHtml(p.sha256 || "")}">${shortHash(p.sha256)}${flag}</td>
      <td>${addMarkCell("part", `Part ${p.path}`, "parts", `${p.content_type || ""} · sha256 ${p.sha256 || ""}`)}</td>
    </tr>`;
  }).join("");
  return table(["Path", "Type", "Size", "SHA-256", "Mark"], rows);
}

function paneExtracted(items) {
  if (!items || !items.length) return `<p class="hint-line">No extracted media/objects.</p>`;
  const rows = items.map((e) => `<tr>
    <td class="mono">${escapeHtml(e.id || "")}</td>
    <td>${fmtSize(e.size_bytes)}</td>
    <td class="mono" title="${escapeHtml(e.detected_name || "")}">${escapeHtml(e.detected_mime || "")}</td>
    <td class="mono" title="${escapeHtml(e.sha256 || "")}">${shortHash(e.sha256)}</td>
    <td>${fileActions(e.stored_path)}</td>
    <td>${addMarkCell("extracted", `Extracted ${e.id || e.stored_path || ""}`, e.stored_path || "extracted", `${e.detected_mime || ""} · sha256 ${e.sha256 || ""}`)}</td>
  </tr>`).join("");
  return table(["Part", "Size", "Detected", "SHA-256", "Actions", "Mark"], rows);
}

// --- Email panes -------------------------------------------------------------

function fmtDelta(sec) {
  if (sec == null) return "";
  if (sec === 0) return "0s";
  const sign = sec < 0 ? "−" : "+";
  const s = Math.abs(sec);
  if (s < 60) return `${sign}${s}s`;
  if (s < 3600) return `${sign}${Math.round(s / 60)}m`;
  return `${sign}${(s / 3600).toFixed(1)}h`;
}

// The Received hop chain — shown prominently at the top of an email case.
function hopsTable(email) {
  const hops = (email && email.received_chain) || [];
  if (!hops.length) return `<p class="hint-line">No Received chain (no hops parsed).</p>`;
  const rows = hops.map((h, i) => `<tr>
    <td>${i + 1}</td>
    <td class="mono">${escapeHtml(h.from || "")}</td>
    <td class="mono">${escapeHtml(h.by || "")}</td>
    <td class="mono">${escapeHtml(h.ip || "")}</td>
    <td>${escapeHtml(h.with || "")}</td>
    <td class="mono">${escapeHtml(h.timestamp || "")}</td>
    <td class="mono">${escapeHtml(fmtDelta(h.delta_seconds))}</td>
    <td>${addMarkCell("hop", `Hop ${i + 1}: from ${h.from || "?"} by ${h.by || "?"}${h.ip ? " [" + h.ip + "]" : ""}`, "received", h.raw || h.timestamp || "")}</td>
  </tr>`).join("");
  return `<h3 class="formats-title">Received chain — ${hops.length} hop(s), origin → destination</h3>`
    + table(["#", "From", "By", "IP", "With", "Timestamp", "Δt", "Mark"], rows);
}

// --- Chain: the conversation's messages and how their participants change ---
const CHAIN_ROLES = [["from", "From"], ["sender", "Sender"], ["reply_to", "Reply-To"], ["to", "To"], ["cc", "CC"], ["bcc", "BCC"]];
const CHAIN_KIND = { root: "this message", attached: "attached message", quoted: "quoted in the body" };
const CHAIN_KEY_HEADERS = /^(message-id|in-reply-to|references|thread-index|thread-topic|from|sender|reply-to|return-path|to|cc|bcc|delivered-to|x-original-to|date|subject|authentication-results|arc-authentication-results|received-spf|dkim-signature|received|x-ms-exchange-.*|x-microsoft-.*|x-forefront-.*|x-originating-ip)$/i;

function personText(p) { return p.name && p.address ? `${p.name} <${p.address}>` : (p.address || p.name || ""); }

function chainChip(p, state) {
  const cls = { added: "chain-add", removed: "chain-del", changed: "chain-mod", expected: "chain-del chain-expected" }[state] || "";
  const sign = { added: "＋ ", removed: "− ", changed: "± ", expected: "− " }[state] || "";
  const txt = personText(p);
  return `<span class="chain-chip ${cls}" title="${escapeHtml(txt)}">${sign}${p.name ? `${escapeHtml(p.name)} ` : ""}${
    p.address ? `<span class="mono">&lt;${escapeHtml(p.address)}&gt;</span>` : ""}<button type="button" class="chain-copy" data-copy-text="${escapeHtml(txt)}" title="Copy name and address">⧉</button></span>`;
}

let tiDecoded = null;   // the message's Thread-Index, decoded (set by paneEmailChain)

function chainCard(m, prevIds) {
  const st = {};
  (m.changes || []).forEach((c) => { const k = c.address || `name:${(c.name || "").toLowerCase()}`; if (c.type !== "removed") st[k] = st[k] === "added" ? "added" : c.type; });
  const removedBy = {};
  (m.changes || []).filter((c) => c.type === "removed").forEach((c) => (c.roles || []).forEach((r) => (removedBy[r] = removedBy[r] || []).push(c)));
  const rows = CHAIN_ROLES.map(([r, label]) => {
    const people = m[r] || [];
    const gone = removedBy[r] || [];
    if (!people.length && !gone.length) return "";
    const chips = people.map((p) => chainChip(p, st[p.address || `name:${(p.name || "").toLowerCase()}`]))
      .concat(gone.map((c) => chainChip(c, c.expected ? "expected" : "removed")));
    return `<tr><th>${label}</th><td>${chips.join(" ")}</td></tr>`;
  }).join("");
  const n = m.change_count || 0;
  const att = (m.changes || []).some((c) => c.attention);
  const tone = m.baseline ? "chain-base" : !n ? "chain-same" : att ? "chain-alert" : "chain-warn";
  const badge = m.baseline ? `<span class="badge badge-muted">baseline</span>`
    : `<span class="badge ${!n ? "badge-ok" : att ? "badge-bad" : "badge-warn"}">${n} change${n === 1 ? "" : "s"}</span>`;
  const changes = m.baseline ? `<div class="chain-side chain-side-ok">First message of the chain: the baseline.</div>`
    : (m.changes || []).length ? `<div class="chain-side"><b>Changes from message ${m.index - 1}</b><ul>${(m.changes || []).map((c) =>
      `<li class="${c.type === "added" ? "ok-text" : c.type === "removed" ? (c.expected ? "muted" : "bad-text") : "warn-text"}">${
        c.type === "added" ? "＋" : c.type === "removed" ? "−" : "±"} <span class="mono">${escapeHtml(personText(c))}</span> — ${escapeHtml(c.detail)}</li>`).join("")}</ul></div>`
    : `<div class="chain-side chain-side-ok">No changes in participants.</div>`;
  const refs = (m.references || []).concat(m.in_reply_to || []);
  const refRows = [...new Set(refs)].map((r) => `<tr><td class="mono">${escapeHtml(r)}</td><td>${(m.in_reply_to || []).includes(r) ? "In-Reply-To" : ""}${
    (m.references || []).includes(r) ? `${(m.in_reply_to || []).includes(r) ? ", " : ""}References #${m.references.indexOf(r) + 1}` : ""}</td><td>${
    prevIds.has(r) ? `<span class="badge badge-ok">in this chain</span>` : `<span class="badge badge-warn">not available</span>`}</td></tr>`).join("");
  const hs = (m.headers || []);
  const key = hs.filter((h) => CHAIN_KEY_HEADERS.test(h.name));
  const hdr = (list) => table(["Header", "Value", "Mark"], list.map((h) => `<tr><td class="file">${escapeHtml(h.name)}</td><td class="mono">${escapeHtml(h.value)}</td>
    <td>${addMarkCell("header", `${h.name}: ${h.value}`, "chain", `message ${m.index} (${m.kind})`)}</td></tr>`).join(""));
  const details = `<details class="chain-details"><summary>Message details</summary>
    ${refRows ? `<h4>References</h4>` + table(["Identifier", "Where", "Status"], refRows) : `<p class="hint-line">No In-Reply-To / References.</p>`}
    ${m.thread_index || m.thread_topic ? `<p class="hint-line">Thread-Topic: <span class="mono">${escapeHtml(m.thread_topic || "—")}</span> · Thread-Index: <span class="mono">${escapeHtml(m.thread_index || "—")}</span>${
      m.kind === "root" && tiDecoded ? ` — conversation started <b>${escapeHtml((tiDecoded.start || "").slice(0, 19))}Z</b>, ${tiDecoded.replies} repl${tiDecoded.replies === 1 ? "y" : "ies"} before this one${
        (tiDecoded.reply_times || []).length ? ` (${tiDecoded.reply_times.map((t) => escapeHtml(t.slice(0, 19))).join(", ")})` : ""}` : ""}</p>` : ""}
    ${key.length ? `<h4>Key headers (identifiers, participants, authentication, transport, X-MS-Exchange)</h4>` + hdr(key) : ""}
    ${hs.length > key.length ? `<details><summary>All headers (${hs.length})</summary>${hdr(hs)}</details>` : ""}
    ${!hs.length ? `<p class="hint-line">${m.kind === "quoted" ? "Quoted in the body: only the fields the quote shows (no Message-ID, no transport headers)." : "No headers."}</p>` : ""}
  </details>`;
  return `<li class="chain-item ${tone}${m.related === false ? " chain-apart" : ""}">
    <div class="chain-when"><span class="chain-dot">${m.index}</span><div><b>${escapeHtml((m.date_local || m.date) ? (m.date_local || m.date).replace("T", " ").slice(0, 19) : (m.date_raw || "no date"))}</b>
      <div class="mono muted">${escapeHtml(m.message_id || "(no Message-ID)")}</div></div></div>
    <div class="chain-card"><div class="chain-head"><b>Message ${m.index}</b> <span class="muted">· ${escapeHtml(CHAIN_KIND[m.kind] || m.kind)}${
      m.also_quoted ? " · also quoted in the body" : ""}</span> ${badge}</div>
      <table class="chain-people">${rows}<tr><th>Subject</th><td>${escapeHtml(m.subject || "—")}</td></tr></table>${details}</div>
    ${changes}</li>`;
}

function paneEmailChain(email, mr) {
  const c = (email && email.chain) || {};
  tiDecoded = ((email && email.microsoft) || {}).thread_index || null;
  const threadRules = (((mr || {}).engine || {}).matched || []).filter((m) => /^(thread_|fake_reply)/.test(m.id));
  if (c.error) return `<p class="bad-text">Chain could not be built: ${escapeHtml(c.error)}</p>`;
  const msgs = c.messages || [];
  if (!msgs.length) return `<p class="hint-line">No messages.</p>`;
  const ids = new Set(msgs.map((m) => m.message_id).filter(Boolean));
  const thread = msgs.filter((m) => m.related !== false), apart = msgs.filter((m) => m.related === false);
  let h = `<p class="hint-line">The conversation as this file shows it: the message, the messages attached to it and the ones quoted in its body,
    oldest first. Each message is compared with the previous one: <span class="ok-text">new</span>, <span class="bad-text">removed</span>,
    <span class="warn-text">moved / changed</span>. ${thread.length} message(s)${c.quoted ? `, ${c.quoted} quoted` : ""}, ${c.changes || 0} change(s).
    ${c.zone && c.zone.offset ? `Times shown in <b>${escapeHtml(c.zone.offset)}</b> (the reader's zone, from the ${escapeHtml(c.zone.source)}); quoted dates carry no zone and are shown as written.` : ""}</p>`;
  if (threadRules.length) {
    h += `<div class="chain-rules"><b>Thread detections</b> (Message-ID / In-Reply-To / References read against this chain)<ul>${threadRules.map((r) =>
      `<li><span class="badge ${r.severity === "high" ? "badge-bad" : r.severity === "medium" ? "badge-warn" : "badge-muted"}">${escapeHtml(r.severity)}</span>
        ${escapeHtml(r.title)} — <span class="mono">${escapeHtml(r.evidence || "")}</span></li>`).join("")}</ul></div>`;
  }
  h += `<ol class="chain-timeline">${thread.map((m) => chainCard(m, ids)).join("")}</ol>`;
  if (apart.length) {
    h += `<h3 class="formats-title">Attached messages not linked to this thread</h3><p class="hint-line">No shared identifiers or subject: listed apart, not compared.</p>
      <ol class="chain-timeline">${apart.map((m) => chainCard(m, ids)).join("")}</ol>`;
  }
  const parts = c.participants || [];
  if (parts.length) {
    h += `<h3 class="formats-title">Participants (${parts.length})</h3>` + table(["Name", "Address", "Domain", "Roles", "Messages", "", "Mark"],
      parts.map((p) => `<tr><td>${escapeHtml(p.name || "")}</td><td class="mono">${escapeHtml(p.address || "—")}</td><td class="mono">${escapeHtml(p.domain || "")}</td>
        <td>${escapeHtml((p.roles || []).map((r) => r.replace("_", "-")).join(", "))}</td><td>${(p.messages || []).join(", ")}</td>
        <td><button type="button" class="btn btn-ghost btn-sm" data-copy-text="${escapeHtml(personText(p))}">Copy</button></td>
        <td>${addMarkCell("participant", personText(p), "chain", `roles: ${(p.roles || []).join(", ")}; messages: ${(p.messages || []).join(", ")}`)}</td></tr>`).join(""));
  }
  return h;
}

document.addEventListener("click", async (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-copy-text]");
  if (!b) return;
  ev.preventDefault();
  const old = b.textContent;
  try { await navigator.clipboard.writeText(b.getAttribute("data-copy-text")); b.textContent = "✓"; }
  catch (_) { b.textContent = "✗"; }
  setTimeout(() => { b.textContent = old; }, 1200);
});

function paneDomainSim(d) {
  const kindLabel = { own: "your domain", brand: "brand", case: "another domain of this case" };
  const th = d.thresholds || {};
  const rows = (d.matches || []).slice().sort((a, b) => ["own", "brand", "case"].indexOf(a.reference_kind) - ["own", "brand", "case"].indexOf(b.reference_kind))
    .map((m) => `<tr><td class="mono">${escapeHtml(m.candidate)}</td>
      <td><span class="badge ${m.reference_kind === "case" ? "badge-muted" : "badge-bad"}">${escapeHtml(kindLabel[m.reference_kind] || m.reference_kind)}</span>
        <span class="mono">${escapeHtml(m.reference)}</span></td>
      <td>${escapeHtml(m.algorithm)}</td><td>${m.distance}</td><td>${m.score}</td><td>${m.threshold}</td>
      <td>${escapeHtml(m.reason)}${m.reported_by_email ? ' <span class="muted">(already reported by the email rules)</span>' : ""}</td>
      <td class="mono" title="${escapeHtml((m.candidate_sources || []).join(", "))}">${escapeHtml((m.candidate_sources || []).slice(0, 2).join(", "))}</td>
      <td>${addMarkCell("lookalike", `${m.candidate} ≈ ${m.reference} (${m.algorithm})`, "domainsim", m.reason)}</td></tr>`).join("");
  return `<p class="hint-line">Every domain of the case (${d.compared || 0}, from any file) compared with your own domains
    (${(d.references || {}).own || 0}), the protected brands and each other: Levenshtein and Damerau-Levenshtein within the
    thresholds of Settings (names up to ${th.short_len} letters → ${th.short_dist} edit(s), longer → ${th.long_dist}; not under
    ${th.min_len}), look-alike characters (rn→m, 0→o, Cyrillic…), the same name under another TLD, and your name embedded in
    another domain.</p>` + table(["Domain", "Looks like", "Algorithm", "Distance", "Score", "Threshold", "Why", "Found in", "Mark"], rows);
}

function paneEmailHeaders(email) {
  const hs = (email && email.headers) || [];
  if (!hs.length) return `<p class="hint-line">No headers.</p>`;
  const rows = hs.map((h) =>
    `<tr><td class="file">${escapeHtml(h.name)}</td><td class="mono">${escapeHtml(h.value)}</td>
     <td>${addMarkCell("header", `${h.name}: ${h.value}`, "headers", "")}</td></tr>`).join("");
  return table(["Header", "Value", "Mark"], rows);
}

// Offline DKIM check, look-alike domains and the sender fingerprint.
function emailRulesAuth(mr) {
  if (!mr) return "";
  let html = "";
  const dk = mr.dkim || [];
  if (dk.length) {
    html += `<h3 class="formats-title">DKIM (offline check)</h3>` + table(
      ["Domain", "Selector", "Algorithm", "Canonicalization", "Body hash", "Signed headers"], dk.map((d) => {
        const bh = d.body_hash_ok === true ? '<span class="badge badge-ok">matches</span>'
          : d.body_hash_ok === false ? '<span class="badge badge-bad">MISMATCH</span>' : '<span class="badge badge-muted">n/a</span>';
        return `<tr><td class="mono">${escapeHtml(d.domain)}</td><td class="mono">${escapeHtml(d.selector)}</td>
          <td>${escapeHtml(d.algorithm)}</td><td>${escapeHtml(d.canonicalization)}</td><td>${bh}</td>
          <td class="mono">${escapeHtml((d.signed_headers || []).join(":"))}</td></tr>`;
      }).join("")) + `<p class="hint-line">Without DNS the signature itself cannot be verified; the body hash can — a mismatch means the body changed after signing.</p>`;
  }
  const la = mr.lookalikes || [];
  if (la.length) {
    html += `<h3 class="formats-title">Look-alike domains (${la.length})</h3>` + table(
      ["Where", "Domain", "Why"], la.map((x) => `<tr><td>${escapeHtml(x.where)}</td>
        <td class="mono bad-text">${escapeHtml(x.domain)}</td><td>${escapeHtml(x.why)}</td></tr>`).join(""));
  }
  const fp = mr.fingerprint || {};
  if (fp.mailer || fp.message_id_domain) {
    html += `<h3 class="formats-title">Sender fingerprint</h3>` + table(["Field", "Value"],
      [["Mailer / User-Agent", fp.mailer], ["Message-ID domain", fp.message_id_domain]].filter(([, v]) => v)
        .map(([k, v]) => `<tr><td class="file">${escapeHtml(k)}</td><td class="mono">${escapeHtml(v)}</td></tr>`).join(""));
  }
  return html;
}

function paneAuth(email, mr) {
  const a = (email && email.authentication) || {};
  const addr = (email && email.addresses) || {};
  const verdict = (v) => {
    const cls = v === "pass" ? "ok" : (v === "fail" ? "bad" : "warn");
    return `<span class="badge badge-${cls}">${escapeHtml(v || "—")}</span>`;
  };
  let html = table(["Mechanism", "Result", "Mark"], [
    `<tr><td>SPF</td><td>${verdict(a.spf)}</td><td>${addMarkCell("auth", `SPF: ${a.spf || "none"}`, "authentication", "")}</td></tr>`,
    `<tr><td>DKIM</td><td>${verdict(a.dkim)}${a.dkim_signature_present ? ' <span class="hint-line">signature present</span>' : ""}</td><td>${addMarkCell("auth", `DKIM: ${a.dkim || "none"}`, "authentication", "")}</td></tr>`,
    `<tr><td>DMARC</td><td>${verdict(a.dmarc)}</td><td>${addMarkCell("auth", `DMARC: ${a.dmarc || "none"}`, "authentication", "")}</td></tr>`,
  ].join(""));
  const rows = Object.entries({
    From: addr.from, "From display": addr.from_display, "Return-Path": addr.return_path,
    "Reply-To": addr.reply_to, Sender: addr.sender, Subject: addr.subject,
    "Message-ID": addr.message_id, Date: addr.date, "X-Mailer": addr.x_mailer,
  }).filter(([, v]) => v).map(([k, v]) =>
    `<tr><td class="file">${escapeHtml(k)}</td><td class="mono">${escapeHtml(String(v))}</td>
     <td>${addMarkCell("sender", `${k}: ${v}`, "authentication", "")}</td></tr>`).join("");
  if (rows) html += `<h3 class="formats-title">Sender / routing</h3>` + table(["Field", "Value", "Mark"], rows);
  html += msHeadersBox(email && email.microsoft, mr && mr.tenant);
  html += emailRulesAuth(mr);
  return html;
}

function msHeadersBox(ms, tenant) {
  if (!ms || !Object.keys(ms).length) return "";
  if (ms.error) return `<p class="bad-text">Microsoft headers: ${escapeHtml(ms.error)}</p>`;
  const rep = ms.antispam || {};
  const ca = ms.compauth || {};
  const row = (k, v, note) => v ? `<tr><td class="file">${escapeHtml(k)}</td><td class="mono">${escapeHtml(String(v))}</td>
    <td>${note ? escapeHtml(note) : ""}</td><td>${addMarkCell("header", `${k}: ${v}`, "microsoft", note || "")}</td></tr>` : "";
  let h = `<h3 class="formats-title">Microsoft 365 / Exchange Online</h3>
    <p class="hint-line">Decoded from the receiving tenant's stamps (the topmost copy; lower copies came with the message).
    Meanings from Microsoft's documentation; undocumented fields are shown raw. Inventory: <span class="mono">docs/microsoft-headers.md</span>.</p>`;
  h += table(["Field", "Value", "Meaning", "Mark"], [
    row("CAT (policy applied)", rep.CAT, rep.CAT_meaning), row("SFV (spam verdict)", rep.SFV, rep.SFV_meaning),
    row("SFTY (safety tip)", rep.SFTY, rep.SFTY_meaning), row("compauth", ca.result && `${ca.result}${ca.reason ? ` reason=${ca.reason}` : ""}`, ca.reason_text),
    row("DMARC action", ms.dmarc_action, ""), row("CIP (connecting IP)", rep.CIP, ""), row("CTRY", rep.CTRY, "country of the connecting IP"),
    row("PTR", rep.PTR, ""), row("HELO", rep.H, ""), row("IPV", rep.IPV, rep.IPV_meaning), row("DIR", rep.DIR, rep.DIR_meaning),
    row("LANG", rep.LANG, ""), row("SCL", rep.SCL || ms.org_scl, "not the cloud's verdict (use CAT / SFV)"), row("BCL", ms.bcl, "bulk complaint level"),
    row("X-Originating-IP", ms.originating_ip, "the sender's client IP"), row("X-OriginatorOrg", ms.originator_org, ""),
    row("Org AuthAs", ms.org_auth_as, ms.org_auth_as === "Anonymous" ? "came from outside, unauthenticated" : ms.org_auth_as === "Internal" ? "authenticated inside the organisation" : ""),
    row("Directionality", ms.directionality, ""), row("Network-Message-Id", ms.network_message_id, "for the message trace"),
    row("Original arrival", ms.original_arrival_time, ""),
    row("Thread-Index", ms.thread_index && `${(ms.thread_index.start || "").slice(0, 19)}Z · ${ms.thread_index.replies} repl.`,
      ms.thread_index ? "conversation start (Outlook) and replies before this message" : ""),
    row("Mailbox delivery", Object.entries(ms.mailbox_delivery || {}).map(([k, v]) => `${k}:${v}`).join(";"), ms.mailbox_delivery_note),
  ].join(""));
  const tb = ms.tenant_blocks || [];
  const looked = {};
  ((tenant && tenant.tenants) || []).forEach((t) => { looked[t.tenant_id] = t; });
  if (tb.length || (ms.tenant_ids || []).length) {
    const ids = tb.length ? tb : (ms.tenant_ids || []).map((t) => ({ tenant_id: t, role: "unknown" }));
    h += `<h4>Tenants (X-MS-Exchange-CrossTenant-Id)</h4><p class="hint-line">AuthAs <b>Internal</b> = the sender's tenant; <b>Anonymous</b> = the receiving one.
      The tenant is an <b>attribution clue</b>, not proof of who sent the message.${tenant && tenant.status === "skipped" ? " Lookup skipped." : ""}${
      tenant && tenant.status === "disabled" ? " Lookup off (Settings)." : ""}</p>`;
    h += table(["Tenant", "Role", "AuthAs / from", "Organisation (AZMap · tenant.fyi)", "Related domains", "Mark"], ids.map((b) => {
      const t = looked[b.tenant_id] || {};
      const d = t.data || {};
      const f = t.fyi || {};
      const fd = f.data || {};
      const other = (d.names || []).filter((n) => n !== d.brand_name && n !== d.tenant_name);
      const org = t.status === "ok" ? escapeHtml([d.brand_name, d.tenant_name].filter(Boolean).join(" · ") || "(no name)")
          + (other.length ? `<div class="muted">also named: ${escapeHtml(other.slice(0, 5).join(", "))}</div>` : "")
        : t.status ? `<span class="muted">${escapeHtml(t.status)}${t.error ? `: ${escapeHtml(t.error)}` : ""}</span>` : "";
      const fyiNote = f.provider ? `<div class="muted">tenant.fyi: <a href="${escapeHtml(f.source || "")}" target="_blank" rel="noopener noreferrer">${
        escapeHtml(f.status === "ok" ? `${(fd.domains || []).length} domain(s)` : f.status || "")}</a>${
        f.stale ? ` — kept answer (${escapeHtml(f.stale_reason || "unavailable now")})` : f.cached ? " (cached)" : ""}</div>` : "";
      const seen = {};
      (fd.domains || []).forEach((x) => { if (!x.current) seen[x.domain] = [x.first_seen, x.last_seen].filter(Boolean).join(" → "); });
      const rel = (d.related_domains || []);
      return `<tr><td class="mono"><a href="${escapeHtml(t.source || `https://azmap.dev/?tenant_id=${b.tenant_id}`)}" target="_blank" rel="noopener noreferrer">${escapeHtml(b.tenant_id)}</a></td>
        <td>${escapeHtml(t.role || b.role || "")}</td><td>${escapeHtml([b.auth_as, b.from_entity].filter(Boolean).join(" / "))}</td>
        <td>${org}${t.cached ? ' <span class="muted">(cached)</span>' : ""}${fyiNote}</td>
        <td class="mono">${rel.slice(0, 12).map((x) => (t.matched_domains || []).includes(x) ? `<b>${escapeHtml(x)}</b>` : escapeHtml(x)).join(", ")}${rel.length > 12 ? ` … (${rel.length})` : ""}${
          (d.former_domains || []).length ? `<div class="muted">removed: ${d.former_domains.slice(0, 12).map((x) => seen[x] ? `<span title="${escapeHtml(seen[x])}">${escapeHtml(x)}</span>` : escapeHtml(x)).join(", ")}${d.former_domains.length > 12 ? ` … (${d.former_domains.length})` : ""}</div>` : ""}</td>
        <td>${addMarkCell("tenant", `Tenant ${b.tenant_id}${d.brand_name ? ` (${d.brand_name})` : ""}`, "microsoft", rel.join(", "))}</td></tr>`;
    }).join(""));
    const doms = (tenant && tenant.domains) || [];
    if (doms.length) {
      const tenantIds = new Set(ids.map((b) => (b.tenant_id || "").toLowerCase()));
      h += `<h4>Sender domains → tenant (Microsoft)</h4><p class="hint-line">Which Microsoft 365 tenant each of the sender's domains
        is registered to right now, and whether it is Managed or Federated (login.microsoftonline.com, public endpoints).</p>`;
      h += table(["Domain", "Tenant", "Type", "Brand", "Matches a tenant above"], doms.map((d) => `<tr><td class="mono">${escapeHtml(d.domain)}</td>
        <td class="mono">${d.status === "ok" ? escapeHtml(d.tenant_id) : `<span class="muted">${escapeHtml(d.status === "not_in_entra" ? "not in Microsoft 365" : `${d.status}${d.error ? `: ${d.error}` : ""}`)}</span>`}</td>
        <td>${escapeHtml(d.namespace || "")}</td><td>${escapeHtml(d.brand || "")}</td>
        <td>${d.status === "ok" ? (tenantIds.has(d.tenant_id) ? '<span class="badge badge-ok">yes</span>' : '<span class="badge badge-bad">no</span>') : ""}</td></tr>`).join(""));
    }
  }
  if ((ms.notes || []).length) h += `<ul class="hint-list">${ms.notes.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>`;
  return h;
}

function paneAttachments(email, nestedMod) {
  const items = (email && email.attachments) || [];
  if (!items.length) return `<p class="hint-line">No attachments.</p>`;
  // Recursive tool scan results per attachment (from the "nested" module).
  const byName = {};
  ((nestedMod && nestedMod.tree) || []).forEach((n) => { byName[n.filename] = (n.findings || []).length; });
  const rows = items.map((a) => {
    const nf = byName[a.filename];
    const scan = nf != null
      ? (nf ? `<span class="badge badge-bad">${nf} finding(s)</span>` : '<span class="badge badge-ok">clean</span>')
      : "";
    return `<tr>
      <td class="file">${escapeHtml(a.filename)}</td>
      <td>${fmtSize(a.size_bytes)}</td>
      <td class="mono">${escapeHtml(a.detected_mime || "")}</td>
      <td class="mono" title="${escapeHtml(a.sha256 || "")}">${shortHash(a.sha256)}</td>
      <td>${scan}</td>
      <td>${fileActions(a.stored_path)}</td>
      <td>${addMarkCell("attachment", `Attachment ${a.filename}`, a.stored_path || "attachments", `${a.detected_mime || ""} · ${a.size_bytes || 0} bytes · sha256 ${a.sha256 || ""}`)}</td>
    </tr>`;
  }).join("");
  return table(["Filename", "Size", "Detected", "SHA-256", "Tool scan", "Actions", "Mark"], rows);
}

function paneEmailBody(email, mr) {
  let html = "";
  if (email && email.mime_structure && email.mime_structure.length) {
    html += `<p class="hint-line">MIME structure: ${escapeHtml(email.mime_structure.join(" · "))}${email.has_html ? " · HTML present" : ""}</p>`;
  }
  const body = (email && email.body_sample) || "";
  const htmlText = (email && email.html_text_sample) || "";
  const htmlSrc = (email && email.html_source_sample) || "";
  const links = (email && email.html_links) || [];
  html += `<p class="hint-line"><strong>Text body</strong></p>`;
  html += body
    ? `<pre class="text-sample">${escapeHtml(body.slice(0, 8000))}</pre>`
    : `<p class="hint-line">No text body.</p>`;
  if (htmlText || htmlSrc) {
    html += `<p class="hint-line"><strong>HTML body (interpreted as text; not rendered, nothing loaded)</strong></p>`;
    html += htmlText
      ? `<pre class="text-sample">${escapeHtml(htmlText.slice(0, 8000))}</pre>`
      : `<p class="hint-line">HTML body has no visible text.</p>`;
    if (links.length) {
      html += `<p class="hint-line"><strong>Links in HTML body (${links.length})</strong></p>`;
      html += `<pre class="text-sample">${escapeHtml(links.join("\n"))}</pre>`;
    }
    if (htmlSrc) {
      html += `<details class="disclose"><summary>HTML source</summary><pre class="text-sample">${escapeHtml(htmlSrc.slice(0, 20000))}</pre></details>`;
    }
  }
  html += emailRulesBody(mr);
  return html;
}

// Email rules shown with the body: decoded gateway links, QR codes, emldump parts.
const VERDICT_CLS = { clean: "badge-ok", inconclusive: "badge-muted", suspicious: "badge-warn", phishing: "badge-bad", malicious: "badge-bad" };

function emailVerdictBox(mr) {
  const v = mr && mr.verdict;
  if (!v) return "";
  const sig = (xs) => (xs || []).map((s) => `<tr><td class="mono">${escapeHtml(s.id)}</td><td>${s.score > 0 ? "+" : ""}${s.score}</td>
    <td>${escapeHtml(s.why || "")}</td></tr>`).join("");
  const th = v.thresholds || {};
  return `<div class="email-verdict"><h3 class="formats-title">Verdict <span class="badge ${VERDICT_CLS[v.verdict] || "badge-muted"}">${escapeHtml(v.verdict)}</span>
      <span class="hint-line">score ${v.score} · clean &lt; ${th.clean}, suspicious &lt; ${th.suspicious}, phishing &lt; ${th.phishing}, above: malicious when a payload / known-bad signal is present</span></h3>
    ${(v.doubts || []).length ? `<div class="hint-line">Nothing found against it, but it cannot be taken as good:<ul>${v.doubts.map((d) => `<li>${escapeHtml(d)}</li>`).join("")}</ul></div>` : ""}
    ${mr.engine?.facts?.sender?.trusted ? `<div class="hint-line">Trusted sender: <span class="mono">${escapeHtml(mr.engine.facts.sender.trusted)}</span> is in your list, and the message is authenticated.</div>` : ""}
    ${(v.raised || []).length ? `<details class="disclose" open><summary>What raised it (${v.raised.length})</summary>${table(["Signal", "Score", "Why"], sig(v.raised))}</details>` : ""}
    ${(v.lowered || []).length ? `<details class="disclose" open><summary>What lowered it (legitimacy signals)</summary>${table(["Signal", "Score", "Why"], sig(v.lowered))}</details>` : ""}
  </div>`;
}

function emailRuleMatches(mr) {
  const ms = [...(((mr || {}).engine || {}).matched || []), ...(((mr || {}).engine || {}).case_matched || [])];
  if (!ms.length) return '<p class="hint-line">No declarative rule matched.</p>';
  return `<h3 class="formats-title">Rules that matched (${ms.length})</h3>` + table(["Rule", "Severity", "Score", "ATT&CK", "Evidence"],
    ms.map((m) => `<tr><td><b>${escapeHtml(m.title)}</b><div class="hint-line mono">${escapeHtml(m.id)} · ${escapeHtml(m.source || "")}</div></td>
      <td>${escapeHtml(m.severity)}</td><td>${m.score > 0 ? "+" : ""}${m.score}</td><td class="mono">${escapeHtml((m.attack || []).join(", "))}</td>
      <td class="mono">${escapeHtml(m.evidence || "")}</td></tr>`).join(""));
}

function emailRulesBody(mr) {
  if (!mr) return "";
  let html = "";
  const dec = mr.decoded_urls || [];
  if (dec.length) {
    html += `<h3 class="formats-title">Links rewritten by a mail gateway (${dec.length})</h3>
      <p class="hint-line">The recipient's own security gateways at work — legitimate, not a finding. The IOCs and every rule use the original destination.</p>` + table(
      ["Original destination", "Gateway(s), outermost first", "Mark"], dec.map((d) => `<tr>
        <td class="mono">${escapeHtml(d.original)}${d.exact === false ? ' <span class="badge badge-muted">domain hint only</span>' : ""}</td><td>${escapeHtml((d.services || []).join(" → "))}</td>
        <td>${addMarkCell("link", `Link to ${d.original}`, "body", d.wrapped)}</td></tr>`).join(""));
  }
  const qr = mr.qr || [];
  if (qr.length) {
    html += `<h3 class="formats-title">QR codes in images (${qr.length})</h3>` + table(
      ["Image", "Content", "Mark"], qr.map((c) => `<tr><td class="file">${escapeHtml(c.image || "")}</td>
        <td class="mono">${escapeHtml(c.text || "")}</td>
        <td>${addMarkCell("qr", `QR in ${c.image}: ${c.text}`, "attachments", c.format || "")}</td></tr>`).join(""));
  }
  const tools = mr.tools || {};
  const names = Object.keys(tools);
  if (names.length) {
    html += `<h3 class="formats-title">emldump (MIME parts)</h3>`;
    names.forEach((n) => { html += toolOutputBlock(n, tools[n], false); });
  }
  return html;
}

// --- PDF panes ---------------------------------------------------------------

function panePdf(pdf) {
  const bits = [`version ${escapeHtml(pdf.version || "?")}`];
  if (pdf.page_count != null) bits.push(`${pdf.page_count} page(s)`);
  if (pdf.incremental_updates) bits.push(`${pdf.incremental_updates} incremental update(s)`);
  if (pdf.encrypted) bits.push("encrypted");
  let html = `<p class="hint-line">${escapeHtml(bits.join(" · "))}</p>`;
  const kc = pdf.keyword_counts || {};
  const keys = Object.keys(kc);
  if (keys.length) {
    const rows = keys.map((k) =>
      `<tr><td class="mono">${escapeHtml(k)}</td><td>${kc[k]}</td></tr>`).join("");
    html += table(["Keyword", "Count"], rows);
  }
  const uris = pdf.uris || [];
  if (uris.length) {
    html += `<h3 class="formats-title">URIs (${uris.length})</h3>`
      + table(["URI"], uris.map((u) => `<tr><td class="mono">${escapeHtml(u)}</td></tr>`).join(""));
  }
  // Extracted JavaScript — expandable, not executed.
  const js = pdf.javascript || [];
  if (js.length) {
    html += `<h3 class="formats-title">Extracted JavaScript (${js.length})</h3>`;
    js.forEach((j, i) => {
      html += `<details class="disclose" open><summary>JS block ${i + 1} · ${escapeHtml(j.encoding)}</summary>
        <pre class="text-sample">${escapeHtml(j.code || "")}</pre></details>`;
    });
  }
  // All objects — expandable. Dangerous ones first (red), the rest browsable.
  const objs = pdf.objects || [];
  if (objs.length) {
    const sus = objs.filter((o) => (o.dangerous || []).length).length;
    html += `<h3 class="formats-title">Objects (${objs.length}${sus ? ` · ${sus} suspicious` : ""})</h3>`;
    html += '<div class="row" style="margin:4px 0 8px"><button class="btn btn-ghost btn-sm" data-details-open="#comp-body .pdf-obj">Expand all</button> <button class="btn btn-ghost btn-sm" data-details-close="#comp-body .pdf-obj">Collapse all</button></div>';
    objs.forEach((o) => {
      const bad = (o.dangerous || []).length > 0;
      const tags = (o.dangerous || []).map((d) => `<span class="badge badge-bad">${escapeHtml(d)}</span>`).join(" ");
      const type = o.type ? `<span class="badge badge-muted">${escapeHtml(o.type)}</span>` : "";
      const trunc = o.snippet_truncated ? '<div class="hint-line">(truncated)</div>' : "";
      html += `<details class="disclose pdf-obj"${bad ? " open" : ""}><summary><span class="mono">${escapeHtml(o.id)}</span> ${type} ${tags}${o.has_stream ? ' <span class="badge badge-muted">stream</span>' : ""}</summary>
        <pre class="text-sample">${escapeHtml(o.snippet || "")}</pre>${trunc}</details>`;
    });
  }
  return html;
}

// PDF tools: QR codes, signatures, revisions (incremental updates), peepdf and
// the raw output of every tool run on the PDF.
function panePdfTools(pt) {
  let html = "";
  const qr = pt.qr || [];
  html += `<h3 class="formats-title">QR / barcodes (${qr.length})</h3>`;
  html += qr.length ? table(["Page", "Format", "Content", "Mark"], qr.map((c) => `<tr>
      <td>${escapeHtml(String(c.page))}</td><td>${escapeHtml(c.format || "")}</td>
      <td class="mono">${escapeHtml(c.text || "")}</td>
      <td>${addMarkCell("qr", `QR on page ${c.page}: ${c.text}`, "pdf qr", c.format || "")}</td></tr>`).join(""))
    : `<p class="hint-line">${escapeHtml(pt.qr_error || "No QR codes or barcodes found on the rendered pages.")}</p>`;

  const sigs = pt.signatures || [];
  if (sigs.length) {
    html += `<h3 class="formats-title">Digital signatures (${sigs.length})</h3>` + table(
      ["Field", "Signer", "Issuer", "Signing time", "Coverage"], sigs.map((g) => `<tr>
        <td class="mono">${escapeHtml(g.field || "")}</td><td>${escapeHtml(g.signer || "")}</td>
        <td>${escapeHtml(g.issuer || "")}</td><td class="mono">${escapeHtml(g.signing_time || "")}</td>
        <td class="${/ENTIRE_FILE/.test(g.coverage || "") ? "" : "bad-text"}">${escapeHtml(g.coverage || "")}</td></tr>`).join(""));
  }
  const revs = pt.revisions || [];
  if (revs.length) {
    html += `<h3 class="formats-title">Revisions (${revs.length})</h3>` + table(
      ["Revision", "Objects", "Active content", "Signed"], revs.map((r) => `<tr>
        <td>${r.revision === 0 ? "original" : "update #" + r.revision}</td><td>${r.objects}</td>
        <td class="${r.active.length && r.revision ? "bad-text" : ""}">${escapeHtml(r.active.join(", "))}</td>
        <td>${r.signed ? "yes" : ""}</td></tr>`).join(""));
  }
  const st = pt.structure || {};
  if ((st.versions || []).length) {
    const fmt = (o) => Object.entries(o || {}).map(([k, ids]) => `${k} (${ids.join(",")})`).join(" · ");
    html += `<h3 class="formats-title">Structure (${st.objects} objects · ${st.streams} streams)</h3>`;
    if ((st.cves || []).length) html += `<p class="bad-text">Known CVEs: ${escapeHtml(st.cves.join(", "))}</p>`;
    if ((st.hidden_in_objstm || []).length) html += `<p class="bad-text">Active content inside object streams: objects ${escapeHtml(st.hidden_in_objstm.join(", "))}</p>`;
    html += table(["Version", "Objects", "Triggers", "Actions", "Elements", "JS objects"], st.versions.map((v) =>
      `<tr><td>${v.version === 0 ? "original" : "update #" + v.version}</td><td>${v.objects}</td>
        <td class="mono">${escapeHtml(fmt(v.triggers))}</td><td class="mono">${escapeHtml(fmt(v.actions))}</td>
        <td class="mono">${escapeHtml(fmt(v.elements))}</td><td>${escapeHtml((v.js_objects || []).join(", "))}</td></tr>`).join(""));
    const c = st.counts || {};
    const kw = Object.entries(c.keywords || {}).filter(([, v]) => v.count);
    html += `<p class="hint-line">${escapeHtml(c.header || "no header")} · ${c.eof_markers || 0} %%EOF · ${c.after_last_eof || 0} byte(s) after the last %%EOF · ${c.in_object_streams || 0} object(s) inside object streams${(c.obfuscated_names || []).length ? " · obfuscated names: " + escapeHtml(c.obfuscated_names.join(" ")) : ""}</p>`;
    if (kw.length) html += `<p class="hint-line mono">${kw.map(([k, v]) => escapeHtml(`${k} ${v.count}${v.obfuscated ? `(${v.obfuscated})` : ""}`)).join(" · ")}</p>`;
    (st.launch || []).forEach((l) => { html += `<p class="bad-text mono">/Launch (obj ${escapeHtml(l.object)}): ${escapeHtml(`${l.program} ${l.parameters}`.trim())}</p>`; });
    if ((st.embedded || []).length) html += table(["Object", "File name", "Size", "SHA-256"], st.embedded.map((e) =>
      `<tr><td>${e.object}</td><td>${escapeHtml(e.filename || "")}</td><td>${e.size}</td><td class="mono">${escapeHtml(e.sha256)}</td></tr>`).join(""));
    Object.entries(st.dumps || {}).forEach(([k, objs]) => {
      html += `<details><summary>${escapeHtml(k)} — ${objs.length} object(s)</summary>` + objs.map((o) =>
        `<p class="hint-line">obj ${o.object} ${o.generation}${o.in_object_stream != null ? ` (in object stream ${o.in_object_stream})` : ""} · ${o.version === 0 ? "original" : "update #" + o.version}${(o.filters || []).length ? " · " + escapeHtml(o.filters.join(", ")) : ""}${o.stream_error ? " · " + escapeHtml(o.stream_error) : ""}</p>
        <pre class="mono">${escapeHtml(o.dict)}${o.stream ? "\n\n" + escapeHtml(o.stream) : ""}</pre>`).join("") + `</details>`;
    });
    const cmp = pt.compare || {};
    const notes = [];
    if (cmp.peepdf) notes.push(`peepdf CVEs — both: ${cmp.peepdf.both.length}, only peepdf: ${cmp.peepdf.only_peepdf.join(", ") || "none"}, only here: ${cmp.peepdf.only_docutracex.join(", ") || "none"}`);
    if (notes.length) html += `<p class="hint-line">Compared with the tools: ${escapeHtml(notes.join(" · "))}</p>`;
  }
  const pp = pt.peepdf || {};
  if ((pp.versions || []).length) {
    html += `<h3 class="formats-title">peepdf</h3>`;
    if ((pp.cves || []).length) html += `<p class="bad-text">Known CVEs: ${escapeHtml(pp.cves.join(", "))}</p>`;
    html += table(["Version", "Objects", "Triggers", "Actions", "Elements", "JS objects"], pp.versions.map((v) => {
      const fmt = (o) => Object.entries(o || {}).map(([k, ids]) => `${k} (${ids.join(",")})`).join(" · ");
      return `<tr><td>${escapeHtml(String(v.version))} ${escapeHtml(v.type || "")}</td><td>${v.objects}</td>
        <td class="mono">${escapeHtml(fmt(v.triggers))}</td><td class="mono">${escapeHtml(fmt(v.actions))}</td>
        <td class="mono">${escapeHtml((v.elements || []).join(", "))}</td><td>${escapeHtml((v.js_objects || []).join(", "))}</td></tr>`;
    }).join(""));
  }
  const tools = pt.tools || {};
  const names = Object.keys(tools);
  if (names.length) {
    html += `<h3 class="formats-title">Tool output (${names.length})</h3>`;
    names.forEach((n) => { html += toolOutputBlock(n, tools[n], false); });
  }
  return html;
}

// JavaScript: every script found in the case — origin, suspicious lines
// (highlighted), what the STPyV8 sandbox recorded, decoded strings, code.
function paneJavascript(js) {
  const scripts = js.scripts || [];
  if (!scripts.length) return `<p class="hint-line">No JavaScript found.</p>`;
  let html = `<p class="hint-line">${scripts.length} script(s). Evaluated statically (nothing runs: what it runs, writes or downloads, with its recipe) and run in an isolated V8 sandbox (no file system, network or processes; only recording stubs).</p>`;
  html += '<div class="row" style="margin:4px 0 10px"><button class="btn btn-ghost btn-sm" type="button" data-details-open="details.js-card" data-within=".subpane">Expand all</button> <button class="btn btn-ghost btn-sm" type="button" data-details-close="details.js-card" data-within=".subpane">Collapse all</button></div>';
  scripts.forEach((sc) => {
    const hits = sc.hits || [];
    const sev = hits.some((h) => h.severity === "high") ? "bad" : (hits.length ? "warn" : "ok");
    const rules = [...new Set(hits.map((h) => h.label))];
    const m = sc.metrics || {};
    const sb = sc.sandbox || {};
    const logs = sb.log || [];
    const hitLines = new Set(hits.map((h) => h.line_no));
    const codeHtml = (sc.code || "").split("\n").map((ln, i) => {
      const t = escapeHtml(ln);
      return hitLines.has(i + 1) ? `<mark>${t}</mark>` : t;
    }).join("\n");
    let body = "";
    if (sc.note) body += `<p class="hint-line">${escapeHtml(sc.note)}</p>`;
    body += `<p class="hint-line">${m.lines || 0} lines · ${sc.size} chars · longest line ${m.longest_line || 0} · entropy ${m.entropy || 0} · obfuscation score ${m.obfuscation_score || 0}</p>`;
    if (sc.code_is_deobfuscated) {
      const methods = (sc.deob_methods || []).join(", ");
      const schemes = (sc.deob_schemes || []).length ? ` · scheme(s): ${(sc.deob_schemes || []).join(", ")}` : "";
      body += `<p class="hint-line"><span class="badge badge-warn">deobfuscated</span> Recovered payload analysed below (${escapeHtml(methods || "static decoding")}${escapeHtml(schemes)}).</p>`;
    } else if ((sc.deob_schemes || []).length) {
      body += `<p class="hint-line"><span class="badge badge-bad">obfuscated</span> Scheme detected: ${escapeHtml((sc.deob_schemes || []).join(", "))} — unfolded by the sandbox.</p>`;
    }
    const jsLoc = sc.location || `javascript:${sc.id}`;
    if (resolutionCount(sc.resolution)) {
      const rr = sc.resolution;
      body += `<details class="disclose" open><summary><strong>Resolution</strong> — ${(rr.stages || []).length} stage(s) · ${(rr.downloads || []).length} download(s) · ${(rr.unresolved || []).length} not resolved</summary>${resolutionBlock(rr)}</details>`;
    }
    body += jsTechniquesHtml(sc.techniques || []);
    if (hits.length) {
      body += table(["Line", "Why", "Code", "Mark"], hits.map((h) => `<tr><td>${h.line_no}</td>
        <td class="${h.severity === "high" ? "bad-text" : ""}">${escapeHtml(h.label)}</td>
        <td class="mono">${escapeHtml(h.line)}</td>
        <td>${addMarkCell("js_hit", `JavaScript (${sc.origin}): ${h.label} — line ${h.line_no}`, jsLoc, h.line)}</td></tr>`).join(""));
    }
    if (logs.length || sb.error) {
      body += `<p class="hint-line"><strong>Sandbox</strong>${sb.timed_out ? " — stopped by the time limit" : ""}${sb.error && !sb.timed_out ? " — " + escapeHtml(sb.error) : ""}</p>`;
      if (logs.length) {
        body += table(["Event", "Name", "Arguments", "Mark"], logs.slice(0, 200).map((e) => {
          const args = (e.args || []).join(" | ");
          return `<tr><td>${escapeHtml(e.kind)}</td><td class="mono">${escapeHtml(e.name)}</td>
          <td class="mono">${escapeHtml(args.slice(0, 1500))}</td>
          <td>${addMarkCell("js_sandbox", `JavaScript sandbox (${sc.origin}): ${e.name} ${args}`.slice(0, 300), jsLoc, args.slice(0, 1500))}</td></tr>`;
        }).join(""));
      }
    }
    if ((sc.decoded || []).length) {
      body += `<p class="hint-line"><strong>Decoded strings</strong></p>` + table(["Method", "Decoded", "Mark"],
        sc.decoded.map((d) => `<tr><td>${escapeHtml(d.method)}</td><td class="mono">${escapeHtml(d.decoded)}</td>
          <td>${addMarkCell("js_decoded", `JavaScript decoded (${d.method}): ${d.decoded}`.slice(0, 300), jsLoc, d.encoded || d.decoded)}</td></tr>`).join(""));
    }
    if (sc.code_is_deobfuscated) {
      // Primary view = the recovered (deobfuscated) payload; the original stays
      // one click away. Downloads: the deobfuscated artifact and the original.
      const dTrunc = sc.code_truncated ? (sc.code_file_deob ? ` (preview truncated — download has the full ${sc.deob_size || 0} chars)` : " (truncated)") : "";
      body += `<details class="disclose"${hits.length ? " open" : ""}><summary>Deobfuscated code${dTrunc}${sc.code_file_deob ? " " + fileActions(sc.code_file_deob) : ""}</summary><pre class="text-sample js-code">${codeHtml}</pre></details>`;
      const oTrunc = sc.original_truncated ? (sc.code_file ? ` (preview truncated — download has the full ${sc.size} chars)` : " (truncated)") : "";
      const origHtml = escapeHtml(sc.original_code || "");
      body += `<details class="disclose"><summary>Original (obfuscated)${oTrunc}${sc.code_file ? " " + fileActions(sc.code_file) : ""}</summary><pre class="text-sample js-code">${origHtml}</pre></details>`;
    } else {
      const jsTrunc = sc.code_truncated ? (sc.code_file ? ` (preview truncated — download has the full ${sc.size} chars)` : " (truncated)") : "";
      body += `<details class="disclose"${hits.length ? " open" : ""}><summary>Code${jsTrunc}${sc.code_file ? " " + fileActions(sc.code_file) : ""}</summary><pre class="text-sample js-code">${codeHtml}</pre></details>`;
    }
    if (sc.pretty) body += `<details class="disclose"><summary>Pretty-printed</summary><pre class="text-sample">${escapeHtml(sc.pretty)}</pre></details>`;
    html += `<details class="disclose js-card"${sev === "bad" ? " open" : ""}>
      <summary><span class="badge badge-${sev}">${hits.length} hit(s)</span>
        <span class="mono">${escapeHtml(sc.origin)}</span>
        <span class="badge badge-muted">${escapeHtml(sc.kind)}</span>
        <span class="hint-line">${escapeHtml(rules.slice(0, 4).join(" · "))}</span></summary>
      <div style="padding:8px 10px">${body}</div></details>`;
  });
  return html;
}

// "Confirmed obfuscation techniques": numbered, technique in bold, concrete
// evidence, and whether it was seen statically or resolved in the sandbox.
function jsTechniquesHtml(techs) {
  if (!techs.length) return "";
  const sevCls = { high: "bad", medium: "warn", low: "muted", info: "muted" };
  const items = techs.map((t, i) => `<li class="js-tech">
      <span class="js-tech-n">${i + 1}.</span>
      <b>${escapeHtml(t.name)}</b>
      <span class="badge badge-${t.phase === "sandbox" ? "ok" : "muted"}" title="${t.phase === "sandbox" ? "Resolved by emulating the script (its code interpreted with every API faked; nothing executed on the machine)" : "Detected by reading the original code"}">${t.phase === "sandbox" ? "emulated" : "static"}</span>
      <span class="badge badge-${sevCls[t.severity] || "warn"}">${escapeHtml(t.severity)}</span>
      <div class="evidence mono">${escapeHtml(t.evidence || "")}</div>
      ${t.payload ? `<button class="btn btn-ghost btn-sm" type="button" data-pivot="nested" title="The decrypted payload is a nested child, re-analysed by whatever fits it (JavaScript, PowerShell, VBScript, batch, PE…)">↗ next stage in Nested</button>` : ""}
      ${t.payload ? `<details class="disclose"><summary>Payload (${t.payload.length} chars)</summary><pre class="text-sample">${escapeHtml(t.payload.slice(0, 20000))}</pre></details>` : ""}
    </li>`).join("");
  const nS = techs.filter((t) => t.phase !== "sandbox").length, nB = techs.length - nS;
  return `<div class="js-techs"><p class="hint-line"><strong>Confirmed obfuscation techniques</strong> — ${nS} static · ${nB} resolved in the sandbox</p><ol class="js-tech-list">${items}</ol></div>`;
}

// Static resolution of one script: what the evaluator followed it to (stages with their
// recipe, downloads, calls it could not resolve) and the step-by-step trace.
const RES_KIND = { exec: "runs it", load: "loads it", write: "writes it", value: "computes it" };
const RES_LANG = ["powershell", "python", "javascript", "vbscript", "batch", "script"];

function recipeHtml(r) {
  return (r || []).map((x) => `<span class="recipe-step">${escapeHtml(x)}</span>`).join('<span class="recipe-arrow">→</span>');
}

function resolutionCount(r) {
  return r ? (r.stages || []).length + (r.downloads || []).length + (r.unresolved || []).length
    + (((r.sandbox || {}).events || []).length ? 1 : 0) : 0;
}

// What an emulator (V8, box-js, box-ps, ViperMonkey) saw the script do, next to the static result.
function sandboxSeenHtml(sb) {
  const ev = (sb && sb.events) || [];
  if (!ev.length) return "";
  return `<details class="disclose"><summary><strong>Seen in the sandbox</strong> — ${escapeHtml(sb.tool || "emulator")} · ${ev.length} event(s) <span class="hint-line">(the code ran in a hooked engine: no network, no real disk)</span></summary>`
    + table(["What", "Call", "Detail"], ev.map((e) => `<tr><td>${escapeHtml(e.kind || "")}</td><td class="mono">${escapeHtml(e.what || "")}${e.by && (sb.tool || "").includes("+") ? ` <span class="badge badge-muted">${escapeHtml(e.by)}</span>` : ""}</td>
        <td class="mono">${escapeHtml(String(e.detail || "").slice(0, 300))}${e.size ? ` <span class="hint-line">(${e.size} chars)</span>` : ""}</td></tr>`).join(""))
    + `</details>`;
}

function resolutionBlock(r, opts) {
  opts = opts || {};
  if (!r) return "";
  const stages = r.stages || [], dls = r.downloads || [], un = r.unresolved || [], steps = r.steps || [];
  let html = "";
  if (r.error) html += `<p class="hint-line">Resolution failed: ${escapeHtml(r.error)}</p>`;
  if (stages.length) {
    html += table(["#", "What the script does", "Call", "Result", "Recipe", "SHA-256"], stages.map((st, i) => `<tr>
      <td>${i + 1}${st.depth ? ' <span class="badge badge-muted" title="computed by code the script runs: in Nested under that stage">later stage</span>' : ""}</td>
      <td>${escapeHtml(RES_KIND[st.kind] || st.kind)}${st.target ? `<br><span class="mono hint-line">${escapeHtml(st.target)}</span>` : ""}</td>
      <td class="mono">${escapeHtml(st.sink || "")}${st.line ? `<br><span class="hint-line">line ${st.line}</span>` : ""}</td>
      <td><span class="badge badge-${["pe", "elf", "macho"].includes(st.type) ? "bad" : (st.type === "text" ? "ok" : "warn")}">${escapeHtml(st.type || "")}</span> ${fmtSize(st.size || 0)}</td>
      <td class="recipe">${recipeHtml(st.recipe)}</td>
      <td class="mono" title="${escapeHtml(st.sha256 || "")}">${escapeHtml((st.sha256 || "").slice(0, 12))}…</td></tr>`).join(""));
  }
  if (stages.some((st) => st.kind === "write" && st.type === "pe")) {
    html += `<p class="hint-line"><button class="btn btn-primary btn-sm" type="button" data-dyn-open>▶ Run in Dynamic</button> the program it writes, with its other files under the names it gives them${(steps || []).some((x) => / launches$/.test(x.what || "")) ? " and the command line it uses" : ""}.</p>`;
  }
  if (dls.length) {
    html += `<p class="hint-line"><strong>Downloads</strong> — not fetched: get them and analyse them as a new case.</p>`;
    html += table(["Line", "URL", "Method", "What the script would do with it"], dls.map((d) => `<tr>
      <td>${d.line || ""}</td><td class="mono ${d.resolved ? "bad-text" : ""}">${escapeHtml(d.url)}</td>
      <td class="mono">${escapeHtml(d.method || "")}</td>
      <td>${escapeHtml(d.use || "")}${d.saved_to ? `<br><span class="mono hint-line">saved to ${escapeHtml(d.saved_to)}</span>` : ""}${(d.then || []).length ? `<br><span class="hint-line">then ${escapeHtml(d.then.join(" → "))}</span>` : ""}</td></tr>`).join(""));
  }
  if (un.length) {
    html += `<p class="hint-line"><strong>Dynamic calls not resolved</strong> — the name or the data depends on something that only exists on the victim's machine (a file, the registry, the computer / user name, the date) or the C2, so it cannot be worked out from the script; the rest of it was resolved.</p>`;
    html += table(["Line", "Expression", "Depends on", "Why"], un.map((u) => `<tr>
      <td>${u.line || ""}</td><td class="mono">${escapeHtml(u.expression || "")}</td>
      <td>${escapeHtml(u.depends_on || "")}</td><td class="hint-line">${escapeHtml(u.why || "")}</td></tr>`).join(""));
  }
  if (steps.length) {
    html += `<details class="disclose"${opts.openTrace ? " open" : ""}><summary>Trace — ${steps.length} step(s) followed</summary>`
      + table(["Line", "Step", "Value", "Recipe so far"], steps.map((t) => `<tr><td>${t.line || ""}</td>
        <td class="mono">${escapeHtml(t.what || "")}</td><td class="mono">${escapeHtml(t.value || "")}</td>
        <td class="recipe">${recipeHtml(t.recipe)}</td></tr>`).join("")) + "</details>";
  }
  if ((r.errors || []).length) {
    html += `<details class="disclose"><summary>${r.errors.length} statement(s) not followed</summary><pre class="text-sample">${escapeHtml(r.errors.join("\n"))}</pre></details>`;
  }
  if (r.stats && (r.stats.steps || r.stats.seconds)) {
    html += `<p class="hint-line">${r.stats.steps || 0} evaluation steps · ${r.stats.seconds || 0} s · static (nothing executed)</p>`;
  }
  html += sandboxSeenHtml(r.sandbox);
  return html || `<p class="hint-line">Nothing reached a call that runs, loads or writes.</p>`;
}

// The Resolution tab: every script the evaluators followed, in every language.
function paneResolution(mods) {
  const rows = [];
  RES_LANG.forEach((k) => ((mods[k] || {}).scripts || []).forEach((sc) => {
    if (resolutionCount(sc.resolution)) rows.push({ lang: k, sc });
  }));
  if (!rows.length) return `<p class="hint-line">No script was followed to a stage, a download or a dynamic call.</p>`;
  let html = `<p class="hint-line">Each script evaluated statically — its values and operations followed, nothing executed — to what it <strong>runs</strong>, <strong>loads</strong> or <strong>writes</strong>. Each stage is in <strong>Nested</strong> with the same recipe; a stage computed by code the script runs ("later stage") is under that code there.</p>`;
  rows.forEach(({ lang, sc }) => {
    const r = sc.resolution;
    const bins = (r.stages || []).filter((x) => ["pe", "elf", "macho", "zip"].includes(x.type) || x.kind === "load").length;
    html += `<details class="disclose js-card res-card" open><summary><span class="badge badge-${bins ? "bad" : "warn"}">${(r.stages || []).length} stage(s)</span>
      <span class="badge badge-muted">${escapeHtml(lang === "script" ? String(sc.kind || "script").replace(" (by content)", "") : lang)}</span> <span class="mono">${escapeHtml(sc.origin || sc.location || "")}</span>
      ${(r.downloads || []).length ? `<span class="badge badge-warn">${r.downloads.length} download(s)</span>` : ""}
      ${(r.unresolved || []).length ? `<span class="badge badge-muted">${r.unresolved.length} not resolved</span>` : ""}</summary>
      <div style="padding:8px 10px">${resolutionBlock(r)}</div></details>`;
  });
  return html;
}

// Generic code-language pane (PowerShell, VBScript, …): same pattern as the
// JavaScript tab — suspicious lines, a Deobfuscated view (hits highlighted) and
// an Original view, each with Folder/Download of the complete file. No V8
// sandbox table (that is JavaScript-specific).
function paneCodeLanguage(mod, opts) {
  opts = opts || {};
  const scripts = (mod && mod.scripts) || [];
  const noun = opts.noun || "command";
  if (!scripts.length) return `<p class="hint-line">No ${escapeHtml(opts.label || "code")} found.</p>`;
  let html = `<p class="hint-line">${scripts.length} ${escapeHtml(noun)}(s). Collected from the case and deobfuscated statically (nothing is executed).</p>`;
  html += '<div class="row" style="margin:4px 0 10px"><button class="btn btn-ghost btn-sm" type="button" data-details-open="details.js-card" data-within=".subpane">Expand all</button> <button class="btn btn-ghost btn-sm" type="button" data-details-close="details.js-card" data-within=".subpane">Collapse all</button></div>';
  scripts.forEach((sc) => {
    const hits = sc.hits || [];
    const sev = hits.some((h) => h.severity === "high") ? "bad" : (hits.length ? "warn" : "ok");
    const rules = [...new Set(hits.map((h) => h.label))];
    const m = sc.metrics || {};
    const hitLines = new Set(hits.map((h) => h.line_no));
    const codeHtml = (sc.code || "").split("\n").map((ln, i) => {
      const t = escapeHtml(ln);
      return hitLines.has(i + 1) ? `<mark>${t}</mark>` : t;
    }).join("\n");
    const loc = sc.location || `${opts.src}:${sc.id}`;
    let body = "";
    if (sc.note) body += `<p class="hint-line">${escapeHtml(sc.note)}</p>`;
    body += `<p class="hint-line">${m.lines || 0} lines · ${sc.size} chars · longest line ${m.longest_line || 0} · entropy ${m.entropy || 0} · obfuscation score ${m.obfuscation_score || 0}</p>`;
    if (sc.code_is_deobfuscated) {
      const methods = (sc.deob_methods || []).join(", ");
      body += `<p class="hint-line"><span class="badge badge-warn">deobfuscated</span> Recovered ${escapeHtml(noun)} analysed below (${escapeHtml(methods || "static decoding")}).</p>`;
    }
    if (resolutionCount(sc.resolution)) {
      const rr = sc.resolution;
      body += `<details class="disclose" open><summary><strong>Resolution</strong> — ${(rr.stages || []).length} stage(s) · ${(rr.downloads || []).length} download(s) · ${(rr.unresolved || []).length} not resolved</summary>${resolutionBlock(rr)}</details>`;
    }
    if (hits.length) {
      body += table(["Line", "Why", "Code", "Mark"], hits.map((h) => `<tr><td>${h.line_no}</td>
        <td class="${h.severity === "high" ? "bad-text" : ""}">${escapeHtml(h.label)}</td>
        <td class="mono">${escapeHtml(h.line)}</td>
        <td>${addMarkCell(opts.markKind || "code_hit", `${escapeHtml(opts.label || "code")} (${sc.origin}): ${h.label} — line ${h.line_no}`, loc, h.line)}</td></tr>`).join(""));
    }
    if (sc.sandbox && (sc.sandbox.actions || []).length) {
      body += `<p class="hint-line"><strong>Sandbox (box-ps)</strong> — emulated behaviour${sc.sandbox.error ? " · " + escapeHtml(sc.sandbox.error) : ""}</p>`;
      body += table(["Behaviours", "Line"], sc.sandbox.actions.slice(0, 30).map((a) => `<tr>
        <td class="${(a.behaviours || []).join(" ").match(/network|exec|file|inject|registry|persist/i) ? "bad-text" : ""}">${escapeHtml((a.behaviours || []).join(", "))}</td>
        <td class="mono">${escapeHtml(a.line || "")}</td></tr>`).join(""));
      if ((sc.sandbox.iocs || []).length) {
        body += `<p class="hint-line">Sandbox IOCs</p><pre class="text-sample">${escapeHtml(sc.sandbox.iocs.join("\n"))}</pre>`;
      }
    } else if (sc.sandbox && sc.sandbox.error) {
      body += `<p class="hint-line">Sandbox (box-ps): ${escapeHtml(sc.sandbox.error)}</p>`;
    }
    if (sc.code_is_deobfuscated) {
      const dTrunc = sc.code_truncated ? (sc.code_file_deob ? ` (preview truncated — download has the full ${sc.deob_size || 0} chars)` : " (truncated)") : "";
      body += `<details class="disclose"${hits.length ? " open" : ""}><summary>Deobfuscated${dTrunc}${sc.code_file_deob ? " " + fileActions(sc.code_file_deob) : ""}</summary><pre class="text-sample js-code">${codeHtml}</pre></details>`;
      const oTrunc = sc.original_truncated ? (sc.code_file ? ` (preview truncated — download has the full ${sc.size} chars)` : " (truncated)") : "";
      body += `<details class="disclose"><summary>Original (obfuscated)${oTrunc}${sc.code_file ? " " + fileActions(sc.code_file) : ""}</summary><pre class="text-sample js-code">${escapeHtml(sc.original_code || "")}</pre></details>`;
    } else {
      const jsTrunc = sc.code_truncated ? (sc.code_file ? ` (preview truncated — download has the full ${sc.size} chars)` : " (truncated)") : "";
      body += `<details class="disclose"${hits.length ? " open" : ""}><summary>Code${jsTrunc}${sc.code_file ? " " + fileActions(sc.code_file) : ""}</summary><pre class="text-sample js-code">${codeHtml}</pre></details>`;
    }
    html += `<details class="disclose js-card"${sev === "bad" ? " open" : ""}>
      <summary><span class="badge badge-${sev}">${hits.length} hit(s)</span>
        <span class="mono">${escapeHtml(sc.origin)}</span>
        ${sc.code_is_deobfuscated ? '<span class="badge badge-warn">deobfuscated</span>' : ""}
        <span class="hint-line">${escapeHtml(rules.slice(0, 4).join(" · "))}</span></summary>
      <div style="padding:8px 10px">${body}</div></details>`;
  });
  return html;
}

// RTF: embedded objects (rtfobj + the \\object group flags), structure,
// text/fields and the \\info attribution data.
function paneRtfObjects(rtf) {
  const objs = rtf.objects || [];
  const groups = rtf.object_groups || [];
  if (!objs.length && !groups.length) return `<p class="hint-line">No \\object / \\objdata found.</p>`;
  const groupFor = (o) => groups.filter((g) => g.offset <= (o.offset || 0)).sort((a, b) => b.offset - a.offset)[0] || {};
  let html = `<p class="hint-line">Objects decoded by rtfobj from \\objdata (OLE 1.0). Extracted to <span class="mono">extracted/rtfobj</span> and scanned recursively (see Nested).</p>`;
  html += table(["#", "Offset", "Class", "Group flags", "CLSID", "Size", "Package / extracted", "SHA-256"], objs.map((o) => {
    const g = groupFor(o);
    const pkg = o.is_package ? `<strong>${escapeHtml(o.filename || "")}</strong><br><span class="hint-line">${escapeHtml(o.source_path || "")}</span>` : "";
    const cve = /CVE/.test(o.clsid_desc || "");
    return `<tr><td>${o.index}</td><td class="mono">0x${(o.offset || 0).toString(16).toUpperCase()}</td>
      <td class="mono">${escapeHtml(o.class_name || g.class || "")}</td>
      <td class="mono">${escapeHtml((g.flags || []).join(" "))}</td>
      <td class="mono${cve ? " bad-text" : ""}">${escapeHtml(o.clsid || "")}${o.clsid_desc ? "<br>" + escapeHtml(o.clsid_desc) : ""}</td>
      <td>${o.ole_size != null ? o.ole_size : o.raw_size}</td>
      <td>${pkg}${o.stored_path ? `<div class="mono">${escapeHtml(o.stored_path)}</div>` : ""}</td>
      <td class="mono">${escapeHtml((o.sha256 || "").slice(0, 16))}…</td></tr>`;
  }).join(""));
  const orphan = groups.filter((g) => !objs.some((o) => groupFor(o) === g));
  if (orphan.length) {
    html += `<h3 class="formats-title">\\object groups without decodable data (${orphan.length})</h3>` + table(["Offset", "Class", "Flags"],
      orphan.map((g) => `<tr><td class="mono">0x${g.offset.toString(16).toUpperCase()}</td><td class="mono">${escapeHtml(g.class || "")}</td><td class="mono">${escapeHtml(g.flags.join(" "))}</td></tr>`).join(""));
  }
  return html;
}

function paneRtfStructure(rtf) {
  const st = rtf.structure || {};
  const rows = [
    ["Header", rtf.header || ""], ["Size", `${st.size || 0} bytes`], ["Groups", st.groups],
    ["Max nesting depth", st.max_depth], ["Control words", st.control_words],
    ["Fonts in \\fonttbl", `${st.font_count} (max index ${st.font_max_index})`],
    ["\\bin blocks", `${st.bin_count} (${st.bin_bytes} bytes; ${st.bin_in_objdata} inside \\objdata)`],
    ["\\objdata junk", `${st.objdata_junk} non-hex chars · ${st.objdata_groups} groups · ${st.objdata_cwords} control words`],
    ["End of document", st.end_offset != null ? `offset 0x${st.end_offset.toString(16).toUpperCase()}` : "never closed"],
    ["Data after the end", `${st.trailing_bytes || 0} bytes`], ["Unbalanced braces", st.unbalanced ? "yes" : "no"],
  ];
  let html = table(["Property", "Value"], rows.map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td class="mono">${escapeHtml(String(v))}</td></tr>`).join(""));
  const dest = Object.entries(rtf.destinations || {});
  if (dest.length) {
    html += `<h3 class="formats-title">Destinations</h3>` + table(["Destination", "Count"],
      dest.map(([k, v]) => `<tr><td class="mono">\\${escapeHtml(k)}</td><td>${v}</td></tr>`).join(""));
  }
  const tools = rtf.tools || {};
  const blocks = [];
  if (tools.rtfobj) blocks.push(toolOutputBlock("rtfobj", tools.rtfobj, false));
  const rd = tools.rtfdump || {};
  if (rd.objects) blocks.push(toolOutputBlock("rtfdump -O", rd.objects, false));
  if (rd.groups) blocks.push(toolOutputBlock("rtfdump", rd.groups, false));
  if (tools.rtfscan) blocks.push(  // retired: analyses made before 1.415.0
    toolOutputBlock("RTFScan", tools.rtfscan, false));
  if (rd.available === false) blocks.push(`<p class="hint-line">rtfdump: ${escapeHtml(rd.error || "not provisioned")}</p>`);
  if (blocks.length) html += `<h3 class="formats-title">Tool output</h3>` + blocks.join("");
  return html;
}

function paneRtfText(rtf) {
  let html = "";
  const fields = rtf.fields || [];
  if (rtf.template) html += `<h3 class="formats-title">Attached template</h3><p class="mono">${escapeHtml(rtf.template)}</p>`;
  html += `<h3 class="formats-title">Fields (${fields.length})</h3>`;
  html += fields.length ? table(["#", "Instruction", "Displayed result", "Mark"], fields.map((f, i) => `<tr><td>${i + 1}</td>
      <td class="mono">${escapeHtml(f.instr)}</td><td>${escapeHtml(f.result || "")}</td>
      <td>${addMarkCell("rtf_field", `Field: ${f.instr}`.slice(0, 300), `field#${i + 1}`, f.result || "")}</td></tr>`).join(""))
    : `<p class="hint-line">No fields.</p>`;
  const dv = rtf.docvars || [];
  if (dv.length) {
    html += `<h3 class="formats-title">Document variables (${dv.length})</h3>` + table(["Name", "Value"],
      dv.map(([n, v]) => `<tr><td class="mono">${escapeHtml(n)}</td><td class="mono">${escapeHtml((v || "").slice(0, 2000))}</td></tr>`).join(""));
  }
  html += `<h3 class="formats-title">Visible text</h3><pre class="text-sample">${escapeHtml((rtf.text || "").slice(0, 12000)) || "(no text)"}</pre>`;
  return html;
}

function paneRtfMeta(rtf) {
  const att = Object.assign({}, rtf.attribution || {});
  const rsids = att.rsids || [];
  delete att.rsids;
  const up = att.user_properties || {};
  delete att.user_properties;
  const label = { creatim: "created", revtim: "revised", printim: "printed", buptim: "backed up", operator: "last saved by (operator)" };
  let html = Object.keys(att).length ? table(["Field", "Value"], Object.entries(att).map(([k, v]) =>
    `<tr><td>${escapeHtml(label[k] || k)}</td><td class="mono">${escapeHtml(String(v))}</td></tr>`).join(""))
    : `<p class="hint-line">No \\info group (builders and hand-crafted RTF often omit it).</p>`;
  if (Object.keys(up).length) {
    html += `<h3 class="formats-title">User properties</h3>` + table(["Name", "Value"],
      Object.entries(up).map(([k, v]) => `<tr><td class="mono">${escapeHtml(k)}</td><td class="mono">${escapeHtml(v)}</td></tr>`).join(""));
  }
  if (rsids.length) {
    html += `<h3 class="formats-title">Revision save ids (${att.rsid_count})</h3><p class="hint-line">Each \\rsid is one editing session; shared rsids link documents edited from the same source.</p><p class="mono">${escapeHtml(rsids.join(" "))}</p>`;
  }
  return html;
}

// Origin fingerprints of one file (values its machine / kit left in it): shown with
// that file only, never correlated with other files or cases.
function fingerprintsTable(list, where) {
  const fps = list || [];
  if (!fps.length) return "";
  return `<h3 class="formats-title">Origin fingerprints (${fps.length})</h3>
    <p class="hint-line">Values the machine or the kit that built this file left in it.</p>` +
    table(["Fingerprint", "Value", "What it tells", "Mark"], fps.map((f) => `<tr><td class="file">${escapeHtml(f.name || "")}</td>
      <td class="mono">${escapeHtml(f.value || "")}</td><td class="hint-line">${escapeHtml(f.meaning || "")}</td>
      <td>${addMarkCell("metadata", `${f.name}: ${f.value}`, where || "fingerprint", "")}</td></tr>`).join(""));
}

function panePdfMeta(pdf) {
  const md = pdf.metadata || {};
  const keys = Object.keys(md);
  const fps = fingerprintsTable(pdf.fingerprints, "pdf fingerprint");
  if (!keys.length) return `<p class="hint-line">No document metadata.</p>` + fps;
  return table(["Property", "Value", "Mark"],
    keys.map((k) => `<tr><td class="file">${escapeHtml(k)}</td><td>${escapeHtml(String(md[k]))}</td>
      <td>${addMarkCell("metadata", `${k}: ${md[k]}`, "pdf metadata", "")}</td></tr>`).join("")) + fps;
}

function panePdfEmbedded(pdf) {
  const items = pdf.embedded || [];
  if (!items.length) return `<p class="hint-line">No embedded files.</p>`;
  const rows = items.map((e) => `<tr>
    <td class="file">${escapeHtml(e.filename)}</td>
    <td>${fmtSize(e.size_bytes)}</td>
    <td class="mono" title="${escapeHtml(e.sha256 || "")}">${shortHash(e.sha256)}</td>
    <td>${fileActions(e.stored_path)}</td>
    <td>${addMarkCell("embedded", `Embedded file ${e.filename}`, e.stored_path || "pdf embedded", `${e.size_bytes || 0} bytes · sha256 ${e.sha256 || ""}`)}</td>
  </tr>`).join("");
  return table(["Filename", "Size", "SHA-256", "Actions", "Mark"], rows);
}

// --- Nested (recursive child analysis) --------------------------------------

const PW_SOURCE = { user: "your password", email: "the password from the email", default: "the default password",
  empty: "the empty password", email_words: "a word of the email", none: "not encrypted" };

// Encrypted children anywhere in the nested tree that could not be opened.
function lockedNested(nodes, out = []) {
  (nodes || []).forEach((n) => {
    const lk = n.unlock || n.archive;
    if (lk && lk.encrypted && !lk.decrypted) out.push(n.filename);
    lockedNested(n.children, out);
  });
  return out;
}

// Banner above the sub-tabs: how an encrypted original/archive was opened, or
// a password box to unlock it (and any encrypted attachment) and re-analyse.
function lockBanner(mods) {
  const u = mods.unlock || mods.archive;
  const locked = lockedNested((mods.nested || {}).tree);
  const pwc = (mods.email && mods.email.password_candidates) || [];
  const found = pwc.length
    ? `<div>🔑 The email gives ${pwc.length > 1 ? "passwords" : "a password"}: ${pwc.map((c) => `<span class="mono" title="${escapeHtml(c.context || "")}">'${escapeHtml(c.password)}'</span>`).join(", ")} — tried on its encrypted attachments.</div>`
    : "";
  if (!(u && u.encrypted) && !locked.length) return found ? `<div class="unlock-banner">${found}</div>` : "";
  const what = u && u.kind ? (u.kind.startsWith("7zip:")
    ? `${u.kind.slice(5).toUpperCase() || "Unknown"} archive (7-Zip)`   // recognised only by 7-Zip (no extension)
    : ({ office: "Office document", pdf: "PDF", zip: "ZIP archive", "7z": "7z archive", rar: "RAR archive" }[u.kind] || u.kind)) : "";
  let msg;
  let needPw = false;
  if (u && u.encrypted && u.decrypted) {
    msg = `🔓 Encrypted ${escapeHtml(what)} (${escapeHtml(u.detail || "")}) — opened with ${escapeHtml(PW_SOURCE[u.password_source] || u.password_source)}`
      + (u.password_source !== "user" ? ` <span class="mono">'${escapeHtml(u.password || "")}'</span>` : "")
      + (u.decrypted_path ? ` · the analysis covers the <b>decrypted copy</b> <span class="mono">${escapeHtml(u.decrypted_path)}</span> ${fileActions(u.decrypted_path)}` : ` · ${(u.entries || []).filter((e) => e.stored_path).length} entries extracted`);
  } else if (u && u.encrypted) {
    needPw = true;
    msg = `🔒 Encrypted ${escapeHtml(what)} (${escapeHtml(u.detail || "")}) — none of the known passwords opened it (${u.tried || 0} tried), so its content was <b>not</b> analysed.`;
  }
  if (locked.length) {
    needPw = true;
    msg = (msg ? msg + "<br>" : "") + `🔒 Encrypted attachment(s)/entries not opened: <span class="mono">${escapeHtml(locked.join(", "))}</span>`;
  }
  // Email with attachments still locked: offer to try every word of it.
  const wl = mods.email && mods.email.wordlist;
  let words = "";
  if (needPw && mods.email && locked.length) {
    words = wl && wl.enabled
      ? `<div class="hint-line">Every word of the email was tried (${wl.candidates || 0} candidates) — none opened them.</div>`
      : `<button class="btn btn-ghost btn-sm" id="unlock-words" title="Body text, subject, attachment names, sender/recipient addresses, names and domains — every word is tried as the password. No time limit: it can take a while with many words.">🔑 Try every word of the email</button>`;
  }
  const form = needPw
    ? `<div class="unlock-form"><input type="password" id="unlock-pw" autocomplete="off" placeholder="Password">
        <button class="btn btn-primary btn-sm" id="unlock-go">Unlock &amp; re-analyse</button>
        ${words}
        <span id="unlock-status" class="status"></span></div>`
    : "";
  return `<div class="unlock-banner ${needPw ? "is-locked" : ""}">${found}${msg || ""}${form}</div>`;
}

function wireUnlock(root, analysisId) {
  const go = root.querySelector("#unlock-go");
  if (!go) return;
  const pw = root.querySelector("#unlock-pw");
  const st = root.querySelector("#unlock-status");
  const wordsBtn = root.querySelector("#unlock-words");
  // Queue the re-analysis, then reopen this case when it is done.
  const queue = async (path, body, msg) => {
    go.disabled = true;
    if (wordsBtn) wordsBtn.disabled = true;
    st.textContent = msg;
    try {
      const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/${path}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error((await r.json()).detail || r.status);
      startTaskPoller();
      const iv = setInterval(async () => {
        try {
          const t = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/tasks`).then((x) => x.json());
          if ((t.live || []).some((x) => ["queued", "running", "cancelling"].includes(x.state))) return;
        } catch (e) { return; }
        clearInterval(iv);
        if (_openCaseId === analysisId) openComponents(analysisId, _compState && _compState.active, _openViewId);
      }, 2500);
      return true;
    } catch (err) {
      st.textContent = "Failed: " + err.message;
      go.disabled = false;
      if (wordsBtn) wordsBtn.disabled = false;
      return false;
    }
  };
  const submit = async () => {
    if (!pw.value) { st.textContent = "Enter the password."; return; }
    if (await queue("password", { password: pw.value }, "Queued: decrypting and re-analysing…")) pw.value = "";
  };
  go.addEventListener("click", submit);
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  if (wordsBtn) wordsBtn.addEventListener("click", () => queue("wordlist", { enabled: true },
    "Queued: trying every word of the email (no time limit — see Tasks)…"));
}

// Any file no parser covers: the basic record; YARA, marks and report apply.
function paneFile(f, content) {
  const h = f.hashes || {};
  // named like source code but binary: say so, and what was carved out of it
  const c = content && content.ext ? content : null;
  const disguised = c ? `<div class="unlock-banner disguised-banner"><b>Named like ${escapeHtml(c.language)} source (${escapeHtml(c.ext)}) but binary${c.kind ? ` (${escapeHtml(c.kind)})` : ""}</b>: not analysed as code, read as a binary.${
    (c.pieces || []).length ? ` Carved out and analysed as nested files: ${c.pieces.map((p) => `${escapeHtml(p.kind)} at <span class="mono">0x${p.offset.toString(16)}</span> (${fmtSize(p.size)})`).join(", ")} — see Nested and the tabs of what was recovered.` : " Nothing recognisable was found inside."}</div>` : "";
  const rows = [
    ["File", `<span class="mono">${escapeHtml(f.filename || "")}</span> ${fileActions(f.stored_path)}`],
    ["Detected type", escapeHtml([f.detected_name, f.detected_mime].filter(Boolean).join(" · ") || "unknown")],
    ["Size", escapeHtml(f.size_bytes != null ? `${f.size_bytes} bytes` : "")],
    ...["md5", "sha1", "sha256"].filter((k) => h[k]).map((k) => [k.toUpperCase(), `<span class="mono">${escapeHtml(h[k])}</span>`]),
  ].map(([k, v]) => `<div>${k}</div><div>${v}</div>`).join("");
  return `${disguised}<p class="hint-line">${escapeHtml(c ? "" : (f.note || ""))}</p>
    <div class="kv">${rows}</div>
    <p style="margin-top:10px">${addMarkCell("file", `File ${f.filename || ""}`, f.stored_path || "file", (h.sha256 || ""))}</p>`;
}

// HTML / SVG / MHT page (or the HTML body of an email): offline preview, structure,
// victim, QR drawn in HTML, findings. Nothing in the page runs.
function paneHtml(h) {
  const aid = _openCaseId || "";
  const sh = h.screenshot || {};
  const layerNote = (h.layers || []).length
    ? `<p class="hint-line">The page is a loader: ${(h.layers || []).length} layer(s) recovered statically from its literals (${escapeHtml(h.layers.map((l) => l.how).join(" → "))}); the preview shows the last one.</p>` : "";
  const shot = sh.stored_path
    ? `<p class="hint-line"><b>Preview</b> — rendered offline: JavaScript off, every request blocked (remote images, CSS and fonts show as gaps)</p>
       <img class="net-shot" alt="page preview" src="${netAsset(aid, sh.stored_path)}">`
    : `<p class="hint-line">${escapeHtml(sh.error ? `Preview unavailable: ${sh.error}` : "Preview not rendered (Chromium not provisioned, or the per-case limit reached).")}</p>`;
  const ident = kv([["Kind", h.kind], ["Title", h.title], ["Headings", (h.headings || []).join(" · ")],
                    ["Favicon", h.favicon], ["Login / lure words", (h.login_words || []).join(", ")],
                    ["Visible text", h.visible_chars != null ? `${h.visible_chars} characters` : ""]]);
  const victims = (h.victims || []).length ? `<h3 class="formats-title">Victim (${h.victims.length})</h3>
    <p class="hint-line">Addresses prefilled in the page: the person it was made for. They are tagged <b>victim</b> in the IOCs — the user's own mailbox, not one to block.</p>` +
    table(["Address", "Where", "Mark"], h.victims.map((v) => `<tr><td class="mono">${escapeHtml(v.address)}</td><td>${escapeHtml(v.where || "")}</td>
      <td>${addMarkCell("ioc", `Victim address prefilled: ${v.address}`, "html", v.where || "")}</td></tr>`).join("")) : "";
  const forms = (h.forms || []).length ? `<h3 class="formats-title">Forms (${h.forms.length})</h3>` + table(["Action", "Method", "Fields", "Mark"],
    h.forms.map((f) => `<tr><td class="mono">${escapeHtml(f.action || "(same page)")}${f.password ? ' <span class="badge badge-bad">password</span>' : ""}</td>
      <td>${escapeHtml(f.method || "")}</td>
      <td>${(f.fields || []).map((x) => `<span class="${x.type === "hidden" || x.type === "password" ? "badge badge-warn" : "mono"}">${escapeHtml(`${x.name || "?"}:${x.type}`)}</span>`).join(" ")}</td>
      <td>${addMarkCell("html", `Form posts to ${f.action || "(same page)"}`, "html", (f.fields || []).map((x) => `${x.name}:${x.type}`).join(", "))}</td></tr>`).join("")) : "";
  const ext = (h.resources || []).filter((r) => r.external);
  const res = (h.resources || []).length ? `<h3 class="formats-title">Resources (${h.resources.length}, ${ext.length} external)</h3>` +
    itable(["Kind", "URL", "External"], h.resources.map((r) => [r.kind, r.url, r.external ? "yes" : ""])) : "";
  const red = (h.redirects || []).length ? `<h3 class="formats-title">Redirects (${h.redirects.length})</h3>` +
    itable(["Kind", "Target"], h.redirects.map((r) => [r.kind, r.target])) : "";
  const qr = (h.qr || []).length ? `<h3 class="formats-title">QR read in the preview (${h.qr.length})</h3>` +
    itable(["Format", "Content"], h.qr.map((c) => [c.format, c.text])) : "";
  const layers = (h.layers || []).map((l, n) => `<details class="disclose"><summary>Recovered layer ${n + 1} — ${escapeHtml(l.how)} · ${l.size} characters</summary>
    <pre class="text-sample">${escapeHtml(l.sample || "")}</pre></details>`).join("");
  return `<p class="hint-line">${escapeHtml(h.source || "")}</p>${layerNote}${shot}${ident}${victims}${forms}${res}${red}${qr}${layers}
    <h3 class="formats-title">Findings (${(h.findings || []).length})</h3>${netFindingsList(h.findings || [])}`;
}

// QR codes / barcodes read in an image case (its URLs are in the IOCs tab).
function paneQr(q) {
  const codes = q.codes || [];
  return `<p class="hint-line">Codes read in the image (zxing-cpp, own process). URLs are in the IOCs tab.</p>` + table(
    ["Format", "Content", "Mark"], codes.map((c) => `<tr><td>${escapeHtml(c.format || "")}</td>
      <td class="mono">${escapeHtml(c.text || "")}</td>
      <td>${addMarkCell("qr", `QR in the image: ${c.text}`, "qr", c.format || "")}</td></tr>`).join(""));
}

function paneArchive(arc) {
  const rows = (arc.entries || []).map((e) => `<tr>
    <td class="mono">${escapeHtml(e.name || "")}</td>
    <td>${e.size != null ? escapeHtml(String(e.size)) : ""}</td>
    <td>${e.encrypted ? "🔒" : ""}</td>
    <td>${e.skipped ? `<span class="badge badge-warn">${escapeHtml(e.skipped)}</span>` : fileActions(e.stored_path)}</td></tr>`).join("");
  const head = `<p class="hint-line">${escapeHtml(arc.detail || "")}${arc.encrypted ? (arc.decrypted
    ? ` · opened with ${escapeHtml(PW_SOURCE[arc.password_source] || "")}` : " · locked") : ""}
    ${arc.error ? ` · <span class="bad-text">${escapeHtml(arc.error)}</span>` : ""} · entries are scanned recursively (Nested tab)</p>`;
  return head + (rows ? `<table class="cases"><thead><tr><th>Entry</th><th>Size</th><th></th><th></th></tr></thead><tbody>${rows}</tbody></table>`
    : `<p class="hint-line">No entries extracted.</p>`);
}

const calendarOnly = (scm) => (scm.items || []).every((it) => it.label === "Calendar invitation");
function paneShortcut(scm) {
  const parts = (scm.items || []).map((it) => {
    let rows;
    if (it.kind === "lnk") {
      rows = kv([
        ["File", it.file], ["Target", it.target], ["Arguments", it.arguments],
        ["Command", it.command], ["Working dir", it.working_directory],
        ["Icon", it.icon_location], ["Show", it.show_command],
        ["Size of the shortcut", it.shortcut_size ? `${it.shortcut_size} bytes` : ""],
        ["Size of its target", it.file_size ? `${it.file_size} bytes` : ""],
        ["Description", it.description], ["Creating machine ID", it.machine_id],
      ]);
    } else if (it.kind === "bait") {
      rows = kv([["File", it.file], ...(it.fields || [])]);
    } else {
      rows = kv([
        ["File", it.file], ["URL", it.url], ["Icon file", it.icon_file],
        ["Working dir", it.working_directory],
      ]);
    }
    const err = it.error ? `<p class="bad-text">${escapeHtml(it.error)}</p>` : "";
    return `<div class="sub-item"><div class="hint-line">${escapeHtml(it.kind === "lnk" ? "Shell Link (.lnk)" : it.kind === "bait" ? it.label : "Internet shortcut (.url)")}</div>
      ${rows}${err}${fingerprintsTable(it.fingerprints, "lnk fingerprint")}${netFindingsList(it.findings || [])}</div>`;
  }).join("");
  const said = calendarOnly(scm) ? "Calendar invitation — read line by line without opening it. The HTML, the pictures and the files it carries are in Nested."
    : "Windows shortcut — target and metadata parsed; the launched command is run through the scripting engine.";
  return `<p class="hint-line">${said}</p>${parts}`;
}

// FLOSS / capa (Binary tab): one status line each, so a missing result always
// says why (skipped for PyInstaller, not provisioned, timeout, error).
function peToolLine(t) {
  if (!t) return "";
  const st = { ok: "ran", skipped: "skipped", not_provisioned: "not provisioned",
               timeout: "timed out", error: "error", none: "not packed" }[t.status] || t.status || "";
  const dur = t.duration_s != null && t.status === "ok" ? ` · ${t.duration_s}s` : "";
  const ver = t.version ? ` · v${t.version}` : "";
  return `${st}${t.detail ? ` — ${t.detail}` : ""}${ver}${dur}`;
}

// Large binaries: FLOSS / capa first on a fast analysis, then the complete one in the
// background adds what it finds (it.vivisect_full). One line for both tool tabs.
function completeHint(it) {
  const v = it && it.vivisect_full;
  if (!v) return "";
  if (v.status === "running")
    return `<p class="hint-line"><span class="spin">●</span> These results come from a <b>fast analysis</b> of the binary (about 10× faster). The <b>complete analysis</b> runs after it in the background (${escapeHtml(v.task_id || "")} in <b>Tasks</b>) and <b>adds</b> the strings and capabilities it finds — reopen the case then.</p>`;
  if (v.status === "ok")
    return `<p class="hint-line">Fast analysis, completed in the background by the complete one: <b>+${escapeHtml(String(v.strings_added || 0))}</b> FLOSS string(s), <b>+${escapeHtml(String(v.capabilities_added || 0))}</b> capa capabilit(ies) added.</p>`;
  if (v.status === "cancelled" || v.status === "interrupted")
    return `<p class="hint-line">These results come from a <b>fast analysis</b>; the complete one was ${escapeHtml(v.status)}${v.status === "interrupted" ? " (the app restarted)" : ""}, so a few strings or capabilities may be missing. Re-run the analysis to complete it.</p>`;
  return `<p class="hint-line">The complete analysis failed (${escapeHtml(v.detail || v.status || "")}): these results come from the fast one.</p>`;
}

function paneCapa(c, it) {
  const done = (c && c.os_assumed ? `<p class="hint-line">The ELF does not say which OS it is for: capa ran on it as <b>${escapeHtml(c.os_assumed)}</b>.</p>` : "") + paneCapaBody(c);
  return (c && c.status === "ok" ? completeHint(it) : "") + done;
}

function paneCapaBody(c) {
  if (c && c.background && c.status === "running")
    return `<p class="hint-line"><span class="spin">●</span> Large binary: capa is running in the <b>background</b> (${escapeHtml(c.task_id || "")} in <b>Tasks</b>, with its time and Cancel). The case did not wait for it: its capabilities and ATT&amp;CK techniques appear here and in Findings when it ends — reopen the case then.</p>`;
  if (c && c.background && c.status === "cancelled")
    return `<p class="hint-line">capa (background) was cancelled. Re-run the analysis to run it again.</p>`;
  if (c && c.background && c.status === "interrupted")
    return `<p class="hint-line">capa (background) was interrupted: the app restarted while it ran. Re-run the analysis to run it again.</p>`;
  if (!c || c.status !== "ok") return "";
  const caps = c.capabilities || [];
  if (!caps.length) return `<p class="hint-line">capa: no capabilities matched.</p>`;
  const rows = caps.map((x) => `<tr><td>${escapeHtml(x.name || "")}</td>
      <td class="mono">${escapeHtml(x.namespace || "")}</td>
      <td class="mono">${escapeHtml((x.attack || []).map((a) => a.id).filter(Boolean).join(", "))}</td>
      <td class="mono">${escapeHtml((x.mbc || []).join(", "))}</td>
      <td>${escapeHtml(String(x.matches || 0))}</td></tr>`).join("");
  const more = (c.total || 0) > caps.length ? ` (showing ${caps.length} of ${c.total})` : "";
  return `<details class="disclose"><summary>capa capabilities — ${escapeHtml(String(c.total || caps.length))}${escapeHtml(more)}
      · ATT&amp;CK: ${escapeHtml((c.attack_ids || []).join(", ") || "none")}</summary>
    <table class="cases"><thead><tr><th>Capability</th><th>Namespace</th><th>ATT&amp;CK</th><th>MBC</th><th>Matches</th></tr></thead>
    <tbody>${rows}</tbody></table></details>`;
}

function paneFloss(it) {
  const fl = it.floss;
  const ss = it.floss_strings || [];
  if (fl && fl.background && fl.status === "running")
    return `<p class="hint-line"><span class="spin">●</span> Large binary: FLOSS is running in the <b>background</b> (${escapeHtml(fl.task_id || "")} in <b>Tasks</b>, with its time and Cancel). The case did not wait for it: its strings appear here, in Code → Strings, in IOCs and in Findings when it ends — reopen the case then.</p>`;
  if (fl && fl.background && fl.status === "cancelled")
    return `<p class="hint-line">FLOSS (background) was cancelled. Re-run the analysis to run it again, or Deep FLOSS in the Code view.</p>`;
  if (fl && fl.background && fl.status === "interrupted")
    return `<p class="hint-line">FLOSS (background) was interrupted: the app restarted while it ran. Re-run the analysis to run it again, or Deep FLOSS in the Code view.</p>`;
  if (!fl || fl.status !== "ok") return "";
  const langLine = fl.language && (fl.counts || {}).language
    ? `<p class="hint-line"><b>${escapeHtml(fl.language[0].toUpperCase() + fl.language.slice(1))}${fl.language_version ? " " + escapeHtml(fl.language_version) : ""}</b> binary: its strings are stored back to back without a separator; FLOSS split <b>${escapeHtml(String(fl.counts.language))}</b> of them apart (they are in the list and in IOCs).</p>`
    : "";
  const tight = langLine + completeHint(it) + (fl.tight_skipped
    ? `<p class="hint-line">Tight strings skipped in this automatic run (they emulate every tight loop: minutes to hours). The code analysis ran them on its priority functions; <b>Deep FLOSS</b> in the <b>Code</b> view runs them on every function, with no time limit.</p>`
    : "");
  if (!ss.length) return `<p class="hint-line">FLOSS: no decoded / stack${fl.tight_skipped ? "" : " / tight"} strings.</p>${tight}`;
  return `${tight}<details class="disclose"><summary>FLOSS decoded / stack${fl.tight_skipped ? "" : " / tight"} strings — ${escapeHtml(String(ss.length))}</summary>
    <pre class="text-sample">${escapeHtml(ss.join("\n"))}</pre></details>`;
}

// Inner tabs (one per analysis inside a sub-tab, e.g. Binary → File · pefile ·
// LIEF · FLOSS · capa). Pure CSS/DOM toggle, wired by wireInnerTabs(); the last
// choice per group is remembered while the case is open.
const _itabActive = {};
function innerTabs(group, tabs) {
  tabs = tabs.filter((t) => t && t.html);
  if (!tabs.length) return "";
  const act = tabs.some((t) => t.id === _itabActive[group]) ? _itabActive[group] : tabs[0].id;
  const bar = tabs.map((t) => `<button type="button" class="itab${t.id === act ? " is-active" : ""}"
      data-itab-group="${escapeHtml(group)}" data-itab="${escapeHtml(t.id)}">${escapeHtml(t.label)}${
      t.status ? ` <span class="itab-status itab-${escapeHtml(t.status)}">${escapeHtml(t.statusLabel || t.status)}</span>` : ""}</button>`).join("");
  const panes = tabs.map((t) => `<div class="ipane" data-ipane-group="${escapeHtml(group)}" data-ipane="${escapeHtml(t.id)}"${
      t.id === act ? "" : " hidden"}>${t.html}</div>`).join("");
  return `<div class="itabs" role="tablist">${bar}</div>${panes}`;
}

function wireInnerTabs(root) {
  root.querySelectorAll(".itab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const g = btn.getAttribute("data-itab-group"), id = btn.getAttribute("data-itab");
      _itabActive[g] = id;
      root.querySelectorAll(`.itab[data-itab-group="${CSS.escape(g)}"]`).forEach((b) =>
        b.classList.toggle("is-active", b === btn));
      root.querySelectorAll(`.ipane[data-ipane-group="${CSS.escape(g)}"]`).forEach((p) => {
        p.hidden = p.getAttribute("data-ipane") !== id;
      });
    });
  });
}

const _TOOL_STATUS = { ok: ["ok", "ran"], skipped: ["skip", "skipped"], not_provisioned: ["off", "not provisioned"],
                       not_installed: ["off", "not installed"], timeout: ["bad", "timeout"], error: ["bad", "error"],
                       unpacked: ["ok", "unpacked"], none: ["ok", "not packed"], detected: ["skip", "detected"],
                       failed: ["bad", "failed"], no_static: ["bad", "protector"], obfuscated: ["skip", ".NET obfuscator"],
                       debloated: ["bad", "padded"], clean: ["ok", "no padding"],
                       running: ["skip", "running in background"], cancelled: ["off", "cancelled"],
                       interrupted: ["bad", "interrupted"] };
function toolTab(id, label, rec, html) {
  const st = rec ? (_TOOL_STATUS[rec.status] || ["off", rec.status || ""]) : null;
  const line = rec ? `<p class="hint-line">${escapeHtml(peToolLine(rec))}</p>` : "";
  return { id, label, status: st ? st[0] : "", statusLabel: st ? st[1] : "", html: line + (html || "") || "<p class=\"hint-line\">No result.</p>" };
}

function itable(head, rows) {
  if (!rows.length) return "";
  return `<table class="cases"><thead><tr>${head.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c) => `<td class="mono">${escapeHtml(c == null ? "" : String(c))}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

function paneAuthenticode(sig) {
  if (!sig || !Object.keys(sig).length) return "";
  const labels = { valid: "Valid", not_signed: "Not signed", hash_mismatch: "Hash mismatch",
    not_trusted: "Not trusted", unavailable: "Unavailable", timeout: "Timeout", error: "Error",
    unsupported_format: "Unsupported format", unknown_error: "Unknown error", unknown: "Unknown" };
  const certRows = (cert, label) => {
    if (!cert || !Object.keys(cert).length) return "";
    const chain = cert.certificate_chain || [];
    const eku = (cert.eku || []).map((x) => `${x.name || ""}${x.oid ? ` (${x.oid})` : ""}`).join("; ");
    const policies = (cert.certificate_policies || []).join("; ");
    const rows = kv([
      ["Subject", cert.subject], ["Issuer", cert.issuer], ["Thumbprint", cert.thumbprint],
      ["SHA-256 fingerprint", cert.sha256_fingerprint], ["Serial number", cert.serial_number],
      ["Valid from", cert.valid_from], ["Valid to", cert.valid_to],
      ["Certificate signature algorithm", cert.certificate_signature_algorithm],
      ["Certificate signature OID", cert.certificate_signature_algorithm_oid],
      ["Enhanced Key Usage", eku], ["Certificate policies", policies],
      ["Chain build", cert.chain_build_succeeded == null ? "" : (cert.chain_build_succeeded ? "Succeeded" : "Failed")],
      ["Chain evaluated at", cert.chain_evaluation_time],
      ["Chain status", (cert.chain_status || []).map((x) => `${x.status}${x.information ? `: ${x.information}` : ""}`).join("; ")],
      ["Revocation", cert.revocation_status],
    ]);
    const chainTable = chain.length ? `<details class="disclose"><summary>${label} certificate chain (${chain.length})</summary>${itable(
      ["Subject", "Issuer", "Thumbprint", "Serial", "Valid from", "Valid to"],
      chain.map((c) => [c.subject, c.issuer, c.thumbprint, c.serial_number, c.valid_from, c.valid_to]))}</details>` : "";
    return `<h4>${label}</h4>${rows}${chainTable}`;
  };
  const status = labels[sig.status] || sig.status || "Not checked";
  const signatureTypeLabels = { embedded: "Embedded", catalog: "Catalog", none: "None", unknown: "Unknown" };
  const signatureType = signatureTypeLabels[sig.signature_type] ||
    (sig.signature_type ? String(sig.signature_type) : "Not reported");
  const signatureSourceLabels = { embedded: "Embedded file signature", catalog: "Windows catalog database",
    none: "No signature found", unknown: "Unknown" };
  const signatureSource = signatureSourceLabels[sig.signature_source] || sig.signature_source || "unknown";
  const summary = kv([
    ["Verification", sig.verification], ["Authenticode status", status],
    ["Signature type", signatureType], ["Signature source", signatureSource],
    ["Status detail", sig.status_message || sig.detail],
    ["File content digest algorithm", sig.content_digest_algorithm || (sig.content_digest_algorithm_status === "not_exposed_by_powershell_api" ? "Not exposed by Get-AuthenticodeSignature" : "")],
    ["Timestamp signing time", sig.timestamp_time || (sig.timestamp_signer && sig.timestamp_signer.subject
      ? "Not exposed by Get-AuthenticodeSignature" : "")],
  ]);
  const note = `<p class="hint-line">Embedded signatures are stored in the PE/MSI file. Catalog signatures are external and are matched by Windows against its catalog database. Certificate-chain and revocation results are evaluated by Windows at analysis time; an offline or indeterminate revocation result is not treated as good. The exact timestamp signing time is not exposed by Get-AuthenticodeSignature.</p>`;
  return `<h4>Authenticode signature</h4>${summary}`
    + certRows(sig.signer, "Signer certificate")
    + certRows(sig.timestamp_signer, "Timestamp authority certificate") + note;
}

function paneLief(lf) {
  if (!lf || lf.status !== "ok") return "";
  const mit = lf.mitigations || {};
  const yn = (b) => (b ? "yes" : "no");
  const chk = lf.checksum || {};
  const head = kv([
    ["Format", lf.format], ["LIEF", lf.version], ["imphash", lf.imphash],
    ["Image base", lf.imagebase], ["Entry point", lf.entrypoint], ["Linker", lf.linker], ["OS version", lf.os_version],
    ["ASLR / DEP / CFG", lf.format === "PE" ? `${yn(mit.aslr)} / ${yn(mit.dep)} / ${yn(mit.cfg)}` : ""],
    ["High-entropy VA", lf.format === "PE" ? yn(mit.high_entropy_va) : ""],
    ["Checksum", chk.declared ? `${chk.declared} (computed ${chk.computed}) ${chk.valid ? "✓" : "✗ mismatch"}` : ""],
    ["Authenticode integrity (LIEF)", lf.format === "PE" ? ((lf.signatures || []).length ? `signed — ${lf.signature_check}` : "not signed") : ""],
    ["Windows trust status", lf.format === "PE" ? ((lf.authenticode || {}).status || "not checked") : ""],
    ["Authentihash", lf.authentihash_sha256],
    ["TLS callbacks", (lf.tls_callbacks || []).join(", ")],
    ["CFG flags", (lf.load_config || {}).guard_flags],
    ["Export name", lf.export_name],
    // ELF / Mach-O
    ["Type", lf.type], ["Machine", lf.machine || lf.cpu], ["Class", lf.class], ["Interpreter", lf.interpreter],
    ["PIE / NX", lf.format === "ELF" ? `${yn(lf.pie)} / ${yn(lf.nx)}` : ""],
    ["Linking", lf.format === "ELF" ? (lf.static ? "static" : "dynamic") + (lf.stripped ? ", stripped" : "") : ""],
    ["Code signature", lf.format === "MachO" ? yn(lf.signed) : ""],
    ["RPATH / RUNPATH", (lf.rpath || []).join("; ")],
  ]);
  const pdb = itable(["PDB path", "GUID", "Age"], (lf.pdb || []).map((p) => [p.path, p.guid, p.age]));
  const rich = lf.rich_header ? `<details class="disclose"><summary>Rich header — ${(lf.rich_header.entries || []).length} entries (key ${escapeHtml(lf.rich_header.key)})</summary>
    ${itable(["Product id", "Build", "Count"], (lf.rich_header.entries || []).map((e) => [e.id, e.build_id, e.count]))}</details>` : "";
  const sigs = (lf.signatures || []).map((sg, n) => `<details class="disclose"${n ? "" : " open"}><summary>Signature ${n + 1} — ${escapeHtml(sg.digest || "")}</summary>
    ${itable(["Subject", "Issuer", "Serial", "Valid from", "Valid to"], (sg.certificates || []).map((c) => [c.subject, c.issuer, c.serial, c.valid_from, c.valid_to]))}</details>`).join("");
  const auth = paneAuthenticode(lf.authenticode);
  const ver = itable(["Version info", "Value"], (lf.version_info || []).map((v) => [v.key, v.value]));
  const res = (lf.resource_types || []).length ? kv([["Resource types", lf.resource_types.join(", ")], ["Icons", lf.icons]]) : "";
  const man = lf.manifest ? `<details class="disclose"><summary>Manifest</summary><pre class="text-sample">${escapeHtml(lf.manifest)}</pre></details>` : "";
  const ov = lf.overlay ? kv([["Overlay", `${lf.overlay.size} bytes at ${lf.overlay.offset} · entropy ${lf.overlay.entropy} · head ${lf.overlay.head}`]]) : "";
  const libs = (lf.libraries || []).length ? kv([["Libraries", lf.libraries.join(", ")]]) : "";
  const syms = (lf.imported || []).length ? `<details class="disclose"><summary>Imported symbols — ${lf.imported.length}</summary>
    <pre class="text-sample">${escapeHtml(lf.imported.join("\n"))}</pre></details>` : "";
  const exps = (lf.exported || []).length ? `<details class="disclose"><summary>Exported symbols — ${lf.exported.length}</summary>
    <pre class="text-sample">${escapeHtml(lf.exported.join("\n"))}</pre></details>` : "";
  const secs = lf.format !== "PE" ? itable(["Section", "Size", "Offset", "Entropy", "Flags"],
    (lf.sections || []).map((x) => [x.name, x.size, x.offset, x.entropy, (x.flags || []).join(" ")])) : "";
  return head + pdb + auth + sigs + ver + res + man + ov + rich + libs + syms + exps + secs;
}

function paneImportsExports(it) {
  const lf = it.lief || {};
  const imps = (lf.imports || []).map((l) => `<details class="disclose"><summary>${escapeHtml(l.library)} — ${l.count}</summary>
    <pre class="text-sample">${escapeHtml((l.functions || []).join("\n"))}</pre></details>`).join("");
  const fallback = !imps && (it.imports_dll || []).length ? kv([["DLLs", it.imports_dll.join(", ")]]) : "";
  const delay = (lf.delay_imports || []).map((l) => `<details class="disclose"><summary>${escapeHtml(l.library)} (delay-load) — ${(l.functions || []).length}</summary>
    <pre class="text-sample">${escapeHtml((l.functions || []).join("\n"))}</pre></details>`).join("");
  const exps = (lf.exports || []).length
    ? itable(["Export", "Ordinal", "Forwarded to"], lf.exports.map((e) => [e.name, e.ordinal, e.forward]))
    : ((it.exports || []).length ? kv([["Exports", it.exports.join(", ")]]) : "");
  const head = `<p class="hint-line">${escapeHtml(String(it.imports_count != null ? it.imports_count : "?"))} imported function(s) from ${(lf.imports || it.imports_dll || []).length} DLL(s).</p>`;
  return head + imps + fallback + delay + (exps ? `<h4>Exports</h4>${exps}` : "");
}

function paneDebloat(d) {
  if (!d) return "";
  const mb = (n) => (n == null ? "" : n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`);
  const rows = kv([["Status", d.status], ["Method", d.method], ["Size before", mb(d.size_before)],
                   ["Size after", mb(d.size_after)], ["Junk removed", mb(d.removed)]]);
  const hint = d.status === "debloated"
    ? `<p class="hint-line">Binary padding (T1027.001) stripped with debloat. The real binary is analysed as a child — see the <strong>Nested</strong> tab (recipe <span class="mono">debloat → ${escapeHtml(d.method || "")}</span>); unpacking, FLOSS and capa run there.</p>`
    : `<p class="hint-line">debloat looks for padding (overlay junk, bloated sections/resources, junk after the signature) on PEs of 1 MB or more.</p>`;
  return hint + rows;
}

function paneUnpack(up) {
  if (!up) return "";
  const det = itable(["Packer / installer", "Detected by", "Evidence"], (up.detected || []).map((h) => [h.label, h.by, h.evidence]));
  const die = up.die ? `<p class="hint-line">Detect It Easy: ${escapeHtml(peToolLine(up.die))}</p>` : "";
  const files = itable(["Unpacked file", "Size"], (up.files || []).map((f) => [f.name, f.size]))
    + ((up.files || []).length ? `<p class="hint-line">Each unpacked file is analysed as a child — see the <strong>Nested</strong> tab (recipe <span class="mono">unpack → ${escapeHtml(up.family || up.tool || "")}</span>).</p>` : "");
  return kv([["Status", up.status], ["Detail", up.detail], ["Tool", up.tool],
             ["No static unpacker", (up.no_static || []).join(", ")]]) + die + det + files + innoOwn(up) + ent8Own(up);
}

// ent8, opened by DocuTraceX's own reader: what the protector was hiding.
function ent8Own(up) {
  const o = up.ent8;
  if (!o) return "";
  const n = (o.strings || []).length;
  return ((o.imports || []).length ? `<h4>Imports that were hidden (${o.imports.length})</h4>`
      + itable(["DLL", "Function"], o.imports.map((x) => [x.dll, x.name])) : "")
    + (n ? `<h4>Strings that were encrypted (${o.strings_total}${o.strings_total > n ? `, the first ${n}` : ""})</h4>
      <pre class="text-sample">${escapeHtml(o.strings.join("\n"))}</pre>` : "");
}

// Inno Setup as DocuTraceX's own reader sees it (setup header, [Code], entry strings),
// and, in analyses made before 1.418.0, how it compared with innoextract / innounp.
function innoOwn(up) {
  const o = up.inno;
  if (!o) return "";
  const h = o.header || {};
  const keys = ["AppName", "AppVersion", "AppPublisher", "AppPublisherURL", "AppId", "DefaultDirName", "AppMutex", "SetupMutex"];
  let html = `<h4>Inno Setup header (DocuTraceX reader)</h4>` + kv([
    ["Setup data", `${o.setup_id || ""}${o.compression ? " · " + o.compression : ""}${o.encryption && o.encryption !== "none" ? " · encryption: " + o.encryption : ""}`],
    ...keys.filter((k) => h[k]).map((k) => [k, h[k]]),
    ["Files", o.files_stored == null ? "" : `${o.files} of ${o.files_stored} extracted, each checked against its hash${
      o.files_compression ? ` · ${o.files_compression}` : ""}${o.encrypted ? ` · ${o.encrypted} encrypted` : ""}`],
    ["Runs as", o.privileges === "admin" ? "administrator" : o.privileges === "lowest" ? "the user (no elevation asked)" : ""],
    ["Entries", Object.entries(o.counts || {}).map(([k, v]) => `${v} ${k}`).join(", ")],
    ["[Code]", o.compiled_code_size ? `compiled Pascal Script, ${o.compiled_code_size} bytes` : "none"],
    ["Problems", (o.errors || []).join("; ")],
  ]);
  const secs = Object.entries(o.sections || {});
  if (secs.length) html += itable(["Section", "What it does"], secs.flatMap(([k, l]) => l.map((x) => [`[${k}]`, x])));
  const rows = [];
  (o.executables || []).forEach((s) => rows.push(["executable", s]));
  (o.paths || []).filter((s) => !(o.executables || []).includes(s)).forEach((s) => rows.push(["path", s]));
  (o.urls || []).forEach((s) => rows.push(["URL", s]));
  if (rows.length) html += itable(["Named by the setup", "Value"], rows.slice(0, 200));
  const c = up.inno_compare;
  if (c) {
    const bits = Object.entries(c).filter(([k, v]) => v && typeof v === "object" && "same" in v)
      .map(([k, v]) => `${k}: ${v.same ? "same" : `DocuTraceX "${v.docutracex || ""}" / ${c.tool} "${v[c.tool] || ""}"`}`);
    if (c.files) {
      const t = c.files[`only_${c.tool}`] || [], d = c.files.only_docutracex || [];
      bits.unshift(`files: ${c.files.both} the same${t.length ? `, only ${c.tool}: ${t.join(", ")}` : ""}${d.length ? `, only DocuTraceX: ${d.join(", ")}` : ""}`);
    }
    if (c.compiled_code) bits.push(`[Code]: ${c.compiled_code.replace(/_/g, " ")}`);
    html += `<p class="hint-line">Compared with ${escapeHtml(c.tool)}: ${escapeHtml(bits.join(" · ") || "nothing to compare")}</p>`;
  }
  return html;
}

function panePeItem(it, n, fileRec) {
  const g = `bin${n}`;
  const byTool = (t) => (it.findings || []).filter((f) => f.tool === t);
  const secs = (it.sections || []).map((s) => [s.name, s.vsize, s.rawsize, s.entropy, s.wx ? "W+X" : ""]);
  const overview = kv([
    ["File", it.file], ["Size", it.size != null ? `${it.size} bytes` : ""],
    ["Looks like PE", it.is_pe ? "yes (MZ)" : "no"],
    ["Type", it.is_dll ? "DLL" : (it.is_pe ? "EXE" : "")], ["Architecture", it.machine],
    ["Subsystem", it.subsystem], ["Compiled", it.compiled], ["Entry point", it.entrypoint],
    ["Imports", it.imports_count != null ? `${it.imports_count} (${(it.imports_dll || []).slice(0, 5).join(", ")})` : ""],
    ["Exports", (it.exports || []).slice(0, 8).join(", ")],
    ["Signed", it.signed ? "yes (Authenticode)" : (it.is_pe ? "no" : "")],
  ]);
  const err = it.error ? `<p class="bad-text">${escapeHtml(it.error)}</p>` : "";
  const lf = it.lief;
  return innerTabs(g, [
    fileRec ? { id: "file", label: "File", html: paneFile(fileRec) } : null,
    { id: "findings", label: `Findings (${(it.findings || []).length})`, html: netFindingsList(it.findings || []) },
    { id: "pefile", label: "pefile", html: `<p class="hint-line">Header, sections and imports parsed with pefile.</p>${overview}${err}${netFindingsList(byTool("pe"))}` },
    { id: "sections", label: `Sections (${secs.length})`, html: itable(["Section", "Virtual size", "Raw size", "Entropy", ""], secs)
        + (lf && lf.status === "ok" && lf.format === "PE" ? `<h4>LIEF flags</h4>${itable(["Section", "Offset", "Flags"], (lf.sections || []).map((s) => [s.name, s.offset, (s.flags || []).join(" ")]))}` : "") },
    { id: "imports", label: "Imports / Exports", html: paneImportsExports(it) },
    (it.fingerprints || []).length ? { id: "fingerprints", label: `Fingerprints (${it.fingerprints.length})`,
      html: fingerprintsTable(it.fingerprints, "pe fingerprint") } : null,
    lf ? toolTab("lief", "LIEF", lf, paneLief(lf) + netFindingsList(byTool("lief"))) : null,
    it.debloat ? toolTab("debloat", "Debloat", { status: it.debloat.status, detail: it.debloat.detail },
                         paneDebloat(it.debloat) + netFindingsList(byTool("debloat"))) : null,
    it.unpack ? toolTab("unpack", "Packer / unpack", { status: it.unpack.status,
                          detail: it.unpack.detail || (it.unpack.status === "none" ? "no packer detected" : "") },
                        paneUnpack(it.unpack) + netFindingsList(byTool("unpack"))) : null,
    it.emulation ? toolTab("emulation", "Emulation", { status: it.emulation.status, detail: it.emulation.detail },
                           itable(["File (in Nested)", "What it is", "Bytes", "Routine"], (it.emulation.files || []).map((x) => [x.name, x.kind, x.size, x.routine]))
                           + netFindingsList(byTool("emulation"))) : null,
    it.rust ? { id: "rust", label: "Rust", html: paneRust(it.rust, it.floss) } : null,
    it.floss ? toolTab("floss", "FLOSS", it.floss, paneFloss(it)) : null,
    it.capa ? toolTab("capa", "capa", it.capa, paneCapa(it.capa, it)) : null,
  ]);
}

// A Rust binary: compiler, crates (with what each one says the binary does), the build
// machine's user and the project's own source paths — read from the paths rustc leaves in.
function paneRust(r, fl) {
  const ver = r.rustc_version || (fl && fl.language === "rust" && fl.language_version) || "";
  const overview = kv([
    ["Compiler", ver ? `rustc ${ver}` : (r.rustc_commit ? "rustc (version unknown)" : "")],
    ["rustc commit", r.rustc_commit || ""],
    ["Crates", String((r.crates || []).length)],
    ["Build machine user", (r.build_users || []).join(", ")],
    ["Project", (r.projects || []).join(", ")],
  ]);
  const roles = Object.entries(r.roles || {});
  const rolesHtml = roles.length
    ? `<h4>What the crates say it does</h4>${itable(["Role", "Crates"], roles.map(([k, v]) => [k, v.join(", ")]))}` : "";
  const crates = (r.crates || []).length
    ? `<h4>Crates (${r.crates.length})</h4>${itable(["Crate", "Version", "Role"], r.crates.map((c) => [c.name, (c.versions || []).join(", "), c.role || ""]))}` : "";
  const git = (r.git_dependencies || []).length
    ? `<h4>Git dependencies</h4>${itable(["Repository @ commit"], r.git_dependencies.map((g) => [g]))}` : "";
  const paths = (r.project_paths || []).length
    ? `<h4>The project's own source paths (${r.project_paths.length})</h4>${itable(["Path"], r.project_paths.map((p) => [p]))}` : "";
  return `<p class="hint-line">Rust keeps, in clear, the source paths of every crate it was built with: they give the compiler, the crates (and so what the binary is made to do), and the machine and project it was built on — useful to relate samples.</p>`
    + overview + rolesHtml + crates + git + paths;
}

function paneNativeItem(it, n, fileRec) {
  const lf = it.lief || {};
  return innerTabs(`bin${n}`, [
    fileRec ? { id: "file", label: "File", html: paneFile(fileRec) } : null,
    { id: "findings", label: `Findings (${(it.findings || []).length})`, html: netFindingsList(it.findings || []) },
    toolTab("lief", `LIEF (${lf.format || "?"})`, lf, paneLief(lf)),
    it.rust ? { id: "rust", label: "Rust", html: paneRust(it.rust, null) } : null,
    it.capa ? toolTab("capa", "capa", it.capa, paneCapa(it.capa, it)) : null,
    (it.strings || []).length ? { id: "strings", label: `Strings (${(it.strings_info || {}).count || it.strings.length})`, html: paneNativeStrings(it) } : null,
  ]);
}

// The printable strings of an ELF / Mach-O (the IOCs are mined from them; the code
// analysis adds each string's function in Code → Strings).
function paneNativeStrings(it) {
  const info = it.strings_info || {};
  const head = `<p class="hint-line">${escapeHtml(String(info.count || it.strings.length))} printable string(s) (${escapeHtml(info.kind || "ASCII / UTF-16LE")})${info.shown && info.count > info.shown ? `, the first ${escapeHtml(String(info.shown))} shown` : ""}. The IOCs are mined from them; Code → Strings adds the function each one is used in.</p>`;
  return head + `<pre class="code-block strings-list">${escapeHtml(it.strings.slice(0, 5000).join("\n"))}${it.strings.length > 5000 ? "\n…" : ""}</pre>`;
}

function paneMsi(msim, fileRec) {
  const parts = (msim.items || []).map((it, n) => {
    if (it.kind === "pe") {
      return `<div class="sub-item">${panePeItem(it, n, n === 0 ? fileRec : null)}</div>`;
    }
    if (it.kind === "native") {
      return `<div class="sub-item">${paneNativeItem(it, n, n === 0 ? fileRec : null)}</div>`;
    }
    const meta = it.metadata || {};
    const signatureRows = paneAuthenticode(it.signature || {});
    const rows = kv([
      ["File", it.file],
      ["Tables", (it.tables || []).join(", ")],
      ["Embedded streams", (it.binary_streams || []).join(", ")],
      ["Command", it._full_code || ""],
      ...Object.keys(meta).map((k) => [`meta:${k}`, meta[k]]),
    ]);
    const err = it.error ? `<p class="bad-text">${escapeHtml(it.error)}</p>` : "";
    return `<div class="sub-item"><div class="hint-line">Windows Installer (.msi) — OLE tables decoded, strings mined into the scripting engine.</div>${signatureRows}${rows}${err}${netFindingsList(it.findings || [])}</div>`;
  }).join("");
  return parts;
}

function paneOnenote(onm) {
  const rows = (onm.embedded || []).map((e) => `<tr>
    <td class="mono">${escapeHtml(e.name || "")}</td>
    <td>${escapeHtml(e.ext || "")}</td>
    <td>${e.size != null ? escapeHtml(String(e.size)) : ""}</td></tr>`).join("");
  const table = rows ? `<table class="cases"><thead><tr><th>Embedded file</th><th>Type</th><th>Size</th></tr></thead>
    <tbody>${rows}</tbody></table>` : "";
  return `<p class="hint-line">OneNote lure — embedded files carved from the notebook and scanned in the
    <strong>Nested</strong> tree (a fake "click to view" button hides these).</p>
    ${netFindingsList(onm.findings || [])}${table}`;
}

function paneJava(jvm) {
  const mf = jvm.manifest || {};
  const sign = jvm.signing || {};
  const web = jvm.web_xml || {};
  const meta = kv([
    ["Kind", jvm.kind],
    ["Main-Class", mf["Main-Class"]],
    ["Premain-Class", mf["Premain-Class"] || mf["Launcher-Agent-Class"] || mf["Agent-Class"]],
    ["Class-Path", mf["Class-Path"]],
    ["Signed", sign.signed ? (sign.signer || "yes") : (jvm.kind === "jar" || jvm.kind === "war" ? "no" : "")],
    ["Servlets", (web.servlets || []).join(", ")],
    ["Classes scanned", jvm.classes != null ? String(jvm.classes) : ""],
    ["JSP scanned", jvm.jsp != null ? String(jvm.jsp) : ""],
  ]);
  const head = `<p class="hint-line">Java analysis — MANIFEST, web.xml, signing and the flagged
    <code>.class</code>/JSP (constant pool, or decompiled with Kuna).</p>${meta}`;
  const code = (jvm.scripts || []).length
    ? paneCodeLanguage(jvm, { label: "Java", noun: "class/JSP", src: "java", markKind: "java_hit" })
    : `<p class="hint-line">No flagged classes or JSP to display.</p>${netFindingsList(jvm.findings || [])}`;
  return head + code;
}

function panePyinstaller(pim) {
  const _TYPES = { s: "entry script", m: "module", M: "package", z: "PYZ archive",
                   Z: "PYZ archive", b: "binary", x: "data", d: "dependency" };
  const rows = kv([
    ["Python version", pim.python_version || "unknown"],
    ["Bundled runtime", pim.pylib],
    ["Archive entries", String((pim.entries || []).length)],
    ["PYZ modules recovered", pim.pyz_modules != null ? String(pim.pyz_modules) : ""],
    ["Files bundled by its author", (pim.bundled || []).map((b) => `${b.name} (${b.size} B${b.program ? ", program or script" : ""})`).join(" · ")],
  ]);
  const entries = (pim.entries || []).slice(0, 60).map((e) => `<tr>
    <td class="mono">${escapeHtml(e.name || "")}</td>
    <td>${escapeHtml(_TYPES[e.type] || e.type || "")}</td>
    <td>${e.size != null ? escapeHtml(String(e.size)) : ""}</td></tr>`).join("");
  const table = entries ? `<table class="cases"><thead><tr><th>Entry</th><th>Type</th><th>Size</th></tr></thead>
    <tbody>${entries}</tbody></table>` : "";
  return `<p class="hint-line">PyInstaller-frozen executable — the CArchive and PYZ were unpacked and the
    recovered Python is analysed in the <strong>Python</strong> tab and the <strong>Nested</strong> tree.</p>
    ${rows}${netFindingsList(pim.findings || [])}${table}`;
}

function paneMemdump(m) {
  const p = m.process || {};
  const c = m.counts || {};
  const rows = kv([
    ["Process", p.image || ""],
    ["PID", p.pid != null ? String(p.pid) : ""],
    ["Architecture", p.arch || ""],
    ["Windows", p.windows || ""],
    ["Modules", String(c.modules || 0) + (c.system_modules_skipped ? ` (${c.system_modules_skipped} system image(s) in memory, not carved)` : "")],
    ["Memory in the dump", `${Math.round((c.memory_bytes || 0) / 1024)} KiB in ${c.ranges || 0} range(s)`],
  ]);
  const carved = (m.carved || []).map((x) => `<tr>
    <td class="mono">${escapeHtml(x.va || "")}</td>
    <td class="mono">${escapeHtml(x.name || "")}</td>
    <td>${x.kind === "region" ? `executable memory (${escapeHtml(x.protect || "")})` : (x.dotnet ? ".NET PE" : "PE")}</td>
    <td>${escapeHtml(x.layout || "")}</td>
    <td>${x.backed ? escapeHtml(x.module || "module") : '<span class="badge badge-warn">not backed by a file</span>'}</td>
    <td>${escapeHtml(String(x.size || 0))}</td></tr>`).join("");
  const table = carved ? `<table class="cases"><thead><tr><th>Address</th><th>Carved as</th><th>What</th><th>Layout</th>
    <th>Module</th><th>Bytes</th></tr></thead><tbody>${carved}</tbody></table>` : "<p class=\"muted\">Nothing to carve.</p>";
  const mods = (m.modules || []).filter((x) => !x.system).slice(0, 80).map((x) => `<tr>
    <td class="mono">${escapeHtml(x.base)}</td><td class="mono">${escapeHtml(x.path)}</td><td>${escapeHtml(String(x.size))}</td></tr>`).join("");
  const modTable = mods ? `<details><summary>Modules outside the Windows folder</summary><table class="cases"><thead><tr>
    <th>Base</th><th>Path</th><th>Size</th></tr></thead><tbody>${mods}</tbody></table></details>` : "";
  const warn = (m.warnings || []).map((w) => `<p class="hint-line">⚠ ${escapeHtml(w)}</p>`).join("");
  return `<p class="hint-line">Process memory dump read statically: the PE images in memory (rebuilt to file layout
    when mapped) and the private executable regions were carved and are analysed as <strong>Nested</strong> objects;
    run the <strong>C2</strong> tab to read implant configurations from them.</p>
    ${rows}${warn}${netFindingsList(m.findings || [])}${table}${modTable}`;
}

// --- Registry (hives / .reg in the case database) ------------------------------
// the same query as store.RECOVERED_SQL (CSV export goes through the read-only SQL endpoint)
const REG_RECOVERED_SQL = `SELECT v.src, v."key", v.name, v.type, v.data, v.size, k.last_write AS key_last_write
FROM vals v LEFT JOIN keys k ON k.src = v.src AND k.path = v."key" WHERE v.op = 'recovered'
UNION ALL SELECT k.src, k.path, NULL, NULL, NULL, NULL, k.last_write FROM keys k
WHERE k.op = 'recovered' AND NOT EXISTS (SELECT 1 FROM vals v WHERE v.src = k.src AND v."key" = k.path AND v.op = 'recovered')`;

const REG_SQL_EXAMPLES = [
  ["Autoruns", `SELECT v.src, v."key", v.name, v.data, k.last_write FROM vals v
  LEFT JOIN keys k ON k.src = v.src AND k.path = v."key"
WHERE regexp_matches(v."key", '\\\\CurrentVersion\\\\Run(Once)?$', 'i')
ORDER BY k.last_write DESC NULLS LAST`],
  ["Keys written last", `SELECT src, path, last_write, nvalues FROM keys
WHERE last_write IS NOT NULL ORDER BY last_write DESC LIMIT 200`],
  ["Services", `SELECT v."key", v.data AS image_path FROM vals v
WHERE regexp_matches(v."key", '\\\\Services\\\\[^\\\\]+$', 'i') AND v.name = 'ImagePath'
ORDER BY 1`],
  ["Binary values > 4 KB", `SELECT src, "key", name, size FROM vals
WHERE raw IS NOT NULL AND size > 4096 ORDER BY size DESC`],
  ["Commands in values", `SELECT src, "key", name, data FROM vals
WHERE regexp_matches(data, '(?i)(powershell|mshta|rundll32|regsvr32|cmd(\\.exe)? /c|https?://)')`],
  ["Program execution (UserAssist, BAM, ShimCache…)", `SELECT ts, plugin, summary FROM artifacts
WHERE plugin IN ('user_assist', 'background_activity_moderator', 'shimcache', 'amcache')
ORDER BY ts DESC NULLS LAST`],
  ["Catalogue: Threat Hunting", `SELECT description, "key", name, data, last_write FROM catalog
WHERE category = 'Threat Hunting' AND name IS NOT NULL ORDER BY description`],
  ["Timeline", `SELECT last_write AS ts, 'key written' AS what, path AS detail FROM keys WHERE last_write IS NOT NULL
UNION ALL SELECT ts, 'artifact: ' || plugin, summary FROM artifacts WHERE ts IS NOT NULL
ORDER BY ts DESC LIMIT 500`],
  ["A field of the decoded entries", `SELECT ts, json_extract_string(entry, '$.name') AS program,
  json_extract(entry, '$.run_counter') AS runs FROM artifacts WHERE plugin = 'user_assist' ORDER BY ts DESC`],
  ["Recovered (deleted)", REG_RECOVERED_SQL],
  ["Tables", `DESCRIBE vals`],
];

// Registry times are UTC; with the machine's time zone known (SYSTEM hive), they can be shown local.
let _regTz = { offset: null, local: false };
function regTime(t) {
  if (!t) return "";
  const s = String(t);
  if (!_regTz.local || _regTz.offset === null) return s;
  const d = new Date(s.replace(" ", "T").replace(/(\+00:00|Z)?$/, "Z"));
  if (isNaN(d)) return s;
  const l = new Date(d.getTime() + _regTz.offset * 60000).toISOString().replace("T", " ").slice(0, 19);
  const h = _regTz.offset / 60;
  return `${l} (UTC${h >= 0 ? "+" : ""}${h})`;
}
const REG_TIME_COLS = ["ts", "last_write", "key_last_write", "timestamp", "first", "last", "install_date", "last_shutdown"];

// A binary value read every usual way (Registry Explorer's data interpreter).
function regInterpret(hex) {
  const b = (hex.match(/../g) || []).map((x) => parseInt(x, 16));
  if (!b.length) return [];
  const u = (i, n) => { let v = 0n; for (let k = n - 1; k >= 0; k--) v = (v << 8n) | BigInt(b[i + k] || 0); return v; };
  const out = [];
  if (b.length >= 4) {
    out.push(["DWORD (LE)", String(u(0, 4))]);
    out.push(["DWORD (BE)", String(((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3])]);
    out.push(["IPv4", b.slice(0, 4).join(".")]);
    const ep = Number(u(0, 4));
    if (ep > 315532800 && ep < 4102444800) out.push(["Unix time (32-bit)", new Date(ep * 1000).toISOString().replace("T", " ").slice(0, 19)]);
  }
  if (b.length >= 8) {
    out.push(["QWORD (LE)", String(u(0, 8))]);
    const ft = u(0, 8);
    if (ft > 0n) {
      const ms = Number(ft / 10000n) - 11644473600000;
      if (ms > 315532800000 && ms < 4102444800000) out.push(["FILETIME", new Date(ms).toISOString().replace("T", " ").slice(0, 23)]);
    }
  }
  if (b.length >= 16) {
    const h = (a) => a.map((x) => x.toString(16).padStart(2, "0")).join("");
    const g = `{${h(b.slice(0, 4).reverse())}-${h(b.slice(4, 6).reverse())}-${h(b.slice(6, 8).reverse())}-${h(b.slice(8, 10))}-${h(b.slice(10, 16))}}`.toUpperCase();
    out.push(["GUID", g]);
    const y = b[0] | (b[1] << 8), mo = b[2] | (b[3] << 8), d = b[6] | (b[7] << 8);
    if (y > 1990 && y < 2100 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31) {
      const p2 = (n) => String(n).padStart(2, "0");
      out.push(["SYSTEMTIME", `${y}-${p2(mo)}-${p2(d)} ${p2(b[8] | (b[9] << 8))}:${p2(b[10] | (b[11] << 8))}:${p2(b[12] | (b[13] << 8))}`]);
    }
  }
  if (b[0] === 1 && b.length >= 8 && b.length === 8 + 4 * b[1]) {
    let sid = `S-1-${b.slice(2, 8).reduce((a, x) => a * 256 + x, 0)}`;
    for (let i = 0; i < b[1]; i++) sid += `-${u(8 + 4 * i, 4)}`;
    out.push(["SID", sid]);
  }
  if (b.length >= 4 && b.length % 2 === 0) {
    let t = "";
    for (let i = 0; i + 1 < b.length; i += 2) { const c = b[i] | (b[i + 1] << 8); if (!c) break; t += String.fromCharCode(c); }
    if (t.length >= 2 && /^[\x20-\x7e\u00a0-\uffff]+$/.test(t)) out.push(["UTF-16 string", t]);
  }
  const ascii = b.map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join("");
  out.push(["ASCII", ascii.slice(0, 200)]);
  return out;
}

function regSourcesSelect(sources, id) {
  return `<select id="${id}"><option value="0">All sources</option>${sources.map((s) =>
    `<option value="${s.id}">${escapeHtml(`${s.id} · ${s.label}`)}</option>`).join("")}</select>`;
}

// Registry findings: one compact row per rule (severity, rule, title, ATT&CK, mark); ▸ opens
// the entries behind it (source, key → Browse, value, data, last write).
let _regDetail = () => "";
let _regInfo = () => "";
function regFindingsHtml(rg, marked) {
  const fs = rg.findings || [];
  const hitsBy = {};
  (rg.hits || []).forEach((h) => { hitsBy[h.rule] = h; });
  const byKey = {};
  (marked || []).forEach((f) => { byKey[`${f.rule}\u0000${f.detail}`] = f; });
  // one table for a rule's entries: fixed columns (a long base64 / hex value no longer squeezes the
  // key to one letter a line), the key wraps at its backslashes, a long value scrolls in its cell
  const entryTable = (items) => `<table class="cases reg-entries"><colgroup><col class="c-src"><col class="c-key">
      <col class="c-val"><col class="c-data"><col class="c-time"></colgroup>
      <thead><tr><th>Src</th><th>Key</th><th>Value</th><th>Data</th><th>Last write</th></tr></thead><tbody>
      ${items.map((it) => `<tr${it.suspicious ? ' class="reg-sus"' : ""}><td>${it.src}</td>
        <td class="mono reg-key"><a href="#" data-reg-open="${escapeHtml(it.key)}" data-reg-src="${it.src}">${escapeHtml(it.key).replace(/\\/g, "\\<wbr>")}</a></td>
        <td class="mono reg-key">${escapeHtml(it.name || "")}</td>
        <td class="mono"><div class="reg-data${(it.data || "").length > 300 ? " reg-data-long" : ""}">${escapeHtml(it.data || "")}</div>${(it.data || "").length > 300 ? `<span class="hint-line">${(it.data || "").length} chars</span>` : ""}${it.suspicious ? ' <span class="badge badge-bad">suspicious</span>' : ""}${it.op === "recovered" ? ' <span class="badge badge-bad">recovered</span>' : ""}</td>
        <td>${escapeHtml(regTime(it.last_write))}</td></tr>`).join("")}</tbody></table>`;
  const evRows = (f) => {
    const h = hitsBy[f.rule];
    if (h && (h.items || []).length) {
      return entryTable(h.items) + `<p class="hint-line">${h.items.length} entr${h.items.length === 1 ? "y" : "ies"}.</p>`;
    }
    return f.evidence ? `<pre class="text-sample">${escapeHtml(f.evidence)}</pre>` : "";
  };
  const rows = fs.map((f, i) => {
    const h = hitsBy[f.rule] || {};
    const cf = byKey[`${f.rule}\u0000${f.detail}`] || f;
    const title = String(f.detail || "").split(" — ")[0];
    const count = String(f.detail || "").match(/ — (\d+) entr/);
    return `<tr data-frow><td><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span></td>
        <td class="mono reg-nowrap"><a href="#" data-reg-ftoggle="${i}" title="Show the entries">▸ ${escapeHtml(f.rule)}</a></td>
        <td>${escapeHtml(title)}${count ? ` <span class="hint-line">· ${count[1]}</span>` : ""}${/suspicious command/.test(f.detail || "") ? ' <span class="badge badge-bad">suspicious command</span>' : ""}</td>
        <td class="hint-line reg-nowrap">${escapeHtml((h.attack || (String(f.detail).match(/T\d{4}(\.\d{3})?/g) || [])).join(", "))}</td>
        <td>${markControlsHtml(cf)}</td></tr>
      <tr class="reg-fdetail" data-reg-fdetail="${i}" hidden><td colspan="5"></td></tr>`;
  }).join("");
  // the entries of a rule are built when it is opened: every entry is kept, however many
  _regDetail = (i) => { const f = fs[i]; return f ? evRows(f) : ""; };
  const info = (rg.hits || []).filter((h) => !fs.some((f) => f.rule === h.rule));
  const infoHtml = info.length ? `<h4>Listed, not findings</h4><p class="hint-line">Entries the rules list for context (nothing suspicious in them).</p>
    ${info.map((h, k) => `<details class="disclose" data-reg-info="${k}"><summary><span class="mono">${escapeHtml(h.rule)}</span> ${escapeHtml(h.title)} — ${h.count}
      <span class="hint-line">${escapeHtml((h.attack || []).join(", "))}</span></summary><div></div></details>`).join("")}` : "";
  _regInfo = (k) => { const h = info[k]; return h ? entryTable(h.items || []) : ""; };
  return (fs.length ? `<div class="row"><button class="btn btn-ghost btn-sm" type="button" data-reg-fall="1">Expand all</button>
      <button class="btn btn-ghost btn-sm" type="button" data-reg-fall="0">Collapse all</button></div>
    <table class="cases findings-table reg-findings"><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>ATT&amp;CK</th><th>Mark</th></tr></thead>
    <tbody>${rows}</tbody></table>` : `<p class="hint-line">No findings.</p>`) + infoHtml;
}

function regContextHtml(ctx) {
  const m = (ctx && ctx.machine) || {};
  _regTz.offset = m.utc_offset_min ?? null;
  if (!Object.keys(m).length && !((ctx && ctx.users) || []).length) return "";
  const off = m.utc_offset_min;
  const tz = off !== undefined ? `UTC${off >= 0 ? "+" : ""}${off / 60}` : "";
  const items = [["Computer", m.computer_name], ["Windows", [m.product, m.display_version, m.build ? `build ${m.build}` : ""].filter(Boolean).join(" · ")],
    ["Installed", m.install_date ? `${m.install_date} UTC` : ""], ["Last shutdown", m.last_shutdown ? `${m.last_shutdown} UTC` : ""],
    ["Time zone", [m.timezone || m.timezone_std, tz].filter(Boolean).join(" · ")], ["Control set in use", m.control_set],
    ["Registered owner", [m.owner, m.organization].filter(Boolean).join(" · ")],
    ["Users", ((ctx.users) || []).map((u) => `${u.name} (${u.sid})`).join(", ")]].filter((x) => x[1]);
  return `<details class="disclose" open><summary><b>Machine</b> ${escapeHtml(m.computer_name || "")}
      <span class="hint-line">from the SYSTEM / SOFTWARE hives of the case</span></summary>${kv(items)}
      ${off !== undefined ? `<label class="hint-line"><input type="checkbox" data-reg-localtime${_regTz.local ? " checked" : ""}> show times in the machine's local time (${escapeHtml(tz)}, the bias when the hive was saved)</label>` : ""}</details>`;
}

function paneRegistry(rg, marked) {
  const c = rg.counts || {};
  const sources = rg.sources || [];
  const srcRows = sources.map((s) => `<tr><td>${s.id}</td><td class="mono">${escapeHtml(s.label)}</td>
    <td>${escapeHtml(s.kind === "hive" ? `hive (${s.hive_type || "?"})` : ".reg")}</td><td class="mono">${escapeHtml(s.mount || "")}</td>
    <td>${escapeHtml(s.user || "")}</td><td>${s.keys}</td><td>${s.values}</td>
    <td>${s.recovered ? `<span class="badge badge-warn" title="Deleted keys / values recovered from free cells">${s.recovered}</span>` : ""}</td>
    <td>${escapeHtml((s.logs || []).join(", "))}</td>
    <td>${s.error ? `<span class="bad-text">${escapeHtml(s.error)}</span>` : ""}</td></tr>`).join("");
  const certs = (rg.certificates || []).length ? `<h4>Certificates added to trusted stores</h4><table class="cases"><thead><tr>
      <th>Thumbprint</th><th>Subject</th><th>Issuer</th><th>Valid</th></tr></thead><tbody>${rg.certificates.map((x) => `<tr>
      <td class="mono">${escapeHtml(x.thumbprint || "")}</td><td>${escapeHtml(x.subject || "")}${x.self_signed ? ' <span class="badge badge-warn">self-signed</span>' : ""}</td>
      <td>${escapeHtml(x.issuer || "")}</td><td>${escapeHtml((x.not_before || "").slice(0, 10))} → ${escapeHtml((x.not_after || "").slice(0, 10))}</td></tr>`).join("")}</tbody></table>` : "";
  const carved = (rg.carved || []).length ? `<h4>Payloads stored in values</h4><p class="hint-line">Each one is
      written as a file and analysed as a nested object of the case (Nested, above): click its name to go to it.</p>
      <table class="cases"><thead><tr>
      <th>Key</th><th>Value</th><th>How</th><th>Bytes</th><th>File</th></tr></thead><tbody>${rg.carved.map((x) => `<tr>
      <td class="mono">${escapeHtml(x.key)}</td><td class="mono">${escapeHtml(x.name)}</td><td>${escapeHtml(x.how)}</td>
      <td>${x.size}</td><td class="mono"><a href="#" data-goto-nested="${escapeHtml(x.file)}" title="Go to its analysis in Nested">${escapeHtml(x.file)}</a></td></tr>`).join("")}</tbody></table>` : "";
  const browse = `<div class="reg-browse">
      <div class="row">${regSourcesSelect(sources, "reg-b-src")}
        <input id="reg-b-path" type="text" class="mono" placeholder="Key path — HKCU\\Software\\…" spellcheck="false" style="flex:1">
        <button class="btn btn-ghost btn-sm" id="reg-b-go" type="button">Open</button>
        <button class="btn btn-ghost btn-sm" id="reg-b-up" type="button" title="Parent key">↑</button>
        <select id="reg-b-bm" title="Keys the RECmd batch files point at in this source"><option value="">★ Bookmarks…</option></select>
        <button class="btn btn-ghost btn-sm" id="reg-b-export" type="button" title="This key and everything under it as a .reg file">Export .reg</button></div>
      <div id="reg-b-meta" class="hint-line"></div>
      <div class="reg-cols"><div id="reg-b-keys" class="reg-keys"></div><div id="reg-b-vals" class="reg-vals"></div></div>
      <pre id="reg-b-value" class="text-sample" hidden></pre></div>`;
  const search = `<div class="row"><input id="reg-s-q" type="search" placeholder="Text in key paths, value names or data" style="flex:1">
      <select id="reg-s-where"><option value="any">anywhere</option><option value="key">key path</option>
        <option value="name">value name</option><option value="data">data</option></select>
      ${regSourcesSelect(sources, "reg-s-src")}
      <label class="hint-line"><input type="checkbox" id="reg-s-regex"> regex</label>
      <button class="btn btn-primary btn-sm" id="reg-s-go" type="button">Search</button>
      <button class="btn btn-ghost btn-sm" id="reg-s-csv" type="button">Export CSV</button></div>
      <div id="reg-s-out"></div>`;
  const cat = rg.catalog || {};
  const artifacts = `<p class="hint-line">Decoded artifacts (regipy plugins: UserAssist, ShimCache, Amcache, BAM, ShellBags, USB…)
      and the keys the <a href="${escapeHtml(cat.url || "#")}" target="_blank" rel="noopener">RECmd batch files</a> point at, by category
      ${cat.files && cat.files.length ? `(${escapeHtml(cat.files.join(", "))}, ${cat.entries} entries, updated ${escapeHtml(cat.updated || "?")})`
        : "(batch files not downloaded yet: they arrive on the next start with Internet access, then Re-run the case)"}.</p>
      <div class="reg-cols"><div id="reg-a-list" class="reg-keys"><p class="hint-line">Loading…</p></div>
        <div id="reg-a-out" class="reg-vals"><p class="hint-line">Pick a plugin or a category.</p></div></div>`;
  const recovered = `<p class="hint-line">Keys and values deleted from the hive but still in its free cells (Windows only
      marks the space free). Placed under their old parent when it is known; otherwise under
      <span class="mono">(recovered, parent unknown)</span> / <span class="mono">(recovered values without a key)</span>.
      Hives only: a .reg has no free cells.</p>
      <div class="row">${regSourcesSelect(sources, "reg-r-src")}
      <button class="btn btn-primary btn-sm" id="reg-r-go" type="button">Load</button>
      <button class="btn btn-ghost btn-sm" id="reg-r-csv" type="button">Export CSV</button></div><div id="reg-r-out"></div>`;
  const timeline = `<div class="row">${regSourcesSelect(sources, "reg-t-src")}
      <button class="btn btn-primary btn-sm" id="reg-t-go" type="button">Load</button>
      <button class="btn btn-ghost btn-sm" id="reg-t-body" type="button" title="Whole timeline as a bodyfile (mactime -b / Plaso)">Export bodyfile</button>
      <button class="btn btn-ghost btn-sm" id="reg-t-csv" type="button">Export CSV</button>
      <span class="hint-line">Key last-write times and artifact timestamps, newest first.</span></div><div id="reg-t-out"></div>`;
  const sql = `<p class="hint-line">Read-only SQL (DuckDB) over <span class="mono">sources</span>, <span class="mono">keys</span>
      (src, path, parent, name, last_write, subkeys, nvalues, op), <span class="mono">vals</span> (src, "key", name, type,
      data, size, raw, op), <span class="mono">catalog</span> (src, category, description, comment, batch, "key", name, type, data,
      last_write) and <span class="mono">artifacts</span> (src, plugin, ts, "key", summary, entry JSON). Examples: ${REG_SQL_EXAMPLES.map(([n], i) => `<a href="#" data-reg-example="${i}">${escapeHtml(n)}</a>`).join(" · ")}</p>
      <textarea id="reg-q-sql" class="mono" rows="6" spellcheck="false" style="width:100%">${escapeHtml(REG_SQL_EXAMPLES[0][1])}</textarea>
      <div class="row"><button class="btn btn-primary btn-sm" id="reg-q-go" type="button">Run</button>
        <button class="btn btn-ghost btn-sm" id="reg-q-csv" type="button">Export CSV</button><span id="reg-q-status" class="hint-line"></span></div>
      <div id="reg-q-out"></div>`;
  return `<div data-reg-pane><p class="hint-line">${c.sources || 0} source(s) · ${c.keys || 0} keys · ${c.values || 0} values,
      loaded once into the case database (<span class="mono">${escapeHtml(rg.db || "")}</span>): browse, search and query them
      without re-parsing, now or when the case is reopened.</p>
    ${regContextHtml(rg.context)}
    <table class="cases"><thead><tr><th>#</th><th>Source</th><th>Kind</th><th>Mounted as</th><th>User</th><th>Keys</th><th>Values</th>
      <th title="Deleted keys and values recovered from free cells">Recovered</th><th>Logs applied</th><th></th></tr></thead><tbody>${srcRows}</tbody></table>
    ${innerTabs("registry", [
      { id: "findings", label: `Findings (${(rg.findings || []).length})`, html: `${regFindingsHtml(rg, marked)}${certs}${carved}` },
      { id: "browse", label: "Browse", html: browse },
      { id: "artifacts", label: `Artifacts${c.artifacts || c.catalog ? ` (${(c.artifacts || 0) + (c.catalog || 0)})` : ""}`, html: artifacts },
      { id: "timeline", label: "Timeline", html: timeline },
      ...(c.recovered ? [{ id: "recovered", label: `Recovered (${c.recovered})`, html: recovered }] : []),
      { id: "search", label: "Search", html: search },
      { id: "sql", label: "SQL", html: sql },
    ])}</div>`;
}

function regTable(res, linkCols) {
  if (!res.rows || !res.rows.length) return `<p class="hint-line">No rows.</p>`;
  const kcol = res.columns.findIndex((c) => c === "key" || c === "path");
  const scol = res.columns.indexOf("src");
  const head = res.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
  const narrow = res.columns.map((c) => ["src", "name", "type", "size", "op", "last_write", "kind", "id", "ts", "what",
    "timestamp", "plugin", "run_counter", "focus_count", "session_id"].includes(c));
  const body = res.rows.map((r) => `<tr>${r.map((v, i) => {
    const t = v === null || v === undefined ? "" : String(v);
    if (REG_TIME_COLS.includes(res.columns[i]) && t) return `<td class="mono reg-nowrap">${escapeHtml(regTime(t))}</td>`;
    if (linkCols && i === kcol && t) {
      return `<td class="mono"><a href="#" data-reg-open="${escapeHtml(t)}" data-reg-src="${scol >= 0 ? escapeHtml(String(r[scol])) : "0"}">${escapeHtml(t)}</a></td>`;
    }
    return `<td class="mono${narrow[i] && t.length <= 60 ? " reg-nowrap" : ""}">${escapeHtml(t.length > 600 ? t.slice(0, 600) + "…" : t)}</td>`;
  }).join("")}</tr>`).join("");
  return `<p class="hint-line">${res.rows.length} row(s)${res.truncated ? " (more: refine the query or export)" : ""}</p>
    <div class="table-scroll"><table class="cases"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

async function regFetch(url, opts) {
  const r = await fetch(url, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || j.error || r.statusText);
  return j;
}

async function regDownload(caseId, body) {
  const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/registry/export.csv`,
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) { const j = await r.json().catch(() => ({})); alertRegError(j.detail || r.statusText); return; }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await r.blob());
  a.download = `${caseId}_registry.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function alertRegError(msg) {
  const el = document.getElementById("reg-q-status");
  if (el) { el.className = "hint-line bad-text"; el.textContent = msg; }
}

function wireRegistry(root, caseId) {
  const pane = root.querySelector("[data-reg-pane]");
  if (!pane) return;
  const base = `/api/cases/${encodeURIComponent(caseId)}/registry`;
  const $ = (id) => pane.querySelector(`#${id}`);
  let cur = { src: 0, path: "" };

  const bmLoaded = {};
  async function loadBookmarks(src) {
    const sel = $("reg-b-bm");
    if (!sel || !src || bmLoaded.cur === src) return;
    bmLoaded.cur = src;
    sel.innerHTML = '<option value="">★ Bookmarks…</option>';
    try {
      const d = await regFetch(`${base}/bookmarks?src=${src}`);
      const groups = {};
      d.bookmarks.forEach((b) => { (groups[b.category] = groups[b.category] || []).push(b); });
      sel.innerHTML = `<option value="">★ Bookmarks (${d.bookmarks.length})…</option>` + Object.entries(groups).map(([g, bs]) =>
        `<optgroup label="${escapeHtml(g)}">${bs.map((b) => `<option value="${escapeHtml(b.key)}" title="${escapeHtml(b.comment || "")}">${escapeHtml(b.description)}${b.values ? ` (${b.values})` : ""} — ${escapeHtml(b.key.split("\\").slice(-2).join("\\"))}</option>`).join("")}</optgroup>`).join("");
    } catch (e) { sel.innerHTML = `<option value="">★ Bookmarks: ${escapeHtml(e.message)}</option>`; }
  }

  async function loadArtifacts() {
    const list = $("reg-a-list");
    try {
      const d = await regFetch(`${base}/artifacts`);
      const bySrc = {};
      d.plugins.forEach((p) => { (bySrc[p.src] = bySrc[p.src] || { plugins: [], cats: [] }).plugins.push(p); });
      d.catalog.forEach((c) => { (bySrc[c.src] = bySrc[c.src] || { plugins: [], cats: [] }).cats.push(c); });
      const names = {};
      pane.querySelectorAll("#reg-b-src option").forEach((o) => { names[o.value] = o.textContent; });
      list.innerHTML = Object.keys(bySrc).length ? Object.entries(bySrc).map(([src, x]) => `<h4>${escapeHtml(names[src] || src)}</h4>
        ${x.plugins.length ? `<p class="hint-line">Decoded artifacts</p><ul class="reg-keylist">${x.plugins.map((p) => `<li><a href="#" data-reg-art-plugin="${escapeHtml(p.plugin)}" data-reg-src="${src}">${escapeHtml(p.plugin)}</a>
          <span class="hint-line">${p.rows}${p.last ? ` · up to ${escapeHtml(String(p.last).slice(0, 16))}` : ""}</span></li>`).join("")}</ul>` : ""}
        ${x.cats.length ? `<p class="hint-line">RECmd catalogue</p><ul class="reg-keylist">${x.cats.map((c) => `<li><a href="#" data-reg-art-cat="${escapeHtml(c.category)}" data-reg-src="${src}">${escapeHtml(c.category)}</a>
          <span class="hint-line">${c.values} value(s) · ${c.keys} key(s)</span></li>`).join("")}</ul>` : ""}`).join("")
        : `<p class="hint-line">Nothing decoded (artifacts need a hive; the catalogue needs the RECmd batch files).</p>`;
    } catch (e) { list.innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`; }
  }

  async function openKey(src, path) {
    cur = { src: Number(src) || 0, path: path || "" };
    if (cur.path && !cur.src) cur.src = 1;
    $("reg-b-src").value = String(cur.src);
    loadBookmarks(cur.src || Number(pane.querySelector("#reg-b-src option:nth-child(2)")?.value || 0));
    $("reg-b-path").value = cur.path;
    $("reg-b-value").hidden = true;
    $("reg-b-keys").innerHTML = `<p class="hint-line">Loading…</p>`;
    try {
      const d = await regFetch(`${base}/key?src=${cur.src}&path=${encodeURIComponent(cur.path)}`);
      const m = d.meta;
      $("reg-b-meta").textContent = m ? `${m.path} · last write ${regTime(m.last_write) || "—"} · ${m.subkeys ?? "?"} subkey(s), ${m.values ?? "?"} value(s)${m.op === "delete" ? " · DELETED by the .reg" : ""}${m.op === "recovered" ? " · RECOVERED from a free cell (deleted)" : ""}` : (cur.path || "Roots");
      $("reg-b-keys").innerHTML = d.subkeys.length ? `<ul class="reg-keylist">${d.subkeys.map((k) => `<li><a href="#" data-reg-open="${escapeHtml(k.path)}" data-reg-src="${k.src}">
          ${escapeHtml(cur.path ? k.name : `${k.src} · ${k.path}`)}</a>${k.op === "delete" ? ' <span class="badge badge-warn">deleted</span>' : ""}${k.op === "recovered" ? ' <span class="badge badge-bad" title="Deleted, recovered from a free cell">recovered</span>' : ""}
          ${k.last_write ? `<span class="hint-line">${escapeHtml(regTime(k.last_write))}</span>` : ""}</li>`).join("")}</ul>
          ${d.subkeys_total > d.subkeys.length ? `<p class="hint-line">${d.subkeys.length} of ${d.subkeys_total} subkeys shown — type the full path above, or use Search.</p>` : ""}` : `<p class="hint-line">No subkeys.</p>`;
      $("reg-b-vals").innerHTML = d.values.length ? `<table class="cases"><thead><tr><th>Name</th><th>Type</th><th>Data</th><th>Size</th></tr></thead><tbody>
        ${d.values.map((v) => `<tr><td class="mono reg-nowrap"><a href="#" data-reg-value="${escapeHtml(v.name)}">${escapeHtml(v.name)}</a>${v.op === "delete" ? ' <span class="badge badge-warn">deleted</span>' : ""}${v.op === "recovered" ? ' <span class="badge badge-bad" title="Deleted, recovered from a free cell">recovered</span>' : ""}</td>
          <td class="reg-nowrap">${escapeHtml(v.type || "")}</td><td class="mono">${escapeHtml(String(v.data ?? "").slice(0, 300))}</td><td>${v.size ?? ""}</td></tr>`).join("")}</tbody></table>`
        : (cur.path ? `<p class="hint-line">No values.</p>` : "");
    } catch (e) {
      $("reg-b-keys").innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`;
    }
  }

  pane.addEventListener("toggle", (ev) => {           // "listed" rules: their entries are built when opened
    const d = ev.target;
    if (d.open && d.hasAttribute && d.hasAttribute("data-reg-info") && !d.dataset.built) {
      d.lastElementChild.innerHTML = _regInfo(Number(d.getAttribute("data-reg-info")));
      d.dataset.built = "1";
    }
  }, true);
  pane.addEventListener("click", async (ev) => {
    const a = ev.target.closest("a, button");
    if (!a || !pane.contains(a)) return;
    if (a.hasAttribute("data-reg-ftoggle")) {
      ev.preventDefault();
      const row = pane.querySelector(`[data-reg-fdetail="${a.getAttribute("data-reg-ftoggle")}"]`);
      if (!row.dataset.built) { row.firstElementChild.innerHTML = _regDetail(Number(a.getAttribute("data-reg-ftoggle"))); row.dataset.built = "1"; }
      row.hidden = !row.hidden;
      a.textContent = (row.hidden ? "▸ " : "▾ ") + a.textContent.slice(2);
      return;
    }
    if (a.hasAttribute("data-reg-fall")) {
      const open = a.getAttribute("data-reg-fall") === "1";
      pane.querySelectorAll("[data-reg-fdetail]").forEach((r) => {
        if (open && !r.dataset.built) { r.firstElementChild.innerHTML = _regDetail(Number(r.getAttribute("data-reg-fdetail"))); r.dataset.built = "1"; }
        r.hidden = !open;
      });
      pane.querySelectorAll("[data-reg-ftoggle]").forEach((x) => { x.textContent = (open ? "▾ " : "▸ ") + x.textContent.slice(2); });
      return;
    }
    if (a.hasAttribute("data-reg-open")) {
      ev.preventDefault();
      const tab = pane.querySelector('.itab[data-itab-group="registry"][data-itab="browse"]');
      if (tab && !tab.classList.contains("is-active")) tab.click();
      openKey(a.getAttribute("data-reg-src"), a.getAttribute("data-reg-open"));
    } else if (a.hasAttribute("data-reg-value")) {
      ev.preventDefault();
      try {
        const v = await regFetch(`${base}/value?src=${cur.src}&path=${encodeURIComponent(cur.path)}&name=${encodeURIComponent(a.getAttribute("data-reg-value"))}`);
        const pre = $("reg-b-value");
        pre.hidden = false;
        const interp = v.hex ? regInterpret(v.hex.slice(0, 4096)) : [];
        pre.textContent = `${a.getAttribute("data-reg-value")} (${v.type}, ${v.size} bytes)\n\n${v.data || ""}` +
          (interp.length ? `\n\nData interpreter (from offset 0):\n${interp.map(([k, x]) => `  ${k.padEnd(20)} ${x}`).join("\n")}` : "") +
          (v.hex ? `\n\nhex:\n${v.hex.match(/.{1,64}/g).join("\n")}` : "");
      } catch (e) { alertRegError(e.message); }
    } else if (a.hasAttribute("data-reg-art-plugin") || a.hasAttribute("data-reg-art-cat")) {
      ev.preventDefault();
      pane.querySelectorAll("#reg-a-list a.is-active").forEach((x) => x.classList.remove("is-active"));
      a.classList.add("is-active");
      const qs = new URLSearchParams({ src: a.getAttribute("data-reg-src"), plugin: a.getAttribute("data-reg-art-plugin") || "",
        category: a.getAttribute("data-reg-art-cat") || "" });
      const out = $("reg-a-out");
      out.innerHTML = `<p class="hint-line">Loading…</p>`;
      try {
        const r = await regFetch(`${base}/artifacts/rows?${qs}`);
        if (r.columns.includes("key") && !r.columns.includes("src")) {
          r.columns = ["src", ...r.columns]; r.rows = r.rows.map((x) => [qs.get("src"), ...x]);
        }
        out.innerHTML = regTable(r, true);
      } catch (e) { out.innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`; }
    } else if (a.id === "reg-b-export") {
      if (!cur.path || !cur.src) { $("reg-b-meta").textContent = "Open a key first (a source and a path), then export it."; return; }
      window.location.href = `${base}/export.reg?src=${cur.src}&path=${encodeURIComponent(cur.path)}`;
    } else if (a.id === "reg-t-body" || a.id === "reg-t-csv") {
      window.location.href = `${base}/timeline.export?fmt=${a.id === "reg-t-csv" ? "csv" : "bodyfile"}&src=${$("reg-t-src").value}`;
    } else if (a.id === "reg-r-go") {
      const out = $("reg-r-out");
      out.innerHTML = `<p class="hint-line">Loading…</p>`;
      try { out.innerHTML = regTable(await regFetch(`${base}/recovered?src=${$("reg-r-src").value}`), true); }
      catch (e) { out.innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`; }
    } else if (a.id === "reg-r-csv") {
      const src = Number($("reg-r-src").value) || 0;
      regDownload(caseId, { sql: `SELECT * FROM (${REG_RECOVERED_SQL})${src ? ` WHERE src = ${src}` : ""}` });
    } else if (a.id === "reg-t-go") {
      const out = $("reg-t-out");
      out.innerHTML = `<p class="hint-line">Loading…</p>`;
      try { out.innerHTML = regTable(await regFetch(`${base}/timeline?src=${$("reg-t-src").value}`), true); }
      catch (e) { out.innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`; }
    } else if (a.hasAttribute("data-reg-example")) {
      ev.preventDefault();
      $("reg-q-sql").value = REG_SQL_EXAMPLES[Number(a.getAttribute("data-reg-example"))][1];
    } else if (a.id === "reg-b-go") {
      openKey($("reg-b-src").value, $("reg-b-path").value.trim().replace(/^\\+|\\+$/g, ""));
    } else if (a.id === "reg-b-up") {
      const p = cur.path.includes("\\") ? cur.path.slice(0, cur.path.lastIndexOf("\\")) : "";
      openKey(p ? cur.src : $("reg-b-src").value, p);
    } else if (a.id === "reg-s-go" || a.id === "reg-s-csv") {
      const body = { q: $("reg-s-q").value, where: $("reg-s-where").value, src: Number($("reg-s-src").value), regex: $("reg-s-regex").checked };
      if (a.id === "reg-s-csv") { regDownload(caseId, body); return; }
      const out = $("reg-s-out");
      out.innerHTML = `<p class="hint-line">Searching…</p>`;
      try {
        const qs = new URLSearchParams({ q: body.q, where: body.where, src: body.src, regex: body.regex });
        out.innerHTML = regTable(await regFetch(`${base}/search?${qs}`), true);
      } catch (e) { out.innerHTML = `<p class="bad-text">${escapeHtml(e.message)}</p>`; }
    } else if (a.id === "reg-q-go" || a.id === "reg-q-csv") {
      const sql = $("reg-q-sql").value;
      if (a.id === "reg-q-csv") { regDownload(caseId, { sql }); return; }
      const st = $("reg-q-status");
      st.className = "hint-line"; st.textContent = "Running…";
      try {
        const t0 = performance.now();
        $("reg-q-out").innerHTML = regTable(await regFetch(`${base}/sql`, { method: "POST",
          headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sql }) }), true);
        st.textContent = `${Math.round(performance.now() - t0)} ms`;
      } catch (e) { st.className = "hint-line bad-text"; st.textContent = e.message; $("reg-q-out").innerHTML = ""; }
    }
  });
  pane.querySelector("[data-reg-localtime]")?.addEventListener("change", (ev) => {
    _regTz.local = ev.target.checked;
    openKey(cur.src, cur.path);
    if (pane.dataset.tlLoaded) $("reg-t-go").click();
  });
  pane.querySelector("#reg-b-bm")?.addEventListener("change", (ev) => {
    const key = ev.target.value;
    if (key) openKey(bmLoaded.cur, key);
    ev.target.value = "";
  });
  pane.querySelector("#reg-b-src")?.addEventListener("change", (ev) => { if (Number(ev.target.value)) loadBookmarks(Number(ev.target.value)); });
  pane.querySelectorAll('.itab[data-itab-group="registry"]').forEach((t) => t.addEventListener("click", () => {
    if (t.getAttribute("data-itab") === "artifacts" && !pane.dataset.artLoaded) { pane.dataset.artLoaded = "1"; loadArtifacts(); }
    if (t.getAttribute("data-itab") === "recovered" && !pane.dataset.recLoaded) { pane.dataset.recLoaded = "1"; $("reg-r-go").click(); }
    if (t.getAttribute("data-itab") === "timeline" && !pane.dataset.tlLoaded) { pane.dataset.tlLoaded = "1"; $("reg-t-go").click(); }
  }));
  pane.querySelector("#reg-s-q")?.addEventListener("keydown", (ev) => { if (ev.key === "Enter") $("reg-s-go").click(); });
  pane.querySelector("#reg-b-path")?.addEventListener("keydown", (ev) => { if (ev.key === "Enter") $("reg-b-go").click(); });
  pane.querySelector("#reg-q-sql")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) $("reg-q-go").click();
  });
  openKey(0, "");
}

// Where a recovered child comes from (its batch kind).
function originBadge(n) {
  const t = escapeHtml(n.decrypted_from || "");
  if (n.source === "code-resources") return `<span class="badge badge-warn" title="Recovered from the binary: ${t}">📦 embedded resource</span>`;
  if (n.source === "unpacked") return `<span class="badge badge-muted" title="${t}">📦 extracted (installer / unpacker)</span>`;
  if (n.source === "images") return `<span class="badge badge-muted" title="${t}">🖼 image (${escapeHtml((n.decrypted_from || "").startsWith("Office media") ? "Office media" : "PE resource")})</span>`;
  if (n.source === "hidden") return `<span class="badge badge-warn" title="${t}">🕵 hidden payload</span>`;
  if (n.source === "hex") return `<span class="badge badge-muted" title="${t}">✂ hex selection</span>`;
  return `<span class="badge badge-warn" title="Recovered by decrypting/decoding: ${t}">🔓 decrypted stage</span>`;
}

// what was done with a child no dedicated analyzer claims (none is left unread)
function readAsBadge(n) {
  const im = n.image || {};
  const dims = im.width ? ` ${im.width}×${im.height}` : "";
  if (n.read_as === "registry") return '<span class="badge badge-ok" title="Loaded into the Registry tab (database, rules); its IOCs come from the registry findings only">registry · see the Registry tab</span>';
  if (n.read_as === "text") return '<span class="badge badge-ok" title="Read as text: its IOCs are in the IOCs tab">text · read for IOCs</span>';
  if (n.read_as === "strings") return `<span class="badge badge-ok" title="Structured binary data: its readable strings (ANSI and UTF-16) were mined for IOCs">binary · ${n.strings_count || 0} string(s) read for IOCs</span>`;
  if (n.read_as === "image") return `<span class="badge badge-ok" title="Image: checked for a file appended after its end or hidden in its pixels, and for QR codes">${escapeHtml(im.format || "image")}${escapeHtml(dims)} · checked for hidden data and QR</span>`
    + (n.qr || []).map((c) => ` <span class="badge badge-bad" title="${escapeHtml(c.format || "QR")}">QR → <span class="mono">${escapeHtml((c.text || "").slice(0, 120))}</span></span>`).join("");
  if (n.read_as === "ifps") return '<span class="badge badge-ok" title="Inno Setup [Code] compiled to Pascal Script: strings and called functions read">Inno Setup [Code] · read</span>';
  if (n.entropy != null) return `<span class="badge badge-${n.entropy >= 7.5 ? "warn" : "muted"}" title="Shannon entropy of the bytes (8 = random: encrypted or compressed)">opaque data · entropy ${n.entropy}${n.entropy >= 7.5 ? " (encrypted/compressed: nothing to read without its key)" : ""}</span>`;
  return '<span class="badge badge-muted">empty</span>';
}

function nestedNode(n) {
  const fcount = (n.findings || []).length;
  const worst = (n.findings || []).some((f) => f.severity === "high") ? "bad"
    : (fcount ? "warn" : "ok");
  const lk = n.unlock || n.archive;
  const lock = lk && lk.encrypted
    ? (lk.decrypted
      ? `<span class="badge badge-warn" title="${escapeHtml(lk.detail || "")}">🔓 decrypted (${escapeHtml(PW_SOURCE[lk.password_source] || lk.password_source || "")})</span>`
      : `<span class="badge badge-bad" title="${escapeHtml(lk.detail || "")}">🔒 encrypted — not opened</span>`)
    : "";
  const pwc = (n.password_candidates || []).length
    ? `<span class="badge badge-muted" title="${escapeHtml(n.password_candidates.map((c) => c.context).join("\n"))}">🔑 ${n.password_candidates.length} password(s) in body</span>` : "";
  const TAB = { javascript: "JavaScript", powershell: "PowerShell", vbscript: "VBScript", batch: "Batch", python: "Python" };
  const codeLinks = Object.keys(n.code || {}).filter((k) => TAB[k]).map((k) =>
    `<button class="btn btn-ghost btn-sm" type="button" data-pivot="${k}" title="Full analysis of this file's code (layers, behaviour hits, sandbox) in the ${TAB[k]} tab">↗ ${TAB[k]}</button>`).join("");
  const open = n.view_id
    ? `<button class="btn btn-sm nested-open" type="button" data-open-view="${escapeHtml(n.view_id)}" title="Open this file's own analysis (its tabs), like a case">Open analysis ↗</button>` : "";
  // findings collapsed behind their count (click to expand)
  const fList = fcount
    ? `<details class="nested-findings"><summary><span class="badge badge-${worst}">${fcount} finding(s)</span></summary>
        ${(n.findings || []).map((f) => `<div class="nested-finding"><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span>
          <span class="mono">${escapeHtml(f.tool)}/${escapeHtml(f.rule)}</span> ${escapeHtml(f.detail)}</div>`).join("")}
      </details>`
    : (n.kind === "other" || n.read_as
      ? readAsBadge(n)
      : (n.listed_only ? "" : '<span class="badge badge-ok">clean</span>'));
  let html = `<div class="nested-card nested-${worst}" data-nested-file="${escapeHtml(n.filename || "")}">
    <div class="nested-row">
      <b class="mono nested-name">${escapeHtml(n.filename)}</b>
      <span class="badge badge-muted">${escapeHtml(n.kind)}</span>
      ${n.decrypted_from ? originBadge(n) : ""}
      ${n.listed_only ? `<span class="badge badge-muted" title="${escapeHtml(n.note || "")}">listed · not analysed in depth</span>` : ""}
      ${lock}${pwc}
      ${fcount ? "" : fList}
      ${open}${codeLinks}
      <span class="nested-tools">${fileActions(n.stored_path)}
      ${addMarkCell("nested", `Nested item ${n.filename}`, n.stored_path || "nested", n.kind || "")}</span>
    </div>`;
  if (n.decrypted_from) html += `<div class="nested-origin hint-line">↳ from ${escapeHtml(n.decrypted_from)}</div>`;
  if ((n.recipe || []).length) {
    // the transformations that produced this stage, CyberChef-style
    html += `<div class="nested-origin recipe" title="Transformations that produced this file">recipe: ${n.recipe.map((r) => `<span class="badge badge-muted mono">${escapeHtml(r)}</span>`).join(" → ")}</div>`;
  }
  if (fcount) html += fList;
  if ((n.children || []).length) {
    html += `<div class="nested-children">` + n.children.map(nestedNode).join("") + `</div>`;
  }
  if (n.listed_children || n.truncated_children) {
    html += `<div class="nested-origin hint-line">${n.listed_children ? `${n.listed_children} file(s) listed without deep analysis` : ""}${
      n.truncated_children ? ` · ${n.truncated_children} more not listed (${escapeHtml(n.truncated_reason || "limit")})` : ""}</div>`;
  }
  html += `</div>`;
  return html;
}

function paneNested(nested, opts) {
  const tree = (nested && nested.tree) || [];
  if (!tree.length) return `<p class="hint-line">No extracted children.</p>`;
  const c = (nested.counts || {});
  const list = `<div class="nested-tree">${tree.map(nestedNode).join("")}</div>`;
  const head = (extra) => `<p class="hint-line">${c.nodes || tree.length} extracted item(s) scanned recursively · ${c.findings || 0} finding(s)
      ${extra}
      <button class="btn btn-ghost btn-sm" type="button" data-details-open="details.nested-findings" data-within=".nested-content">Expand findings</button>
      <button class="btn btn-ghost btn-sm" type="button" data-details-close="details.nested-findings" data-within=".nested-content">Collapse findings</button></p>`;
  if (!(opts && opts.tree)) return head("") + list;
  const id = `nt${++_ntreeSeq}`;
  _ntreeData[id] = tree;
  _ntreeRoot[id] = opts.rootName || "";
  const mode = ntreeMode();
  const sw = `<span class="ntree-switch"><button class="btn btn-sm${mode === "tree" ? " on" : ""}" type="button" data-ntree-mode="tree">Tree</button><button class="btn btn-sm${mode === "list" ? " on" : ""}" type="button" data-ntree-mode="list">List</button></span>`;
  return head(sw) + `<div class="ntree-wrap" data-ntree-mode-view="tree"${mode === "tree" ? "" : " hidden"}>${ntreeShell(id)}</div>`
    + `<div data-ntree-mode-view="list"${mode === "list" ? "" : " hidden"}>${list}</div>`;
}

// --- Nested as a horizontal tree --------------------------------------------------------------
// Each level is a column to the right; branches open and close; MSI table streams and files only
// listed (a Python standard library…) fold into one grey node; the canvas pans (drag) and zooms
// (wheel, buttons) inside a large viewport that can go full screen.
let _ntreeSeq = 0;
const _ntreeData = {};
const _ntreeState = {};
const _ntreeRoot = {};
function ntreeMode() { try { return localStorage.getItem("dtx.nested.view") || "tree"; } catch (e) { return "tree"; } }
function ntreeShell(id) {
  return `<div class="ntree" data-ntree="${id}">
    <div class="ntree-bar">
      <button class="btn btn-sm ntree-max-btn" type="button" data-nt="max" title="Maximise the tree to the whole window (Esc to go back)">⤢ Maximise</button>
      <button class="btn btn-sm" type="button" data-nt="full" title="Full screen">⛶ Full screen</button>
      <span class="ntree-sep"></span>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="zoom-out" title="Zoom out">−</button>
      <span class="ntree-zoom" data-nt-zoom>100%</span>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="zoom-in" title="Zoom in">+</button>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="fit" title="Fit the whole tree">Fit</button>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="reset" title="100% from the top">1:1</button>
      <span class="ntree-sep"></span>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="findings" title="Open the branches that lead to findings, close the rest">Branches with findings</button>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="expand" title="Open every branch (folded groups stay folded)">Expand all</button>
      <button class="btn btn-ghost btn-sm" type="button" data-nt="collapse" title="Only the first level">Collapse all</button>
      <span class="ntree-sep"></span>
      <details class="ntree-ext" data-nt-ext><summary class="btn btn-ghost btn-sm" title="Dim the file types you do not want to see">Extensions <span data-nt-ext-count></span></summary>
        <div class="ntree-ext-menu"><div class="ntree-ext-acts"><button class="btn btn-ghost btn-sm" type="button" data-nt-ext-all="1">All</button>
          <button class="btn btn-ghost btn-sm" type="button" data-nt-ext-all="0">None</button></div><div data-nt-ext-list></div></div></details>
      <span class="hint-line ntree-help">drag or wheel to move · Ctrl + wheel (or pinch) to zoom · click a box for its details · + opens a branch</span>
    </div>
    <div class="ntree-body">
      <div class="ntree-view" data-nt-view><div class="ntree-canvas" data-nt-canvas></div></div>
      <aside class="ntree-detail" data-nt-detail><p class="hint-line">Click a box to see its findings, origin and recipe.</p></aside>
    </div>
  </div>`;
}
const NT_RANK = { high: 3, medium: 2, low: 1, info: 0 };
function ntWorst(n) { return (n.findings || []).reduce((a, f) => (NT_RANK[f.severity] > NT_RANK[a] ? f.severity : a), "info"); }
function ntWorstDeep(n) {
  let w = n._group ? "info" : ntWorst(n);
  for (const c of n.children || []) { const x = ntWorstDeep(c); if (NT_RANK[x] > NT_RANK[w]) w = x; }
  return w;
}
function ntExt(name) {
  const b = (name || "").split(/[\\/]/).pop();
  const i = b.lastIndexOf(".");
  return i > 0 && i < b.length - 1 && b.length - i <= 9 ? b.slice(i).toLowerCase() : "(no extension)";
}
// a box is dimmed when its type is filtered out (a group: when all its members are)
function ntDim(st, n) {
  if (!st.hide || !st.hide.size || n._root) return false;
  if (n._group) return n._members.every((m) => st.hide.has(ntExt(m.filename)));
  return st.hide.has(ntExt(n.filename));
}
function ntNoise(n) { return (n.filename || "").startsWith("!") || n.listed_only; }
// a node's children with the noise folded into group nodes
function ntKids(n) {
  const kids = n.children || [];
  const tables = kids.filter((c) => (c.filename || "").startsWith("!"));
  const listed = kids.filter((c) => !(c.filename || "").startsWith("!") && c.listed_only && !(c.findings || []).length && !(c.children || []).length);
  let rest = kids.filter((c) => !tables.includes(c) && !listed.includes(c))
    .sort((a, b) => NT_RANK[ntWorstDeep(b)] - NT_RANK[ntWorstDeep(a)]);
  // many quiet leaves (resources, icons, images… no findings, nothing inside): one group
  const quiet = rest.filter((c) => !(c.findings || []).some((f) => NT_RANK[f.severity] >= 1) && !(c.children || []).length);
  const keepQuiet = rest.length - quiet.length < 6 && quiet.length <= 6;
  if (!keepQuiet && quiet.length > 1) rest = rest.filter((c) => !quiet.includes(c));
  const out = rest.slice();
  if (!keepQuiet && quiet.length > 1) out.push({ _group: true, filename: `${quiet.length} clean file(s)`, _members: quiet, _key: "quiet" });
  if (tables.length) out.push({ _group: true, filename: `${tables.length} MSI table(s)`, _members: tables, _key: "tables" });
  if (listed.length) out.push({ _group: true, filename: `${listed.length} listed only`, _members: listed, _key: "listed" });
  return out;
}
function ntIndex(id) {
  const st = _ntreeState[id];
  st.byKey = {};
  const walk = (n, key, depth) => {
    n._k = key; st.byKey[key] = n;
    const kids = n._group ? n._members : ntKids(n);
    n._kids = kids;
    kids.forEach((c, i) => walk(c, `${key}.${c._key || i}`, depth + 1));
  };
  const root = { filename: _ntreeRoot[id] || "case", _root: true, kind: "case", children: _ntreeData[id] };
  walk(root, "r", 0);
  st.root = root;
  // every extension in this case, with how many files have it
  const exts = {};
  const all = (n) => { for (const c of n.children || []) { const e = ntExt(c.filename); exts[e] = (exts[e] || 0) + 1; all(c); } };
  all(root);
  st.exts = Object.entries(exts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  st.total = Object.values(exts).reduce((a, b) => a + b, 0);
  st.hide = st.hide || new Set();
}
function ntOpenFindings(st) {
  st.open = new Set(["r"]);
  const walk = (n) => { for (const c of n._kids) { if (!c._group && NT_RANK[ntWorstDeep(c)] >= 2) { st.open.add(c._k); walk(c); } } };
  walk(st.root);
}
const NT_W = 236, NT_H = 60, NT_GX = 64, NT_GY = 12;
function ntLayout(st) {
  const nodes = [], edges = [];
  let row = 0;
  const place = (n, depth) => {
    const kids = st.open.has(n._k) ? n._kids : [];
    const me = { n, depth, y: 0 };
    nodes.push(me);
    if (!kids.length) me.y = row++;
    else {
      const ys = kids.map((c) => place(c, depth + 1));
      me.y = (ys[0].y + ys[ys.length - 1].y) / 2;
      ys.forEach((c) => edges.push([me, c]));
    }
    return me;
  };
  place(st.root, 0);
  return { nodes, edges, rows: row };
}
function ntRender(id) {
  const st = _ntreeState[id];
  const root = document.querySelector(`[data-ntree="${id}"]`);
  if (!root) return;
  const canvas = root.querySelector("[data-nt-canvas]");
  const { nodes, edges, rows } = ntLayout(st);
  const maxD = Math.max(0, ...nodes.map((x) => x.depth));
  const W = (maxD + 1) * (NT_W + NT_GX) + 20, H = rows * (NT_H + NT_GY) + 20;
  st.size = { W, H };
  const px = (x) => 10 + x.depth * (NT_W + NT_GX), py = (x) => 10 + x.y * (NT_H + NT_GY);
  const COL = { high: "#e5534b", medium: "#b8952f", low: "#4f8f52", info: "#34404f" };
  const paths = edges.map(([a, b]) => {
    const x1 = px(a) + NT_W, y1 = py(a) + NT_H / 2, x2 = px(b), y2 = py(b) + NT_H / 2, mx = (x1 + x2) / 2;
    const w = ntWorstDeep(b.n);
    return `<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="${COL[w]}" stroke-width="${w === "high" ? 2.4 : 1.4}"${ntDim(st, b.n) ? ' opacity="0.25"' : ""}/>`;
  }).join("");
  const boxes = nodes.map((x) => {
    const n = x.n, w = n._group ? "group" : ntWorst(n), deep = ntWorstDeep(n);
    const cnt = { high: 0, medium: 0, low: 0 };
    (n.findings || []).forEach((f) => { if (f.severity in cnt) cnt[f.severity]++; });
    const kids = n._kids.length;
    const tog = kids ? `<button class="ntree-tog" type="button" data-nt-tog="${escapeHtml(n._k)}" title="${st.open.has(n._k) ? "Hide" : "Show"} its ${kids} child(ren)">${st.open.has(n._k) ? "−" : "+"} ${kids}</button>` : "";
    const hidden = !st.open.has(n._k) && kids && NT_RANK[deep] > NT_RANK[w] ? ` <span class="ntree-c ${deep}" title="inside this branch">${deep} inside</span>` : "";
    const name = n._group ? `⋯ ${n.filename}` : n.filename;
    return `<div class="ntree-node ${n._root ? "root" : (n._group ? "group" : w)}${st.sel === n._k ? " sel" : ""}${ntDim(st, n) ? " dim" : ""}" data-nt-node="${escapeHtml(n._k)}"
        style="left:${px(x)}px;top:${py(x)}px;width:${NT_W}px;height:${NT_H}px" title="${escapeHtml(n.filename || "")}">
      <div class="ntree-nm">${escapeHtml(name)}</div>
      <div class="ntree-meta">${n._group ? `<span class="ntree-k">folded</span>` : (n._root ? `<span class="ntree-k">${st.total || 0} inside</span>` : `<span class="ntree-k">${escapeHtml(n.kind || "")}</span>`)}
        ${["high", "medium", "low"].filter((k) => cnt[k]).map((k) => `<span class="ntree-c ${k}">${cnt[k]} ${k}</span>`).join("")}${hidden}</div>
      ${tog}</div>`;
  }).join("");
  canvas.style.width = W + "px"; canvas.style.height = H + "px";
  canvas.innerHTML = `<svg width="${W}" height="${H}" class="ntree-edges">${paths}</svg>${boxes}`;
  ntApply(id);
}
function ntApply(id) {
  const st = _ntreeState[id];
  const root = document.querySelector(`[data-ntree="${id}"]`);
  if (!root) return;
  root.querySelector("[data-nt-canvas]").style.transform = `translate(${st.tx}px, ${st.ty}px) scale(${st.z})`;
  root.querySelector("[data-nt-zoom]").textContent = `${Math.round(st.z * 100)}%`;
}
function ntFit(id, minZ) {
  const st = _ntreeState[id];
  const view = document.querySelector(`[data-ntree="${id}"] [data-nt-view]`);
  if (!view || !st.size) return;
  const r = view.getBoundingClientRect();
  st.z = Math.max(minZ || 0.15, Math.min(1, (r.width - 20) / st.size.W, (r.height - 20) / st.size.H));
  st.tx = Math.max(10, (r.width - st.size.W * st.z) / 2); st.ty = 10;
  ntApply(id);
}
function ntZoomAt(id, factor, cx, cy) {
  const st = _ntreeState[id];
  const z = Math.max(0.15, Math.min(3, st.z * factor));
  st.tx = cx - (cx - st.tx) * (z / st.z); st.ty = cy - (cy - st.ty) * (z / st.z); st.z = z;
  ntApply(id);
}
function ntDetail(id, key) {
  const st = _ntreeState[id];
  const n = st.byKey[key];
  const el = document.querySelector(`[data-ntree="${id}"] [data-nt-detail]`);
  if (!n || !el) return;
  if (n._root) {
    el.innerHTML = `<h4 class="ntree-dh mono">${escapeHtml(n.filename)}</h4><p class="hint-line">The analysed file. + shows what is inside it, one level at a time; "Branches with findings" opens the way to every finding.</p>`
      + `<p class="hint-line">${st.total} file(s) inside · ${st.exts.length} extension(s)</p>`;
    return;
  }
  if (n._group) {
    el.innerHTML = `<h4 class="ntree-dh">⋯ ${escapeHtml(n.filename)}</h4><p class="hint-line">Folded: ${{ tables: "the installer database's own tables (read by the MSI engine)", listed: "files only listed, not analysed one by one", quiet: "analysed, nothing found and nothing inside (resources, icons, images…)" }[n._key] || ""}. ▸ opens the group.</p>`
      + `<div class="ntree-members">${n._members.slice(0, 400).map((m) => `<div class="ntree-member"><span class="mono">${escapeHtml(m.filename)}</span>`
        + (m.view_id ? ` <button class="btn btn-ghost btn-sm" type="button" data-nt-open="${escapeHtml(m.view_id)}" title="Open this file's own analysis">↗</button>` : "")
        + (m.stored_path ? ` <button class="btn btn-ghost btn-sm" type="button" data-reveal="${escapeHtml(m.stored_path)}" title="Open containing folder">📁</button>` : "")
        + `</div>`).join("")}${n._members.length > 400 ? `<div class="hint-line">… ${n._members.length - 400} more</div>` : ""}</div>`;
    wireFileActions(el, _openCaseId);
    return;
  }
  const fs = n.findings || [];
  el.innerHTML = `<h4 class="ntree-dh mono">${escapeHtml(n.filename)}</h4>
    <p class="hint-line"><span class="badge badge-muted">${escapeHtml(n.kind || "")}</span>${n.size_bytes != null ? ` ${n.size_bytes} bytes` : ""}${n.sha256 ? ` · <span class="mono">${escapeHtml(n.sha256.slice(0, 16))}…</span>` : ""}</p>`
    + (n.decrypted_from ? `<p class="hint-line">↳ from ${escapeHtml(n.decrypted_from)}</p>` : "")
    + ((n.recipe || []).length ? `<p class="hint-line">recipe: ${n.recipe.map((r) => `<span class="badge badge-muted mono">${escapeHtml(r)}</span>`).join(" → ")}</p>` : "")
    + (fs.length ? fs.map((f) => `<div class="nested-finding"><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span>
        <span class="mono">${escapeHtml(f.tool)}/${escapeHtml(f.rule)}</span> ${escapeHtml(f.detail)}</div>`).join("") : `<p class="hint-line">No findings.</p>`)
    + `<div class="row" style="margin-top:8px;gap:6px;display:flex;flex-wrap:wrap">
        <button class="btn btn-ghost btn-sm" type="button" data-nt-list="${escapeHtml(n.filename || "")}">Show in the list (marks, files) ↓</button>
        ${n.view_id ? `<button class="btn btn-sm" type="button" data-nt-open="${escapeHtml(n.view_id)}">Open analysis ↗</button>` : ""}
        ${fileActions(n.stored_path)}</div>`;
  wireFileActions(el, _openCaseId);
}
function ntExtMenu(id) {
  const st = _ntreeState[id];
  const root = document.querySelector(`[data-ntree="${id}"]`);
  if (!root || !st.exts) return;
  root.querySelector("[data-nt-ext-list]").innerHTML = st.exts.map(([e, c]) =>
    `<label class="ntree-ext-row${st.hide.has(e) ? " off" : ""}"><input type="checkbox" data-nt-ext-cb="${escapeHtml(e)}"${st.hide.has(e) ? "" : " checked"}>
      <span class="mono">${escapeHtml(e)}</span><span class="ntree-ext-n">${c}</span></label>`).join("");
  const shown = st.exts.length - st.hide.size;
  root.querySelector("[data-nt-ext-count]").textContent = st.hide.size ? `(${shown}/${st.exts.length})` : `(${st.exts.length})`;
}
function ntMax(id, on) {
  const root = document.querySelector(`[data-ntree="${id}"]`);
  if (!root) return;
  root.classList.toggle("ntree-max", on);
  document.body.classList.toggle("ntree-max-open", on);
  const b = root.querySelector('[data-nt="max"]');
  if (b) b.textContent = on ? "⤡ Restore" : "⤢ Maximise";
  setTimeout(() => ntFit(id, 0.5), 60);
}
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  const m = document.querySelector(".ntree.ntree-max");
  if (m) ntMax(m.getAttribute("data-ntree"), false);
});
function wireNestedTree(scope) {
  scope.querySelectorAll("[data-ntree-mode]").forEach((b) => b.addEventListener("click", () => {
    const mode = b.getAttribute("data-ntree-mode");
    try { localStorage.setItem("dtx.nested.view", mode); } catch (e) { /* per-viewer convenience only */ }
    const box = b.closest(".nested-content") || scope;
    box.querySelectorAll("[data-ntree-mode]").forEach((x) => x.classList.toggle("on", x === b));
    box.querySelectorAll("[data-ntree-mode-view]").forEach((v) => { v.hidden = v.getAttribute("data-ntree-mode-view") !== mode; });
    box.querySelectorAll("[data-ntree]").forEach((t) => { const st = _ntreeState[t.getAttribute("data-ntree")]; if (st && !st.fitted) { st.z = 1; st.tx = 16; st.ty = 16; ntApply(t.getAttribute("data-ntree")); st.fitted = true; } });
  }));
  scope.querySelectorAll("[data-ntree]").forEach((root) => {
    const id = root.getAttribute("data-ntree");
    if (!_ntreeData[id] || root.dataset.wired) return;
    root.dataset.wired = "1";
    const fresh = !_ntreeState[id];   // re-rendered tabs keep the tree as it was left (open branches, zoom)
    if (fresh) { _ntreeState[id] = { z: 1, tx: 10, ty: 10 }; ntIndex(id); _ntreeState[id].open = new Set(); }
    ntExtMenu(id);
    ntRender(id);
    const st = _ntreeState[id];
    if (fresh && !root.closest("[hidden]")) { st.z = 1; st.tx = 16; st.ty = 16; ntApply(id); st.fitted = true; }
    if (!fresh && st.sel) ntDetail(id, st.sel);
    const view = root.querySelector("[data-nt-view]");
    let drag = null;
    view.addEventListener("pointerdown", (ev) => {
      if (ev.target.closest("[data-nt-tog]") || ev.button !== 0) return;
      drag = { x: ev.clientX, y: ev.clientY, tx: st.tx, ty: st.ty, moved: false };
      view.setPointerCapture(ev.pointerId);
    });
    view.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) { drag.moved = true; view.classList.add("grabbing"); }
      st.tx = drag.tx + dx; st.ty = drag.ty + dy; ntApply(id);
    });
    view.addEventListener("pointerup", (ev) => {
      const was = drag; drag = null; view.classList.remove("grabbing");
      if (!was || was.moved) return;
      const node = document.elementFromPoint(ev.clientX, ev.clientY)?.closest("[data-nt-node]");
      if (node) { st.sel = node.getAttribute("data-nt-node"); ntRender(id); ntDetail(id, st.sel); }
    });
    // wheel / two fingers move the tree; Ctrl (⌘) + wheel or a pinch zooms at the pointer
    view.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      if (ev.ctrlKey || ev.metaKey) {
        const r = view.getBoundingClientRect();
        ntZoomAt(id, ev.deltaY < 0 ? 1.12 : 1 / 1.12, ev.clientX - r.left, ev.clientY - r.top);
      } else {
        st.tx -= ev.shiftKey ? ev.deltaY : ev.deltaX; st.ty -= ev.shiftKey ? 0 : ev.deltaY; ntApply(id);
      }
    }, { passive: false });
    root.addEventListener("click", (ev) => {
      const tog = ev.target.closest("[data-nt-tog]");
      if (tog) {
        const k = tog.getAttribute("data-nt-tog");
        st.open.has(k) ? st.open.delete(k) : st.open.add(k);
        ntRender(id); return;
      }
      const act = ev.target.closest("[data-nt]");
      if (act) {
        const a = act.getAttribute("data-nt"), r = view.getBoundingClientRect();
        if (a === "zoom-in") ntZoomAt(id, 1.25, r.width / 2, r.height / 2);
        if (a === "zoom-out") ntZoomAt(id, 0.8, r.width / 2, r.height / 2);
        if (a === "fit") ntFit(id);
        if (a === "reset") { st.z = 1; st.tx = 10; st.ty = 10; ntApply(id); }
        if (a === "findings") { ntOpenFindings(st); ntRender(id); ntFit(id); }
        if (a === "expand") { st.open = new Set(Object.values(st.byKey).filter((n) => !n._group).map((n) => n._k)); ntRender(id); ntFit(id); }
        if (a === "collapse") { st.open = new Set(); ntRender(id); st.z = 1; st.tx = 16; st.ty = 16; ntApply(id); }
        if (a === "max") { ntMax(id, !root.classList.contains("ntree-max")); return; }
        if (a === "full") {
          if (document.fullscreenElement) document.exitFullscreen();
          else (root.requestFullscreen ? root.requestFullscreen() : Promise.reject()).then(() => setTimeout(() => ntFit(id), 120)).catch(() => ntMax(id, true));
        }
        return;
      }
      const ea = ev.target.closest("[data-nt-ext-all]");
      if (ea) {
        st.hide = ea.getAttribute("data-nt-ext-all") === "1" ? new Set() : new Set(st.exts.map(([e]) => e));
        ntExtMenu(id); ntRender(id); return;
      }
      const lst = ev.target.closest("[data-nt-list]");
      if (lst) {
        const box = root.closest(".nested-content");
        box.querySelector('[data-ntree-mode="list"]')?.click();
        const name = lst.getAttribute("data-nt-list");
        const card = [...box.querySelectorAll(".nested-card[data-nested-file]")].find((c) => c.getAttribute("data-nested-file") === name);
        if (card) { card.scrollIntoView({ block: "center", behavior: "smooth" }); card.classList.add("flash"); setTimeout(() => card.classList.remove("flash"), 1600); }
        return;
      }
      const op = ev.target.closest("[data-nt-open]");
      if (op) openComponents(_openCaseId, null, op.getAttribute("data-nt-open"));
    });
    root.addEventListener("change", (ev) => {
      const cb = ev.target.closest("[data-nt-ext-cb]");
      if (!cb) return;
      const e = cb.getAttribute("data-nt-ext-cb");
      cb.checked ? st.hide.delete(e) : st.hide.add(e);
      ntExtMenu(id); ntRender(id);
    });
    document.addEventListener("fullscreenchange", () => { if (document.fullscreenElement !== root) setTimeout(() => ntFit(id), 120); });
  });
}

function paneOle(ole) {
  const bits = [];
  if (ole.kind) bits.push(`kind: ${ole.kind}`);
  bits.push(ole.vba ? "VBA project present" : "no VBA storage");
  let html = `<p class="hint-line">${escapeHtml(bits.join(" · "))}</p>`;
  const md = ole.metadata || {};
  if (Object.keys(md).length) {
    html += `<h3 class="formats-title">Summary information</h3>`
      + table(["Property", "Value"], Object.entries(md).map(([k, v]) =>
        `<tr><td class="file">${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join(""));
  }
  const streams = ole.streams || [];
  if (streams.length) {
    html += `<h3 class="formats-title">Streams / storages (${streams.length})</h3>`
      + table(["Path"], streams.map((s) => `<tr><td class="mono">${escapeHtml(s)}</td></tr>`).join(""));
  }
  return html;
}

let _compState = { sections: [], active: null, header: "" };
let _openViewId = null;   // a nested child opened like a case (null = the case itself)

// Kind label of a nested child's own analysis, for its direct tab; null when
// it has none worth a tab (plain data, or a script already in the code tabs).
function childTabKind(n) {
  const name = (n.filename || "").toLowerCase();
  switch (n.kind) {
    case "binary": return n.format || (name.endsWith(".msi") ? "MSI" : "PE");
    case "pdf": return "PDF";
    case "ooxml": case "ole": return "Office";
    case "rtf": return "RTF";
    case "email": return "Email";
    case "shortcut": return "Shortcut";
    case "java": return "Java";
    case "onenote": return "OneNote";
    case "archive": return "Archive";
    case "other": {
      // a script with its own analysis (recovered from a compiled AutoIt blob, an installer…):
      // its code is not in the case's code tabs, so it gets a tab, named by its language
      const vm = n.view_modules || [];
      const code = { script: null, python: "Python", javascript: "JavaScript", powershell: "PowerShell",
                     vbscript: "VBScript", batch: "Batch" };
      const m = vm.find((x) => x in code);
      if (!m) return null;
      const items = (((n.code || {})[m] || {}).items) || [];
      return code[m] || (items[0] && items[0].kind) || "Script";
    }
    default: return null;
  }
}

// First-level children for direct tabs; a child without an analysis of its own (a carved
// compiled AutoIt blob, a decompressed layer) lends its place to the first descendants that
// have one, so the recovered script is one click away, not three levels down in Nested.
function directTabNodes(tree) {
  const out = [];
  const visit = (n, depth) => {
    if (n.view_id && (n.view_modules || []).length && childTabKind(n)) { out.push(n); return; }
    if ((n.view_modules || []).length || depth >= 3) return;   // (an empty view lends its place too)
    (n.children || []).forEach((c) => visit(c, depth + 1));
  };
  (tree || []).forEach((n) => visit(n, 0));
  return out;
}

function renderSubtabs() {
  // Keep the recursive Nested tree permanently visible above the analysis tabs.
  const nestedSection = _compState.sections.find((s) => s.id === "nested");
  const nestedPanel = nestedSection
    ? `<section class="nested-panel">
         <div class="nested-panel-heading">${subtabLabel(nestedSection.label)}</div>
         <div class="nested-content">${nestedSection.render ? nestedSection.render() : (nestedSection.html || "")}</div>
       </section>`
    : "";
  const bar = _compState.sections.filter((s) => s.id !== "nested").map((s) =>
    `<button class="subtab${s.id === _compState.active ? " is-active" : ""}" data-sub="${s.id}">${subtabLabel(s.label)}</button>`
  ).join("");
  const sec = _compState.sections.find((s) => s.id === _compState.active && s.id !== "nested")
    || _compState.sections.find((s) => s.id !== "nested") || {};
  if (_compState.active === "nested") _compState.active = sec.id || null;
  const pane = (sec.render ? sec.render() : sec.html) || "";
  const bodyEl = document.getElementById("comp-body");
  const header = _compState.header ? `<div class="comp-header">${_compState.header}</div>` : "";
  const findBar = `<div class="code-find">
      <input id="code-find-input" type="search" autocomplete="off" spellcheck="false"
             placeholder="🔍 Find in code — VBA, JavaScript, formulas, decoded…" value="${escapeHtml(_compState.search || "")}">
      <span id="code-find-count" class="hint-line"></span>
      <button class="btn btn-ghost btn-sm" id="code-find-prev" type="button" title="Previous match">↑</button>
      <button class="btn btn-ghost btn-sm" id="code-find-next" type="button" title="Next match">↓</button>
    </div>`;
  bodyEl.innerHTML = `${header}${findBar}${nestedPanel}<div class="subtabs">${bar}</div><div class="subpane">${pane}</div>`;
  bodyEl.querySelectorAll(".subtab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sec2 = _compState.sections.find((s) => s.id === btn.getAttribute("data-sub")) || {};
      if (sec2.openView) { openComponents(_openCaseId, null, sec2.openView); return; }
      _compState.active = btn.getAttribute("data-sub");
      renderSubtabs();
    });
  });
  bodyEl.querySelectorAll("[data-fview]").forEach((btn) => {
    btn.addEventListener("click", () => {
      _findingsView = btn.getAttribute("data-fview");
      renderSubtabs();
    });
  });
  bodyEl.querySelectorAll("[data-open-view]").forEach((btn) => {
    btn.addEventListener("click", () => openComponents(_openCaseId, null, btn.getAttribute("data-open-view")));
  });
  // Wire the mark controls present in the active pane (Findings / YARA) and
  // keep the in-memory findings in sync so other panes show the new mark.
  wireMarks(bodyEl, _openCaseId, (fid, mark, verdict) => {
    [...(_compState.findings || []), ...(_compState.triage || [])].forEach((f) => { if (f.id === fid) f.mark = mark; });
    refreshVerdict(verdict);
  });
  wireFileActions(bodyEl, _openCaseId);
  wireAddMarks(bodyEl, _openCaseId);
  wirePivots(bodyEl);
  wireIocs(bodyEl);
  wireFindingGroups(bodyEl);
  wireNet(bodyEl, _openCaseId);
  wireUnlock(bodyEl, _openCaseId);
  wireFind(bodyEl);
  wireInnerTabs(bodyEl);
  wireCodeExplorers(bodyEl, _openCaseId);
  wireDotnetDecompile(bodyEl, _openCaseId);
  wireRegistry(bodyEl, _openCaseId);
  wireNestedTree(bodyEl);
  applyFind();
}

// --- "Find in code" (lupa) --------------------------------------------------
// Searches the code the parsers extracted (VBA, JavaScript, formulas, decoded
// strings...). Matches in the open sub-tab are highlighted and navigable; the
// other code tabs get a count badge so the analyst can see where else it hits.
let _findMarks = [];
let _findIndex = -1;
let _findTotal = 0;
let _findTimer = null;

function findCorpus() {
  if (_compState.corpus) return _compState.corpus;
  const tmp = document.createElement("div");
  const corpus = {};
  (_compState.sections || []).forEach((s) => {
    let html = s.html;
    if (!html && s.render) { try { html = s.render(); } catch (e) { html = ""; } }
    tmp.innerHTML = html || "";
    corpus[s.id] = (tmp.textContent || "").toLowerCase();
  });
  _compState.corpus = corpus;
  return corpus;
}

function _countIn(text, ql) {
  if (!ql) return 0;
  let n = 0, i = text.indexOf(ql);
  while (i >= 0) { n++; i = text.indexOf(ql, i + ql.length); }
  return n;
}

function _findQuery() {
  const q = (_compState.search || "").trim();
  return q.length >= 2 ? q.toLowerCase() : "";
}

function clearFindMarks(root) {
  root.querySelectorAll("mark.find-hit").forEach((m) => {
    const parent = m.parentNode;
    parent.replaceChild(document.createTextNode(m.textContent), m);
    parent.normalize();
  });
}

function highlightContainer(el, ql, out) {
  const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, null);
  const nodes = [];
  let n;
  while ((n = walker.nextNode())) nodes.push(n);
  nodes.forEach((node) => {
    const text = node.nodeValue;
    const lower = text.toLowerCase();
    let idx = lower.indexOf(ql);
    if (idx < 0) return;
    const frag = document.createDocumentFragment();
    let pos = 0;
    while (idx >= 0) {
      if (idx > pos) frag.appendChild(document.createTextNode(text.slice(pos, idx)));
      const mark = document.createElement("mark");
      mark.className = "find-hit";
      mark.textContent = text.slice(idx, idx + ql.length);
      frag.appendChild(mark);
      out.push(mark);
      pos = idx + ql.length;
      idx = lower.indexOf(ql, pos);
    }
    if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
    node.parentNode.replaceChild(frag, node);
  });
}

function updateFindBadges(ql) {
  const corpus = ql ? findCorpus() : {};
  document.querySelectorAll("#comp-body .subtab").forEach((btn) => {
    const id = btn.getAttribute("data-sub");
    let badge = btn.querySelector(".find-badge");
    const count = ql ? _countIn(corpus[id] || "", ql) : 0;
    if (count > 0) {
      if (!badge) { badge = document.createElement("span"); badge.className = "find-badge"; btn.appendChild(badge); }
      badge.textContent = count;
    } else if (badge) { badge.remove(); }
  });
}

function setFindCount() {
  const el = document.getElementById("code-find-count");
  if (!el) return;
  if (!_findQuery()) { el.textContent = ""; return; }
  if (_findMarks.length) {
    el.textContent = `${_findIndex + 1}/${_findMarks.length} here`
      + (_findTotal > _findMarks.length ? ` · ${_findTotal} in all tabs` : "");
  } else {
    el.textContent = _findTotal ? `0 here · ${_findTotal} in other tabs` : "no matches";
  }
}

// "▶ Run in Dynamic" at the top of a case (when the Dynamic tab is on): its run is set up there, as the
// case's dropper script does it when it is one
async function dynCaseButton(line, id) {
  const on = (await fetch("/api/dynamic/enabled").then((r) => r.json()).catch(() => ({}))).enabled;
  if (!on || _openCaseId !== id || line.querySelector("[data-dyn-open]")) return;
  const p = (await fetch(`/api/dynamic/plan/${encodeURIComponent(id)}`).then((r) => (r.ok ? r.json() : {})).catch(() => ({}))).plan;
  const b = document.createElement("button");
  b.className = "btn btn-primary btn-sm dyn-case-btn"; b.type = "button"; b.dataset.dynOpen = "";
  b.textContent = p ? "▶ Run in Dynamic (as the dropper does)" : "▶ Run in Dynamic";
  b.title = p ? `${p.why}` : "Open this case in the Dynamic tab, ready to run";
  line.append(" ", b);
}

// "Run in Dynamic" from a script's resolution or the case header: the Dynamic tab with this case and the run as the script does it
document.addEventListener("click", (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-dyn-open]");
  if (!b || !_openCaseId) return;
  DYN.pick = _openCaseId; DYN.pickedNow = true;
  showTab("dynamic");
  dynPane("run");
  loadDynamic();
});

// "go to it in Nested": the payloads carved from registry values (and anything else naming a nested file)
document.addEventListener("click", (ev) => {
  const a = ev.target.closest && ev.target.closest("[data-goto-nested]");
  if (!a) return;
  ev.preventDefault();
  const name = a.getAttribute("data-goto-nested");
  const card = [...document.querySelectorAll(".nested-card[data-nested-file]")].find((c) => c.getAttribute("data-nested-file") === name);
  if (!card) { a.title = "Not in Nested yet: re-run the analysis"; a.classList.add("muted"); return; }
  for (let p = card.parentElement; p; p = p.parentElement) if (p.tagName === "DETAILS") p.open = true;
  card.scrollIntoView({ block: "center", behavior: "smooth" });
  card.classList.add("flash");
  setTimeout(() => card.classList.remove("flash"), 1600);
});

function focusFindMark() {
  _findMarks.forEach((m, i) => m.classList.toggle("current", i === _findIndex));
  const m = _findMarks[_findIndex];
  if (m) m.scrollIntoView({ block: "center", behavior: "smooth" });
  setFindCount();
}

function applyFind() {
  const sub = document.querySelector("#comp-body .subpane");
  if (!sub) return;
  clearFindMarks(sub);
  _findMarks = []; _findIndex = -1;
  const ql = _findQuery();
  updateFindBadges(ql);
  if (!ql) { _findTotal = 0; setFindCount(); return; }
  _findTotal = (() => { const c = findCorpus(); let t = 0; Object.keys(c).forEach((k) => { t += _countIn(c[k], ql); }); return t; })();
  sub.querySelectorAll("pre, .mono, code").forEach((el) => highlightContainer(el, ql, _findMarks));
  _findMarks.forEach((m) => {
    let d = m.closest("details");
    while (d) { d.open = true; d = d.parentElement ? d.parentElement.closest("details") : null; }
  });
  if (_findMarks.length) { _findIndex = 0; focusFindMark(); } else { setFindCount(); }
}

function stepFind(dir) {
  if (!_findMarks.length) return;
  _findIndex = (_findIndex + dir + _findMarks.length) % _findMarks.length;
  focusFindMark();
}

function wireFind(root) {
  const input = root.querySelector("#code-find-input");
  if (!input) return;
  input.addEventListener("input", () => {
    _compState.search = input.value;
    clearTimeout(_findTimer);
    _findTimer = setTimeout(applyFind, 150);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); stepFind(e.shiftKey ? -1 : 1); }
  });
  const next = root.querySelector("#code-find-next");
  const prev = root.querySelector("#code-find-prev");
  if (next) next.addEventListener("click", () => stepFind(1));
  if (prev) prev.addEventListener("click", () => stepFind(-1));
}

async function openComponents(analysisId, keepTab, viewId) {
  showTab("components");
  _openCaseId = analysisId;
  _openViewId = viewId || null;
  const caseLine = document.getElementById("comp-case");
  const summary = document.getElementById("comp-summary");
  const bodyEl = document.getElementById("comp-body");
  caseLine.textContent = "Loading…";
  summary.textContent = "";
  bodyEl.innerHTML = "";
  try {
    const url = viewId
      ? `/api/cases/${encodeURIComponent(analysisId)}/nested/${encodeURIComponent(viewId)}/components`
      : `/api/cases/${encodeURIComponent(analysisId)}/components`;
    const d = await fetch(url).then((r) => r.json());
    caseLine.innerHTML = viewId
      // a nested child opened like a case: breadcrumb back to the case
      ? `<button class="btn btn-ghost btn-sm" type="button" data-back-case="${escapeHtml(analysisId)}">← Back to case</button>
         <span class="mono">${escapeHtml(analysisId)}</span> › Nested › <b>${escapeHtml(d.chain || d.filename || "")}</b>
         <span class="badge badge-muted">nested ${escapeHtml(d.kind || "")}</span>`
      : `Case <span class="mono">${escapeHtml(d.analysis_id)}</span> · ${escapeHtml(d.filename || "")} · state: ${escapeHtml(d.state || "")}`;
    const back = caseLine.querySelector("[data-back-case]");
    if (back) back.addEventListener("click", (e) => { e.preventDefault(); openComponents(analysisId, "nested"); });
    if (!viewId) dynCaseButton(caseLine, analysisId);
    const mods = d.modules || {};
    const ooxml = mods.ooxml;
    const sem = mods.word || mods.excel || mods.powerpoint;
    const ole = mods.oletools;
    const crypto = mods.msoffcrypto;
    const xlm = mods.xlmdeobf;
    const didier = mods.didier;
    const embed = mods.embedscan || (mods.officemalscanner || {}).own
      || (mods.rtf && mods.rtf.embedscan ? { ...mods.rtf.embedscan, carved: mods.rtf.carved } : null);   // RTF objects
    const email = mods.email;
    const pdf = mods.pdf;
    const oleLegacy = mods.ole;
    let nested = mods.nested;
    const iocs = d.iocs;
    const rtf = mods.rtf;
    if (!Object.keys(mods).length) {
      bodyEl.innerHTML = `<p class="hint-line">No component analysis for this case yet.</p>`;
      return;
    }
    // Prefer the server's consolidated findings (stable ids + marks);
    // fall back to the client-side collector for older cases.
    const findings = (d.findings && d.findings.length) ? d.findings : collectFindings(mods, ooxml);
    _manualByKey = {};
    findings.filter((f) => f.source === "manual").forEach((f) => {
      _manualByKey[manualKey(f.rule.replace(/^manual:/, ""), f.location || "", f.detail)] = f;
    });
    const ni = (iocs && iocs.counts && iocs.counts.total) || 0;
    let compLabel;
    if (viewId) compLabel = `nested ${d.kind || "file"}`;
    else if (email) compLabel = `${email.hop_count || 0} hops · ${email.attachment_count || 0} attachments`;
    else if (pdf) compLabel = `${pdf.page_count || 0} pages · ${(pdf.embedded || []).length} embedded`;
    else if (rtf) compLabel = `RTF · ${(rtf.objects || []).length} objects · ${(rtf.fields || []).length} fields`;
    else if (oleLegacy) compLabel = `${oleLegacy.kind || "ole"} · ${(oleLegacy.streams || []).length} streams`;
    else if (mods.file && !mods.javascript) compLabel = `${mods.file.detected_name || mods.file.detected_mime || "file"}`;
    else if (mods.archive) compLabel = `${(mods.archive.entries || []).filter((e) => e.stored_path).length} archive entries`;
    else if (!ooxml && mods.javascript) compLabel = `${(mods.javascript.scripts || []).length} script(s)`;
    else compLabel = `${(ooxml && ooxml.counts && ooxml.counts.components) || 0} parts`;
    summary.textContent = `${compLabel} · ${findings.length} findings · ${ni} IOCs`;
    summary.className = "status " + (findings.length ? "bad-text" : "ok-text");

    // Build only the sub-tabs that have content.
    const sections = [];
    const headerHtml = verdictCard(d.verdict) + isolationLine(d.isolation) + lockBanner(mods) + (email ? hopsTable(email) : "");
    const loud = findings.filter((f) => !f.silenced).length;
    sections.push({ id: "findings", label: `Findings (${loud}${loud < findings.length ? ` + ${findings.length - loud} silenced` : ""})`, render: () => paneFindings(findings, null, { behaviours: d.behaviours }) });
    sections.push({ id: "iocs", label: `IOCs (${ni})`, html: paneIocs(iocs, mods.netcheck) });
    if (d.attack && (d.attack.techniques || []).length) {
      sections.push({ id: "attack", label: `ATT&CK (${d.attack.techniques.length})`, html: paneAttack(d.attack, viewId ? "" : analysisId) });
    }
    if (mods.devpkg) sections.push({ id: "devpkg", label: `Package (${mods.devpkg.label})`, html: paneDevpkg(mods.devpkg) });
    const dsim = mods.domainsim || {};
    if ((dsim.matches || []).length) {
      sections.push({ id: "lookalikes", label: `Look-alike domains (${dsim.matches.length})`, html: paneDomainSim(dsim) });
    }
    if (mods.netcheck && (mods.netcheck.checks || []).length) {
      sections.push({ id: "checks", label: `Checks (${mods.netcheck.checks.length})`, html: paneChecks(analysisId, mods.netcheck) });
    }
    if (email) {
      const v = (mods.mailrules || {}).verdict;
      if (v) sections.push({ id: "verdict", label: `E-mail verdict: ${v.verdict}`, html: emailVerdictBox(mods.mailrules) + emailRuleMatches(mods.mailrules) });
      sections.push({ id: "auth", label: "Authentication", html: paneAuth(email, mods.mailrules) });
      const ch = email.chain || {};
      if ((ch.messages || []).length) {
        sections.push({ id: "chain", label: `Chain (${ch.count || 1}${ch.changes ? ` · ${ch.changes} change${ch.changes === 1 ? "" : "s"}` : ""})`, html: paneEmailChain(email, mods.mailrules) });
      }
      sections.push({ id: "headers", label: `Headers (${(email.headers || []).length})`, html: paneEmailHeaders(email) });
      sections.push({ id: "attachments", label: `Attachments (${email.attachment_count || 0})`, html: paneAttachments(email, nested) });
      sections.push({ id: "body", label: "Body", html: paneEmailBody(email, mods.mailrules) });
    }
    if (mods.file) {
      sections.push({ id: "file", label: "File", html: paneFile(mods.file, mods.content) });
    }
    if (mods.html) {
      const h = mods.html;
      sections.push({ id: "html", label: `HTML${(h.victims || []).length ? " · victim" : ""} (${(h.forms || []).length} form${(h.forms || []).length === 1 ? "" : "s"})`,
                      html: paneHtml(h) });
    }
    if (mods.qr && (mods.qr.codes || []).length) {
      sections.push({ id: "qr", label: `QR (${mods.qr.codes.length})`, html: paneQr(mods.qr) });
    }
    if (mods.archive) {
      sections.push({ id: "archive", label: `Archive (${(mods.archive.entries || []).filter((e) => e.stored_path).length})`, html: paneArchive(mods.archive) });
    }
    if (oleLegacy) {
      sections.push({ id: "ole", label: "OLE", html: paneOle(oleLegacy) });
    }
    if (rtf) {
      sections.push({ id: "rtfobjects", label: `Objects (${(rtf.objects || []).length})`, html: paneRtfObjects(rtf) });
      sections.push({ id: "rtfstructure", label: "Structure", html: paneRtfStructure(rtf) });
      sections.push({ id: "rtftext", label: `Text & fields (${(rtf.fields || []).length})`, html: paneRtfText(rtf) });
      sections.push({ id: "rtfmeta", label: "Metadata", html: paneRtfMeta(rtf) });
    }
    if (pdf) {
      sections.push({ id: "pdf", label: "PDF", html: panePdf(pdf) });
      if (mods.pdftools) {
        const nqr = (mods.pdftools.qr || []).length;
        sections.push({ id: "pdftools", label: nqr ? `PDF tools (${nqr} QR)` : "PDF tools", html: panePdfTools(mods.pdftools) });
      }
      sections.push({ id: "pdfmeta", label: "Metadata", html: panePdfMeta(pdf) });
      sections.push({ id: "embedded", label: `Embedded (${(pdf.embedded || []).length})`, html: panePdfEmbedded(pdf) });
      sections.push({ id: "pdftext", label: "Text", html: `<pre class="text-sample">${escapeHtml((pdf.text_sample || "").slice(0, 8000)) || "(no text)"}</pre>` });
    }
    const netTrees = ((mods.netcheck && mods.netcheck.checks) || []).flatMap((c) =>
      [c.nested, ...(c.submissions || []).map((s) => s.nested)].filter((n) => n && (n.tree || []).length)
        .flatMap((n) => n.tree.map((t) => Object.assign({}, t, { filename: `${t.filename}  ← ${c.target}` }))));
    if (netTrees.length) {
      const base = nested || { tree: [], counts: {} };
      const merged = { tree: (base.tree || []).concat(netTrees), counts: Object.assign({}, base.counts) };
      merged.counts.nodes = (merged.counts.nodes || (base.tree || []).length) + netTrees.length;
      nested = merged;
    }
    // Nested is a permanent navigation entry, even when this case has no
    // recursively extracted children. Keep it separate from the analysis sub-tabs.
    const nestedTree = (nested && nested.tree) || [];
    const nestedCount = (nested && nested.counts && nested.counts.nodes) || nestedTree.length;
    sections.push({
      id: "nested",
      label: `Nested (${nestedCount})`,
      html: nestedTree.length ? paneNested(nested, { tree: true, rootName: d.chain || d.filename || "" }) : `<p class="hint-line">No nested files were extracted for this analysis.</p>`
    });
    if (nestedTree.length && !viewId) {
      // a direct tab per FIRST-level child that has its own analysis
      // (deeper ones: "Open analysis" in the Nested tree)
      // same file name twice: say which one by its folder
      const kids = directTabNodes(nestedTree);
      const seen = {};
      kids.forEach((n) => { seen[n.filename] = (seen[n.filename] || 0) + 1; });
      kids.forEach((n) => {
        const dir = seen[n.filename] > 1 ? ((n.member || n.stored_path || "").replace(/\\/g, "/").split("/").slice(-2, -1)[0] || "") : "";
        sections.push({ id: `child-${n.view_id}`, label: `${childTabKind(n)} · ${n.filename}${dir ? ` · ${dir}` : ""}`,
                        openView: n.view_id });
      });
    }
    const yara = mods.yara;
    if (yara && yara.rule_count) {
      sections.push({ id: "yara", label: `YARA (${yara.match_count || 0})`, render: () => paneYara(yara, d.yara_findings || findings, analysisId, d.filename) });
    }
    const nRes = RES_LANG.reduce((a, k) => a + ((mods[k] || {}).scripts || []).filter((sc) => resolutionCount(sc.resolution)).length, 0);
    if (nRes) {
      sections.push({ id: "resolution", label: `Resolution (${nRes})`, html: paneResolution(mods) });
    }
    const jsm = mods.javascript;
    if (jsm && (jsm.scripts || []).length) {
      sections.push({ id: "javascript", label: `JavaScript (${jsm.scripts.length})`, html: paneJavascript(jsm) });
    }
    const psm = mods.powershell;
    if (psm && (psm.scripts || []).length) {
      sections.push({ id: "powershell", label: `PowerShell (${psm.scripts.length})`,
        html: paneCodeLanguage(psm, { label: "PowerShell", noun: "command", src: "powershell", markKind: "ps_hit" }) });
    }
    const vbsm = mods.vbscript;
    if (vbsm && (vbsm.scripts || []).length) {
      sections.push({ id: "vbscript", label: `VBScript (${vbsm.scripts.length})`,
        html: paneCodeLanguage(vbsm, { label: "VBScript", noun: "script", src: "vbscript", markKind: "vbs_hit" }) });
    }
    const batm = mods.batch;
    if (batm && (batm.scripts || []).length) {
      sections.push({ id: "batch", label: `Batch (${batm.scripts.length})`,
        html: paneCodeLanguage(batm, { label: "Batch", noun: "script", src: "batch", markKind: "bat_hit" }) });
    }
    const pym = mods.python;
    if (pym && (pym.scripts || []).length) {
      sections.push({ id: "python", label: `Python (${pym.scripts.length})`,
        html: paneCodeLanguage(pym, { label: "Python", noun: "module", src: "python", markKind: "py_hit" }) });
    }
    const gsm = mods.script;
    if (gsm && (gsm.scripts || []).length) {
      const langs = [...new Set(gsm.scripts.map((x) => x.kind).filter(Boolean))];
      sections.push({ id: "script", label: `${langs.length === 1 ? langs[0] : "Scripts"} (${gsm.scripts.length})`,
        html: paneCodeLanguage(gsm, { label: langs.join(" / ") || "Script", noun: "script", src: "script", markKind: "script_hit" }) });
    }
    const gom = mods.golang;
    if (gom && (gom.objects || []).some((o) => (o.result || {}).state && (o.result || {}).state !== "Not detected")) {
      const n = (gom.counts || {}).go || 0;
      sections.push({ id: "golang", label: `Go (${n})`, html: paneGo(gom) });
    }
    const dnm = mods.dotnet;
    if (dnm && (dnm.objects || []).some((o) => o.result && !o.result.error)) {
      sections.push({ id: "dotnet", label: `.NET (${dnm.objects.filter((o) => o.result && !o.result.error).length})`, html: paneDotnet(dnm) });
    }
    const cdm = mods.code;
    if (cdm && (cdm.objects || []).some((o) => cxOk(o.code))) {
      const n = cdm.objects.filter((o) => cxOk(o.code)).length;
      sections.push({ id: "code", label: `Code (${n})`, html: paneCode(cdm) });
    }
    const rgm = mods.registry;
    if (rgm && rgm.status === "ok") {
      sections.push({ id: "registry", label: `Registry (${(rgm.findings || []).length})`,
        html: paneRegistry(rgm, findings.filter((f) => f.source === "registry")) });
    } else if (rgm) {                     // a hive / .reg that could not be loaded: say why, never hide it
      sections.push({ id: "registry", label: "Registry ⚠", html: `<p class="hint-line">The registry data of this case
        could not be loaded: <span class="mono">${escapeHtml(rgm.error || rgm.status || "unknown error")}</span>.</p>
        <p class="hint-line">Restart DocuTraceX with <span class="mono">python run.py</span> (it installs the missing
        packages into the portable Python, or run <span class="mono">python scripts/setup_portable_python.py</span>)
        and use <b>Re-run · Full case</b>.</p>` });
    }
    const mdm = mods.memdump;
    if (mdm && mdm.status === "ok") {
      sections.push({ id: "memdump", label: `Memory dump (${(mdm.carved || []).length})`, html: paneMemdump(mdm) });
    }
    const pim = mods.pyinstaller;
    if (pim && pim.is_pyinstaller) {
      sections.push({ id: "pyinstaller", label: "PyInstaller", html: panePyinstaller(pim) });
    }
    const onm = mods.onenote;
    if (onm && onm.is_onenote) {
      sections.push({ id: "onenote", label: `OneNote (${(onm.embedded || []).length})`, html: paneOnenote(onm) });
    }
    const jvm = mods.java;
    if (jvm && (jvm.kind || (jvm.scripts || []).length || (jvm.findings || []).length)) {
      const n = (jvm.classes || 0) + (jvm.jsp || 0);
      sections.push({ id: "java", label: n ? `Java (${n})` : "Java", html: paneJava(jvm) });
    }
    const scm = mods.shortcut;
    if (scm && (scm.items || []).length) {
      sections.push({ id: "shortcut", label: `${calendarOnly(scm) ? "Invitation" : "Shortcut"} (${scm.items.length})`, html: paneShortcut(scm) });
    }
    const msim = mods.msi;
    if (msim && (msim.items || []).length) {
      const k0 = (msim.items[0] || {}).kind;
      const isBin = k0 === "pe" || k0 === "native";
      // the generic File record lives inside Binary as its first analysis tab
      const fileIdx = isBin ? sections.findIndex((x) => x.id === "file") : -1;
      if (fileIdx >= 0) sections.splice(fileIdx, 1);
      sections.push({ id: "msi", label: isBin ? "Binary" : `MSI (${((msim.items[0] || {}).tables || []).length} tables)`,
        html: paneMsi(msim, isBin ? mods.file : null) });
    }
    const vbat = mods.vbatools;
    const vmon = mods.vipermonkey;
    if ((ole && ole.tools && ole.tools.olevba && ole.tools.olevba.macros) || vmon) {
      const nAct = vmon ? (vmon.actions || []).length : 0;
      sections.push({ id: "vba", label: vmon ? `VBA (${nAct} emulated)` : "VBA", html: paneVba(ole, vbat, vmon) });
    }
    if (ole || crypto || (xlm && xlm.available) || vbat) {
      sections.push({ id: "tools", label: "Tools", html: paneTools(ole, crypto, xlm, vbat) });
    }
    if (didier && didier.available) sections.push({ id: "didier", label: "Didier", html: paneDidier(didier) });
    if (embedHits(embed)) sections.push({ id: "embed", label: "Shellcode / embedded", html: paneEmbed(embed) });
    if (!rtf && (sem || (ole && ole.available) || (xlm && xlm.xlm_macros))) {
      sections.push({ id: "metadata", label: "Metadata", html: paneMetadata(sem, ole, mods.officerules) });
      sections.push({ id: "content", label: "Content", html: paneContent(sem, ole, xlm) });
    }
    if (ooxml) {
      sections.push({ id: "relationships", label: `Relationships (${(ooxml.relationships || []).length})`, html: paneRelationships(ooxml.relationships) });
      sections.push({ id: "parts", label: `Parts (${(ooxml.components || []).length})`, html: paneParts(ooxml.components) });
      if ((ooxml.extracted || []).length) {
        sections.push({ id: "extracted", label: `Extracted (${ooxml.extracted.length})`, html: paneExtracted(ooxml.extracted) });
      }
    }
    // Rebuild the Findings pane now that all sub-tabs exist, so each "↗ view"
    // pivot points at a tab that is actually present for this case.
    const ids = sections.map((s) => s.id);
    const fIdx = sections.findIndex((s) => s.id === "findings");
    const fctx = { filename: d.filename, kind: viewId ? d.kind : "", tree: (nested && nested.tree) || [], behaviours: d.behaviours };
    _ftreeChains = collectChains(fctx.tree);
    if (fIdx >= 0) sections[fIdx].render = () => paneFindings(findings, ids, fctx);
    const active = keepTab && sections.some((x) => x.id === keepTab) ? keepTab : sections[0].id;
    _compState = { sections, active, header: headerHtml, findings, triage: [...(d.yara_findings || []), ...(d.ml_findings || [])] };
    renderSubtabs();
    if (viewId) {
      // re-runs act on the whole case: offered from the case view only
      const act = document.getElementById("comp-actions");
      if (act) act.innerHTML = `<span class="hint-line">Nested file — analysed as part of the case. Re-run from the case view.</span>`;
    } else {
      renderRerun(analysisId, d);
    }
  } catch (err) {
    bodyEl.innerHTML = `<p class="hint-line">Could not load components.</p>`; console.error("components", err);
  }
}

// Re-run control: whole case, or one module in isolation (marks preserved).
function renderRerun(analysisId, d) {
  const el = document.getElementById("comp-actions");
  if (!el) return;
  const ran = ((d.modules && Object.keys(d.modules)) || []).filter((m) => !["iocs", "netcheck"].includes(m));
  if (!ran.includes("yara")) ran.push("yara");  // YARA runs only on demand
  const opts = ['<option value="full">Full case</option>']
    .concat(ran.map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`)).join("");
  el.innerHTML = `<span class="hint-line">Re-run:</span>
    <select id="rerun-target">${opts}</select>
    <button id="rerun-btn" class="btn btn-ghost btn-sm" type="button">Re-run</button>
    <span id="rerun-status" class="hint-line"></span>`;
  document.getElementById("rerun-btn").addEventListener("click", async () => {
    const target = document.getElementById("rerun-target").value;
    const body = target === "full" ? {} : { module: target };
    document.getElementById("rerun-status").textContent = "Queued…";
    try {
      await fetch(`/api/cases/${encodeURIComponent(analysisId)}/rerun`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      startTaskPoller();
      // Refresh this view when the queue drains.
      setTimeout(() => openComponents(analysisId), 1200);
    } catch (err) {
      document.getElementById("rerun-status").textContent = "Could not queue re-run.";
    }
  });
}

// --- Tasks view --------------------------------------------------------------
const TASK_STATE_CLS = {
  queued: "muted", running: "warn", cancelling: "warn", cancelled: "muted",
  completed: "ok", failed: "bad",
};
const TASK_ACTIVE = new Set(["queued", "running", "cancelling"]);
let _tasksPoll = null;

function taskProgress(t) {
  if (TASK_ACTIVE.has(t.state)) {
    // the step being run now (live), e.g. "● nested: recursive scan…"
    const run = [...(t.steps || [])].reverse().find((s) => s.status === "running" || s.status === "queued");
    if (t.state === "queued" && t.background)          // waiting for a free FLOSS / capa slot
      return `<span class="spin" aria-label="waiting">●</span> waiting${run && run.detail ? ` — ${escapeHtml(run.detail)}` : ""}`;
    const now = t.state === "running" && t.phase && !["analyzing", "network check", "queued"].includes(t.phase)
      ? escapeHtml(t.phase.split(" · ")[0].slice(0, 60)) + (run && run.detail ? ` — ${escapeHtml(run.detail)}` : "")
      : "working";
    return t.progress == null
      ? `<span class="spin" aria-label="working">●</span> ${now}`
      : `${Math.round(t.progress * 100)}%`;
  }
  return "—";
}

const STEP_STATE_CLS = {
  ok: "ok", ok_with_findings: "warn", error: "bad", unavailable: "muted", skipped: "muted", running: "warn",
  queued: "muted", cancelled: "muted",
};

// Steps whose per-child / per-object rows the user expanded ("taskId|step"):
// the poller re-renders the list every few seconds and must not collapse them.
const _openSubsteps = new Set();
// Tasks the user opened or closed by hand (id -> open), kept across re-renders;
// by default a task is open while active.
const _openTasks = new Map();

function substepRows(s, key) {
  const subs = s.substeps || [];
  if (!subs.length) return "";
  const open = _openSubsteps.has(key);
  const slow = subs.reduce((a, b) => ((b.duration_s || 0) > (a.duration_s || 0) ? b : a), subs[0]);
  const toggle = `<tr class="substep-toggle"><td colspan="4">
      <button class="btn btn-ghost btn-sm" type="button" data-substeps="${escapeHtml(key)}">${open ? "▾" : "▸"} ${subs.length} ${s.step.startsWith("nested") ? "child(ren)" : subs.every((c) => c.kind === "tool") ? "tool(s)" : "object(s)"}</button>
      <span class="hint-line">slowest: <span class="mono">${escapeHtml(slow.name || "")}</span> ${fmtDuration(slow.duration_s)}${slow.slowest_tool ? ` (${escapeHtml(slow.slowest_tool)} ${fmtDuration(slow.slowest_tool_s)})` : ""}</span>
    </td></tr>`;
  if (!open) return toggle;
  return toggle + subs.map((c) => {
    const cls = STEP_STATE_CLS[c.status] || "muted";
    const extra = [];
    if (c.kind) extra.push(escapeHtml(c.kind));
    if (c.findings) extra.push(`${c.findings} finding(s)`);
    if (c.children) extra.push(`${c.children} child(ren)`);
    if (c.slowest_tool) extra.push(`slowest tool: ${escapeHtml(c.slowest_tool)} ${fmtDuration(c.slowest_tool_s)}`);
    if (c.own_s != null && c.children) extra.push(`own ${fmtDuration(c.own_s)}`);
    if (c.detail) extra.push(escapeHtml(c.detail));
    const indent = 14 + 16 * Math.max(0, (c.depth || 1) - 1);
    const label = (c.depth || 1) > 1 ? c.chain || c.name : c.name;
    return `<tr class="substep">
      <td style="padding-left:${indent}px" title="${escapeHtml(c.chain || "")}"><span class="mono">↳ ${escapeHtml(label || "")}</span></td>
      <td><span class="badge badge-${cls}">${escapeHtml(c.status || "")}</span></td>
      <td class="mono">${fmtDuration(c.duration_s)}</td>
      <td class="hint-line">${extra.join(" · ")}</td>
    </tr>`;
  }).join("");
}

function stepsTable(steps, taskId) {
  if (!steps || !steps.length) return `<p class="hint-line">No sub-steps recorded.</p>`;
  const rows = steps.map((s, i) => {
    const cls = STEP_STATE_CLS[s.status] || "muted";
    const extra = [];
    if (s.findings != null) extra.push(`${s.findings} finding(s)`);
    if (s.iocs != null) extra.push(`${s.iocs} IOC(s)`);
    if ((s.status === "running" || s.status === "queued") && s.detail) extra.push(`<b>${escapeHtml(s.detail)}</b>`);
    if (s.note) extra.push(escapeHtml(s.note));
    return `<tr>
      <td>${escapeHtml(s.step)}</td>
      <td><span class="badge badge-${cls}">${escapeHtml(s.status)}</span></td>
      <td class="mono">${s.duration_s != null ? fmtDuration(s.duration_s)
        : ((s.status === "running" || s.status === "queued") && s.started_utc ? `<span data-elapsed-from="${escapeHtml(s.started_utc)}">${fmtDuration(elapsedSince(s.started_utc))}</span>` : "")}</td>
      <td class="hint-line">${extra.join(" · ")}</td>
    </tr>${substepRows(s, `${taskId || ""}|${i}|${s.step}`)}`;
  }).join("");
  return table(["Sub-step (tool executed)", "Status", "Time", "Result"], rows);
}

function fmtDuration(sec) {
  if (sec == null || isNaN(sec)) return "";
  sec = Math.max(0, Number(sec));
  if (sec < 10) return `${sec.toFixed(1)}s`;
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = Math.floor(sec % 60);
  return h ? `${h}h ${m}m ${s}s` : (m ? `${m}m ${s}s` : `${s}s`);
}

function elapsedSince(iso) {
  const t = Date.parse(iso);
  return isNaN(t) ? null : (Date.now() - t) / 1000;
}

function fmtWhen(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  const p = (n) => String(n).padStart(2, "0");
  const today = new Date().toDateString() === d.toDateString();
  return (today ? "" : `${p(d.getDate())}/${p(d.getMonth() + 1)} `) + `${p(d.getHours())}:${p(d.getMinutes())}`;
}

// Live "running for…" counters in the Tasks tab (cheap: only existing spans).
setInterval(() => {
  document.querySelectorAll("[data-elapsed-from]").forEach((el) => {
    el.textContent = fmtDuration(elapsedSince(el.dataset.elapsedFrom));
  });
}, 1000);

// Tasks filter: one or more states (none selected = all), remembered in this browser.
const TASK_STATE_ORDER = ["queued", "running", "cancelling", "completed", "failed", "cancelled"];
let _taskStates = new Set();
try { _taskStates = new Set(JSON.parse(localStorage.getItem("dtx.taskStates") || "[]")); } catch (e) { /* defaults */ }

function renderTaskFilters(all, data) {
  const box = document.getElementById("tasks-filters");
  if (!box) return;
  const count = {};
  all.forEach((t) => { count[t.state] = (count[t.state] || 0) + 1; });
  // every known state, plus any other one a task has (and one still selected)
  const states = [...TASK_STATE_ORDER, ...Object.keys(count).filter((x) => !TASK_STATE_ORDER.includes(x)).sort()];
  const chip = (id, label, on) => `<button class="subtab${on ? " is-active" : ""}" type="button" data-task-state="${escapeHtml(id)}" aria-pressed="${on}">${subtabLabel(label)}</button>`;
  box.innerHTML = chip("", `All (${all.length})`, !_taskStates.size)
    + states.map((x) => chip(x, `${x} (${count[x] || 0})`, _taskStates.has(x))).join("");
  box.querySelectorAll("[data-task-state]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const st = btn.getAttribute("data-task-state");
      if (!st) _taskStates.clear();
      else if (_taskStates.has(st)) _taskStates.delete(st);
      else _taskStates.add(st);
      if (_taskStates.size >= states.length) _taskStates.clear();     // every state = All
      try { localStorage.setItem("dtx.taskStates", JSON.stringify([..._taskStates])); } catch (e) { /* per-viewer only */ }
      renderTasks(data);
    });
  });
}

function renderTasks(data) {
  const summary = document.getElementById("tasks-summary");
  const body = document.getElementById("tasks-body");
  const all = (data && data.tasks) || [];
  renderTaskFilters(all, data);
  const tasks = _taskStates.size ? all.filter((t) => _taskStates.has(t.state)) : all;
  const nbg = all.filter((x) => x.background && TASK_ACTIVE.has(x.state)).length;
  summary.textContent = `${data.active || 0} active${nbg ? ` (${nbg} in background)` : ""} · ${all.length} total`
    + (tasks.length !== all.length ? ` · ${tasks.length} shown` : "");
  summary.className = "status " + ((data.active || 0) ? "" : "ok-text");
  if (!all.length) { body.innerHTML = `<p class="hint-line">No tasks yet.</p>`; return; }
  if (!tasks.length) { body.innerHTML = `<p class="hint-line">No tasks in the selected state(s).</p>`; return; }
  // background jobs a task started (FLOSS of a large binary…) and still running: the task
  // says "completed · 1 in background" so its case is not taken for finished
  const bgOf = {};
  all.forEach((b) => {
    if (b.background && TASK_ACTIVE.has(b.state) && b.parent) (bgOf[b.parent] = bgOf[b.parent] || []).push(b);
  });
  body.innerHTML = tasks.map((t) => {
    const cls = TASK_STATE_CLS[t.state] || "muted";
    const bgs = bgOf[t.id] || [];
    const bgBadge = bgs.length
      ? ` <span class="badge badge-warn" title="${escapeHtml(bgs.map((b) => `${b.id} · ${b.target}`).join("\n"))}">+ ${bgs.length} in background</span>` : "";
    const bgLine = bgs.length
      ? `<div class="hint-line">Still running in the background for this case: ${bgs.map((b) => `<span class="mono">${escapeHtml(b.id)}</span> ${escapeHtml(b.target)}`).join(", ")} — its results are added to the case when it ends.</div>` : "";
    const parentNote = t.background && t.parent ? ` · started by ${escapeHtml(t.parent)}` : "";
    const target = t.target && t.target !== "full" ? t.target : "full case";
    const cancel = TASK_ACTIVE.has(t.state)
      ? `<button class="btn btn-ghost btn-sm" data-cancel="${escapeHtml(t.id)}">Cancel</button>` : "";
    const err = t.error ? `<div class="hint-line bad-text">${escapeHtml(t.error)}</div>` : "";
    // finished: how long it took; running: live elapsed time (ticks every second)
    const dur = t.duration_s != null
      ? ` · took ${fmtDuration(t.duration_s)}`
      : (t.state === "running" && t.started_utc
        ? ` · <span data-elapsed-from="${escapeHtml(t.started_utc)}">${fmtDuration(elapsedSince(t.started_utc))}</span>`
        : "");
    const when = t.finished_utc && !TASK_ACTIVE.has(t.state) ? ` · finished ${fmtWhen(t.finished_utc)}` : "";
    const nsteps = (t.steps || []).length;
    const isOpen = _openTasks.has(t.id) ? _openTasks.get(t.id) : TASK_ACTIVE.has(t.state);
    return `<details class="disclose" data-task="${escapeHtml(t.id)}"${isOpen ? " open" : ""}>
      <summary>
        <span class="mono">${escapeHtml(t.id)}</span>
        <span class="file">${escapeHtml(t.filename || "")}</span>
        <span class="badge badge-${cls}">${escapeHtml(t.state)}</span>${bgBadge}
        <span class="hint-line">${escapeHtml(t.type)} · ${escapeHtml(target)}${parentNote}${dur}${when}${TASK_ACTIVE.has(t.state) ? ` · ${taskProgress(t)}` : ""}${nsteps ? ` · ${nsteps} sub-steps` : ""}</span>
        ${cancel}
      </summary>
      <div style="padding:8px 10px">${err}${bgLine}${stepsTable(t.steps, t.id)}</div>
    </details>`;
  }).join("");
  body.querySelectorAll("details[data-task] > summary").forEach((sm) => {
    // only a user click (not the initial "open" of an active task) is remembered
    sm.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;           // Cancel: not a toggle
      const d = sm.parentElement;
      _openTasks.set(d.getAttribute("data-task"), !d.open);
    });
  });
  body.querySelectorAll("[data-substeps]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const k = btn.getAttribute("data-substeps");
      if (_openSubsteps.has(k)) _openSubsteps.delete(k); else _openSubsteps.add(k);
      renderTasks(data);
    });
  });
  body.querySelectorAll("[data-cancel]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.preventDefault();
      await fetch(`/api/tasks/${encodeURIComponent(btn.getAttribute("data-cancel"))}/cancel`, { method: "POST" });
      loadTasks();
    });
  });
}

async function loadTasks() {
  try {
    const data = await fetch("/api/tasks").then((r) => r.json());
    renderTasks(data);
    return data;
  } catch (err) {
    document.getElementById("tasks-body").innerHTML = `<p class="hint-line">Could not load tasks.</p>`;
    return { active: 0, tasks: [], failed: true };
  }
}

// Poll while any task is active: refresh Tasks (if visible) and the cases list.
function startTaskPoller() {
  if (_tasksPoll) return;
  _tasksPoll = setInterval(async () => {
    const data = await loadTasks();
    // reuse the task list just fetched (no second request) unless it failed
    loadCases(data.failed ? undefined : data);
    if (!data.active) { clearInterval(_tasksPoll); _tasksPoll = null; }
  }, 2500);
}

// --- Marks view --------------------------------------------------------------
let _marksFilter = "all";

function marksTable(findings) {
  if (!findings.length) return `<p class="hint-line">No findings match this filter.</p>`;
  const rows = findings.map((f) => `<tr>
    <td><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span></td>
    <td>${escapeHtml(f.source)}</td>
    <td class="mono">${escapeHtml(f.rule)}</td>
    <td>${escapeHtml(f.detail)}</td>
    <td class="mono">${escapeHtml(f.location)}</td>
    <td>${markControlsHtml(f)}${f.source === "manual"
      ? `<button class="btn btn-ghost btn-sm" data-unmark="${escapeHtml(f.id)}" title="Delete this manual entry">✕ delete</button>` : ""}</td>
  </tr>`).join("");
  return table(["Severity", "Source", "Rule", "Detail", "Origin", "Mark"], rows);
}

// Free-text entry: something the analyst concluded that no tool reported,
// triaged like any finding (state + justification) and, as TP, reported.
function noteFormHtml() {
  const states = MARK_STATES.filter((x) => x.id !== "unreviewed").map((x) =>
    `<option value="${x.id}">${escapeHtml(x.label)}</option>`).join("");
  return `<details class="disclose note-box" id="note-box">
    <summary>＋ Add note (free text, not based on a finding)</summary>
    <form class="note-form" id="note-form">
      <label>Observation<input type="text" id="note-detail" maxlength="4000" required
        placeholder="e.g. Sender domain registered 2 days before the email" /></label>
      <label>Justification<textarea id="note-comment" rows="3" maxlength="4000"
        placeholder="Why you classify it this way: evidence, sources, reasoning…"></textarea></label>
      <div class="note-row">
        <label>Mark<select id="note-state">${states}</select></label>
        <label>Severity<select id="note-sev"><option value="high">high</option><option value="medium" selected>medium</option><option value="low">low</option><option value="info">info</option></select></label>
        <label class="note-where">Where (optional)<input type="text" id="note-location" maxlength="200" placeholder="e.g. body, attachment invoice.html" /></label>
        <button class="btn btn-primary" type="submit">Add</button>
        <span id="note-status" class="status"></span>
      </div>
    </form>
  </details>`;
}

function wireNoteForm(root, analysisId) {
  const form = root.querySelector("#note-form");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = form.querySelector("#note-status");
    const body = {
      kind: "note",
      detail: form.querySelector("#note-detail").value.trim(),
      comment: form.querySelector("#note-comment").value.trim(),
      state: form.querySelector("#note-state").value,
      severity: form.querySelector("#note-sev").value,
      location: form.querySelector("#note-location").value.trim() || "analyst note",
    };
    if (!body.detail) { status.textContent = "Write the observation first."; return; }
    const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/manual-findings`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) { status.textContent = "Could not add the note."; return; }
    loadMarks(analysisId);
  });
}

async function loadMarks(analysisId) {
  const summary = document.getElementById("marks-summary");
  const caseLine = document.getElementById("marks-case");
  const filters = document.getElementById("marks-filters");
  const body = document.getElementById("marks-body");
  if (!analysisId) {
    caseLine.textContent = "";
    filters.innerHTML = "";
    summary.textContent = "";
    body.innerHTML = `<p class="hint-line">Select a case in Overview to triage its findings.</p>`;
    return;
  }
  caseLine.textContent = "Loading…";
  try {
    const d = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/marks`).then((r) => r.json());
    caseLine.innerHTML = `Case <span class="mono">${escapeHtml(d.analysis_id)}</span> · ${escapeHtml(d.filename || "")}`;
    const c = d.counts || {};
    const reviewed = c.reviewed || 0;
    summary.textContent = `${reviewed}/${c.total || 0} reviewed`;
    summary.className = "status " + (reviewed === (c.total || 0) ? "ok-text" : "");

    // Filter chips: All + each state (with count) + orphans.
    const chips = [{ id: "all", label: `All (${c.total || 0})` }].concat(
      MARK_STATES.map((s) => ({ id: s.id, label: `${s.label} (${c[s.id] || 0})` })));
    if ((d.orphans || []).length) chips.push({ id: "orphans", label: `Needs review (${d.orphans.length})` });
    filters.innerHTML = chips.map((ch) =>
      `<button class="subtab${ch.id === _marksFilter ? " is-active" : ""}" data-filter="${ch.id}">${subtabLabel(ch.label)}</button>`).join("");
    filters.querySelectorAll(".subtab").forEach((btn) => {
      btn.addEventListener("click", () => { _marksFilter = btn.getAttribute("data-filter"); loadMarks(analysisId); });
    });

    let shown = d.findings || [];
    if (_marksFilter === "orphans") {
      // Orphans are marks with no matching finding after re-analysis; surface
      // the note (the findings themselves are gone, so list the ids).
      body.innerHTML = `<p class="hint-line">${d.orphans.length} mark(s) no longer match a current finding (re-review): `
        + `<span class="mono">${d.orphans.map(escapeHtml).join(", ")}</span></p>`;
      return;
    }
    if (_marksFilter !== "all") shown = shown.filter((f) => (f.mark && f.mark.state) === _marksFilter);
    body.innerHTML = noteFormHtml() + marksTable(shown);
    wireMarks(body, analysisId, () => loadMarks(analysisId));
    wireNoteForm(body, analysisId);
    body.querySelectorAll("[data-unmark]").forEach((b) => {
      b.addEventListener("click", async () => {
        if (!confirm("Delete this manual entry and its mark?")) return;
        await fetch(`/api/cases/${encodeURIComponent(analysisId)}/manual-findings/${encodeURIComponent(b.dataset.unmark)}`,
          { method: "DELETE" });
        loadMarks(analysisId);
      });
    });
  } catch (err) {
    body.innerHTML = `<p class="hint-line">Could not load marks.</p>`;
  }
}

// --- Reports view ------------------------------------------------------------
// Reports → "Markdown (raw, for an LLM)": every part of the analysis as Markdown,
// one sub-tab per section, with Copy / Download, plus the whole export in one file.
let _mdCase = null;
let _mdRun = 0;
async function loadMdReport(analysisId, refresh = false) {
  const pane = document.getElementById("reports-pane-md");
  if (!pane) return;
  if (!analysisId) { pane.innerHTML = '<p class="hint-line">Select a case first.</p>'; return; }
  if (_mdCase === analysisId && pane.innerHTML && !refresh) return;
  _mdCase = analysisId;
  const run = ++_mdRun;                      // a newer load (other case / Regenerate) drops this one's late answers
  pane.innerHTML = '<p class="hint-line"><span class="spin">●</span> Loading the sections…</p>';
  let list;
  try {
    const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/mdreport/sections`);
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || r.status);
    list = d.sections || [];
  } catch (err) {
    pane.innerHTML = `<p class="bad-text">Could not build the export: ${escapeHtml(String(err.message || err))}</p>`;
    return;
  }
  const base = `/api/cases/${encodeURIComponent(analysisId)}/mdreport.md`;
  const kb = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
  const waitHtml = (x) => `<p class="hint-line md-wait"><span class="spin">●</span> Generating ${escapeHtml(x.title)}…</p>`;
  const askHtml = (x) => `<p class="hint-line">${escapeHtml(x.title)} holds the raw outputs: it can be very large and is built only when you ask.
      <button class="btn btn-ghost btn-sm md-gen" type="button">Generate</button></p>`;
  const tabs = list.map((x) => ({ id: x.id, label: x.heavy ? `${x.title} (on demand)` : `${x.title} …`, html: x.heavy ? askHtml(x) : waitHtml(x) }));
  pane.innerHTML = `<p class="hint-line">The whole analysis as Markdown, one section per tab, to paste or attach into any LLM
      (or a ticket) — the same content the AI tab's tools read. Each section appears as soon as it is ready; the raw-output ones
      are generated when you ask.
      <span id="md-progress"></span>
      <a class="btn btn-ghost btn-sm" href="${base}">Download .md</a>
      <a class="btn btn-ghost btn-sm" href="${base}?all=true" title="Also the raw outputs: FLOSS, tool outputs, complete content, code files, raw modules (can be very large)">with raw outputs</a>
      <a class="btn btn-ghost btn-sm" href="${base.replace(/\.md$/, ".zip")}" title="The .md plus every tool's complete output (FLOSS's every string included) and every raw module result">Download .zip</a>
      <button class="btn btn-ghost btn-sm" type="button" id="md-regen">Regenerate</button></p>${innerTabs("mdrep", tabs)}`;
  wireInnerTabs(pane);
  document.getElementById("md-regen").addEventListener("click", () => { loadMdReport(analysisId, true); });
  const prog = document.getElementById("md-progress");
  let done = 0, total = 0;
  const showProg = () => {
    const n = list.filter((x) => !x.heavy).length;
    if (run === _mdRun && prog) prog.textContent = done < n
      ? `${done}/${n} sections ready…` : `${n} sections · ${kb(total)} so far.`;
  };
  showProg();
  const fill = (x, rec, err) => {
    if (run !== _mdRun) return;
    const btn = pane.querySelector(`.itab[data-itab="${CSS.escape(x.id)}"]`);
    const box = pane.querySelector(`.ipane[data-ipane="${CSS.escape(x.id)}"]`);
    if (!btn || !box) return;
    if (err) {
      btn.textContent = `${x.title} ⚠`;
      box.innerHTML = `<p class="bad-text">Could not build ${escapeHtml(x.title)}: ${escapeHtml(err)}</p>
        <button class="btn btn-ghost btn-sm md-retry" type="button">Retry</button>`;
      box.querySelector(".md-retry").addEventListener("click", () => { box.innerHTML = waitHtml(x); one(x, true); });
      return;
    }
    total += rec.chars; done += 1;
    const slow = rec.seconds >= 10 ? ` · ${Math.round(rec.seconds)} s` : "";
    btn.textContent = `${x.title} · ${kb(rec.chars)}${slow}`;
    box.innerHTML = `<div class="comp-actions"><button class="btn btn-ghost btn-sm md-copy" type="button">Copy</button>
       <a class="btn btn-ghost btn-sm" href="${base}?section=${encodeURIComponent(x.id)}">Download .md</a></div>
     <textarea class="md-raw mono" readonly spellcheck="false"></textarea>`;
    const ta = box.querySelector("textarea");
    ta.value = rec.markdown;
    box.querySelector(".md-copy").addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      try { await navigator.clipboard.writeText(ta.value); b.textContent = "Copied ✓"; }
      catch (_) { ta.select(); document.execCommand("copy"); b.textContent = "Copied ✓"; }
      setTimeout(() => { b.textContent = "Copy"; }, 1500);
    });
    showProg();
  };
  const one = async (x, force) => {
    try {
      const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/mdreport/section/${encodeURIComponent(x.id)}${(refresh || force) ? "?refresh=true" : ""}`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail || r.status);
      fill(x, d);
    } catch (err) { fill(x, null, String(err.message || err)); }
  };
  // The quick sections three at a time. The raw-output ones (whole tool outputs, FLOSS, raw modules) wait for a
  // click and are built one at a time, so a big case never builds several huge strings at once.
  let heavyChain = Promise.resolve();
  const light = list.filter((x) => !x.heavy);
  list.filter((x) => x.heavy).forEach((x) => {          // on demand, and one at a time
    const box = pane.querySelector(`.ipane[data-ipane="${CSS.escape(x.id)}"]`);
    box.querySelector(".md-gen").addEventListener("click", () => {
      box.innerHTML = waitHtml(x);
      heavyChain = heavyChain.then(() => (run === _mdRun ? one(x, false) : null));
    });
  });
  const worker = async () => { while (light.length && run === _mdRun) await one(light.shift()); };
  await Promise.all([worker(), worker(), worker()]);
}

function setupReportTabs(analysisId) {
  const box = document.getElementById("reports-tabs");
  if (!box) return;
  box.querySelectorAll("[data-rtab]").forEach((b) => {
    b.onclick = () => {
      box.querySelectorAll("[data-rtab]").forEach((x) => x.classList.toggle("is-active", x === b));
      const tab = b.getAttribute("data-rtab");
      ["report", "one", "rules", "md"].forEach((t) => { document.getElementById(`reports-pane-${t}`).hidden = t !== tab; });
      if (tab === "md") loadMdReport(analysisId);
      if (tab === "one") loadOnePage(analysisId);
      if (tab === "rules") loadRuleDrafts(analysisId);
    };
  });
  if (!document.getElementById("reports-pane-md").hidden) loadMdReport(analysisId);
  if (!document.getElementById("reports-pane-one").hidden) loadOnePage(analysisId);
  if (!document.getElementById("reports-pane-rules").hidden) loadRuleDrafts(analysisId);
}

// Drafts of rules from the case (docutracex/ruledraft.py): made when asked for, tried, and not kept
let _drafts = { id: null, data: null };
function loadRuleDrafts(analysisId) {
  const box = document.getElementById("reports-pane-rules");
  if (!analysisId) { box.innerHTML = '<p class="hint-line">Select a case in Overview first.</p>'; return; }
  if (_drafts.id !== analysisId) _drafts = { id: analysisId, data: null };
  box.innerHTML = `<div class="comp-actions"><button class="btn btn-primary btn-sm" type="button" data-drafts-make>${_drafts.data ? "Make them again" : "Make drafts"}</button>
      <span class="hint-line" data-drafts-say role="status">Sigma, with its CrowdStrike query, and YARA. They carry what the case does, never its addresses, names or hashes. The start of the title and the level are in
      <a href="#" data-goto-settings="set-ruledrafts">Settings</a>.</span></div><div class="drafts">${_drafts.data ? draftCards(_drafts.data) : ""}</div>`;
  box.querySelector("[data-drafts-make]").addEventListener("click", async (ev) => {
    const b = ev.currentTarget, say = box.querySelector("[data-drafts-say]");
    b.disabled = true; say.textContent = "Making and trying them…";
    try {
      const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/ruledrafts`, { method: "POST" });
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail || r.statusText);
      if (_drafts.id !== analysisId) return;
      _drafts.data = d;
      loadRuleDrafts(analysisId);
    } catch (e) { say.textContent = `They could not be made: ${e.message || e}`; b.disabled = false; }
  });
}
function draftCards(d) {
  const e = (x) => escapeHtml(String(x ?? ""));
  if (!d.drafts.length) return '<p class="hint-line">Nothing in this case is generic enough for a rule that would find others like it.</p>';
  const badge = (cls, text, title) => `<span class="badge badge-${cls}"${title ? ` title="${e(title)}"` : ""}>${e(text)}</span>`;
  const tried = (x) => {
    if (x.error) return badge("bad", "does not work", x.error);
    if (x.kind === "yara") {
      return [x.matches === true ? badge("ok", "finds the file") : x.matches === false ? badge("bad", "does not find the file") : "",
        x.clean ? badge(x.clean_hits ? "warn" : "ok", `${x.clean_hits} of ${x.clean} clean files`, `Clean files of this kind in the app's own folder.${x.clean_hits ? ` Among them: ${(x.clean_names || []).join(", ")}` : ""}`)
          : x.clean === 0 ? badge("muted", "no clean files to try", "The app's own folder has no files of this kind") : ""].join(" ");
    }
    return [x.case === true ? badge("ok", "finds what the case does") : badge("muted", "not tried with the case"),
      x.everyday === null || x.everyday === undefined ? "" : badge(x.everyday ? "warn" : "ok", `${x.everyday} of ${d.everyday} everyday commands`, "Command lines that anybody can see any day"),
      x.cql ? badge("ok", "converts to CrowdStrike") : x.cql_error ? badge("warn", "no CrowdStrike query", x.cql_error) : ""].join(" ");
  };
  return `${d.problem ? `<p class="bad-text">${e(d.problem)}</p>` : ""}<p class="hint-line">${d.drafts.length} draft${d.drafts.length === 1 ? "" : "s"}, by ${e(d.options.author)}. Nobody has tried them with real logs: read them before you use them.</p>`
    + d.drafts.map((x, n) => `<section class="draft" data-draft="${n}">
      <div class="draft-head"><b>${e(x.title)}</b> ${x.kind === "yara" ? badge("muted", "YARA") : `<span class="seg"><button type="button" class="btn btn-ghost btn-sm is-on" data-draft-show="rule">Sigma</button>${x.cql ? '<button type="button" class="btn btn-ghost btn-sm" data-draft-show="cql">CrowdStrike</button>' : ""}</span>`}
        <span class="draft-out"><button type="button" class="btn btn-ghost btn-sm" data-draft-copy>Copy</button> <button type="button" class="btn btn-ghost btn-sm" data-draft-save>Download</button></span></div>
      <div class="hint-line">From ${e(x.from)}.${x.about ? ` ${e(x.about)}` : ""}</div>
      <pre class="code-block draft-text">${e(x.rule)}</pre>
      <div class="draft-tried">${tried(x)}${x.cql_error ? `<div class="hint-line">${e(x.cql_error)}</div>` : ""}${x.error ? `<div class="bad-text">${e(x.error)}</div>` : ""}</div></section>`).join("");
}
document.addEventListener("click", async (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-draft-show], [data-draft-copy], [data-draft-save]");
  const card = b && b.closest("[data-draft]"), x = card && _drafts.data && _drafts.data.drafts[Number(card.dataset.draft)];
  if (!x) return;
  if (b.dataset.draftShow) {
    card.querySelectorAll("[data-draft-show]").forEach((o) => o.classList.toggle("is-on", o === b));
    card.querySelector(".draft-text").textContent = x[b.dataset.draftShow];
    return;
  }
  const cql = card.querySelector('[data-draft-show="cql"].is-on'), text = cql ? x.cql : x.rule;
  if ("draftCopy" in b.dataset) {
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied ✓"; } catch (_) { b.textContent = "Could not copy"; }
    setTimeout(() => { b.textContent = "Copy"; }, 1500);
    return;
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  a.download = `${x.title.replace(/[^\w]+/g, "_").replace(/^_|_$/g, "").toLowerCase()}.${x.kind === "yara" ? "yar" : cql ? "cql.txt" : "yml"}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
});

// The case on one page (docutracex/onepage.py): to paste in a ticket with its format, or as Markdown, or to print
function loadOnePage(analysisId) {
  const box = document.getElementById("reports-pane-one");
  if (!analysisId) { box.innerHTML = '<p class="hint-line">Select a case in Overview first.</p>'; return; }
  const base = `/api/cases/${encodeURIComponent(analysisId)}/onepage`;
  box.innerHTML = `<div class="comp-actions">
      <button class="btn btn-primary btn-sm" type="button" data-one="html">Copy for a ticket</button>
      <button class="btn btn-ghost btn-sm" type="button" data-one="markdown">Copy as Markdown</button>
      <a class="btn btn-ghost btn-sm one-open" target="_blank" rel="noopener" title="In the new tab: Print → Save as PDF">Open to print</a>
      <label class="hint-line" title="hxxps://visor[.]example: nobody opens it by accident"><input type="checkbox" class="one-defang" checked> Defang addresses</label>
      <span class="hint-line one-status" role="status"></span></div>
    <iframe class="report-frame" title="The case on one page"></iframe>`;
  const query = () => `?defang=${box.querySelector(".one-defang").checked}`;
  const say = box.querySelector(".one-status");
  const show = () => { say.textContent = ""; box.querySelector(".one-open").href = base + query(); box.querySelector("iframe").src = `${base}${query()}&t=${Date.now()}`; };
  box.querySelector(".one-defang").addEventListener("change", show);
  box.querySelectorAll("[data-one]").forEach((b) => b.addEventListener("click", async () => {
    try {
      const r = await fetch(`${base}/copy${query()}`);
      if (!r.ok) throw new Error(r.statusText);
      const d = await r.json();
      if (b.dataset.one === "html" && window.ClipboardItem) {
        await navigator.clipboard.write([new ClipboardItem({ "text/html": new Blob([d.html], { type: "text/html" }), "text/plain": new Blob([d.markdown], { type: "text/plain" }) })]);
      } else await navigator.clipboard.writeText(d.markdown);
      say.textContent = "Copied: paste it in the ticket.";
    } catch (e) { say.textContent = `Could not copy it (${e.message || e}). Open it to print and copy it from there.`; }
  }));
  show();
}
document.addEventListener("click", (ev) => {
  if (!(ev.target.closest && ev.target.closest("[data-one-page]"))) return;
  document.querySelector('.tab[data-view="reports"]').click();
  document.querySelector('#reports-tabs [data-rtab="one"]').click();
});

function loadReports(analysisId) {
  setupReportTabs(analysisId);
  if (_mdCase !== analysisId) { _mdCase = null; const p = document.getElementById("reports-pane-md"); if (p) p.innerHTML = ""; }
  const summary = document.getElementById("reports-summary");
  const caseLine = document.getElementById("reports-case");
  const actions = document.getElementById("reports-actions");
  const frame = document.getElementById("report-frame");
  if (!analysisId) {
    caseLine.textContent = "";
    summary.textContent = "";
    actions.innerHTML = "";
    frame.removeAttribute("src");
    frame.srcdoc = `<p style="font:14px sans-serif;color:#8a98ab;padding:16px">Select a case in Overview to generate its report.</p>`;
    return;
  }
  const base = `/api/cases/${encodeURIComponent(analysisId)}/report`;
  const urlFor = () => base + (document.getElementById("report-all-iocs")?.checked ? "?iocs=all" : "?iocs=marked");
  caseLine.innerHTML = `Case <span class="mono">${escapeHtml(analysisId)}</span>`;
  summary.textContent = "";
  actions.innerHTML = `<button id="report-refresh" class="btn btn-ghost btn-sm" type="button">Regenerate</button>
    <a id="report-open" class="btn btn-ghost btn-sm" href="${urlFor()}" target="_blank" rel="noopener">Open in new tab</a>
    <label class="hint-line" title="By default the report lists only the IOCs you marked"><input id="report-all-iocs" type="checkbox"> include all IOCs</label>
    <span class="hint-line">Use your browser's Print → Save as PDF to export.</span>`;
  frame.removeAttribute("srcdoc");
  const refresh = () => {
    document.getElementById("report-open").href = urlFor();
    frame.src = urlFor() + "&t=" + Date.now();
  };
  refresh();
  document.getElementById("report-refresh").addEventListener("click", refresh);
  document.getElementById("report-all-iocs").addEventListener("change", refresh);
}

// --- YARA management ---------------------------------------------------------
// Rules list / compile errors come from the cached last compilation: opening
// the tab never compiles. Long lists are collapsible, filterable and rendered
// lazily (a ruleset can hold tens of thousands of rules).
const _YARA_MAX_ROWS = 500;
let _yaraRules = [];

function yaraRuleRows(filter) {
  const q = (filter || "").toLowerCase();
  const hits = q ? _yaraRules.filter((r) => r.name.toLowerCase().includes(q)
    || (r.description || "").toLowerCase().includes(q)) : _yaraRules;
  const rows = hits.slice(0, _YARA_MAX_ROWS).map((r) => `<tr>
      <td class="mono">${escapeHtml(r.name)}</td>
      <td class="hint-line">${escapeHtml(r.description || "")}</td>
    </tr>`).join("");
  const more = hits.length > _YARA_MAX_ROWS
    ? `<p class="hint-line">Showing ${_YARA_MAX_ROWS} of ${hits.length}; refine the filter to see others.</p>` : "";
  return `<table class="cases yara-rules-table"><thead><tr><th>Rule</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>${more}`;
}

// YARA tab: the case picker and a one-line summary of the compiled rules (managed in Settings).
async function loadYara() {
  loadYaraCases();
  const sum = document.getElementById("yara-tab-summary");
  try {
    const d = await fetch("/api/yara").then((r) => r.json());
    if (sum) {
      sum.innerHTML = d.compiled
        ? `${d.rule_count || 0} rules compiled ${escapeHtml(d.compiled_utc || "")}${d.stale ? ' · <span class="bad-text">rules changed: recompile in Settings</span>' : ""}`
        : `<span class="bad-text">No rules compiled: add them in Settings → YARA rules</span>`;
    }
  } catch (_) { if (sum) sum.textContent = ""; }
}

// Settings → YARA rules: sources (folders / files on this machine, uploads), last compilation,
// compile errors and the compiled rules.
async function loadYaraRules() {
  const summary = document.getElementById("yara-summary");
  const errors = document.getElementById("yara-errors");
  const body = document.getElementById("yara-body");
  const srcBox = document.getElementById("yara-sources");
  if (!summary) return;
  try {
    const d = await fetch("/api/yara").then((r) => r.json());
    const src = d.sources_config || {};
    const ext = src.external_paths || [], up = src.uploaded || [];
    srcBox.innerHTML = (ext.length || up.length)
      ? table(["Source", "Kind", ""], [
          ...ext.map((x) => `<tr><td class="mono">${escapeHtml(x)}</td><td>folder / file on this machine</td>
            <td><button class="btn btn-ghost btn-sm" type="button" data-yara-unpath="${escapeHtml(x)}">Remove</button></td></tr>`),
          ...up.map((x) => `<tr><td class="mono">${escapeHtml(x)}</td><td>uploaded</td>
            <td><button class="btn btn-ghost btn-sm" type="button" data-yara-unsource="${escapeHtml(x)}">Delete</button></td></tr>`)].join(""))
      : `<p class="hint-line">No rules yet: add a folder or upload rules.</p>`;
    srcBox.querySelectorAll("[data-yara-unpath]").forEach((b) => b.addEventListener("click", async () => {
      await fetch("/api/yara/path", { method: "DELETE", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: b.getAttribute("data-yara-unpath") }) });
      loadYaraRules();
    }));
    srcBox.querySelectorAll("[data-yara-unsource]").forEach((b) => b.addEventListener("click", async () => {
      await fetch(`/api/yara/source/${encodeURIComponent(b.getAttribute("data-yara-unsource"))}`, { method: "DELETE" });
      loadYaraRules();
    }));
    if (!d.compiled) {
      summary.textContent = "Not compiled yet";
      summary.className = "status";
      errors.innerHTML = "";
      body.innerHTML = "";
      return;
    }
    const again = (d.repeated_files || []).length;
    summary.textContent = `${d.rule_count || 0} rules · ${d.file_count || 0} files${again ? ` (${again} not loaded: their rules are all in others)` : ""} · compiled ${d.compiled_utc || ""}`
      + (d.stale ? " · rules changed, recompile" : "");
    summary.className = "status " + (d.stale ? "bad-text" : "ok-text");
    const errs = d.errors || [];
    errors.innerHTML = errs.length
      ? `<p class="hint-line"><b>Compile errors (${errs.length})</b></p>`
        + `<div class="settings-scroll"><table class="cases yara-rules-table"><thead><tr><th>File</th><th>Error</th></tr></thead><tbody>`
        + errs.map((e) => `<tr><td class="mono">${escapeHtml(e.path)}</td><td class="hint-line">${escapeHtml(e.error)}</td></tr>`).join("")
        + `</tbody></table></div>`
      : "";
    _yaraRules = d.rules || [];
    if (!_yaraRules.length) { body.innerHTML = `<p class="hint-line">No rules compiled.</p>`; return; }
    body.innerHTML = `<p class="hint-line"><b>Compiled rules (${_yaraRules.length})</b></p>
        <input type="text" id="yara-filter" class="yara-path-input" placeholder="Filter by rule name or description…" />
        <div id="yara-rules-list" class="settings-scroll"></div>`;
    const list = document.getElementById("yara-rules-list");
    const filter = document.getElementById("yara-filter");
    const render = () => { list.innerHTML = yaraRuleRows(filter.value); };
    render();
    let t = null;
    filter.addEventListener("input", () => { clearTimeout(t); t = setTimeout(render, 200); });
  } catch (err) {
    summary.textContent = "Could not load YARA rules.";
  }
}

async function loadYaraCases() {
  const sel = document.getElementById("yara-case");
  if (!sel) return;
  try {
    const cases = await fetch("/api/cases").then((r) => r.json());
    const current = sel.value || _openCaseId || "";
    sel.innerHTML = cases.length
      ? cases.map((c) => `<option value="${escapeHtml(c.analysis_id)}"${c.analysis_id === current ? " selected" : ""}>${caseLabel(c)} · ${escapeHtml(c.analysis_id)}</option>`).join("")
      : '<option value="">(no cases)</option>';
  } catch (err) { /* keep previous options */ }
}

async function showYaraResults(analysisId) {
  const out = document.getElementById("yara-results");
  out.dataset.cid = analysisId;
  const d = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/components`).then((r) => r.json());
  const yara = (d.modules || {}).yara;
  const findings = d.yara_findings || d.findings || [];
  out.innerHTML = `<h3 class="formats-title">Results · ${escapeHtml(d.filename || "")}
      <button class="btn btn-ghost btn-sm" type="button" id="yara-open-case">Open case</button></h3>`
    + paneYara(yara, findings, analysisId, d.filename);
  document.getElementById("yara-open-case").addEventListener("click", () => {
    openComponents(analysisId).then(() => {
      if ((_compState.sections || []).some((x) => x.id === "yara")) { _compState.active = "yara"; renderSubtabs(); }
    });
  });
  wireMarks(out, analysisId, (fid, mark) => {
    findings.forEach((f) => { if (f.id === fid) f.mark = mark; });
  });
  wireFileActions(out, analysisId);
}

// Object picker of the YARA / ML / C2 tabs: every object of the chosen case
// (original + everything extracted) with a checkbox; a run covers the checked
// ones only (results of the others are kept). ML only scores PE / PDF / ELF / APK.
const _objPick = {};
const ML_KINDS = new Set(["PE", "ELF", "PDF", "ZIP / OOXML / APK", "Mach-O"]);

async function loadObjPicker(module, cid) {
  const box = document.getElementById(`${module}-objs`);
  if (!box) return;
  const list = box.querySelector(".obj-list"), sum = box.querySelector("summary");
  if (!cid) { list.innerHTML = ""; sum.textContent = "Objects to scan: choose a case"; return; }
  let objs = [];
  try { objs = (await fetch(`/api/cases/${encodeURIComponent(cid)}/objects`).then((r) => r.json())).objects || []; } catch (_) { /* none */ }
  if (module === "ml") objs = objs.filter((o) => ML_KINDS.has(o.kind));
  const st = _objPick[module] = { cid, objs, checked: new Set(objs.map((o) => o.id)), q: "" };
  const e = (x) => escapeHtml(String(x ?? ""));
  const fmt = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);
  const kinds = [...new Set(objs.map((o) => o.kind))].sort();
  const label = () => {
    const n = st.checked.size;
    sum.textContent = `Objects to scan: ${n === objs.length ? `all (${n})` : `${n} of ${objs.length}`}`;
  };
  const rows = () => {
    const q = st.q.toLowerCase();
    return objs.filter((o) => !q || o.label.toLowerCase().includes(q) || o.kind.toLowerCase().includes(q)).slice(0, 1500)
      .map((o) => `<label class="obj-row"><input type="checkbox" data-oid="${e(o.id)}"${st.checked.has(o.id) ? " checked" : ""}>
        <span class="mono">${e(o.label)}</span> <span class="badge badge-muted">${e(o.kind)}</span> <span class="hint-line">${fmt(o.size)}</span></label>`).join("");
  };
  list.innerHTML = `<div class="obj-tools">
      <input type="search" class="obj-q" placeholder="Filter by name or type">
      <button class="btn btn-ghost btn-sm" type="button" data-sel="all">All</button>
      <button class="btn btn-ghost btn-sm" type="button" data-sel="none">None</button>
      <button class="btn btn-ghost btn-sm" type="button" data-sel="shown">Only the shown ones</button>
      ${kinds.map((k) => `<button class="btn btn-ghost btn-sm" type="button" data-kind="${e(k)}">${e(k)}</button>`).join("")}
    </div><div class="obj-rows">${rows()}</div>`;
  const redraw = () => { list.querySelector(".obj-rows").innerHTML = rows(); label(); };
  list.querySelector(".obj-q").addEventListener("input", (ev) => { st.q = ev.target.value; redraw(); });
  list.addEventListener("change", (ev) => {
    const id = ev.target.getAttribute && ev.target.getAttribute("data-oid");
    if (id == null) return;
    if (ev.target.checked) st.checked.add(id); else st.checked.delete(id);
    label();
  });
  list.querySelectorAll("[data-sel]").forEach((b) => b.addEventListener("click", () => {
    const how = b.getAttribute("data-sel");
    if (how === "all") st.checked = new Set(objs.map((o) => o.id));
    else if (how === "none") st.checked = new Set();
    else st.checked = new Set([...list.querySelectorAll(".obj-rows input")].map((i) => i.getAttribute("data-oid")));
    redraw();
  }));
  list.querySelectorAll("[data-kind]").forEach((b) => b.addEventListener("click", () => {
    st.checked = new Set(objs.filter((o) => o.kind === b.getAttribute("data-kind")).map((o) => o.id));
    redraw();
  }));
  label();
}

function pickedObjects(module, cid) {
  const st = _objPick[module];
  if (!st || st.cid !== cid || st.checked.size === st.objs.length) return null;    // all = no selection
  return [...st.checked];
}

// YARA / Machine Learning / C2 run on demand: re-run that module alone on the case.
async function runModuleOnCase(module, cid, status, btn, label) {
  if (!cid) { status.textContent = "Choose a case first."; return false; }
  const objects = pickedObjects(module, cid);
  if (objects && !objects.length) { status.textContent = "Tick at least one object."; return false; }
  btn.disabled = true;
  status.textContent = `${label}…`;
  try {
    const rr = await fetch(`/api/cases/${encodeURIComponent(cid)}/rerun`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ module, objects }) }).then((r) => r.json());
    const tid = rr.task && rr.task.id;
    startTaskPoller();
    for (let i = 0; i < 7200 && tid; i++) {
      const t = (await fetch("/api/tasks").then((r) => r.json())).tasks.find((x) => x.id === tid) || {};
      if (["completed", "failed", "cancelled"].includes(t.state)) {
        status.textContent = t.state === "completed" ? "Done." : `Finished: ${t.state}.`;
        return t.state === "completed";
      }
      status.textContent = `${label}… (${t.state || "queued"})`;
      await new Promise((res) => setTimeout(res, 1000));
    }
  } catch (err) {
    status.textContent = "Failed.";
  } finally {
    btn.disabled = false;
  }
  return false;
}

async function scanCaseWithYara() {
  const sel = document.getElementById("yara-case");
  const status = document.getElementById("yara-scan-status");
  const btn = document.getElementById("yara-scan");
  const cid = sel && sel.value;
  if (!cid) { status.textContent = "Choose a case first."; return; }
  const objects = pickedObjects("yara", cid);
  if (objects && !objects.length) { status.textContent = "Tick at least one object."; return; }
  btn.disabled = true;
  status.textContent = "Scanning…";
  try {
    const rr = await fetch(`/api/cases/${encodeURIComponent(cid)}/rerun`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ module: "yara", objects }) }).then((r) => r.json());
    const tid = rr.task && rr.task.id;
    startTaskPoller();
    for (let i = 0; i < 3600 && tid; i++) {
      const t = (await fetch("/api/tasks").then((r) => r.json())).tasks.find((x) => x.id === tid) || {};
      if (["completed", "failed", "cancelled"].includes(t.state)) {
        status.textContent = t.state === "completed" ? "Scan finished." : `Scan ${t.state}.`;
        break;
      }
      status.textContent = `Scanning… (${t.state || "queued"})`;
      await new Promise((res) => setTimeout(res, 1000));
    }
    await showYaraResults(cid);
  } catch (err) {
    status.textContent = "Scan failed.";
  } finally {
    btn.disabled = false;
  }
}

// ref: gmzpt
function setupYara() {
  const fileInput = document.getElementById("yara-file");
  const fileName = document.getElementById("yara-file-name");
  if (fileInput) fileInput.addEventListener("change", () => {
    fileName.textContent = fileInput.files.length ? fileInput.files[0].name : "No file selected";
  });
  const form = document.getElementById("yara-upload-form");
  if (form) form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = document.getElementById("yara-add-status");
    if (!fileInput.files.length) return;
    status.textContent = "Uploading…";
    const data = new FormData();
    data.append("file", fileInput.files[0]);
    try {
      const resp = await fetch("/api/yara/upload", { method: "POST", body: data });
      const j = await resp.json();
      status.textContent = resp.ok ? `Added ${j.count} file(s). Press Recompile to compile them.` : "Upload failed.";
      fileInput.value = ""; fileName.textContent = "No file selected";
      loadYaraRules(); loadYara();
    } catch (err) { status.textContent = "Upload failed."; }
  });
  const recompile = document.getElementById("yara-recompile");
  if (recompile) recompile.addEventListener("click", async () => {
    const status = document.getElementById("yara-add-status");
    const prog = document.getElementById("yara-prog");
    prog.style.display = ""; prog.value = 0;
    status.textContent = "Compiling…";
    try {
      const r = await fetch("/api/yara/compile/stream", { method: "POST" });
      const reader = r.body.getReader(); const dec = new TextDecoder(); let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1);
          if (!line) continue;
          let x; try { x = JSON.parse(line); } catch (_) { continue; }
          if (x.fatal) { status.textContent = x.fatal; prog.style.display = "none"; return; }
          if (x.done) { status.textContent = `Compiled ${x.rule_count} rules from ${x.file_count} files · ${(x.errors || []).length} error(s)${x.repeated ? ` · ${x.repeated} file(s) not loaded: their rules are all in others` : ""}`; prog.value = 100; }
          else if (x.total > 0 && x.i) { prog.value = Math.round(x.i / x.total * 100); status.textContent = `Compiling ${x.i}/${x.total} · ${x.file || ""}`; }
        }
      }
      setTimeout(() => { prog.style.display = "none"; }, 800);
      loadYaraRules(); loadYara();
    } catch (err) { status.textContent = "Compile failed."; prog.style.display = "none"; }
  });
  const resetBtn = document.getElementById("yara-reset");
  if (resetBtn) resetBtn.addEventListener("click", async () => {
    const status = document.getElementById("yara-add-status");
    const v = await showModal("Clear YARA rules",
      `<p><b>Compiled rules</b>: drops the compiled ruleset and its report; your folders and uploads stay, press Recompile to build it again.</p>
       <p><b>Everything</b>: also removes the uploaded rule files, the registered folders / files (only from DocuTraceX — nothing on disk is deleted) and the enabled-rule marks. YARA starts empty.</p>
       <p>Results of scans already run stay in their cases.</p>`,
      [{ label: "Cancel", value: null }, { label: "Compiled rules", value: "compiled" },
       { label: "Everything", value: "all", primary: true }]);
    if (!v) return;
    try {
      const r = await fetch("/api/yara/reset", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: v }) });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.statusText);
      status.textContent = (j.removed || []).length ? `Cleared: ${j.removed.join(", ")}.` : "Nothing to clear.";
    } catch (err) { status.textContent = `Not cleared: ${err.message || err}`; }
    loadYaraRules(); loadYara();
  });
  const scanBtn = document.getElementById("yara-scan");
  if (scanBtn) scanBtn.addEventListener("click", scanCaseWithYara);
  const pathBtn = document.getElementById("yara-path-btn");
  if (pathBtn) pathBtn.addEventListener("click", async () => {
    const status = document.getElementById("yara-add-status");
    const path = document.getElementById("yara-path").value.trim();
    if (!path) return;
    status.textContent = "Registering…";
    try {
      const resp = await fetch("/api/yara/path", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path }) });
      const j = await resp.json();
      status.textContent = resp.ok ? `Added · ${j.rule_files || 0} rule file(s). Press Recompile to compile them.` : (j.detail || "Failed.");
      if (resp.ok) document.getElementById("yara-path").value = "";
      loadYaraRules(); loadYara();
    } catch (err) { status.textContent = "Failed."; }
  });
}

// YARA results as collapsible per-rule cards. Each hit (rule x file) is a
// finding triaged right here with a mark (TP / FP / ...); only TP reaches the
// report. A card shows the rule source, what matched and the local file path.
// Hexdump of the bytes around a match (16 per line: offset, hex, ASCII), with
// the matched bytes highlighted, to judge true vs false positive.
function hexContext(x) {
  const c = x.context || {};
  const hex = c.data || "";
  const start = c.start || 0;
  const mFrom = x.offset, mTo = x.offset + Math.max(1, x.length || 1);
  const lines = [];
  for (let i = 0; i < hex.length / 2; i += 16) {
    const off = start + i;
    let h = "", a = "";
    for (let j = 0; j < 16; j++) {
      const k = i + j;
      if (k * 2 >= hex.length) { h += "   "; continue; }
      const byte = parseInt(hex.substr(k * 2, 2), 16);
      const ch = byte >= 32 && byte < 127 ? String.fromCharCode(byte) : ".";
      const inMatch = off + j >= mFrom && off + j < mTo;
      const hb = hex.substr(k * 2, 2) + " ";
      h += inMatch ? `<mark>${hb}</mark>` : hb;
      a += inMatch ? `<mark>${escapeHtml(ch)}</mark>` : escapeHtml(ch);
    }
    lines.push(`${off.toString(16).padStart(8, "0")}  ${h} ${a}`);
  }
  return `<pre class="hexdump">${lines.join("\n")}</pre>`;
}

// How the YARA hits are grouped: by the file they are in (a case with several files) or by rule. The
// choice lasts until the page reloads.
let _yaraView = "file";

function paneYara(yara, findings, analysisId, filename) {
  if (!yara) return `<p class="hint-line">YARA runs on demand: add and compile your rules in Settings → YARA rules, then press <b>Scan case</b> in the YARA tab.</p>`;
  if (!yara.rule_count) return `<p class="hint-line">${escapeHtml(yara.error || "No compiled YARA rules.")} Compile rules in Settings → YARA rules, then scan the case from the YARA tab.</p>`;
  const scanned = yara.scanned || [];
  let html = `<p class="hint-line">${yara.rule_count} rule(s) · ${yara.files_scanned} file(s) scanned · ${yara.match_count} match(es). Runs on demand (Scan case) over every analysed object (original, extracted, nested, decoded stages). <b>Hits are not findings until you mark them</b> (True positive, False positive, …): a marked hit joins Findings, and True positives reach the report.</p>`;
  if (!scanned.length) return html + `<p class="hint-line">No matches.</p>`;
  const byId = {};
  (findings || []).forEach((f) => { byId[f.id] = f; });
  const info = yara.rules_info || {};
  const several = yara.scope !== "file" && (scanned.length > 1 || yara.files_scanned > 1);
  const byFile = several && _yaraView === "file";
  const groupOf = (file) => (yara.groups || {})[file] || { id: file, name: "", part: "" };
  // Expand/Collapse act on the pane they live in (case view or YARA tab).
  const exportBtn = analysisId
    ? ` <a class="btn btn-ghost btn-sm" href="/api/cases/${encodeURIComponent(analysisId)}/yara.csv">Export CSV</a>`
    : "";
  const view = (id, label) => `<button type="button" class="btn btn-ghost btn-sm${_yaraView === id ? " is-on" : ""}" data-yara-view="${id}">${label}</button>`;
  html += '<div class="row" style="margin:4px 0 10px">' + (several ? `<span class="seg">${view("file", "By file")}${view("rule", "By rule")}</span> ` : "")
    + '<button class="btn btn-ghost btn-sm" type="button" data-details-open="details" data-within=".yara-pane">Expand all</button> <button class="btn btn-ghost btn-sm" type="button" data-details-close="details.yara-card" data-within=".yara-pane">Collapse all</button>' + exportBtn + '</div>';

  // the hits of some files, one card per rule
  const rules = (files) => {
    const byRule = {};
    files.forEach((s) => (s.matches || []).forEach((m) => {
      const key = `${m.namespace || ""}:${m.rule}`;
      const g = (byRule[key] ||= { rule: m.rule, namespace: m.namespace, tags: m.tags || [],
        meta: m.meta || {}, info: info[key] || {}, hits: [] });
      g.hits.push({ file: s.file, path: s.path || "", stored: s.stored_path || "",
        strings: m.strings || [], finding: byId[m.finding_id] });
    }));
    return Object.values(byRule);
  };
  const markedIn = (hits) => hits.filter((h) => ((h.finding && h.finding.mark && h.finding.mark.state) || "unreviewed") !== "unreviewed").length;
  const card = (g) => {
    const tags = g.tags.length ? ` · ${escapeHtml(g.tags.join(" "))}` : "";
    const desc = g.meta.description || g.meta.desc || "";
    const src = g.info.source
      ? `<details class="disclose"><summary>Rule source · <span class="mono">${escapeHtml(g.info.file || "")}</span></summary><pre class="text-sample">${escapeHtml(g.info.source)}</pre></details>`
      : `<p class="hint-line">Rule file: <span class="mono">${escapeHtml(g.info.file || "unknown")}</span> (source not available)</p>`;
    const hit = (h) => {
      const rows = h.strings.map((x) => `<tr>
        <td class="mono">${escapeHtml(x.id || "")}</td>
        <td class="mono">${x.offset != null ? "0x" + Number(x.offset).toString(16) + " (" + x.offset + ")" : ""}</td>
        <td>${x.length != null ? x.length : ""}</td>
        <td class="mono">${escapeHtml(x.text || "")}</td>
        <td class="mono">${escapeHtml((x.data || "").replace(/(..)/g, "$1 ").trim())}</td>
        <td>${x.context ? `<details class="yara-ctx" open><summary>context</summary>${hexContext(x)}</details>` : ""}</td>
        <td>${h.stored && x.offset != null ? hexJump(h.stored, x.offset, x.length) : ""}</td>
      </tr>`).join("");
      const mark = h.finding ? markControlsHtml(h.finding) : '<span class="hint-line">re-run YARA to mark</span>';
      const part = byFile ? groupOf(h.file).part : "";
      const head = `<div class="yara-hit-head">
          <span>${part ? `<strong>${escapeHtml(part)}</strong><br>` : ""}${byFile ? "" : `<strong>${escapeHtml(h.file)}</strong> · `}<span class="mono">${escapeHtml(byFile ? h.file : h.path)}</span></span>
          ${fileActions(h.stored)}
        </div>`;
      return `<div class="yara-hit">
        ${head}
        ${mark}
        ${rows ? table(["String", "Offset", "Length", "Matched (text)", "Matched (hex)", "Context", ""], rows)
               : '<p class="hint-line">Condition-only match (no strings).</p>'}
      </div>`;
    };
    // by file: the working copies of a script repeat the matches of the file itself: once, the rest folded
    let hits;
    if (byFile) {
      const same = new Map();
      g.hits.forEach((h) => {
        const k = JSON.stringify([groupOf(h.file).part, h.strings.map((x) => [x.id, x.data])]);
        if (same.has(k)) same.get(k).push(h); else same.set(k, [h]);
      });
      hits = [...same.values()].map(([h, ...copies]) => hit(h) + (copies.length
        ? `<details class="disclose"><summary>The same in ${copies.length} working cop${copies.length > 1 ? "ies" : "y"} of this file</summary><div style="padding:0 10px 8px">${copies.map(hit).join("")}</div></details>` : "")).join("");
    } else hits = g.hits.map(hit).join("");
    return `<details class="disclose yara-card">
      <summary>
        <span class="mono">${escapeHtml(g.rule)}</span>
        <span class="badge badge-muted">${markedIn(g.hits)}/${g.hits.length} marked</span>
        <span class="hint-line">${escapeHtml(g.namespace || "")} · ×${g.hits.length}${tags}${desc ? " · " + escapeHtml(desc) : ""}</span>
      </summary>
      <div style="padding:8px 10px">${src}${hits}</div>
    </details>`;
  };

  if (!byFile) return `<div class="yara-pane">${html}${rules(scanned).map(card).join("")}</div>`;
  // one block per file of the case: the original and what it carries, each with everything taken out of it
  const files = new Map();
  const put = (s, clean) => {
    const g = groupOf(s.file);
    if (!files.has(g.id)) files.set(g.id, { id: g.id, name: g.id === "original" ? filename || "original" : g.name || String(s.file).split("/").pop(), scanned: [], clean: [] });
    files.get(g.id)[clean ? "clean" : "scanned"].push(s);
  };
  scanned.forEach((s) => put(s, false));
  (yara.clean || []).forEach((s) => put(s, true));
  const all = [...files.values()].sort((a, b) => (b.id === "original") - (a.id === "original"));
  html += all.filter((f) => f.scanned.length).map((f) => {
    const groups = rules(f.scanned);
    const n = groups.reduce((a, g) => a + g.hits.length, 0);
    return `<details class="disclose yara-file" open>
      <summary>
        <strong>${escapeHtml(f.name)}</strong>
        <span class="badge">${groups.length} rule(s)</span>
        <span class="badge badge-muted">${groups.reduce((a, g) => a + markedIn(g.hits), 0)}/${n} marked</span>
        <span class="hint-line mono">${escapeHtml(f.id === "original" ? "original file" : f.id)}</span>
      </summary>
      <div style="padding:8px 10px">${groups.map(card).join("")}</div>
    </details>`;
  }).join("");
  const none = all.filter((f) => !f.scanned.length);
  if (none.length) {
    html += `<details class="disclose yara-none" open><summary>No matches in ${none.length} file(s)</summary>
      <ul class="mono yara-clean">${none.slice(0, 500).map((f) => `<li>${escapeHtml(f.name)}${f.id === "original" ? " (original file)" : ""}</li>`).join("")}</ul>
      ${none.length > 500 ? `<p class="hint-line">The first 500 of ${none.length}.</p>` : ""}</details>`;
  } else if (!yara.clean && yara.files_scanned > scanned.length) html += `<p class="hint-line">Scan the case again to see the files with no matches.</p>`;
  return `<div class="yara-pane">${html}</div>`;
}

document.addEventListener("click", (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-yara-view]");
  if (!b || b.dataset.yaraView === _yaraView) return;
  _yaraView = b.dataset.yaraView;
  const tab = b.closest("#yara-results");
  if (tab) showYaraResults(tab.dataset.cid); else renderSubtabs();
});

// --- Machine Learning (EMBER2024) ---------------------------------------------------
// One row per classified object (original + nested PE / PDF / ELF); each row opens
// with the score, the calibrated threshold and WHY (feature blocks + top features).
// Like YARA: not a finding until the analyst marks it.
function paneMl(ml, findings, caseId) {
  const byId = {};
  (findings || []).forEach((f) => { byId[f.id] = f; });
  const items = ml.items || [];
  const pct = (x) => (x == null ? "" : `${(100 * x).toFixed(1)}%`);
  const head = `<p class="hint-line">Static classifier <b>${escapeHtml(ml.engine || "EMBER2024 · LightGBM")}</b> on every PE, .NET, PDF, ELF and APK object of the case
    (original, extracted, unpacked, debloated, decrypted). The score is compared with a threshold calibrated at a <b>1% false-positive rate</b>
    on the EMBER2024 test set of that file type. It is a <b>complementary indicator, not a verdict</b>: on evasive malware that no antivirus
    detected at first (EMBER2024 challenge set) only part is caught at that threshold (shown per model).
    <b>Results are not findings until you mark them</b>; a marked result joins Findings. The report has a Machine Learning section with every result and its mark.</p>`;
  const extras = `<p class="hint-line">Tag models: ${escapeHtml((ml.tag_models || []).join(", ") || "not installed")} ·
    family model: ${ml.family_model ? "installed"
      : `not installed <button class="btn btn-ghost btn-sm" type="button" data-ml-family>Download family model (459 MB)</button>
         <span class="hint-line" data-ml-family-state></span>`}
    ${caseId && items.length ? ` · <a class="btn btn-ghost btn-sm" href="/api/cases/${encodeURIComponent(caseId)}/ml.csv">Export CSV</a>` : ""}</p>`;
  if (!items.length) {
    return innerTabs("ml", [
      { id: "results", label: "Results", html: head + extras + `<p class="hint-line">${escapeHtml(ml.detail || "No PE, PDF, ELF or APK object in this case.")}</p>` },
      { id: "help", label: "Help", html: mlHelp(ml) },
    ]);
  }
  const rows = items.map((it, i) => {
    const f = byId[it.finding_id];
    const verdict = it.status !== "ok" ? `<span class="badge badge-muted">${escapeHtml(it.status)}</span>`
      : it.threshold == null ? '<span class="badge badge-muted">uncalibrated</span>'
      : it.score >= it.threshold ? '<span class="badge badge-bad">above threshold</span>'
      : '<span class="badge badge-ok">below threshold</span>';
    const mk = f && f.mark && f.mark.state && f.mark.state !== "unreviewed" ? `<span class="badge badge-muted">${escapeHtml(f.mark.state)}</span>` : "";
    return `<details class="disclose ml-item"${i === 0 && it.status === "ok" ? " open" : ""}>
      <summary>
        <span class="mono">${escapeHtml(it.label || "")}</span>
        <span class="hint-line">${escapeHtml(it.format || it.file_type || "")}</span>
        ${it.status === "ok" ? `<span class="mono"><b>${escapeHtml(it.score.toFixed(4))}</b></span>` : ""}
        ${verdict} ${mk}
        ${(it.atypicality || {}).atypical ? `<span class="badge badge-warn" title="${escapeHtml(`${it.atypicality.unusual} of the ${it.atypicality.checked} features the model relies on most are unlike both malware and goodware of EMBER2024: ${(it.atypicality.examples || []).join(", ")}`)}">unusual for the model: score less reliable</span>` : ""}
        ${(it.similar || []).length ? `<span class="hint-line">≈ ${Math.round(100 * it.similar[0].similarity)}% like ${escapeHtml(it.similar[0].label.split(" › ").pop())} (case ${escapeHtml(it.similar[0].case)})</span>` : ""}
        ${(((it.labels || {}).family || [])[0] || {}).confidence === "high" ? (() => { const f0 = it.labels.family[0];
          return `<span class="hint-line">family? ${escapeHtml(f0.name)}${f0.generic ? " (generic AV name)" : (f0.type && f0.type !== "unknown" ? ` (${escapeHtml(f0.type)})` : "")}${it.family_note ? " ⚠" : ""}</span>`; })() : ""}
      </summary>
      <div style="padding:8px 10px">${mlDetail(it, f, pct)}
        ${it.status === "ok" ? `<h4 class="formats-title">Similar objects in your other cases</h4>${mlSimilar(it)}` : ""}</div>
    </details>`;
  }).join("");
  return innerTabs("ml", [
    { id: "results", label: `Results (${items.length})`, html: `<div class="ml-pane">${head}${extras}${mlChain(ml.chain, pct)}${rows}</div>` },
    { id: "help", label: "Help", html: mlHelp(ml) },
  ]);
}

// "Download family model": background download in the web service, polled here;
// when it is done the Machine Learning module is re-run for this case.
// "Show N more" on the explained top features
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest(".ml-more-btn");
  if (!b) return;
  const tbl = b.previousElementSibling;
  const rows = tbl ? tbl.querySelectorAll("tr.ml-more") : [];
  const show = [...rows].some((r) => r.hidden);
  rows.forEach((r) => { r.hidden = !show; });
  b.textContent = show ? "Show fewer" : `Show ${b.dataset.more} more`;
});

function wireMlFamily(root, caseId) {
  const btn = root.querySelector("[data-ml-family]");
  if (!btn) return;
  const out = root.querySelector("[data-ml-family-state]");
  const mb = (n) => `${Math.round((n || 0) / 1048576)} MB`;
  let started = false;
  const poll = async () => {
    const st = await fetch("/api/settings/ml/family").then((r) => r.json()).catch(() => ({}));
    if (st.state === "downloading") {
      btn.disabled = true;
      out.textContent = `downloading ${mb(st.done)} / ${mb(st.total || st.size)}…`;
      setTimeout(poll, 1500);
    } else if ((st.installed || st.state === "done") && !started) {
      btn.textContent = "Re-run Machine Learning with families";
      btn.disabled = false;
      out.textContent = "family model already downloaded.";
    } else if (st.installed || st.state === "done") {
      out.textContent = "downloaded — re-running Machine Learning…";
      const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/rerun`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ module: "ml" }) });
      out.textContent = r.ok ? "downloaded — Machine Learning re-run queued (Tasks); pick the case again when it finishes."
                             : "downloaded — re-run Machine Learning from the case to see families.";
    } else if (st.state === "error") {
      btn.disabled = false;
      out.textContent = `error: ${st.error || "download failed"}`;
    }
  };
  btn.addEventListener("click", async () => {
    if (started) return;
    started = true;
    btn.disabled = true;
    out.textContent = "starting…";
    const r = await fetch("/api/settings/ml/family", { method: "POST" });
    if (!r.ok) { started = false; out.textContent = (await r.json().catch(() => ({}))).detail || r.statusText; return; }
    poll();
  });
  poll();
}

// Help sub-tab: how the Machine Learning layer works, its measured results and limits.
const _ML_MODEL_LABEL = { Win32: "PE · Win32", Win64: "PE · Win64", Dot_Net: ".NET", PDF: "PDF", ELF: "ELF",
                          APK: "APK (Android)", PE: "PE (any, fallback)", all: "All types (fallback)" };
function mlHelp(ml) {
  const h = ml.help || {};
  const pct = (x) => (x == null ? "—" : `${(100 * x).toFixed(1)}%`);
  const order = ["Win32", "Win64", "Dot_Net", "PDF", "ELF", "APK", "PE", "all"];
  const models = itable(["Model", "Threshold (1% FPR)", "Detected at 1% FPR", "Detected at 0.1% FPR", "ROC AUC", "Evasive malware caught*"],
    order.filter((k) => (h.models || {})[k]).map((k) => {
      const m = h.models[k];
      return [_ML_MODEL_LABEL[k] || k, m["threshold_fpr_0.01"] != null ? m["threshold_fpr_0.01"].toFixed(4) : "—",
              pct(m["tpr_at_fpr_0.01"]), pct(m["tpr_at_fpr_0.001"]), m.roc_auc != null ? m.roc_auc.toFixed(4) : "—",
              pct(m.challenge_detected_at_1pct_fpr)];
    }));
  const labs = h.labels || {};
  const labRows = Object.keys(_ML_KIND).filter((k) => labs[k]).map((k) => {
    const l = labs[k];
    return [_ML_KIND[k], `${l.outputs}`, `${l.named}`, k === "family" ? `${l.high_count || l.high.length} names, e.g. ${l.high.slice(0, 14).join(", ")}` : (l.high.join(", ") || "—"),
            k === "family" ? "" : (l.medium.join(", ") || "—")];
  });
  const labels = itable(["Model", "Outputs", "Named", "High confidence", "Medium"], labRows);
  return `<div class="ml-help">
    <h4>What this tab does</h4>
    <p>Every <b>PE (Win32/Win64), .NET, PDF, ELF and APK</b> object of the case — the uploaded file and every nested child
      (extracted from archives, unpacked, debloated, decrypted, dropped) — is scored by a <b>static machine-learning classifier</b>.
      Nothing runs: the model reads features of the file (byte statistics, strings, PE header, sections, imports/exports,
      Rich header, signature…), the same way the analyst would, and outputs a score between 0 and 1.</p>
    <h4>Models</h4>
    <p>The <b>EMBER2024</b> benchmark models (Joyce et al., KDD 2025, Apache-2.0): LightGBM gradient-boosted trees trained by
      the EMBER2024 authors on 3.2 million files first seen on VirusTotal between Sep 2023 and Dec 2024. "Malicious" means
      detected by 5+ antivirus engines; "benign" means detected by none 30+ days later. One model per file type, each with
      the EMBER feature extractor v3 (2,568 features) it was trained with.</p>
    <h4>How to read a result</h4>
    <ul>
      <li><b>Score</b> — the model output. It is <b>not</b> a probability of being malware.</li>
      <li><b>Threshold</b> — the score that flags 1% of benign files of that type (EMBER2024 test set). <i>Above threshold</i> = the model
        would flag it; <i>below</i> = it would not. Thresholds were computed by DocuTraceX, not published by the authors.</li>
      <li><b>Why</b> — TreeSHAP contributions: how much each feature block (and the top 10 features) pushed the score towards
        malicious (red) or benign (green). Each top feature is said in plain words for this file ("not a DLL", "no debug
        directory", "compiled 2019-07-22", "2 strings contain IPv4 addresses"), with the evidence (the strings that matched,
        the import, the section) and a <b>Hex ⤷</b> button that opens the Hex tab right on it.</li>
      <li><b>Compared with EMBER2024</b> — how this file's score and features sit among the EMBER2024 test files of the same
        type: the share of test malware and goodware scoring at least as high (with the curve of both), and for each top
        feature how many files of each class have it, or which percentile of each class its value reaches.</li>
      <li><b>What it looks like</b> — family, behaviour, packer, exploit, threat-group and file-property hints, only for objects above
        the threshold (those models were trained on malware only). Each family says <b>what kind of thing it is</b> (stealer, RAT,
        crypter, adware…; DocuTraceX's own one-line descriptions) with a Malpedia link. <b>Generic AV names</b> (e.g. <i>wacatac</i>)
        are flagged — they name a detection, not a family — and a ⚠ note appears when the top two guesses are within 10 points
        or the top one is below 40%: then the family is a hint at most. The model only knows the families it was trained on;
        a new family shows up as its closest known one, usually with low confidence.</li>
    </ul>
    <h4>Measured results (EMBER2024 test set, newer than the training data)</h4>
    ${models}
    <p class="hint-line">* Share of the EMBER2024 <b>challenge set</b> caught at the 1% FPR threshold: malware that no antivirus engine
      detected when first seen. This is the honest figure for new or evasive samples — and why a score below the threshold
      never means "clean".</p>
    <h4>Family and tag hints</h4>
    <p>The authors published these models without the list of names for their outputs. DocuTraceX <b>reconstructed</b> it on 67,806
      labelled EMBER2024 files: each output was matched with the tag or family it responds to, and each tag got its own threshold.
      <b>High</b> (green): ≥80% precision on malware with ≤0.2% firing on benign files. <b>Medium</b> (grey): ≥50% precision.
      Less reliable outputs are not shown. Families: on 175,059 labelled EMBER2024 files (test and train), an output is
      named after the family whose files raise it most <i>specifically</i> — compared with how much all other files raise it —
      when that family and that output are each other's best match; confidence comes from how often files with that output
      among the model's top 3 really are that family. 2,462 of the 2,538 outputs have a name; the rest show as
      <i>unnamed class #N</i>. Rare names are less reliable than measured.</p>
    ${labels}
    <p class="hint-line">Family model: ${ml.family_model ? "installed" : "not installed — use <b>Download family model</b> in Results (459 MB)"}.</p>
    <h4>Limits</h4>
    <ul>
      <li>A complementary indicator, <b>not a verdict</b> and not attribution: confirm with the rest of the analysis.</li>
      <li>Office documents, scripts, LNK, emails… are not scored (no EMBER model for them) — they are covered by the other tabs.</li>
      <li>Packed or padded files: look at the score of the <b>unpacked / debloated</b> child too (it is in the list).</li>
      <li>Models age: EMBER2024 data ends in Dec 2024. Newer families and techniques are less likely to be recognised.</li>
      <li>Adversarial evasion of static ML is easy; a low score from a motivated attacker means little.</li>
    </ul>
    <h4>Marks and report</h4>
    <p>Like YARA, a result is <b>not a finding</b> until you mark it (True positive, False positive…). A marked result joins Findings;
      True positives reach the report.</p>
  </div>`;
}

const _ML_KIND = { family: "Family", behavior: "Behaviour", packer: "Packer / protector",
                   file_property: "File property", exploit: "Exploit", group: "Threat group" };
function mlLabels(it) {
  const lab = it.labels || {};
  const kinds = Object.keys(_ML_KIND).filter((k) => (lab[k] || []).length);
  if (!kinds.length) return "";
  const chip = (x) => `<span class="badge ${x.confidence === "high" ? "badge-ok" : "badge-muted"}" title="model output ${(100 * x.prob).toFixed(1)}%${x.precision != null ? ` · precision on EMBER2024 malware ${(100 * x.precision).toFixed(0)}%` : ""} · ${escapeHtml(x.confidence)} confidence">${escapeHtml(x.name)} ${(100 * x.prob).toFixed(0)}%</span>`;
  // families: each guess with what it is (own descriptions), generic AV names flagged, a Malpedia link
  const famRow = (x) => {
    const kind = x.generic ? "generic AV name" : (x.type || "unknown");
    const cls = x.generic || x.unnamed || kind === "unknown" ? "badge-muted" : "badge-warn";
    const link = x.link ? ` <a class="hint-line" href="${escapeHtml(x.link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(x.link_label || "Malpedia")} ↗</a>` : "";
    return `<div class="ml-fam">${chip(x)} <span class="badge ${cls}">${escapeHtml(kind)}</span>${link}
      ${x.about ? `<div class="hint-line ml-fam-about">${escapeHtml(x.about)}</div>` : ""}</div>`;
  };
  const rows = kinds.map((k) => `<div><span class="hint-line">${_ML_KIND[k]}</span></div><div>${
    k === "family" ? lab[k].map(famRow).join("") : lab[k].map(chip).join(" ")}</div>`).join("");
  return `<h4>What it looks like</h4>
    <p class="hint-line">EMBER2024 family and tag models. Their output names were <b>reconstructed by DocuTraceX</b> (the authors did not publish them)
      by matching each output with labelled EMBER2024 files. A tag is shown only above its own threshold — green: calibrated for ≥80% precision on
      EMBER2024 malware with ≤0.2% firing on benign files; grey: ≥50% precision (tags less reliable than that were dropped). Only for objects above the detection threshold
      (these models were trained on malware). Hints for triage, not attribution.</p>
    ${it.family_note ? `<p class="ml-fam-note">⚠ ${escapeHtml(it.family_note)} — treat the family as a hint, not an attribution.</p>` : ""}
    <div class="kv">${rows}</div>`;
}

// Share of EMBER2024 test files (malicious / benign) scoring at or above each
// score, from the 101 quantiles of each class; this file's score and the
// threshold marked. Inline SVG, theme colours from CSS.
function mlScoreChart(ref, score, th) {
  if (!ref || !ref.q) return "";
  const W = 360, H = 96, L = 34, B = 18, T = 6, R = 8, K = 8;     // logit axis: -8..8 spreads 0.001 / 0.999
  const lg = (p) => { const q = Math.min(Math.max(p, 1e-6), 1 - 1e-6); return Math.max(-K, Math.min(K, Math.log(q / (1 - q)))); };
  const x = (s) => L + (lg(s) + K) / (2 * K) * (W - L - R), y = (v) => T + (1 - v) * (H - T - B);
  const ge = (qs, s) => {           // share of files with score >= s
    let i = qs.findIndex((q) => q >= s);
    if (i < 0) return 0;
    if (i === 0) return 1;
    const lo = qs[i - 1], hi = qs[i], f = hi > lo ? (s - lo) / (hi - lo) : 1;
    return 1 - (i - 1 + f) / (qs.length - 1);
  };
  const grid = Array.from({ length: 161 }, (_, k) => 1 / (1 + Math.exp(-(-K + k * 2 * K / 160))));
  const line = (qs) => grid.map((g) => `${x(g).toFixed(1)},${y(ge(qs, g)).toFixed(1)}`).join(" ");
  const tick = (v) => `<text x="${x(v)}" y="${H - 4}" class="mlc-ax" text-anchor="middle">${v}</text>`;
  return `<svg class="ml-chart" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img"
      aria-label="Share of EMBER2024 test files scoring at or above each score">
    <line x1="${L}" y1="${y(0)}" x2="${W - R}" y2="${y(0)}" class="mlc-grid"/><line x1="${L}" y1="${y(1)}" x2="${W - R}" y2="${y(1)}" class="mlc-grid"/>
    <text x="${L - 4}" y="${y(1) + 4}" class="mlc-ax" text-anchor="end">100%</text><text x="${L - 4}" y="${y(0)}" class="mlc-ax" text-anchor="end">0</text>
    ${tick(0.001)}${tick(0.05)}${tick(0.5)}${tick(0.95)}${tick(0.999)}
    <polyline points="${line(ref.q.malicious)}" class="mlc-mal"/>
    <polyline points="${line(ref.q.benign)}" class="mlc-ben"/>
    ${th != null ? `<line x1="${x(th)}" y1="${T}" x2="${x(th)}" y2="${y(0)}" class="mlc-th"><title>threshold ${th.toFixed(4)}</title></line>` : ""}
    <line x1="${x(score)}" y1="${T}" x2="${x(score)}" y2="${y(0)}" class="mlc-me"><title>this file ${score.toFixed(4)}</title></line>
    ${[["malicious", "mlc-mal-dot"], ["benign", "mlc-ben-dot"]].map(([k, cls]) => {
      const v = k === "malicious" ? ref.malicious_ge : ref.benign_ge, cy = y(v);
      const right = x(score) < W - 70;                 // label on the side with room
      return `<circle cx="${x(score)}" cy="${cy}" r="3.5" class="${cls}"/>
        <text x="${x(score) + (right ? 6 : -6)}" y="${cy + (k === "malicious" ? 11 : -4)}" class="mlc-lbl ${cls}" text-anchor="${right ? "start" : "end"}">${(100 * v).toFixed(v < 0.01 && v > 0 ? 2 : 1)}%</text>`;
    }).join("")}
  </svg>
  <div class="hint-line"><span class="mlc-key mlc-key-mal"></span>malware <span class="mlc-key mlc-key-ben"></span>goodware —
    share of EMBER2024 test files scoring at or above each score (logit scale) · dashed: threshold · solid: this file</div>`;
}

// Highest score of the case and the stage it comes from (a loader often looks innocent).
function mlChain(c, pct) {
  if (!c) return "";
  const where = c.from_stage
    ? `from a <b>stage</b> of the case, not the original (original: ${c.original_score != null ? c.original_score.toFixed(4) : "—"})`
    : "the original itself";
  return `<div class="ml-chain"><b>Highest score of the case: ${c.max_score.toFixed(4)}</b>${c.verdict ? ` · ${escapeHtml(c.verdict)}` : ""} —
    <span class="mono">${escapeHtml(c.object || "")}</span>, ${where}</div>`;
}

function mlSimilar(it) {
  const sims = it.similar || [];
  if (!sims.length) return `<p class="hint-line">No object of an earlier case is seen alike by the model (≥ 60 % of the trees).</p>`;
  return `<table class="cases"><thead><tr><th title="Share of the model's trees that route both files to the same leaf">Similarity</th><th>Object</th><th>Case</th><th>Score</th></tr></thead><tbody>${
    sims.map((x) => `<tr><td><b>${Math.round(100 * x.similarity)}%</b>${x.same_file ? ' <span class="badge badge-muted">same file</span>' : ""}</td>
      <td class="mono">${escapeHtml(x.label)}<div class="hint-line">${escapeHtml((x.sha256 || "").slice(0, 16))}</div></td>
      <td><a href="#" class="mono" data-open-case="${escapeHtml(x.case)}">${escapeHtml(x.case)}</a></td>
      <td class="mono">${x.score != null ? Number(x.score).toFixed(4) : ""}</td></tr>`).join("")}</tbody></table>
    <p class="hint-line">How alike the detector sees them (same leaves in its trees), not a byte comparison: it links variants, repacks and
      the same family across your cases.</p>`;
}

function mlDetail(it, f, pct) {
  if (it.status !== "ok") return `<p class="hint-line">${escapeHtml(it.detail || it.status)}</p>`;
  const m = it.metrics || {};
  const info = kv([
    ["Object", it.label], ["Model", it.model], ["Score", it.score.toFixed(6)],
    ["Threshold (1% FPR)", it.threshold != null ? it.threshold.toFixed(6) : "not calibrated"],
    ["Detection at that threshold", m["tpr_at_fpr_0.01"] != null ? `${pct(m["tpr_at_fpr_0.01"])} of the EMBER2024 test malware` : ""],
    ["On evasive malware", m.challenge_detected_at_1pct_fpr != null ? `${pct(m.challenge_detected_at_1pct_fpr)} of the challenge set` : ""],
    ["Recipe", (it.recipe || []).join(" → ")],
    ["Typical for the model?", it.atypicality ? (it.atypicality.atypical
      ? `NO — ${it.atypicality.unusual} of its ${it.atypicality.checked} most-used features are unlike both malware and goodware of EMBER2024 (${escapeHtml((it.atypicality.examples || []).join(", "))}) — treat the score with care`
      : `yes (${it.atypicality.unusual} of ${it.atypicality.checked} most-used features unusual)`) : ""],
    ["Compared with EMBER2024", it.score_ref ? `a score of ${it.score.toFixed(4)} or more: ${pct(it.score_ref.malicious_ge)} of test malware, ${pct(it.score_ref.benign_ge)} of test goodware` : ""],
  ]) + (it.score_ref ? (it.score_ref.reading ? `<p class="ml-reading">${escapeHtml(it.score_ref.reading)}</p>` : "")
        + mlScoreChart(it.score_ref, it.score, it.threshold) : "");
  const mark = f ? markControlsHtml(f) : '<span class="hint-line">re-run Machine Learning to mark</span>';
  const blocks = Object.entries(it.blocks || {}).filter(([, v]) => Math.abs(v) >= 0.01);
  const max = Math.max(0.0001, ...blocks.map(([, v]) => Math.abs(v)));
  const bars = blocks.map(([k, v]) => `<div class="ml-bar"><span class="ml-bar-label">${escapeHtml(k)}</span>
      <span class="ml-bar-track"><span class="ml-bar-fill ${v > 0 ? "ml-pos" : "ml-neg"}" style="width:${(100 * Math.abs(v) / max).toFixed(1)}%"></span></span>
      <span class="mono">${v > 0 ? "+" : ""}${v.toFixed(2)}</span></div>`).join("");
  const tf = it.top_features || [];
  const contribCell = (t) => `<span class="mono ${t.contribution > 0 ? "bad-text" : "ok-text"}">${t.contribution > 0 ? "+" : ""}${t.contribution.toFixed(3)}</span>
      <span class="hint-line">${t.contribution > 0 ? "→ malicious" : "→ benign"}</span>`;
  // explained (results from v1.67.1 on): plain words, the data in this file, a jump to it
  const top = tf.some((t) => t.plain)
    ? `<table class="cases ml-top"><thead><tr><th>What it is in this file</th><th>Contribution</th><th>Evidence</th><th title="Among EMBER2024 test files of this type: how many have this feature, or the percentile its value reaches in each class (p90 = higher than 90% of them)">Among EMBER2024 files</th><th></th></tr></thead><tbody>${
        tf.map((t, i) => `<tr${i >= 10 ? ' class="ml-more" hidden' : ""}>
          <td>${escapeHtml(t.plain || t.feature)}<div class="hint-line mono" title="EMBER feature (block)">${escapeHtml(t.feature)} · ${escapeHtml(t.block)}</div></td>
          <td>${contribCell(t)}</td>
          <td class="mono">${(t.evidence || []).map((e) => `<div class="ml-ev">${escapeHtml(e)}</div>`).join("")}</td>
          <td class="hint-line">${t.ref ? escapeHtml(t.ref.text) : ""}</td>
          <td>${t.at && it.stored_path ? `<button class="btn btn-ghost btn-sm" data-hex="${escapeHtml(it.stored_path)}"
            data-hex-offset="${Number(t.at.offset) || 0}" data-hex-len="${Number(t.at.length) || 0}"
            title="${escapeHtml(t.at.label || "")} — open in the Hex tab at 0x${(Number(t.at.offset) || 0).toString(16)}">Hex ⤷</button>` : ""}</td>
        </tr>`).join("")}</tbody></table>${tf.length > 10
          ? `<button class="btn btn-ghost btn-sm ml-more-btn" type="button" data-more="${tf.length - 10}">Show ${tf.length - 10} more</button>` : ""}`
    : itable(["Feature", "Block", "Value", "Contribution", "In this file"],
        tf.map((t) => [t.feature, t.block, Number.isInteger(t.value) ? t.value : t.value.toFixed(4),
          `${t.contribution > 0 ? "+" : ""}${t.contribution.toFixed(3)} ${t.contribution > 0 ? "→ malicious" : "→ benign"}`,
          (t.matches || []).join(", ")])) + '<p class="hint-line">Re-run Machine Learning on this case to get each feature explained in plain words, with a jump to it in the Hex tab.</p>';
  return `${mark}${info}${mlLabels(it)}
    <h4>Why — contribution by feature block</h4>
    <p class="hint-line">LightGBM TreeSHAP: positive pushes towards malicious, negative towards benign (log-odds; base ${escapeHtml((it.bias || 0).toFixed(2))}).</p>
    <div class="ml-bars">${bars}</div>
    <h4>Top features <span class="hint-line">— the ${Math.min(tf.length, 10)} that weighed most${tf.length > 10 ? ` (of ${tf.length} kept)` : ""}; the bars above sum all of them</span></h4>${top}`;
}

// --- Hex tab ---------------------------------------------------------------------
// One viewer for every file of the case: "Hex" buttons elsewhere (file actions,
// YARA matches) open it here at the right offset. Bytes come from the server in
// windows; search / entropy run server-side.
const _hex = { caseId: null, path: "", offset: 0, width: 16, rows: 32, sel: null, mark: null,
               cache: null, files: null, hits: [], hitIdx: -1, entropy: null, regions: [],
               mode: "hex", query: "", icase: false, info: "", side: "hits", colors: true,
               recipe: "", decoded: null, extracts: null, msg: "" };

function hexOpen(rel, offset, length, caseId) {
  if (caseId && caseId !== _hex.caseId) hexResetCase(caseId);
  if (_hex.path !== rel) { _hex.entropy = null; _hex.regions = []; _hex.hits = []; _hex.hitIdx = -1; _hex.cache = null; }
  _hex.path = rel;
  _hex.offset = Math.max(0, Math.floor((offset || 0) / _hex.width) * _hex.width - 4 * _hex.width);
  _hex.mark = length ? [offset, offset + length - 1] : null;
  _hex.sel = length ? [offset, offset + length - 1] : (offset ? [offset, offset] : null);
  showTab("hex");
  renderHexView();
  const sel = document.getElementById("hex-case");
  if (sel) fillCaseSelect(sel, _hex.caseId);
}

function hexResetCase(caseId) {
  Object.assign(_hex, { caseId, path: "", offset: 0, sel: null, mark: null, cache: null,
                        files: null, hits: [], hitIdx: -1, entropy: null, regions: [] });
}

// Entropy strip colours (shared by the canvas and its legend) and what each means.
const HEX_ENTROPY_BANDS = [
  { min: 7.2, color: "#f85149", label: "> 7.2", what: "encrypted or compressed — ciphertext, packed code, archives, images" },
  { min: 6.0, color: "#d29922", label: "6.0 – 7.2", what: "dense — machine code, compressed-ish or mixed data" },
  { min: 3.2, color: "#3b88b8", label: "3.2 – 6.0", what: "structured — text, strings, tables, headers" },
  { min: 0.4, color: "#2a4d63", label: "0.4 – 3.2", what: "low variety — repetitive data, sparse tables" },
  { min: -1, color: "#1b2330", label: "≈ 0", what: "zeros / padding" },
];
const hexEntropyBand = (v) => HEX_ENTROPY_BANDS.find((b) => v > b.min) || HEX_ENTROPY_BANDS[HEX_ENTROPY_BANDS.length - 1];
const HEX_STRUCT_LABEL = {
  header: "headers (DOS, PE / COFF / optional, ELF)", stub: "DOS stub", rich: "Rich header (MSVC toolchain)",
  table: "tables (data directories, section / program headers)", code: "code section", data: "data section",
  rsrc: "resources (.rsrc, .NET managed resources)", dir: "directories (imports, exports, debug, TLS, .NET metadata…)",
  sig: "Authenticode signature", overlay: "overlay (data after the image)",
};
let _hexLegendOpen = (() => { try { return localStorage.getItem("dtx.hexLegend") === "1"; } catch (e) { return false; } })();

function hexLegendHtml() {
  const sw = (style, cls) => `<span class="hex-sw${cls ? ` ${cls}` : ""}"${style ? ` style="${style}"` : ""}></span>`;
  const ent = HEX_ENTROPY_BANDS.map((b) =>
    `<li>${sw(`background:${b.color}`)}<b>${escapeHtml(b.label)}</b> ${escapeHtml(b.what)}</li>`).join("")
    + `<li>${sw("background:#fff")}<b>white box</b> the part of the file shown in the grid</li>`;
  const bytes = [
    [sw("", "hb-sel"), "selection (click, shift-click)"],
    [sw("", "hb-cur"), "current search hit"],
    [sw("", "hb-hit"), "other search hits"],
    [sw("", "hb-mark"), "range you jumped to (YARA match, region)"],
    [`<span class="hex-sw-txt hb-print">A</span>`, "printable ASCII"],
    [`<span class="hex-sw-txt hb-zero">00</span>`, "zero byte"],
  ].map(([s1, t]) => `<li>${s1}${escapeHtml(t)}</li>`).join("");
  return `<details class="hex-legend"${_hexLegendOpen ? " open" : ""}><summary>Colour legend</summary>
    <div class="hex-legend-cols">
      <div><div class="hint-line">Entropy strip (bits per byte, 0–8; height = entropy)</div><ul>${ent}</ul></div>
      <div><div class="hint-line">Bytes in the grid</div><ul>${bytes}</ul></div>
      <div><div class="hint-line">Structures <span class="hex-legend-struct-note"></span></div><ul class="hex-legend-structs"></ul></div>
    </div>
  </details>`;
}

function paneHex() {
  return `<div id="hex-root" class="hex-root">
    <div class="hex-bar">
      <select id="hex-file" class="hex-file" title="File of this case"><option>loading files…</option></select>
      <span id="hex-size" class="hint-line"></span>
    </div>
    <canvas id="hex-entropy" class="hex-entropy" height="26" title="Entropy along the file (0–8): click to jump"></canvas>
    ${hexLegendHtml()}
    <div class="hex-bar">
      <label class="hint-line">Go to</label>
      <input id="hex-goto" class="hex-input" placeholder="0x1F40 or 8000" spellcheck="false">
      <select id="hex-region" title="Jump to a section / overlay"><option value="">region…</option></select>
      <button class="btn btn-ghost btn-sm" type="button" data-hexnav="-page">◀ page</button>
      <button class="btn btn-ghost btn-sm" type="button" data-hexnav="+page">page ▶</button>
      <button class="btn btn-ghost btn-sm" type="button" data-hexnav="start">⇤</button>
      <button class="btn btn-ghost btn-sm" type="button" data-hexnav="end">⇥</button>
      <select id="hex-width"><option value="16">16 / row</option><option value="32">32 / row</option></select>
      <label class="hint-line" title="Colour PE / ELF structures (headers, sections, directories, overlay)"><input type="checkbox" id="hex-colors"> structures</label>
    </div>
    <div class="hex-bar">
      <select id="hex-mode" title="Search mode">
        <option value="hex">hex (?? = any byte)</option><option value="ascii">text (ASCII)</option>
        <option value="utf16">text (UTF-16LE)</option><option value="regex">regex (bytes)</option>
      </select>
      <input id="hex-q" class="hex-input hex-q" placeholder="4D 5A ?? 00 · http · …" spellcheck="false">
      <label class="hint-line"><input type="checkbox" id="hex-icase"> ignore case</label>
      <button class="btn btn-sm" type="button" id="hex-find">Find</button>
      <button class="btn btn-ghost btn-sm" type="button" data-hexhit="-1">↑</button>
      <button class="btn btn-ghost btn-sm" type="button" data-hexhit="1">↓</button>
      <span id="hex-hitinfo" class="hint-line"></span>
    </div>
    <div class="hex-main">
      <div id="hex-grid" class="hex-grid" tabindex="0"></div>
      <div class="hex-side">
        <div class="hex-side-tabs">
          <button type="button" data-hexside="hits">Hits</button><button type="button" data-hexside="inspect">Inspect</button>
          <button type="button" data-hexside="decode">Decode</button><button type="button" data-hexside="extracts">Extracts</button>
        </div>
        <div id="hex-hits" class="hex-hits" data-hexpane="hits"></div>
        <div class="hex-pane" data-hexpane="inspect"><div id="hex-inspect"></div></div>
        <div class="hex-pane" data-hexpane="decode">
          <p class="hint-line">Decode the <b>selection</b> step by step. Steps:</p>
          <div class="hex-steps">
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="base64">base64</button>
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="hex">hex</button>
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="xor auto">xor auto</button>
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="xor ">xor key…</button>
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="zlib">zlib / gzip</button>
            <button class="btn btn-ghost btn-sm" type="button" data-hexstep="reverse">reverse</button>
          </div>
          <input id="hex-recipe" class="hex-input hex-recipe" placeholder="base64 | xor 41 | zlib   (empty = raw bytes)" spellcheck="false">
          <div class="hex-bar"><button class="btn btn-sm" type="button" id="hex-preview">Preview</button>
            <button class="btn btn-ghost btn-sm" type="button" id="hex-recipe-clear">clear</button></div>
          <div id="hex-decoded" class="hex-decoded"></div>
          <div class="hex-bar"><input id="hex-xname" class="hex-input" placeholder="name (optional)" spellcheck="false">
            <button class="btn btn-sm" type="button" id="hex-extract" title="Keep the selection (decoded with the recipe) as a nested child: analysed by a re-analysis">Extract as nested</button></div>
          <div id="hex-xmsg" class="hint-line"></div>
        </div>
        <div class="hex-pane" data-hexpane="extracts"><div id="hex-extracts"></div></div>
      </div>
    </div>
    <div class="hex-bar"><span id="hex-sel" class="hint-line mono"></span>
      <select id="hex-copyas" title="Copy the selection as">
        <option value="hex">hex</option><option value="text">text</option><option value="c">C array</option>
        <option value="py">Python bytes</option><option value="b64">base64</option><option value="off">offsets</option>
      </select>
      <button class="btn btn-ghost btn-sm" type="button" id="hex-copy">copy</button>
      <span id="hex-where" class="hint-line"></span>
    </div>
  </div>`;
}

const _hexApi = (what, params) => fetch(`/api/cases/${encodeURIComponent(_hex.caseId)}/hex/${what}?` +
  new URLSearchParams(params)).then(async (r) => { const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.detail || r.statusText); return j; });

const _hexFmt = (n) => "0x" + Number(n).toString(16).toUpperCase().padStart(8, "0");

async function wireHex(root) {
  const el = root.querySelector("#hex-root");
  if (!el) return;
  const $ = (id) => el.querySelector(id);
  if (!_hex.files) {
    try { _hex.files = (await _hexApi("files", {})).files || []; } catch (e) { _hex.files = []; }
  }
  const files = _hex.files;
  if (!_hex.path && files.length) _hex.path = files[0].path;
  $("#hex-file").innerHTML = files.map((f) => `<option value="${escapeHtml(f.path)}"${f.path === _hex.path ? " selected" : ""}>${escapeHtml(f.label)} (${f.size} B)</option>`).join("")
    || "<option>no files</option>";
  if (_hex.path && !files.some((f) => f.path === _hex.path)) {
    $("#hex-file").insertAdjacentHTML("afterbegin", `<option value="${escapeHtml(_hex.path)}" selected>${escapeHtml(_hex.path)}</option>`);
  }
  $("#hex-width").value = String(_hex.width);
  $("#hex-mode").value = _hex.mode;
  $("#hex-q").value = _hex.query;
  $("#hex-icase").checked = _hex.icase;
  $("#hex-colors").checked = _hex.colors;
  $("#hex-recipe").value = _hex.recipe;
  if (!_hex.path) return;

  const size = () => (_hex.cache ? _hex.cache.size : 0);
  const clamp = (o) => Math.max(0, Math.min(o, Math.max(0, Math.ceil(size() / _hex.width) * _hex.width - _hex.rows * _hex.width)));
  async function ensure(off) {
    const need = _hex.width * _hex.rows;
    const c = _hex.cache;
    if (c && c.path === _hex.path && off >= c.start && off + need <= c.start + c.bytes.length) return;
    if (c && c.path === _hex.path && off >= c.size) return;
    const start = Math.max(0, off - 8192);
    const j = await _hexApi("read", { path: _hex.path, offset: start, length: 32768 });
    const raw = atob(j.data);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    _hex.cache = { path: _hex.path, start: j.offset, bytes, size: j.size };
  }
  const inRange = (o, r) => r && o >= Math.min(r[0], r[1]) && o <= Math.max(r[0], r[1]);
  function render() {
    const c = _hex.cache;
    if (!c) return;
    $("#hex-size").textContent = `${c.size} bytes`;
    const hitSet = new Set();
    const vis0 = _hex.offset, vis1 = _hex.offset + _hex.width * _hex.rows;
    _hex.hits.forEach(([o, l]) => { if (o < vis1 && o + l > vis0) for (let i = o; i < o + l; i++) hitSet.add(i); });
    const cur = _hex.hits[_hex.hitIdx];
    // innermost structure first (smallest range wins)
    const regs = _hex.colors ? _hex.regions.filter((r) => r.offset < vis1 && r.offset + r.length > vis0)
      .sort((a, b) => a.length - b.length) : [];
    const regAt = (o) => regs.find((r) => o >= r.offset && o < r.offset + r.length);
    let html = "";
    for (let r = 0; r < _hex.rows; r++) {
      const base = _hex.offset + r * _hex.width;
      if (base >= c.size) break;
      let hx = "", tx = "";
      for (let i = 0; i < _hex.width; i++) {
        const o = base + i;
        if (o >= c.size) { hx += '<span class="hb hb-pad">  </span>'; continue; }
        const b = c.bytes[o - c.start];
        const rg = regs.length ? regAt(o) : null;
        const cls = ["hb", rg ? `hs-${rg.kind}` : "", inRange(o, _hex.sel) ? "hb-sel" : "", inRange(o, _hex.mark) ? "hb-mark" : "",
                     hitSet.has(o) ? (cur && o >= cur[0] && o < cur[0] + cur[1] ? "hb-cur" : "hb-hit") : "",
                     b === 0 ? "hb-zero" : (b >= 32 && b < 127 ? "hb-print" : "")].filter(Boolean).join(" ");
        hx += `<span class="${cls}" data-o="${o}"${rg ? ` title="${escapeHtml(rg.name)}"` : ""}>${b.toString(16).padStart(2, "0")}</span>`;
        tx += `<span class="${cls}" data-o="${o}">${b >= 32 && b < 127 ? escapeHtml(String.fromCharCode(b)) : "."}</span>`;
      }
      html += `<div class="hr"><span class="ho">${_hexFmt(base)}</span><span class="hx">${hx}</span><span class="ht">${tx}</span></div>`;
    }
    $("#hex-grid").innerHTML = html;
    updateLegend();
    const s = _hex.sel;
    if (s) {
      const a = Math.min(s[0], s[1]), b = Math.max(s[0], s[1]);
      $("#hex-sel").textContent = `selection ${_hexFmt(a)} – ${_hexFmt(b)} · ${b - a + 1} byte(s) · ${a} (dec)`;
    } else {
      $("#hex-sel").textContent = `offset ${_hexFmt(_hex.offset)} · click a byte to select, shift-click to extend`;
    }
    const at = s ? Math.min(s[0], s[1]) : _hex.offset;
    const inside = _hex.regions.filter((r) => at >= r.offset && at < r.offset + r.length).sort((a, b) => a.length - b.length);
    $("#hex-where").textContent = inside.length ? `in: ${inside.map((r) => r.name).join(" › ")}` : "";
    if (_hex.side === "inspect") inspect();
    drawEntropy();
  }
  function selBytes(max) {                 // bytes of the selection from the cache (or null)
    const c = _hex.cache, s = _hex.sel;
    if (!c || !s) return null;
    const a = Math.min(s[0], s[1]);
    const n = max;
    if (a < c.start || a >= c.start + c.bytes.length) return null;
    return { at: a, bytes: c.bytes.slice(a - c.start, Math.min(c.bytes.length, a - c.start + n)) };
  }
  function inspect() {
    const box = $("#hex-inspect");
    const got = selBytes(64);
    if (!got) { box.innerHTML = '<p class="hint-line">Click a byte: its value is read here as integers, floats, timestamps, GUID and text.</p>'; return; }
    const b = got.bytes, dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const has = (n) => b.length >= n;
    const rows = [];
    const add = (k, v) => rows.push(`<tr><td>${k}</td><td class="mono">${escapeHtml(String(v))}</td></tr>`);
    add("offset", `${_hexFmt(got.at)} (${got.at})`);
    add("binary", b[0].toString(2).padStart(8, "0"));
    add("int8 / uint8", `${dv.getInt8(0)} / ${b[0]}`);
    if (has(2)) { add("int16 LE / BE", `${dv.getInt16(0, true)} / ${dv.getInt16(0)}`); add("uint16 LE / BE", `${dv.getUint16(0, true)} / ${dv.getUint16(0)}`); }
    if (has(4)) {
      add("int32 LE / BE", `${dv.getInt32(0, true)} / ${dv.getInt32(0)}`);
      add("uint32 LE / BE", `${dv.getUint32(0, true)} / ${dv.getUint32(0)}`);
      add("uint32 LE (hex)", "0x" + dv.getUint32(0, true).toString(16).toUpperCase().padStart(8, "0"));
      add("float32 LE", dv.getFloat32(0, true).toPrecision(9));
      const u = dv.getUint32(0, true);
      add("Unix time32", u > 0 && u < 4102444800 ? new Date(u * 1000).toISOString().replace(".000Z", "Z") : "—");
      const dd = dv.getUint16(2, true), tt = dv.getUint16(0, true);
      const y = (dd >> 9) + 1980, mo = (dd >> 5) & 15, d = dd & 31;
      add("DOS date/time", mo >= 1 && mo <= 12 && d >= 1 ? `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} ${String(tt >> 11).padStart(2, "0")}:${String((tt >> 5) & 63).padStart(2, "0")}:${String((tt & 31) * 2).padStart(2, "0")}` : "—");
    }
    if (has(8)) {
      add("int64 LE", dv.getBigInt64(0, true).toString());
      add("uint64 LE", dv.getBigUint64(0, true).toString());
      add("float64 LE", dv.getFloat64(0, true).toPrecision(17));
      const ft = dv.getBigUint64(0, true);
      const ms = Number(ft / 10000n) - 11644473600000;
      add("FILETIME", ft > 0n && ms > -1e13 && ms < 4102444800000 ? new Date(ms).toISOString() : "—");
    }
    if (has(16)) {
      const h = (i, n) => Array.from(b.slice(i, i + n), (x) => x.toString(16).padStart(2, "0")).join("");
      const le = (i, n) => Array.from(b.slice(i, i + n)).reverse().map((x) => x.toString(16).padStart(2, "0")).join("");
      add("GUID", `{${le(0, 4)}-${le(4, 2)}-${le(6, 2)}-${h(8, 2)}-${h(10, 6)}}`.toUpperCase());
    }
    const ascii = Array.from(b, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : "·")).join("");
    add("ASCII", ascii.slice(0, 48));
    let u16 = "";
    for (let i = 0; i + 1 < b.length; i += 2) { const c = b[i] | (b[i + 1] << 8); u16 += c >= 32 && c < 0xd800 ? String.fromCharCode(c) : "·"; }
    add("UTF-16LE", u16.slice(0, 32));
    box.innerHTML = `<table class="hex-insp">${rows.join("")}</table>`;
  }
  function showSide() {
    el.querySelectorAll("[data-hexside]").forEach((b) => b.classList.toggle("is-active", b.getAttribute("data-hexside") === _hex.side));
    el.querySelectorAll("[data-hexpane]").forEach((p) => { p.hidden = p.getAttribute("data-hexpane") !== _hex.side; });
    if (_hex.side === "inspect") inspect();
    if (_hex.side === "extracts") loadExtracts();
  }
  async function go(off) {
    let o = Math.floor(Math.max(0, off) / _hex.width) * _hex.width;
    if (!_hex.cache || _hex.cache.path !== _hex.path) await ensure(o);   // learn the size first
    o = clamp(o);
    await ensure(o);
    _hex.offset = o;
    render();
  }
  function updateLegend() {
    const ul = $(".hex-legend-structs"), note = $(".hex-legend-struct-note");
    if (!ul) return;
    const kinds = [...new Set((_hex.regions || []).map((r) => r.kind))].filter((k) => HEX_STRUCT_LABEL[k]);
    note.textContent = !kinds.length ? "— none in this file" : (_hex.colors ? "" : "— tick “structures” to colour them");
    ul.innerHTML = kinds.map((k) => `<li><span class="hex-sw hs-${k}"></span>${escapeHtml(HEX_STRUCT_LABEL[k])}</li>`).join("");
  }
  function drawEntropy() {
    const cv = $("#hex-entropy");
    const e = _hex.entropy;
    if (!cv || !e || !e.values.length) return;
    const w = cv.clientWidth || 800;
    cv.width = w;
    const g = cv.getContext("2d");
    g.clearRect(0, 0, w, cv.height);
    const n = e.values.length;
    e.values.forEach((v, i) => {
      const x0 = Math.floor(i * w / n), x1 = Math.ceil((i + 1) * w / n);
      const t = v / 8;
      g.fillStyle = hexEntropyBand(v).color;
      const h = Math.max(2, Math.round(t * cv.height));
      g.fillRect(x0, cv.height - h, x1 - x0, h);
    });
    const sz = e.size || 1;
    g.fillStyle = "#ffffff";
    const vx = Math.floor(_hex.offset / sz * w);
    g.fillRect(vx, 0, Math.max(2, Math.ceil(_hex.width * _hex.rows / sz * w)), cv.height);
  }

  $("#hex-file").addEventListener("change", (e) => { hexOpen(e.target.value, 0, 0); });
  $("#hex-width").addEventListener("change", (e) => { _hex.width = Number(e.target.value); go(_hex.offset); });
  $("#hex-goto").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const v = e.target.value.trim();
    const n = /^0x/i.test(v) ? parseInt(v, 16) : (/^[0-9]+$/.test(v) ? parseInt(v, 10) : parseInt(v, 16));
    if (!isNaN(n)) { _hex.sel = [n, n]; go(n - 4 * _hex.width); }
  });
  $("#hex-region").addEventListener("change", (e) => {
    const r = _hex.regions[Number(e.target.value)];
    if (r) { _hex.mark = [r.offset, r.offset + Math.max(1, r.length) - 1]; _hex.sel = [r.offset, r.offset]; go(r.offset); }
  });
  el.querySelectorAll("[data-hexnav]").forEach((b) => b.addEventListener("click", () => {
    const k = b.getAttribute("data-hexnav"), page = _hex.width * _hex.rows;
    go(k === "start" ? 0 : k === "end" ? size() : _hex.offset + (k === "+page" ? page : -page));
  }));
  $("#hex-grid").addEventListener("wheel", (e) => { e.preventDefault(); go(_hex.offset + Math.sign(e.deltaY) * 3 * _hex.width); }, { passive: false });
  $("#hex-grid").addEventListener("keydown", (e) => {
    const page = _hex.width * _hex.rows;
    const m = { PageDown: page, PageUp: -page, ArrowDown: _hex.width, ArrowUp: -_hex.width }[e.key];
    if (m) { e.preventDefault(); go(_hex.offset + m); }
  });
  $("#hex-grid").addEventListener("click", (e) => {
    const o = e.target.getAttribute && e.target.getAttribute("data-o");
    if (o == null) return;
    const n = Number(o);
    _hex.sel = e.shiftKey && _hex.sel ? [_hex.sel[0], n] : [n, n];
    render();
  });
  $("#hex-entropy").addEventListener("mousemove", (e) => {
    const en = _hex.entropy;
    if (!en || !en.values.length) return;
    const r = e.target.getBoundingClientRect();
    const i = Math.min(en.values.length - 1, Math.max(0, Math.floor((e.clientX - r.left) / r.width * en.values.length)));
    const v = en.values[i], b = hexEntropyBand(v);
    e.target.title = `${_hexFmt(i * en.block)} – ${_hexFmt(Math.min(en.size, (i + 1) * en.block) - 1)} · entropy ${v.toFixed(2)} · ${b.what}\nclick to jump`;
  });
  const lg = el.querySelector(".hex-legend");
  if (lg) lg.addEventListener("toggle", () => {
    _hexLegendOpen = lg.open;
    try { localStorage.setItem("dtx.hexLegend", lg.open ? "1" : "0"); } catch (e) { /* per-viewer only */ }
  });
  $("#hex-entropy").addEventListener("click", (e) => {
    const r = e.target.getBoundingClientRect();
    go(Math.floor((e.clientX - r.left) / r.width * size()));
  });
  const showHits = () => {
    const box = $("#hex-hits");
    const h = _hex.hits;
    $("#hex-hitinfo").textContent = _hex.info || (h.length ? `${_hex.hitIdx + 1} / ${h.length}${_hex.truncated ? "+" : ""}` : "");
    box.innerHTML = h.length ? h.slice(0, 500).map(([o, l], i) => `<div class="hex-hit${i === _hex.hitIdx ? " is-cur" : ""}" data-hit="${i}">${_hexFmt(o)} <span class="hint-line">${l} B</span></div>`).join("") : "";
    box.querySelectorAll("[data-hit]").forEach((d) => d.addEventListener("click", () => jumpHit(Number(d.getAttribute("data-hit")))));
  };
  const jumpHit = (i) => {
    if (!_hex.hits.length) return;
    _hex.hitIdx = (i + _hex.hits.length) % _hex.hits.length;
    const [o, l] = _hex.hits[_hex.hitIdx];
    _hex.sel = [o, o + l - 1];
    showHits();
    go(o - 4 * _hex.width);
  };
  const find = async () => {
    _hex.mode = $("#hex-mode").value; _hex.query = $("#hex-q").value; _hex.icase = $("#hex-icase").checked;
    _hex.info = "searching…"; showHits();
    try {
      const r = await _hexApi("search", { path: _hex.path, q: _hex.query, mode: _hex.mode, ignore_case: _hex.icase });
      _hex.hits = r.hits || []; _hex.truncated = r.truncated; _hex.info = r.error || (_hex.hits.length ? "" : "no matches");
      _hex.hitIdx = -1;
      showHits();
      if (_hex.hits.length) jumpHit(0); else render();
    } catch (err) { _hex.hits = []; _hex.info = String(err.message || err); showHits(); }
  };
  $("#hex-find").addEventListener("click", find);
  $("#hex-q").addEventListener("keydown", (e) => { if (e.key === "Enter") find(); });
  el.querySelectorAll("[data-hexhit]").forEach((b) => b.addEventListener("click", () => jumpHit(_hex.hitIdx + Number(b.getAttribute("data-hexhit")))));
  $("#hex-copy").addEventListener("click", async () => {
    const s = _hex.sel, btn = $("#hex-copy");
    if (!s) return;
    const a = Math.min(s[0], s[1]), n = Math.min(Math.max(s[0], s[1]) - a + 1, 65536);
    const j = await _hexApi("read", { path: _hex.path, offset: a, length: n });
    const raw = atob(j.data);
    const bytes = Array.from(raw, (ch) => ch.charCodeAt(0));
    const hx = (x) => x.toString(16).padStart(2, "0");
    const mode = $("#hex-copyas").value;
    const lines = (arr, per, fmt) => { const o = []; for (let i = 0; i < arr.length; i += per) o.push(arr.slice(i, i + per).map(fmt).join(", ")); return o; };
    const txt = mode === "hex" ? bytes.map(hx).join(" ")
      : mode === "text" ? bytes.map((c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : ".")).join("")
      : mode === "c" ? `unsigned char data[${bytes.length}] = {\n    ${lines(bytes, 12, (x) => "0x" + hx(x)).join(",\n    ")}\n};`
      : mode === "py" ? `data = bytes.fromhex(\n    "${bytes.map(hx).join("").match(/.{1,64}/g).join('"\n    "')}"\n)`
      : mode === "b64" ? btoa(raw)
      : `${_hexFmt(a)}-${_hexFmt(a + bytes.length - 1)} (${bytes.length} bytes)`;
    try { await navigator.clipboard.writeText(txt); btn.textContent = "copied"; } catch (e) { btn.textContent = "copy failed"; }
    setTimeout(() => { btn.textContent = "copy"; }, 1200);
  });
  $("#hex-colors").addEventListener("change", (e) => { _hex.colors = e.target.checked; render(); });
  el.querySelectorAll("[data-hexside]").forEach((b) => b.addEventListener("click", () => { _hex.side = b.getAttribute("data-hexside"); showSide(); }));
  // --- decode / extract ---
  const recipeEl = $("#hex-recipe");
  recipeEl.addEventListener("input", () => { _hex.recipe = recipeEl.value; });
  el.querySelectorAll("[data-hexstep]").forEach((b) => b.addEventListener("click", () => {
    const st = b.getAttribute("data-hexstep");
    recipeEl.value = (recipeEl.value.trim() ? recipeEl.value.trim() + " | " : "") + st;
    _hex.recipe = recipeEl.value;
    recipeEl.focus();
    if (!st.endsWith(" ")) preview();
  }));
  $("#hex-recipe-clear").addEventListener("click", () => { recipeEl.value = _hex.recipe = ""; $("#hex-decoded").innerHTML = ""; });
  const selRange = () => {
    const s = _hex.sel;
    if (!s) return null;
    const a = Math.min(s[0], s[1]);
    return { offset: a, length: Math.max(s[0], s[1]) - a + 1 };
  };
  async function preview() {
    const r = selRange(), out = $("#hex-decoded");
    if (!r) { out.innerHTML = '<p class="hint-line">Select the bytes first (click, shift-click — or a search hit).</p>'; return; }
    out.innerHTML = '<p class="hint-line">decoding…</p>';
    try {
      const d = await _hexApi("decode", { path: _hex.path, offset: r.offset, length: r.length, recipe: recipeEl.value });
      const raw = atob(d.data);
      let dump = "";
      for (let i = 0; i < Math.min(raw.length, 512); i += 8) {
        const row = Array.from(raw.slice(i, i + 8), (ch) => ch.charCodeAt(0));
        dump += `${i.toString(16).padStart(4, "0")}  ${row.map((x) => x.toString(16).padStart(2, "0")).join(" ").padEnd(23)}  ${row.map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join("")}\n`;
      }
      out.innerHTML = `<p class="hint-line"><b>${escapeHtml(d.type)}</b> · ${d.size} bytes · entropy ${d.entropy}${(d.recipe || []).length ? ` · ${escapeHtml(d.recipe.join(" → "))}` : " · raw"}</p>
        <pre class="hex-dump">${escapeHtml(dump)}${raw.length > 512 ? "…" : ""}</pre>`;
    } catch (err) { out.innerHTML = `<p class="bad-text">${escapeHtml(String(err.message || err))}</p>`; }
  }
  $("#hex-preview").addEventListener("click", preview);
  recipeEl.addEventListener("keydown", (e) => { if (e.key === "Enter") preview(); });
  $("#hex-extract").addEventListener("click", async () => {
    const r = selRange(), msg = $("#hex-xmsg");
    if (!r) { msg.textContent = "select the bytes first"; return; }
    msg.textContent = "saving…";
    try {
      const resp = await fetch(`/api/cases/${encodeURIComponent(_hex.caseId)}/hex/extract`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: _hex.path, offset: r.offset, length: r.length, recipe: recipeEl.value, name: $("#hex-xname").value }) });
      const j = await resp.json();
      if (!resp.ok) throw new Error(j.detail || resp.statusText);
      msg.innerHTML = `Saved (${escapeHtml(j.extract.type)}, ${j.extract.size} B). A <b>re-analysis</b> is queued (Tasks): when it finishes the file is a <b>nested child</b> of the case (Components › Nested, YARA, Machine Learning, report) and appears in this tab's file list.`;
      _hex.extracts = null; _hex.files = null;
    } catch (err) { msg.textContent = String(err.message || err); }
  });
  async function loadExtracts() {
    const box = $("#hex-extracts");
    try {
      const j = await _hexApi("extracts", {});
      const xs = j.extracts || [];
      box.innerHTML = xs.length ? xs.map((x, i) => `<div class="hex-xitem"><div class="mono">#${i + 1} ${escapeHtml(x.name || x.path.split("/").pop())}</div>
          <div class="hint-line">${escapeHtml(x.path.replace(/^extracted\//, ""))} @ ${_hexFmt(x.offset)} +${x.length}</div>
          <div class="hint-line">${escapeHtml((x.steps || []).join(" → ") || "raw")}</div>
          <div class="hex-bar"><button class="btn btn-ghost btn-sm" type="button" data-hexgo="${i}">go</button>
          <button class="btn btn-ghost btn-sm" type="button" data-hexdel="${i}" title="Remove and re-analyse">remove</button></div></div>`).join("")
        : '<p class="hint-line">No extractions yet. Select bytes, set a recipe in <b>Decode</b> and press <b>Extract as nested</b>.</p>';
      box.querySelectorAll("[data-hexgo]").forEach((b) => b.addEventListener("click", () => {
        const x = xs[Number(b.getAttribute("data-hexgo"))];
        _hex.recipe = x.recipe || "";
        hexOpen(x.path, x.offset, x.length);
      }));
      box.querySelectorAll("[data-hexdel]").forEach((b) => b.addEventListener("click", async () => {
        b.disabled = true;
        await fetch(`/api/cases/${encodeURIComponent(_hex.caseId)}/hex/extract/${b.getAttribute("data-hexdel")}`, { method: "DELETE" });
        _hex.files = null;
        loadExtracts();
      }));
    } catch (err) { box.innerHTML = `<p class="bad-text">${escapeHtml(String(err.message || err))}</p>`; }
  }

  try { await go(_hex.offset); } catch (err) { $("#hex-grid").textContent = String(err.message || err); return; }
  showHits();
  showSide();
  if (!_hex.entropy) {
    _hexApi("entropy", { path: _hex.path }).then((e) => { _hex.entropy = e; drawEntropy(); }).catch(() => {});
  } else drawEntropy();
  if (!_hex.regions.length) {
    _hexApi("regions", { path: _hex.path }).then((r) => {
      _hex.regions = r.regions || [];
      render();
      $("#hex-region").innerHTML = '<option value="">region…</option>' + _hex.regions.map((x, i) =>
        `<option value="${i}">${escapeHtml(x.name)} @ ${_hexFmt(x.offset)} (${x.length} B)</option>`).join("");
    }).catch(() => {});
  } else {
    $("#hex-region").innerHTML = '<option value="">region…</option>' + _hex.regions.map((x, i) =>
      `<option value="${i}">${escapeHtml(x.name)} @ ${_hexFmt(x.offset)} (${x.length} B)</option>`).join("");
  }
}

// --- Settings (network) --------------------------------------------------------
async function loadSettings() {
  const st = document.getElementById("settings-status");
  try {
    const n = await fetch("/api/settings/network").then((r) => r.json());
    const p = n.proxy || {};
    document.getElementById("proxy-enabled").checked = !!p.enabled;
    document.getElementById("proxy-scheme").value = p.scheme || "http";
    document.getElementById("proxy-host").value = p.host || "";
    document.getElementById("proxy-port").value = p.port || "";
    document.getElementById("proxy-user").value = p.username || "";
    const pw = document.getElementById("proxy-pass");
    pw.value = "";
    pw.placeholder = p.password_set ? "unchanged (saved)" : "";
    const fi = p.free_info || {};
    st.textContent = n.proxy_active
      ? `Proxy active: ${p.scheme}://${p.host}:${p.port}` + (p.free ? ` · free proxy${fi.country ? " " + fi.country : ""}${fi.egress_ip ? " · exit IP " + fi.egress_ip : ""}${fi.latency_ms ? " · " + fi.latency_ms + " ms" : ""}` : "")
      : "No proxy";
    if (p.free) document.getElementById("free-proto").value = p.scheme;
    const fl = n.free_lists || {};
    document.getElementById("free-lists").textContent = "Free lists: " + ["http", "socks4", "socks5"].map((k) =>
      `${k.toUpperCase()} ${(fl[k] || {}).count || 0}${(fl[k] || {}).fetched ? " (" + fl[k].fetched + ")" : ""}`).join(" · ");
    st.className = "status " + (n.proxy_active ? "ok-text" : "bad-text");
    const risk = document.getElementById("risk-line");
    risk.innerHTML = n.risk_accepted
      ? `You chose to run network checks without a proxy (from this machine's IP). <button class="btn btn-ghost btn-sm" type="button" id="risk-reset">Ask again</button>`
      : "Without a proxy, DocuTraceX asks once before the first network check.";
    const rr = document.getElementById("risk-reset");
    if (rr) rr.addEventListener("click", async () => { await putNetwork({ risk_accepted: false }); loadSettings(); });
    const db = n.ipdb || {};
    document.getElementById("ipdb-line").innerHTML =
      `DB-IP Lite ASN: ${escapeHtml(db.dbip_asn || "missing")} · country: ${escapeHtml(db.dbip_country || "missing")} · iptoasn: ${escapeHtml(db.ip2asn || "missing")} · Chromium: ${n.chromium ? "tools/playwright" : "not provisioned"}<br>${escapeHtml(db.attribution || "")}`;
    renderTlds(n.tlds);
    loadMailintel();
    loadEmailOrg();
    loadExceptions();
  } catch (err) { st.textContent = "Could not load settings."; }
}

function renderMailintel(m) {
  const box = document.getElementById("mailintel-table");
  if (!box) return;
  const rows = (m.feeds || []).map((f) => `<tr><td>${escapeHtml(f.label)}</td><td>${f.count ? f.count.toLocaleString() : "—"}</td>
    <td>${escapeHtml(f.updated || "not downloaded")}${f.route ? `<div class="hint-line">via ${escapeHtml(f.route)}</div>` : ""}${
      f.last_error ? `<div class="${f.needs_key && !f.count ? "" : "bad-text "}hint-line">${escapeHtml(f.last_error)}</div>` : ""}</td>
    <td class="mono"><a href="${escapeHtml(f.url || "#")}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.source)}</a></td><td>${escapeHtml(f.license)}</td></tr>`).join("");
  box.innerHTML = table(["List", "Entries", "Updated", "Source", "Licence"], rows)
    + `<div class="hint-line">Built in (always on): ${(m.builtin || {}).freemail || 0} big webmail providers; abused TLDs ${escapeHtml(((m.builtin || {}).abused_tlds || []).map((t) => "." + t).join(" "))}.
       ${m.running ? " Refreshing…" : ""}${m.error ? ` <span class="bad-text">Last refresh (${escapeHtml(m.last || "")}): ${escapeHtml(m.error)}.</span>
       They are never downloaded through the proxy of Settings → Network. If this machine has no access to
       raw.githubusercontent.com / urlhaus.abuse.ch, download the files from the links and drop them, renamed as
       <span class="mono">&lt;list id&gt;.txt</span>, into <span class="mono">tools/mailintel/</span>
       (${(m.feeds || []).map((f) => `<span class="mono">${escapeHtml(f.id)}.txt</span>`).join(", ")}).` : ""}</div>`;
}

async function loadTenantLookup() {
  for (const [id, api] of [["tenant-lookup", "tenant-lookup"], ["tenant-fyi-lookup", "tenant-fyi-lookup"]]) {
    const box = document.getElementById(id);
    if (!box) continue;
    try { box.checked = !!(await (await fetch(`/api/settings/${api}`)).json()).enabled; } catch (_) { /* optional */ }
    if (box.dataset.wired) continue;
    box.dataset.wired = "1";
    box.addEventListener("change", async () => {
      const msg = document.getElementById(`${id}-msg`);
      try {
        const r = await fetch(`/api/settings/${api}`, { method: "PUT", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: box.checked }) });
        msg.className = "status ok-text"; msg.textContent = (await r.json()).enabled ? "On (new analyses)" : "Off";
      } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err); }
    });
  }
}

function renderLolrmm(t) {
  const el = document.getElementById("lolrmm-line");
  if (!el) return;
  t = t || {};
  el.innerHTML = t.source === "lolrmm"
    ? `<a href="https://lolrmm.io" target="_blank" rel="noopener noreferrer">LOLRMM</a> catalogue, ${t.tools} tools (${t.usable} with names, signers or domains to match), updated ${escapeHtml(t.updated || "")} — refreshed weekly in the background.`
    : 'LOLRMM catalogue not downloaded yet: the built-in list of ~20 products is used.';
}

async function loadLolrmm() {
  try { renderLolrmm(await (await fetch("/api/settings/lolrmm")).json()); } catch (_) { /* optional */ }
  const btn = document.getElementById("lolrmm-refresh");
  if (!btn || btn.dataset.wired) return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", async () => {
    const msg = document.getElementById("lolrmm-msg");
    btn.disabled = true; msg.className = "status"; msg.textContent = "Downloading…";
    try {
      const r = await fetch("/api/settings/lolrmm/refresh", { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.statusText);
      renderLolrmm(j); msg.className = "status ok-text"; msg.textContent = "Updated; applies to new searches.";
    } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
    btn.disabled = false;
  });
}

function renderC2rules(t) {
  const el = document.getElementById("c2rules-line");
  if (!el) return;
  const srcs = (t && t.sources) || [];
  const parts = srcs.map((x) => `<a href="${escapeHtml(x.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(x.name)}</a> ` +
    (x.files ? `${x.files} file(s), ${escapeHtml(x.updated || "")}` : "not downloaded") +
    (x.error ? ` <span class="bad-text" title="${escapeHtml(x.error)}">(last update failed)</span>` : ""));
  el.innerHTML = (parts.join(" · ") || "not downloaded") +
    (t && t.rules != null ? ` — ${t.rules} rules compiled${t.compile_errors ? `, ${t.compile_errors} file(s) skipped` : ""}` : "") +
    " — they name the family of each object; refreshed weekly in the background.";
}

async function loadC2rules() {
  try { renderC2rules(await (await fetch("/api/settings/c2rules")).json()); } catch (_) { /* optional */ }
  const btn = document.getElementById("c2rules-refresh");
  if (!btn || btn.dataset.wired) return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", async () => {
    const msg = document.getElementById("c2rules-msg");
    btn.disabled = true; msg.className = "status"; msg.textContent = "Downloading…";
    try {
      const r = await fetch("/api/settings/c2rules/refresh", { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.statusText);
      renderC2rules(j); msg.className = "status ok-text"; msg.textContent = "Updated; compiled on the next C2 run.";
    } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
    btn.disabled = false;
  });
}

function renderHijacklibs(t) {
  const el = document.getElementById("hijacklibs-line");
  if (!el) return;
  t = t || {};
  el.innerHTML = t.source === "hijacklibs"
    ? `<a href="https://hijacklibs.net" target="_blank" rel="noopener noreferrer">HijackLibs</a> catalogue, ${t.dlls} DLLs (${t.system} Windows ones), updated ${escapeHtml(t.updated || "")} — refreshed weekly in the background.`
    : 'HijackLibs catalogue not downloaded yet: the built-in list of ~100 Windows library names is used.';
}

async function loadHijacklibs() {
  try { renderHijacklibs(await (await fetch("/api/settings/hijacklibs")).json()); } catch (_) { /* optional */ }
  const btn = document.getElementById("hijacklibs-refresh");
  if (!btn || btn.dataset.wired) return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", async () => {
    const msg = document.getElementById("hijacklibs-msg");
    btn.disabled = true; msg.className = "status"; msg.textContent = "Downloading…";
    try {
      const r = await fetch("/api/settings/hijacklibs/refresh", { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.statusText);
      renderHijacklibs(j); msg.className = "status ok-text"; msg.textContent = "Updated; applies to new analyses.";
    } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
    btn.disabled = false;
  });
}

async function loadC2Families() {
  const box = document.querySelector("#c2-families .c2-fam-list");
  if (!box || box.dataset.loaded) return;
  try {
    const j = await (await fetch("/api/settings/c2-families")).json();
    const e = (x) => escapeHtml(String(x ?? ""));
    box.innerHTML = (j.families || []).map((f) => `<div class="c2-fam">
        <h4 class="formats-title">${e(f.name)}</h4>
        <p>${e(f.what)}</p>
        <p class="hint-line"><b>How it arrives:</b> ${e(f.arrives)}</p>
        <div class="hint-line"><b>What DocuTraceX reads:</b><ul>${(f.reads || []).map((r) => `<li>${e(r)}</li>`).join("")}</ul></div>
        <p class="hint-line"><b>Next:</b> ${e(f.next)}</p>
        <p class="hint-line"><b>Limits:</b> ${e(f.limits)}</p></div>`).join("")
      + '<p class="hint-line">Every family an extractor knows has a card; <b>Limits</b> says what is not read yet.</p>';
    document.querySelector("#c2-families summary").textContent = `Families (${(j.families || []).length}): what each is and what is read`;
    box.dataset.loaded = "1";
  } catch (_) { /* optional */ }
}

async function loadC2Shared() {
  const ta = document.getElementById("c2-shared-text");
  if (!ta) return;
  try {
    const j = await (await fetch("/api/settings/c2-shared")).json();
    ta.value = j.text || "";
    document.getElementById("c2-shared-builtin").textContent = Object.keys(j.builtin || {}).join(", ");
  } catch (_) { /* optional */ }
  const btn = document.getElementById("c2-shared-save");
  if (btn.dataset.wired) return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", async () => {
    const msg = document.getElementById("c2-shared-msg");
    try {
      const j = await (await fetch("/api/settings/c2-shared", { method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: ta.value }) })).json();
      msg.className = "status ok-text";
      msg.textContent = `Saved: ${j.watermarks} watermark(s), ${j.pubkeys} key(s)${(j.ignored || []).length ? ` — ignored: ${j.ignored.join(", ")}` : ""}. Applies to new searches.`;
    } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err); }
  });
}

async function loadAllowedCountries() {
  const inp = document.getElementById("allowed-countries");
  if (!inp) return;
  try { inp.value = ((await (await fetch("/api/settings/allowed-countries")).json()).countries || []).join(" "); } catch (_) { /* optional */ }
  const btn = document.getElementById("allowed-countries-save");
  if (btn.dataset.wired) return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", async () => {
    const msg = document.getElementById("allowed-countries-msg");
    try {
      const r = await fetch("/api/settings/allowed-countries", { method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ countries: inp.value }) });
      const j = await r.json();
      inp.value = (j.countries || []).join(" ");
      msg.className = "status ok-text"; msg.textContent = j.countries.length ? `Saved (${j.countries.length}); applies to new analyses.` : "No check.";
    } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err); }
  });
}

async function loadMailintel() {
  loadTenantLookup();
  loadRepSettings();
  loadIsolation();
  loadYaraRules();
  loadAllowedCountries();
  try { renderMailintel(await (await fetch("/api/settings/mailintel")).json()); } catch (_) { /* optional */ }
  try { keyState("abusech-key", await (await fetch("/api/settings/abusech")).json()); } catch (_) { /* optional */ }
}

// Settings → API keys: one card for each service. Its badge says if there is a key; "Remove" takes it away
// (saving an empty box does nothing).
function keyState(id, k) {
  const b = document.getElementById(`${id}-state`);
  b.className = `badge ${k.configured ? "badge-ok" : "badge-muted"}`;
  b.textContent = k.configured ? `set ${k.hint === "set" ? "" : k.hint}`.trim() : "not set";
  document.getElementById(id).placeholder = k.configured ? "Paste another key to replace it" : "Paste the key";
  document.getElementById(`${id}-remove`).hidden = !k.configured;
}

const API_KEYS = {
  "abusech-key": { url: "/api/settings/abusech", field: "auth_key", save: "abusech-save", pick: (j) => j,
    after: () => { document.getElementById("mailintel-refresh").click(); return "Saved. Downloading the lists with it…"; } },
  "vt-key": { url: "/api/settings/reputation", field: "vt_key", save: "vt-key-save", pick: (j) => j.vt },
  "abuseipdb-key": { url: "/api/settings/reputation", field: "abuseipdb_key", save: "abuseipdb-key-save", pick: (j) => j.abuseipdb },
};
async function putApiKey(id, value) {
  const k = API_KEYS[id], inp = document.getElementById(id), msg = document.getElementById(`${id}-msg`);
  const say = (cls, text) => { msg.className = `status ${cls}`; msg.textContent = text; };
  say("", "Saving…");
  try {
    const j = await jsonOrError(await fetch(k.url, { method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ [k.field]: value }) }));
    const st = k.pick(j);
    inp.value = "";
    keyState(id, st);
    if (!value && st.configured) say("warn-text", "Removed here, but the environment variable still sets one.");
    else say("ok-text", !value ? "Removed." : k.after ? k.after() : "Saved.");
  } catch (err) { say("bad-text", String(err.message || err)); }
}
Object.entries(API_KEYS).forEach(([id, k]) => {
  const inp = document.getElementById(id);
  const save = () => {
    const v = inp.value.trim();
    if (v) { putApiKey(id, v); return; }
    const msg = document.getElementById(`${id}-msg`);
    msg.className = "status bad-text"; msg.textContent = "Paste the key first.";
  };
  document.getElementById(k.save)?.addEventListener("click", save);
  inp?.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); save(); } });
  document.getElementById(`${id}-remove`)?.addEventListener("click", () => {
    if (confirm("Remove this key from DocuTraceX?")) putApiKey(id, "");
  });
});


// --- Reputation (VirusTotal / MalwareBazaar / AbuseIPDB) ----------------------
const REP_PROV = { vt: "VirusTotal", mb: "MalwareBazaar", abuseipdb: "AbuseIPDB" };
const REP_KIND = { file: "File", domain: "Domain", ip: "IP", url: "URL" };
const REP_VERDICT = { malicious: ["Malicious", "badge-bad"], suspicious: ["Suspicious", "badge-warn"],
  clean: ["Clean", "badge-ok"], unknown: ["Not known", "badge-muted"] };
let _repFilter = "all", _repTimer = null;

// a service with no key was never asked: that is not the same as an empty answer
const repNoKey = () => `<a class="hint-line" href="#" data-settings-jump="set-keys" title="this service is not asked: add its key in Settings">no key</a>`;

function repCell(prov, r, noKey) {
  if (!r) return noKey ? repNoKey() : `<span class="hint-line">—</span>`;
  if (r.error) return `<span class="bad-text">error</span><br><span class="hint-line">${escapeHtml(r.error)}</span>`;
  const link = (t) => r.link ? `<a href="${escapeHtml(r.link)}" target="_blank" rel="noopener noreferrer">${t}</a>` : t;
  if (!r.found) return link(`<span class="hint-line">not found</span>`);
  const bits = [];
  if (prov === "vt") {
    const cls = r.malicious >= 3 ? "bad-text" : (r.malicious || r.suspicious) ? "warn-text" : "ok-text";
    bits.push(link(`<b class="${cls}">${r.malicious}/${r.engines}</b>`));
    if (r.label) bits.push(escapeHtml(r.label));
    if (r.first_seen) bits.push(`first ${escapeHtml(r.first_seen)}`);
    if (r.country || r.owner) bits.push(escapeHtml([r.country, r.owner].filter(Boolean).join(" · ")));
    if (r.created) bits.push(`created ${escapeHtml(r.created)}`);
  } else if (prov === "mb") {
    bits.push(link(`<b class="bad-text">${escapeHtml(r.label || "known sample")}</b>`));
    if ((r.tags || []).length) bits.push(escapeHtml(r.tags.join(", ")));
    if (r.first_seen) bits.push(`first ${escapeHtml(r.first_seen)}`);
  } else {
    const sc = Number(r.score || 0);
    bits.push(link(`<b class="${sc >= 50 ? "bad-text" : sc >= 15 ? "warn-text" : "ok-text"}">${sc}%</b>`));
    bits.push(`${r.reports || 0} reports`);
    const where = [r.country, r.isp].filter(Boolean).join(" · ");
    if (where) bits.push(escapeHtml(where));
    if (r.tor) bits.push(`<span class="warn-text">Tor</span>`);
  }
  if (r.cached) bits.push(`<span class="hint-line" title="answer from the last day's cache">cached</span>`);
  return bits.join("<br>");
}

let _repCase = null;   // the case picked in the Reputation tab ("" = none: only the analyst's indicators)

function repMineLines() {
  if (!document.getElementById("rep-mine").checked) return [];
  return document.getElementById("rep-mine-text").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
}

async function fillRepCases() {
  const sel = document.getElementById("rep-case-sel");
  try {
    const list = await fetch("/api/cases").then((r) => r.json());
    const cur = _repCase ?? _openCaseId ?? "";
    sel.innerHTML = `<option value="">— no case: only my own indicators —</option>` + list.map((c) =>
      `<option value="${escapeHtml(c.analysis_id)}">${escapeHtml(c.filename || "")} · ${escapeHtml(c.analysis_id)}</option>`).join("");
    sel.value = list.some((c) => c.analysis_id === cur) ? cur : "";
    _repCase = sel.value;
  } catch (_) { /* keep what is there */ }
}

function repUrl() {
  return _repCase ? `/api/cases/${encodeURIComponent(_repCase)}/reputation` : "/api/reputation/adhoc";
}

async function openReputation() {
  if (_repCase === null) _repCase = _openCaseId || "";
  await fillRepCases();
  loadReputation();
}

async function loadReputation() {
  clearTimeout(_repTimer);
  const summary = document.getElementById("rep-summary"), caseLine = document.getElementById("rep-case");
  const filters = document.getElementById("rep-filters"), body = document.getElementById("rep-body");
  let d;
  try {
    d = await fetch(repUrl()).then((r) => r.json());
  } catch (err) { body.innerHTML = `<p class="bad-text">${escapeHtml(String(err))}</p>`; return; }
  const st = d.settings || {};
  const keysSet = Object.keys(REP_PROV).filter((k) => (st[k] || {}).configured);
  const noKey = Object.keys(REP_PROV).filter((k) => !keysSet.includes(k));
  const running = d.state === "running";
  document.getElementById("rep-run").hidden = running;
  document.getElementById("rep-run").disabled = !keysSet.length;
  document.getElementById("rep-stop").hidden = !running;
  const est = d.estimate || {};
  const lk = Object.entries(est.lookups || {}).filter(([, n]) => n).map(([p, n]) => `${n} in ${REP_PROV[p]}`);
  const mine = repMineLines().length;
  caseLine.innerHTML = `Keys: ` + (keysSet.length ? keysSet.map((k) => REP_PROV[k]).join(", ") : `<span class="bad-text">none</span>`)
    + (keysSet.length && noKey.length ? ` · <span class="warn-text">no key: ${noKey.map((k) => REP_PROV[k]).join(", ")}</span>` : "")
    + ` (<a href="#" data-settings-jump="set-keys">Settings</a>)`
    + (lk.length && !running ? ` · ${_repCase ? "this case" : "last run"}: ${lk.join(", ")}`
      + (est.minutes >= 1 ? ` — about ${Math.ceil(est.minutes)} min at a gentle pace (below each service's quota)` : "") : "")
    + (mine ? ` · +${mine} of your own` : "");
  const items = d.items || [];
  const pr = d.progress || {};
  const c = d.counts || {};
  summary.className = "status " + ((c.malicious || 0) ? "bad-text" : (c.suspicious || 0) ? "warn-text" : "");
  summary.textContent = d.state === "never" ? (_repCase ? "Not looked up yet" : "")
    : running ? `Looking up… ${pr.done || 0}/${pr.total || 0}`
    : `${c.malicious || 0} malicious · ${c.suspicious || 0} suspicious · ${c.clean || 0} clean · ${c.unknown || 0} not known`
      + (c.new ? ` · ${c.new} new since the last lookup` : "")
      + (d.finished_utc ? ` · ${d.finished_utc.replace("T", " ").replace("Z", " UTC")}` : "");
  if (c.new && !running) summary.className = "status warn-text";
  if (!items.length) {
    filters.innerHTML = "";
    body.innerHTML = `<p class="hint-line">${_repCase ? "No indicators in this case." : "Add indicators of your own (tick the box above) and press Look up."}</p>`;
  } else {
    const counted = (f) => items.filter(f).length;
    const chips = [["all", "All", () => true], ["hits", "Malicious / suspicious", (i) => ["malicious", "suspicious"].includes(i.verdict)],
      ["file", "Files", (i) => i.kind === "file"], ["net", "Network", (i) => i.kind !== "file"],
      ["new", "New", (i) => !!i.new], ["mine", "Mine", (i) => !!i.manual], ["skipped", "Skipped", (i) => !!i.skip]];
    filters.innerHTML = chips.filter(([id, , f]) => !["mine", "new"].includes(id) || counted(f)).map(([id, label, f]) =>
      `<button class="subtab${id === _repFilter ? " is-active" : ""}" data-filter="${id}">${subtabLabel(`${label} (${counted(f)})`)}</button>`).join("");
    filters.querySelectorAll(".subtab").forEach((b) => b.addEventListener("click", () => {
      _repFilter = b.dataset.filter; loadReputation(); }));
    const pick = (chips.find(([id]) => id === _repFilter) || chips[0])[2];
    const rank = { malicious: 0, suspicious: 1, clean: 3, unknown: 2 };
    const shown = items.filter(pick).sort((a, b) => (a.skip ? 9 : rank[a.verdict] ?? 5) - (b.skip ? 9 : rank[b.verdict] ?? 5));
    const provs = Object.keys(REP_PROV);          // every service, asked or not
    const notes = Object.entries(d.notes || {}).map(([k, v]) => `<p class="warn-text">${escapeHtml(REP_PROV[k] || k)}: ${escapeHtml(v)}</p>`).join("");
    body.innerHTML = notes + `<table class="cases rep"><thead><tr><th>Type</th><th>Indicator</th><th>Where</th><th>Verdict</th>`
      + provs.map((p) => `<th>${REP_PROV[p]}${noKey.includes(p) ? `<br>${repNoKey()}` : ""}</th>`).join("") + `</tr></thead><tbody>`
      + shown.map((i) => {
        const v = i.skip ? `<span class="badge badge-muted" title="${escapeHtml(i.skip)}">Skipped</span><br><span class="hint-line">${escapeHtml(i.skip)}</span>`
          : i.verdict ? `<span class="badge ${REP_VERDICT[i.verdict][1]}">${REP_VERDICT[i.verdict][0]}</span>`
          : i.new ? `<span class="badge badge-warn" title="found after the last lookup (C2, Dynamic or a re-run): press Look up">New</span>`
          : `<span class="hint-line">${running ? "pending…" : "to look up"}</span>`;
        const cells = provs.map((p) => `<td class="prov">${i.skip || !PROV_KINDS[p].includes(i.kind) ? `<span class="hint-line">—</span>` : repCell(p, (i.results || {})[p], noKey.includes(p))}</td>`).join("");
        return `<tr><td>${REP_KIND[i.kind] || escapeHtml(i.kind)}</td><td class="mono">${escapeHtml(i.value)}</td>`
          + `<td class="where">${escapeHtml(i.where || "")}</td><td>${v}</td>${cells}</tr>`;
      }).join("") + `</tbody></table>`;
  }
  const view = document.querySelector('.view[data-view="reputation"]');
  if (running && view && !view.hidden) _repTimer = setTimeout(loadReputation, 4000);
}

document.getElementById("rep-case-sel")?.addEventListener("change", (e) => {
  _repCase = e.target.value; _repFilter = "all"; loadReputation(); });
document.getElementById("rep-mine")?.addEventListener("change", (e) => {
  document.getElementById("rep-mine-box").hidden = !e.target.checked; loadReputation(); });
document.getElementById("rep-mine-text")?.addEventListener("input", () => {
  const n = repMineLines().length;
  document.getElementById("rep-mine-count").textContent = n ? `${n} line(s)` : "";
});
document.getElementById("rep-run")?.addEventListener("click", async () => {
  const summary = document.getElementById("rep-summary");
  const mine = repMineLines();
  const force = document.getElementById("rep-force").checked;
  if (!_repCase && !mine.length) {
    summary.className = "status bad-text"; summary.textContent = "Pick a case or add indicators of your own."; return;
  }
  const body = _repCase ? { force, extra: mine } : { force, indicators: mine };
  const r = await fetch(repUrl(), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    summary.className = "status bad-text"; summary.textContent = j.detail || r.statusText; return;
  }
  loadReputation();
});
document.getElementById("rep-stop")?.addEventListener("click", async () => {
  await fetch(repUrl(), { method: "DELETE" });
  loadReputation();
});
const PROV_KINDS = { vt: ["file", "domain", "ip", "url"], mb: ["file"], abuseipdb: ["ip"] };

// How the case was analysed: a hint when it was isolated, a warning when it should have been and was not
function isolationLine(iso) {
  if (!iso || iso.why === "only on Windows" || iso.why === "turned off in Settings") return "";
  if (iso.used) return `<p class="hint-line">🔒 Analysed in an isolated container: no network, nothing but this case within its reach.</p>`;
  return `<p class="warn-text">Analysed without isolation: ${escapeHtml(iso.why || "the container could not be used")} (<a href="#" data-settings-jump="set-security">Settings</a>)</p>`;
}

// --- Settings → Isolation: every case analysed in its own Windows container ---
function showIsolation(d) {
  const st = document.getElementById("iso-state"), msg = document.getElementById("iso-msg");
  if (!st) return;
  document.getElementById("iso-mode").value = d.isolation || "on";
  document.getElementById("iso-mode").disabled = !d.isolation_supported;
  const [text, cls] = !d.isolation_supported ? ["only on Windows", "badge-muted"] : d.isolation === "off" ? ["off", "badge-warn"]
    : d.isolation_ok ? ["working", "badge-ok"] : d.isolation_ok === false ? ["not working here", "badge-bad"] : ["checking…", "badge-muted"];
  st.className = `badge ${cls}`; st.textContent = text;
  msg.className = "status" + (d.isolation_ok === false && d.isolation_supported ? " bad-text" : "");
  msg.textContent = d.isolation_supported && d.isolation !== "off"
    ? d.isolation_ok ? "Checked with a real container: it uses its case and the tools; your files, the configuration and the network are closed to it."
      : d.isolation_ok === false ? `Why: ${d.isolation_why}` : "" : "";
}

function showEmulation(d) {
  const box = document.getElementById("emu-on"), msg = document.getElementById("emu-msg");
  if (!box) return;
  box.value = d.emulate_decryption ? "on" : "off";
  const why = !d.emulate_decryption ? "" : !d.emulator_installed ? "Unicorn is not installed: run the installer again."
    : d.isolation_supported && (d.isolation === "off" || d.isolation_ok === false) ? "It only runs inside the container, which is not in use: nothing will be emulated." : "";
  msg.className = "status" + (why ? " bad-text" : ""); msg.textContent = why;
}

document.getElementById("emu-on")?.addEventListener("change", async (e) => {
  const r = await fetch("/api/settings/analysis", { method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ emulate_decryption: e.target.value === "on" }) });
  const j = await r.json().catch(() => ({})), msg = document.getElementById("emu-msg");
  if (r.ok) { showEmulation(j); if (!msg.textContent) msg.textContent = "Saved: it applies to the next analysis."; }
  else { msg.className = "status bad-text"; msg.textContent = j.detail || r.statusText; }
});

async function saveRuleSettings() {
  const msg = document.getElementById("rules-msg");
  const r = await fetch("/api/settings/rules", { method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prefix: document.getElementById("rules-prefix").value, level: document.getElementById("rules-level").value }) });
  const j = await r.json().catch(() => ({}));
  msg.className = "status" + (r.ok ? "" : " bad-text");
  msg.textContent = r.ok ? "Saved: the next drafts carry it." : j.detail || r.statusText;
}
["rules-prefix", "rules-level"].forEach((id) => document.getElementById(id)?.addEventListener("change", saveRuleSettings));

async function loadIsolation() {
  try { const d = await (await fetch("/api/settings/analysis")).json(); showIsolation(d); showEmulation(d); } catch (_) { /* optional */ }
  try {
    const d = await (await fetch("/api/settings/rules")).json(), level = document.getElementById("rules-level");
    document.getElementById("rules-prefix").value = d.prefix;
    level.innerHTML = d.levels.map((x) => `<option${x === d.level ? " selected" : ""}>${escapeHtml(x)}</option>`).join("");
  } catch (_) { /* optional */ }
}

document.getElementById("iso-mode")?.addEventListener("change", async (e) => {
  const msg = document.getElementById("iso-msg");
  msg.className = "status"; msg.textContent = "Saving, and checking it with a real container…";
  const r = await fetch("/api/settings/analysis", { method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ isolation: e.target.value }) });
  const j = await r.json().catch(() => ({}));
  if (r.ok) { showIsolation(j); showEmulation(j); }
  else { msg.className = "status bad-text"; msg.textContent = j.detail || r.statusText; }
});

async function loadRepSettings() {
  try {
    const j = await (await fetch("/api/settings/reputation")).json();
    keyState("vt-key", j.vt);
    keyState("abuseipdb-key", j.abuseipdb);
    document.getElementById("vt-premium").checked = !!j.vt_premium;
    document.getElementById("rep-auto").checked = !!j.auto;
    document.getElementById("rep-proxy").checked = !!j.use_proxy;
  } catch (_) { /* optional */ }
}

async function saveRepSettings(body, msgId) {
  const msg = document.getElementById(msgId);
  if (msg) { msg.className = "status"; msg.textContent = "Saving…"; }
  try {
    const r = await fetch("/api/settings/reputation", { method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    if (msg) { msg.className = "status ok-text"; msg.textContent = "Saved."; }
    loadRepSettings();
  } catch (err) { if (msg) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); } }
}
document.getElementById("vt-premium")?.addEventListener("change", (e) => saveRepSettings({ vt_premium: e.target.checked }, "vt-key-msg"));
document.getElementById("rep-auto")?.addEventListener("change", (e) => saveRepSettings({ auto: e.target.checked }, "rep-auto-msg"));
document.getElementById("rep-proxy")?.addEventListener("change", (e) => saveRepSettings({ use_proxy: e.target.checked }, "rep-proxy-msg"));

const SIM_FIELDS = [["sim-short-len", "short_len"], ["sim-short-dist", "short_dist"], ["sim-long-len", "long_len"],
  ["sim-long-dist", "long_dist"], ["sim-xlong-dist", "xlong_dist"], ["sim-min-len", "min_len"]];

async function loadEmailOrg() {
  try {
    const e = await (await fetch("/api/settings/email")).json();
    document.getElementById("email-own").value = (e.own_domains || []).join("\n");
    const sim = e.similarity || {}, dft = e.similarity_defaults || {};
    for (const [id, k] of SIM_FIELDS) document.getElementById(id).value = sim[k] ?? "";
    document.getElementById("sim-defaults").textContent = dft.short_len
      ? `(default: ≤${dft.short_len} → ${dft.short_dist}, ≤${dft.long_len} → ${dft.long_dist}, longer → ${dft.xlong_dist}, min ${dft.min_len})` : "";
    document.getElementById("email-brands").value = (e.brands || []).join("\n");
    document.getElementById("email-trusted").value = (e.trusted_senders || []).join("\n");
  } catch (_) { /* optional */ }
  try { renderTrusted(await (await fetch("/api/settings/trusted-domains")).json()); } catch (_) { /* optional */ }
}

function renderTrusted(t) {
  document.getElementById("trusted-services").value = (t.services || []).join("\n");
  document.getElementById("trusted-platforms").value = (t.platforms || []).join("\n");
}

async function saveTrusted(body) {
  const msg = document.getElementById("trusted-msg");
  try {
    const r = await fetch("/api/settings/trusted-domains", { method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    renderTrusted(j);
    msg.className = "status ok-text";
    msg.textContent = `Saved (${j.services.length} service(s), ${j.platforms.length} platform(s)); applies to new analyses.`;
  } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
}
document.getElementById("trusted-save").addEventListener("click", () => saveTrusted({
  services: document.getElementById("trusted-services").value, platforms: document.getElementById("trusted-platforms").value }));
document.getElementById("trusted-restore").addEventListener("click", () => saveTrusted({ restore: true }));

document.getElementById("mailintel-refresh").addEventListener("click", async (ev) => {
  const btn = ev.currentTarget, msg = document.getElementById("mailintel-msg");
  btn.disabled = true; msg.className = "status"; msg.textContent = "Downloading…";
  try {
    const r = await fetch("/api/settings/mailintel/refresh", { method: "POST" });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    renderMailintel(j);
    msg.className = j.error ? "status bad-text" : "status ok-text"; msg.textContent = j.error ? "Some lists failed." : "Updated.";
  } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
  btn.disabled = false;
});

document.getElementById("email-save").addEventListener("click", async () => {
  const msg = document.getElementById("email-msg");
  try {
    const r = await fetch("/api/settings/email", { method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ own_domains: document.getElementById("email-own").value, brands: document.getElementById("email-brands").value,
        trusted_senders: document.getElementById("email-trusted").value,
        similarity: Object.fromEntries(SIM_FIELDS.map(([id, k]) => [k, Number(document.getElementById(id).value)])) }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    const out = j.trusted_rejected || [];
    msg.className = out.length ? "status bad-text" : "status ok-text";
    msg.textContent = `Saved (${j.own_domains.length} domain(s), ${j.brands.length} brand(s), ${j.trusted_senders.length} trusted sender(s)); applies to new analyses.`
      + (out.length ? ` Left out: ${out.map((x) => `${x.entry} (${x.why})`).join("; ")}.` : "");
  } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
});

function renderTlds(t) {
  t = t || {};
  document.getElementById("tlds-line").textContent = t.source === "iana"
    ? `Official IANA list: ${t.count} TLDs (updated ${t.updated}). Used to validate domains, URLs and emails in IOCs.`
    : "IANA list not downloaded yet: using a built-in list (any 2-letter TLD + common generic ones).";
}

document.getElementById("tlds-refresh").addEventListener("click", async (ev) => {
  const btn = ev.currentTarget, msg = document.getElementById("tlds-msg");
  btn.disabled = true; msg.className = "status"; msg.textContent = "Downloading…";
  try {
    const r = await fetch("/api/settings/tlds/refresh", { method: "POST" });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    renderTlds(j); msg.className = "status ok-text"; msg.textContent = "Updated.";
  } catch (err) { msg.className = "status bad-text"; msg.textContent = String(err.message || err); }
  btn.disabled = false;
});

function proxyFormValues() {
  const pw = document.getElementById("proxy-pass").value;
  return {
    enabled: document.getElementById("proxy-enabled").checked,
    scheme: document.getElementById("proxy-scheme").value,
    host: document.getElementById("proxy-host").value.trim(),
    port: parseInt(document.getElementById("proxy-port").value, 10) || 0,
    username: document.getElementById("proxy-user").value.trim(),
    password: pw ? pw : null,   // null = keep the saved one
  };
}

async function putNetwork(body) {
  const r = await fetch("/api/settings/network", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) throw new Error(j.detail || "error");
  return j;
}

async function connectFreeProxy(rotate) {
  const status = document.getElementById("free-status");
  const btns = [document.getElementById("free-connect"), document.getElementById("free-rotate")];
  btns.forEach((b) => { b.disabled = true; });
  status.className = "status";
  status.textContent = "Testing random proxies from the list (up to ~90 s)…";
  try {
    const r = await fetch("/api/settings/network/free-proxy", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ protocol: document.getElementById("free-proto").value,
        country: document.getElementById("free-country").value.trim(), rotate }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || "error");
    const f = j.found;
    status.textContent = `Connected: ${f.protocol}://${f.host}:${f.port}${f.country ? " (" + f.country + ")" : ""} · exit IP ${f.egress_ip} · ${f.latency_ms} ms · ${f.tried} tested in ${f.search_s}s`;
    status.className = "status ok-text";
    loadSettings();
    loadDiagnostics();
  } catch (err) {
    status.textContent = String(err.message || err);
    status.className = "status bad-text";
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
}

function setupSettings() {
  const form = document.getElementById("proxy-form");
  if (!form) return;
  document.getElementById("free-connect").addEventListener("click", () => connectFreeProxy(false));
  document.getElementById("free-rotate").addEventListener("click", () => connectFreeProxy(true));
  const status = document.getElementById("proxy-status");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await putNetwork({ proxy: proxyFormValues() });
      status.textContent = "Saved.";
      status.className = "status ok-text";
      loadSettings();
      loadDiagnostics();
    } catch (err) { status.textContent = err.message; status.className = "status bad-text"; }
  });
  document.getElementById("proxy-test").addEventListener("click", async () => {
    status.textContent = "Testing…";
    status.className = "status";
    const v = proxyFormValues();
    try {
      const r = await fetch("/api/settings/network/test", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(v.enabled ? { proxy: v } : {}) });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || "error");
      status.textContent = j.ok ? `Public IP ${j.ip} (${j.via}, ${j.elapsed_s}s)` : `Failed (${j.via}): ${j.error}`;
      status.className = "status " + (j.ok ? "ok-text" : "bad-text");
    } catch (err) { status.textContent = err.message; status.className = "status bad-text"; }
  });
}

// --- Modal ---------------------------------------------------------------------
function showModal(title, bodyHtml, actions) {
  const m = document.getElementById("modal");
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = bodyHtml;
  const box = document.getElementById("modal-actions");
  box.innerHTML = "";
  return new Promise((resolve) => {
    actions.forEach((a) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn " + (a.primary ? "btn-primary" : "btn-ghost");
      b.textContent = a.label;
      b.addEventListener("click", () => { m.hidden = true; resolve(a.value); });
      box.appendChild(b);
    });
    m.hidden = false;
    box.querySelector("button:last-child").focus();
  });
}

// Before anything goes to the Internet: proxy configured, or risk accepted once.
async function ensureNetConsent() {
  const n = await fetch("/api/settings/network").then((r) => r.json());
  if (n.proxy_active || n.risk_accepted) return true;
  const choice = await showModal("No proxy configured",
    `<p>Network checks contact the URL, domain or IP being investigated. Without a proxy they leave from <b>this machine's public IP</b>, which the attacker can see (and may use to tell an analyst from a victim).</p>
     <p>Configure a proxy (HTTP, HTTPS or SOCKS5/Tor) or continue under your own responsibility. You will not be asked again; you can change it in Settings.</p>`,
    [{ label: "Cancel", value: "cancel" }, { label: "Configure proxy", value: "config" },
     { label: "Continue at my own risk", value: "risk", primary: true }]);
  if (choice === "config") { showTab("settings"); loadSettings(); return false; }
  if (choice === "risk") { await putNetwork({ risk_accepted: true }); return true; }
  return false;
}

// Queue a network check, wait for it, then reopen the case on the Checks tab.
async function runNetCheck(analysisId, payload, btn) {
  if (!(await ensureNetConsent())) return;
  const label = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Queued…"; }
  try {
    const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/netcheck`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || "error");
    const tid = j.task.id;
    startTaskPoller();
    let t = {};
    for (let i = 0; i < 900; i++) {
      t = (await fetch("/api/tasks").then((x) => x.json())).tasks.find((x) => x.id === tid) || {};
      if (["completed", "failed", "cancelled"].includes(t.state)) break;
      if (btn) btn.textContent = t.state === "running" ? "Checking…" : "Queued…";
      await new Promise((res) => setTimeout(res, 1000));
    }
    if (t.state !== "completed") throw new Error(t.error || t.state || "failed");
    await openComponents(analysisId, "checks");
  } catch (err) {
    if (btn) { btn.disabled = false; btn.textContent = "Failed — retry"; btn.title = String(err.message || err); }
    return;
  }
  if (btn) { btn.disabled = false; btn.textContent = label; }
}

function netKindOf(iocType) {
  return { url: "url", domain: "domain", ipv4: "ip", ipv6: "ip" }[iocType] || null;
}

function netButton(kind, target, label) {
  return `<button class="btn btn-ghost btn-sm net-btn" type="button" data-net-kind="${escapeHtml(kind)}" data-net-target="${escapeHtml(target)}">${escapeHtml(label || "Check")}</button>`;
}

function wireNet(root, analysisId) {
  if (!analysisId) return;
  root.querySelectorAll("[data-net-kind]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = { kind: btn.getAttribute("data-net-kind") };
      if (btn.hasAttribute("data-net-target")) p.target = btn.getAttribute("data-net-target");
      if (btn.hasAttribute("data-net-check")) p.check_id = btn.getAttribute("data-net-check");
      if (btn.hasAttribute("data-net-form")) p.form = parseInt(btn.getAttribute("data-net-form"), 10);
      runNetCheck(analysisId, p, btn);
    });
  });
  const all = root.querySelector("[data-net-all]");
  if (all) {
    all.addEventListener("click", async () => {
      if (!(await ensureNetConsent())) return;
      const targets = JSON.parse(all.getAttribute("data-net-all"));
      all.disabled = true;
      const ids = [];
      for (let i = 0; i < targets.length; i++) {
        const [kind, target] = targets[i];
        all.textContent = `Queuing ${i + 1}/${targets.length}…`;
        const r = await fetch(`/api/cases/${encodeURIComponent(analysisId)}/netcheck`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind, target }) });
        if (r.ok) ids.push((await r.json()).task.id);
      }
      startTaskPoller();
      for (let n = 0; n < 1800; n++) {
        const tasks = (await fetch("/api/tasks").then((x) => x.json())).tasks.filter((t) => ids.includes(t.id));
        const done = tasks.filter((t) => ["completed", "failed", "cancelled"].includes(t.state)).length;
        all.textContent = `Checking… ${done}/${ids.length}`;
        if (done >= ids.length) break;
        await new Promise((res) => setTimeout(res, 1000));
      }
      await openComponents(analysisId, "checks");
    });
  }
  root.querySelectorAll("[data-preview]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const box = btn.parentElement.querySelector(".net-preview-box");
      if (box.innerHTML) { box.innerHTML = ""; btn.textContent = "Safe preview"; return; }
      const src = `/api/cases/${encodeURIComponent(analysisId)}/netcheck/asset?path=${encodeURIComponent(btn.getAttribute("data-preview"))}`;
      box.innerHTML = `<iframe class="net-preview" sandbox="" referrerpolicy="no-referrer" src="${src}" title="Safe preview"></iframe>`;
      btn.textContent = "Hide preview";
    });
  });
}

// --- Checks pane -----------------------------------------------------------------
function netAsset(analysisId, rel) {
  return `/api/cases/${encodeURIComponent(analysisId)}/netcheck/asset?path=${encodeURIComponent(rel)}`;
}

function kv(pairs) {
  return `<div class="kv">${pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<div>${escapeHtml(k)}</div><div class="mono">${escapeHtml(String(v))}</div>`).join("")}</div>`;
}

function netFindingsList(fs) {
  if (!fs.length) return `<p class="hint-line">No findings.</p>`;
  return fs.map((f) => `<div class="nested-finding"><span class="badge badge-${SEV_CLASS[f.severity] || "warn"}">${escapeHtml(f.severity)}</span>
    <span class="mono">${escapeHtml(f.rule)}</span> ${escapeHtml(f.detail)}${f.evidence ? `<div class="hint-line mono">${escapeHtml(f.evidence).slice(0, 600)}</div>` : ""}</div>`).join("");
}

function netViewHtml(analysisId, v, title, rec, isDesktop) {
  if (!v) return "";
  let h = `<div class="net-view"><h4>${escapeHtml(title)}</h4>`;
  if (v.error) h += `<p class="bad-text">${escapeHtml(v.error)}</p>`;
  h += kv([["Status", v.status], ["Final URL", v.final_url], ["Type", v.content_type], ["Size", v.size != null ? `${v.size} bytes${v.truncated ? " (truncated)" : ""}` : ""],
    ["SHA-256", v.sha256], ["Time", v.elapsed_s != null ? `${v.elapsed_s}s` : ""], ["User-Agent", v.user_agent]]);
  const hops = v.hops || [];
  if (hops.length) {
    h += `<p class="hint-line"><b>Redirect chain</b></p><ol class="hop-list">${hops.map((x) => `<li><span class="mono">${x.status}</span> ${escapeHtml(x.url)}${x.meta_refresh ? " (meta refresh)" : ""}${x.tls_error ? ' <span class="bad-text">invalid TLS</span>' : ""}</li>`).join("")}</ol>`;
    const tls = hops.map((x) => x.tls).filter(Boolean).pop();
    if (tls) h += `<p class="hint-line"><b>TLS certificate</b></p>` + kv([["Subject", tls.subject], ["Issuer", `${tls.issuer} (${tls.issuer_org})`], ["Valid", `${tls.not_before} → ${tls.not_after}`], ["SANs", (tls.sans || []).slice(0, 10).join(", ")]]);
  }
  const pg = v.page;
  if (pg) {
    h += `<p class="hint-line"><b>Page</b></p>` + kv([["Title", pg.title], ["Brands", (pg.brands || []).join(", ")], ["Meta refresh", pg.meta_refresh],
      ["Scripts", `${(pg.inline_scripts || []).length} inline, ${(pg.scripts_src || []).length} external`], ["Iframes", (pg.iframes || []).join(", ")]]);
    (pg.forms || []).forEach((f, i) => {
      const fields = (f.inputs || []).filter((x) => x.type !== "hidden").map((x) => `${x.name || "?"}:${x.type}`).join(", ");
      h += `<div class="ident-box"><b>Form #${i + 1}</b> ${f.has_password ? '<span class="badge badge-bad">password</span>' : ""} ${f.external ? '<span class="badge badge-warn">other host</span>' : ""}
        <div class="mono">${escapeHtml(f.method)} ${escapeHtml(f.action)}</div><div class="hint-line">fields: ${escapeHtml(fields)} · hidden: ${(f.inputs || []).filter((x) => x.type === "hidden").length}</div>
        ${isDesktop ? `<button class="btn btn-ghost btn-sm" type="button" data-net-kind="submit" data-net-check="${rec.id}" data-net-form="${i}" title="Sends the fake identity (never real data) through this form">Send fake credentials</button>` : ""}</div>`;
    });
    if ((pg.links || []).length) {
      h += `<details class="disclose"><summary>Links (${pg.links.length})</summary><table class="cases"><tbody>${pg.links.slice(0, 60).map((l) =>
        `<tr><td class="mono">${escapeHtml(l)}</td><td>${/^https?:/i.test(l) ? netButton("url", l) : ""}</td></tr>`).join("")}</tbody></table></details>`;
    }
    if ((v.scripts || []).length) {
      h += `<details class="disclose"><summary>Inline scripts (${v.scripts.length}) — static analysis + V8 sandbox</summary>${v.scripts.map((sc) => {
        const logs = ((sc.sandbox || {}).log || []).slice(0, 30);
        return `<div style="margin:6px 0"><span class="hint-line">#${sc.id} · ${sc.size} chars · ${(sc.hits || []).map((x) => x.label).join(" · ")}</span>
          ${logs.length ? table(["Event", "Name", "Args", "Mark"], logs.map((e) => `<tr><td>${escapeHtml(e.kind)}</td><td class="mono">${escapeHtml(e.name)}</td><td class="mono">${escapeHtml((e.args || []).join(" | ").slice(0, 400))}</td>
            <td>${addMarkCell("js_sandbox", `Page script sandbox (${rec.target}): ${e.name} ${(e.args || []).join(" | ")}`.slice(0, 300), `netcheck:url:${rec.target}/script#${sc.id}`, (e.args || []).join(" | ").slice(0, 1500))}</td></tr>`).join("")) : ""}
          <pre class="text-sample">${escapeHtml((sc.code || "").slice(0, 4000))}</pre></div>`;
      }).join("")}</details>`;
    }
  }
  if (v.screenshot) {
    h += v.screenshot.ok ? `<p class="hint-line"><b>Screenshot</b> — rendered from the downloaded HTML, JavaScript off, every request blocked</p><img class="net-shot" alt="screenshot" src="${netAsset(analysisId, v.screenshot.path)}">`
      : `<p class="hint-line">Screenshot unavailable: ${escapeHtml(v.screenshot.error || "")}</p>`;
  }
  if (v.preview_path) {
    h += `<div style="margin-top:8px"><button class="btn btn-ghost btn-sm" type="button" data-preview="${escapeHtml(v.preview_path)}">Safe preview</button>
      ${v.html_path ? fileActions(v.html_path) : ""}<div class="net-preview-box"></div></div>`;
  }
  (v.copied || []).forEach((x) => {
    h += `<p class="hint-line"><b>The page gives this to paste or run</b> (${x.size} bytes, analysed in Nested) ${fileActions(x.path)}</p><pre class="text-sample">${escapeHtml(x.text)}</pre>`;
  });
  if (v.download) h += `<p class="hint-line"><b>File served:</b> ${escapeHtml(v.download.filename)} (${v.download.size} bytes) ${fileActions(v.download.path)}</p>`;
  return h + `</div>`;
}

function netUrlCard(analysisId, c) {
  let body = `<div class="ident-box"><b>Fake identity used:</b> <span class="mono">${escapeHtml(c.identity.email)}</span> · password <span class="mono">${escapeHtml(c.identity.password)}</span>
    ${(c.replacements || []).length ? `<div class="hint-line">Victim data replaced in the URL: ${c.replacements.map((r) => `${escapeHtml(r.where)} (${escapeHtml(r.encoding)}): ${escapeHtml(r.original)} → ${escapeHtml(r.replacement)}`).join("<br>")}</div>
      <div class="hint-line">Fetched: <span class="mono">${escapeHtml(c.fetched_url)}</span></div>` : '<div class="hint-line">No victim data found in the URL.</div>'}
    ${c.referer ? `<div class="hint-line">Referer sent: ${escapeHtml(c.referer)} (link clicked from webmail)</div>` : ""}</div>`;
  return body + netWebHtml(analysisId, c);
}

// The website part of a check (URL, or a domain's site): both views, live
// screenshot, submissions, served files and the findings.
function netWebHtml(analysisId, c) {
  const views = c.views || {};
  let body = `<div class="net-views">${netViewHtml(analysisId, views.desktop, "Desktop — Edge on Windows", c, true)}${netViewHtml(analysisId, views.iphone, "Mobile — Safari on iPhone", c, false)}</div>`;
  const live = c.live_screenshot;
  body += `<div style="margin-top:10px"><button class="btn btn-ghost btn-sm" type="button" data-net-kind="shot_live" data-net-check="${c.id}" title="Loads the page with its images and CSS (JavaScript still off) — contacts the server again, through the proxy">Live screenshot (loads resources)</button></div>`;
  if (live) {
    body += live.ok ? `<p class="hint-line">Live screenshot · ${escapeHtml(live.taken_utc || "")} · ${escapeHtml(live.via || "")}</p><img class="net-shot" alt="live screenshot" src="${netAsset(analysisId, live.path)}">`
      : `<p class="hint-line bad-text">Live screenshot failed: ${escapeHtml(live.error || "")}</p>`;
  }
  (c.submissions || []).forEach((s) => {
    body += `<h4 style="margin:14px 0 4px">Submission #${s.n} — form #${s.form_index + 1} · ${escapeHtml(s.method)} ${escapeHtml(s.action)} · ${escapeHtml(s.submitted_utc)}</h4>
      <div class="hint-line">Sent: <span class="mono">${escapeHtml(Object.entries(s.sent || {}).map(([k, v]) => `${k}=${v}`).join("  "))}</span></div>
      <div class="net-views">${netViewHtml(analysisId, s.view, "Kit response", c, false)}</div>`;
    if (s.nested && (s.nested.tree || []).length) body += paneNested(s.nested);
  });
  if (c.nested && (c.nested.tree || []).length) body += `<h4 style="margin:14px 0 4px">Files served by the URL</h4>` + paneNested(c.nested);
  body += `<h4 style="margin:14px 0 4px">Findings (${(c.findings || []).length})</h4>` + netFindingsList(c.findings || []);
  return body;
}

function netDomainCard(analysisId, c) {
  const d = c.data || {};
  if (d.note) return `<p class="hint-line">${escapeHtml(d.note)}</p>` + netFindingsList(c.findings || []);
  if (c.views && c.views.desktop) {
    return netDomainInfo(d) + `<h4 style="margin:14px 0 4px">Website — <span class="mono">${escapeHtml(c.fetched_url || "")}</span></h4>`
      + `<div class="ident-box">Fake identity for forms: <span class="mono">${escapeHtml((c.identity || {}).email || "")}</span></div>`
      + netWebHtml(analysisId, c);
  }
  return netDomainInfo(d) + `<p class="hint-line">Website not visited (the domain does not resolve).</p>`
    + `<h4 style="margin:14px 0 4px">Findings (${(c.findings || []).length})</h4>` + netFindingsList(c.findings || []);
}

function netDomainInfo(d) {
  const dns = (d.dns || {}).records || {};
  let h = `<div class="net-views"><div class="net-view"><h4>DNS</h4>${(d.dns || {}).nxdomain ? '<p class="bad-text">NXDOMAIN — does not resolve</p>' : ""}`
    + kv(Object.entries(dns).map(([k, v]) => [k, v.join(", ")])) + `</div>`;
  const r = d.rdap || {};
  h += `<div class="net-view"><h4>RDAP (${escapeHtml(d.registrable || "")})</h4>${r.error ? `<p class="hint-line">${escapeHtml(r.error)}</p>` : kv([["Registrar", r.registrar], ["Created", r.created], ["Age", r.age_days != null ? `${r.age_days} days` : ""], ["Expires", r.expires], ["Updated", r.updated], ["Status", (r.status || []).join(", ")], ["Name servers", (r.nameservers || []).join(", ")], ["Abuse", r.abuse_email]])}</div>`;
  const ct = d.ct || {};
  h += `<div class="net-view"><h4>Certificate Transparency (crt.sh)</h4>${ct.error || ct.note ? `<p class="hint-line">${escapeHtml(ct.error || ct.note)}</p>` : kv([["Certificates", ct.count], ["First seen", ct.first_seen ? `${ct.first_seen} (${ct.first_seen_days} days ago)` : ""], ["Issuers", (ct.issuers || []).join(", ")]])
    + ((ct.names || []).length ? `<details class="disclose"><summary>Names (${ct.names.length})</summary><p class="mono">${escapeHtml(ct.names.join("  "))}</p></details>` : "")}</div></div>`;
  return h;
}

function netIpCard(c) {
  const d = c.data || {};
  if (d.note) return `<p class="hint-line">${escapeHtml(d.note)}</p>`;
  const o = d.offline || {};
  const r = d.rdap || {};
  return `<div class="net-views"><div class="net-view"><h4>Network owner</h4>` + kv([["ASN", o.asn ? `AS${o.asn}` : ""], ["AS organisation / ISP", o.as_org], ["Country", `${o.country || ""} ${o.country_name ? "(" + o.country_name + ")" : ""}`], ["Hosting / cloud", d.hosting || "no"], ["Reverse DNS", d.ptr], ["Tor exit", d.tor_exit === null ? "unknown" : (d.tor_exit ? "YES" : "no")], ["Source", o.source]])
    + `<p class="hint-line">${escapeHtml(d.attribution || "")}</p></div>`
    + `<div class="net-view"><h4>RDAP</h4>${r.error ? `<p class="hint-line">${escapeHtml(r.error)}</p>` : kv([["Network", r.network], ["Range", r.range], ["CIDR", r.cidr], ["Owner", r.org], ["Country", r.country], ["Type", r.type], ["Abuse contact", r.abuse_email]])}</div></div>`
    + `<h4 style="margin:14px 0 4px">Findings (${(c.findings || []).length})</h4>` + netFindingsList(c.findings || []);
}

function paneChecks(analysisId, net) {
  const checks = (net && net.checks) || [];
  if (!checks.length) return `<p class="hint-line">No network checks yet. Use <b>Check</b> next to a URL, domain or IP in the IOCs tab.</p>`;
  const order = { url: 0, domain: 1, ip: 2 };
  return checks.slice().sort((a, b) => (order[a.kind] - order[b.kind]) || a.target.localeCompare(b.target)).map((c) => {
    const fs = c.findings || [];
    const sev = fs.some((f) => f.severity === "high") ? "bad" : (fs.length ? "warn" : "ok");
    const body = c.kind === "url" ? netUrlCard(analysisId, c) : (c.kind === "domain" ? netDomainCard(analysisId, c) : netIpCard(c));
    return `<details class="net-card"${sev === "bad" ? " open" : ""}><summary>
        <span class="badge badge-muted">${escapeHtml(c.kind)}</span><span class="mono">${escapeHtml(c.target)}</span>
        <span class="badge badge-${sev}">${fs.length} finding(s)</span>
        <span class="hint-line">${escapeHtml(c.checked_utc || "")} · ${escapeHtml(c.via || "")}${c.runs > 1 ? ` · run ${c.runs}` : ""}</span>
        ${netButton(c.kind, c.target, "Re-check")}</summary><div class="net-body">${body}</div></details>`;
  }).join("");
}

// --- AI tab: AI (API), AI (local), MCP ---------------------------------------------
const AI_HIST = { api: [], local: [] };
const AI_FIELDS = {
  api: { base: "ai-api-base", model: "ai-api-model", key: "ai-api-key", user: "ai-api-user", hdr: "ai-api-hdr", q: "ai-api-q", out: "ai-api-out" },
  local: { base: "ai-local-base", model: "ai-local-model", key: "ai-local-key", q: "ai-local-q", out: "ai-local-out" },
};
const aiVal = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
const aiSet = (id, v) => { const e = document.getElementById(id); if (e && v) e.value = v; };

function saveAiCfg(ns) {
  const f = AI_FIELDS[ns];
  const cfg = { base: aiVal(f.base), model: aiVal(f.model), key: aiVal(f.key),
    user: f.user ? aiVal(f.user) : "", hdr: f.hdr ? aiVal(f.hdr) : "" };
  try { localStorage.setItem("docutracex_ai_" + ns, JSON.stringify(cfg)); } catch (err) { /* storage blocked */ }
  aiMsg(ns, "bot", "Config saved in this browser ✓");
}

function loadAiCfg(ns) {
  const f = AI_FIELDS[ns];
  let cfg = {};
  try { cfg = JSON.parse(localStorage.getItem("docutracex_ai_" + ns) || "{}"); } catch (err) { cfg = {}; }
  aiSet(f.base, cfg.base); aiSet(f.model, cfg.model); aiSet(f.key, cfg.key);
  if (f.user) aiSet(f.user, cfg.user);
  if (f.hdr) aiSet(f.hdr, cfg.hdr);
}

function aiMsg(ns, who, html, extra) {
  const out = document.getElementById(AI_FIELDS[ns].out);
  const div = document.createElement("div");
  div.className = `ai-msg ${who}`;
  div.innerHTML = html + (extra || "");
  out.prepend(div);
  return div;
}

function aiTrace(trace) {
  if (!trace || !trace.length) return "";
  return `<div class="ai-trace">${trace.map((t) => `· ${escapeHtml(t.tool)}(${escapeHtml(JSON.stringify(t.args))})${t.error ? " ⚠ " + escapeHtml(t.error) : ` → ${t.chars} chars`}`).join("\n")}</div>`;
}

async function askAi(ns) {
  const f = AI_FIELDS[ns];
  const q = aiVal(f.q);
  if (!q) return;
  const base = aiVal(f.base), model = aiVal(f.model);
  if (!base || !model) { aiMsg(ns, "bot", '<span class="bad-text">Fill in base_url and model first.</span>'); return; }
  let extra = null;
  if (f.hdr && aiVal(f.hdr)) {
    try { extra = JSON.parse(aiVal(f.hdr)); } catch (err) { aiMsg(ns, "bot", '<span class="bad-text">Extra headers are not valid JSON.</span>'); return; }
  }
  document.getElementById(f.q).value = "";
  aiMsg(ns, "me", `<b>You:</b> ${escapeHtml(q)}`);
  const pending = aiMsg(ns, "bot", "Thinking… (the model is reading the case with the tools)");
  const body = { message: q, base_url: base, model, api_key: aiVal(f.key), history: AI_HIST[ns].slice(-8),
    case_id: document.getElementById("ai-case").value || null };
  if (f.user && aiVal(f.user)) body.user = aiVal(f.user);
  if (extra) body.extra_headers = extra;
  try {
    const r = await fetch("/api/ai/chat", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    pending.remove();
    if (!r.ok) { aiMsg(ns, "bot", `<span class="bad-text">${escapeHtml(j.detail || "error")}</span>`); return; }
    AI_HIST[ns].push({ role: "user", content: q }, { role: "assistant", content: j.reply || "" });
    aiMsg(ns, "bot", `<b>AI</b> <span class="hint-line">(${escapeHtml(j.model || model)})</span>\n${escapeHtml(j.reply || "(no reply)")}`, aiTrace(j.tool_trace));
  } catch (err) {
    pending.remove();
    aiMsg(ns, "bot", `<span class="bad-text">${escapeHtml(String(err))}</span>`);
  }
}

async function loadAiCases() {
  const sel = document.getElementById("ai-case");
  if (!sel) return;
  try {
    const cases = await fetch("/api/cases").then((r) => r.json());
    const current = _openCaseId || sel.value || (cases[0] && cases[0].analysis_id) || "";
    sel.innerHTML = '<option value="">(no case — the AI will list them)</option>' + cases.map((c) =>
      `<option value="${escapeHtml(c.analysis_id)}"${c.analysis_id === current ? " selected" : ""}>${caseLabel(c)} · ${escapeHtml(c.analysis_id)}</option>`).join("");
  } catch (err) { /* keep previous options */ }
}

let _mcpToken = "";      // only while the page that made it is open
function mcpBlock(title, text) {
  return `<h3 class="formats-title">${title}</h3><div class="mcp-block"><button class="btn btn-ghost btn-sm mcp-copy" type="button" data-copy="${escapeHtml(text)}">Copy</button><pre class="text-sample">${escapeHtml(text)}</pre></div>`;
}

// The client answers CERTIFICATE_VERIFY_FAILED: give it the CA or, as a last resort, no encryption
function mcpNoTrust(j) {
  const doc = (anchor, text) => `<a href="https://g92mz.github.io/DocuTraceX/https/#${anchor}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  return `<details class="disclose" id="mcp-no-trust"><summary>The client answers <span class="mono">CERTIFICATE_VERIFY_FAILED</span></summary>
    <p class="hint-line">It does not trust the CA of this installation.</p>
    ${j.local_ca ? `<p class="hint-line"><b>Clients made with Python</b> usually ignore the system's certificates. Copy this file to the client's
      computer and set the variable <span class="mono">SSL_CERT_FILE</span> (or <span class="mono">REQUESTS_CA_BUNDLE</span>) to its path; it needs no administrator.
      <a class="btn btn-ghost btn-sm" href="/api/settings/tls/bundle.pem">Download docutracex-bundle.pem</a> ${doc("clients-made-with-python", "How to use it")}</p>
    <p class="hint-line"><b>Any other client</b>: ${doc("mcp-over-http", "trust ca.crt")} on its computer.</p>` : ""}
    <p class="hint-line"><b>As a last resort, without encryption.</b> <span class="bad-text">Your token and what the client reads of your cases cross the network in
      clear: only on a network you fully trust.</span> Limit the port to the client's address in the firewall, and make a new token when you go back
      to HTTPS. Start it in a console of its own: the variable lasts as long as the console. ${doc("mcp-without-encryption", "More")}</p>
    ${mcpBlock("Start the server without encryption", j.plain_run)}
    ${mcpBlock("URL for the client", j.plain_url)}</details>`;
}

async function loadMcpInfo() {
  const el = document.getElementById("ai-mcp-body");
  try {
    const j = await fetch("/api/mcp/info").then((r) => r.json());
    let h = `<p class="hint-line">The <b>MCP server</b> exposes your cases as <b>read-only</b> tools to an MCP client (Claude Desktop, Claude Code or another), so you can investigate them in natural language from your own client, without this web page. It reads the same cases folder (<span class="mono">${escapeHtml(j.cases_dir)}</span>) and never modifies a case or touches the network.</p>`;
    if (!j.mcp_installed) h += `<p class="bad-text">The <span class="mono">mcp</span> package is not installed in ${escapeHtml(j.python)} — run scripts/setup_portable_python.py.</p>`;
    h += mcpBlock("1 · Start the server (stdio) — to test it", (j.env ? Object.entries(j.env).map(([k, v]) => `${k}=${v}`).join(" ") + " " : "") + j.run);
    h += mcpBlock("2 · Claude Desktop — Settings → Developer → Edit Config (claude_desktop_config.json)", j.claude_desktop);
    h += mcpBlock("2 · (alternative) Claude Code", j.claude_code);
    if (j.http_run) {
      let tok = { has_token: false, created: "" };
      try { tok = await fetch("/api/mcp/token").then((r) => r.json()); } catch (_e) { /* shown as none */ }
      const t = _mcpToken || "<token>";
      h += `<h3 class="formats-title">Over HTTP — for clients on other machines or apps that only speak HTTP</h3>
        <p class="hint-line">The same server on <b>streamable HTTP</b> (endpoint <span class="mono">/mcp</span>). Leave it running in a terminal; clients connect to the URL. With <span class="mono">--host 0.0.0.0</span> it listens on every interface, over HTTPS with the same certificate as this page (the client has to trust its CA); <span class="mono">--host 127.0.0.1</span> keeps it on this machine.</p>
        <p class="hint-line"><b>Every request needs your token</b> in the header <span class="mono">Authorization: Bearer &lt;token&gt;</span>. Each user has their own: it stops when you renew or revoke it, or when your account is disabled. It is shown only when it is made.</p>
        <div class="row" style="gap:8px;align-items:center">${_mcpToken
          ? `<span class="mono">${escapeHtml(_mcpToken)}</span><button class="btn btn-ghost btn-sm" type="button" data-copy="${escapeHtml(_mcpToken)}">Copy token</button>`
          : `<span class="hint-line">${tok.has_token ? `You have a token, made on ${escapeHtml((tok.created || "").slice(0, 10))}.` : "You have no token yet."}</span>`}
          <button class="btn btn-ghost btn-sm" type="button" id="mcp-token-new">${tok.has_token ? "Make a new one" : "Make my token"}</button>
          ${tok.has_token ? '<button class="btn btn-ghost btn-sm" type="button" id="mcp-token-drop">Revoke</button>' : ""}</div>`;
      h += mcpBlock("1 · Start the server over HTTP (leave it running)", j.http_run);
      h += mcpBlock("2 · URL for the client (from another machine, use this computer's IP or name)", j.http_url);
      h += mcpBlock("Claude Code over HTTP", `${j.claude_code_http} --header "Authorization: Bearer ${t}"`);
      h += mcpBlock("OpenCode (opencode.json)", JSON.stringify({ mcp: { docutracex: { type: "remote", url: j.http_url,
        headers: { Authorization: `Bearer ${t}` }, enabled: true } } }, null, 2));
      h += mcpBlock("Any other client: a remote / HTTP MCP server with this header", `Authorization: Bearer ${t}`);
      if (j.plain_run) h += mcpNoTrust(j);
    }
    h += `<h3 class="formats-title">3 · Available tools</h3><ul class="hint-list">${(j.tools || []).map((t) => `<li><span class="mono">${escapeHtml(t.signature)}</span> — ${escapeHtml(t.description)}</li>`).join("")}</ul>`;
    h += `<p class="hint-line">All read-only. Paths above are this installation's (portable Python ${escapeHtml(j.mcp_version ? "· mcp " + j.mcp_version : "")}).</p>`;
    el.innerHTML = h;
    el.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(b.getAttribute("data-copy")); b.textContent = "Copied ✓"; }
      catch (err) { b.textContent = "Select and copy"; }
    }));
    document.getElementById("mcp-token-new")?.addEventListener("click", async (ev) => {
      if (ev.target.textContent !== "Make my token" && !confirm("Make a new token? Your clients stop working until you give them the new one.")) return;
      _mcpToken = (await (await fetch("/api/mcp/token", { method: "POST" })).json()).token || "";
      loadMcpInfo();
    });
    document.getElementById("mcp-token-drop")?.addEventListener("click", async () => {
      if (!confirm("Revoke your token? Your clients stop working at once.")) return;
      await fetch("/api/mcp/token", { method: "DELETE" });
      _mcpToken = "";
      loadMcpInfo();
    });
  } catch (err) { el.innerHTML = `<p class="bad-text">Could not load MCP info.</p>`; }
}

function showAiPane(name) {
  document.querySelectorAll("#ai-subtabs .subtab").forEach((b) => b.classList.toggle("is-active", b.getAttribute("data-ai") === name));
  document.querySelectorAll("[data-ai-pane]").forEach((p) => { p.hidden = p.getAttribute("data-ai-pane") !== name; });
  if (name === "mcp") loadMcpInfo();
}

function setupAi() {
  if (!document.getElementById("ai-subtabs")) return;
  document.querySelectorAll("#ai-subtabs .subtab").forEach((b) => b.addEventListener("click", () => showAiPane(b.getAttribute("data-ai"))));
  document.querySelectorAll("[data-ai-save]").forEach((b) => b.addEventListener("click", () => saveAiCfg(b.getAttribute("data-ai-save"))));
  document.querySelectorAll("[data-ai-ask]").forEach((b) => b.addEventListener("click", () => askAi(b.getAttribute("data-ai-ask"))));
  ["api", "local"].forEach((ns) => {
    loadAiCfg(ns);
    document.getElementById(AI_FIELDS[ns].q).addEventListener("keydown", (e) => { if (e.key === "Enter") askAi(ns); });
  });
}

// --- Main tabs "Machine Learning" and "Hex": pick a case, see its ML results / bytes.
// --- quick analysis: a loose file analysed from an engine tab (YARA, ML, C2, Hex) ---
const QUICK_EMOJI = { yara: "🔍", ml: "🧠", c2: "📡", hex: "🔢" };
const QUICK_NAMES = { yara: "YARA", ml: "Machine Learning", c2: "C2 / Beacons", hex: "Hex" };
function caseLabel(c) {
  return `${c.quick ? `${QUICK_EMOJI[c.quick] || "⚡"} ` : ""}${escapeHtml(c.filename || "")}`;
}
function quickIconSvg(tool) {
  const tab = document.querySelector(`.tab[data-view="${tool}"] svg.tab-icon`);
  return tab ? `<span class="quick-ic" data-tool="${escapeHtml(tool)}" title="Quick analysis (${escapeHtml(QUICK_NAMES[tool] || tool)})">${tab.outerHTML}</span>` : "";
}

async function quickAnalyse(tool, form, onDone) {
  const fileEl = form.querySelector("input[type=file]");
  const status = form.querySelector(".status");
  const btn = form.querySelector("button[type=submit]");
  const files = Array.from((fileEl && fileEl.files) || []);
  if (!files.length) { status.textContent = "Choose a file first."; return; }
  const ex = form.querySelector("input[name=extract]");
  btn.disabled = true;
  // One quick case per file; the server's task queue runs them as many at a time as
  // "Analyze at a time" (New analysis) allows, like a normal upload.
  const cases = [];
  const ids = [];
  const failed = [];
  try {
    for (const [i, f] of files.entries()) {
      status.textContent = files.length > 1 ? `Uploading ${i + 1}/${files.length}: ${f.name}…` : "Uploading…";
      const fd = new FormData();
      fd.append("file", f);
      fd.append("tool", tool);
      fd.append("extract", ex && ex.checked ? "true" : "false");
      try {
        const r = await fetch("/api/cases/quick", { method: "POST", body: fd });
        const m = await r.json();
        if (!r.ok) throw new Error(m.detail || r.statusText);
        cases.push(m.analysis_id);
        ids.push(...(m.tasks || []).map((t) => t.id));
      } catch (err) {
        failed.push(`${f.name}: ${err.message || err}`);
      }
    }
    startTaskPoller();
    for (let i = 0; i < 7200 && ids.length; i++) {
      const all = (await fetch("/api/tasks").then((x) => x.json())).tasks;
      const mine = ids.map((id) => all.find((x) => x.id === id) || {});
      const done = mine.filter((t) => ["completed", "failed", "cancelled"].includes(t.state));
      if (done.length === mine.length) {
        const bad = mine.filter((t) => t.state !== "completed").length;
        status.textContent = (cases.length > 1 ? `${cases.length} files done` : "Done") +
          (bad ? ` (${bad} task(s) failed or cancelled)` : "") + "." +
          (cases.length > 1 ? " Pick each one in the case list above (marked as quick)." : "");
        break;
      }
      const running = mine.filter((t) => t.state === "running").length;
      status.textContent = files.length > 1
        ? `${QUICK_NAMES[tool]}… ${done.length}/${mine.length} task(s) done · ${running} running · the rest queued`
        : `${QUICK_NAMES[tool]}… (${mine.map((t) => t.state || "queued").join(" → ")})`;
      await new Promise((res) => setTimeout(res, 1000));
    }
    if (!ids.length && cases.length) status.textContent = "Stored.";
    if (failed.length) status.textContent += ` ⚠ Not uploaded: ${failed.join("; ")}`;
    if (cases.length) await onDone(cases[0]);
  } catch (err) {
    status.textContent = `⚠ ${err.message || err}`;
  } finally {
    btn.disabled = false;
  }
}

async function quickNote(tool, sel) {
  const el = document.getElementById(`${tool}-quick-note`);
  if (!el || !sel) return;
  const cases = await fetch("/api/cases").then((r) => r.json()).catch(() => []);
  const c = cases.find((x) => x.analysis_id === sel.value);
  if (!c || !c.quick) { el.innerHTML = ""; return; }
  el.innerHTML = `${quickIconSvg(c.quick)} Quick analysis: only ${escapeHtml(QUICK_NAMES[c.quick] || c.quick)} ran on this file.
    <button class="btn btn-ghost btn-sm" type="button">Run the full analysis</button>`;
  el.querySelector("button").addEventListener("click", async (ev) => {
    ev.target.disabled = true;
    await fetch(`/api/cases/${encodeURIComponent(c.analysis_id)}/rerun`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    startTaskPoller();
    el.innerHTML = '<span class="hint-line">Full analysis queued (Tasks tab); the case is now a full one.</span>';
  });
}

async function fillCaseSelect(sel, current) {
  const cases = await fetch("/api/cases").then((r) => r.json()).catch(() => []);
  const pick = current || sel.value || _openCaseId || (cases[0] && cases[0].analysis_id) || "";
  sel.innerHTML = cases.length
    ? cases.map((c) => `<option value="${escapeHtml(c.analysis_id)}"${c.analysis_id === pick ? " selected" : ""}>${caseLabel(c)} · ${escapeHtml(c.analysis_id)}</option>`).join("")
    : '<option value="">(no cases yet)</option>';
  return sel.value;
}

let _mlCase = null;
async function loadMlView(caseId) {
  const sel = document.getElementById("ml-case");
  const body = document.getElementById("ml-body");
  if (!sel || !body) return;
  const id = await fillCaseSelect(sel, caseId || _mlCase);
  _mlCase = id;
  if (!id) { body.innerHTML = '<p class="hint-line">Analyse a file first; its Machine Learning results show up here.</p>'; return; }
  body.innerHTML = '<p class="hint-line">Loading…</p>';
  try {
    const d = await fetch(`/api/cases/${encodeURIComponent(id)}/components`).then((r) => r.json());
    if (_mlCase !== id) return;
    const ml = (d.modules || {}).ml;
    const findings = d.ml_findings || [];
    body.innerHTML = ml ? paneMl(ml, findings, id)
      : innerTabs("ml", [
          { id: "results", label: "Results", html: '<p class="hint-line">Machine Learning runs on demand: press <b>Run Machine Learning</b> to score every PE, .NET, PDF, ELF and APK object of this case.</p>' },
          { id: "help", label: "Help", html: mlHelp({}) }]);
    wireInnerTabs(body);
    body.querySelectorAll(".c2-rel").forEach((a) => a.addEventListener("click", (ev) => {
      ev.preventDefault(); _c2Case = a.getAttribute("data-case"); loadC2View(_c2Case); }));
    const ri = body.querySelector(".c2-reint");
    if (ri) ri.addEventListener("click", async () => {
      ri.disabled = true;
      const r = await fetch(`/api/cases/${encodeURIComponent(id)}/c2/reinterpret`, { method: "POST" });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { ri.insertAdjacentHTML("afterend", ` <span class="bad-text">${escapeHtml(j.detail || String(r.status))}</span>`); return; }
      loadC2View(id);
    });
    wireMarks(body, id, (fid, mark) => { findings.forEach((f) => { if (f.id === fid) f.mark = mark; }); });
    wireMlFamily(body, id);
    wireFileActions(body, id);                       // "Hex ⤷" on the explained features
  } catch (err) {
    body.innerHTML = `<p class="bad-text">Could not load the case: ${escapeHtml(String(err.message || err))}</p>`;
  }
}

// --- Go (Go Malware Intelligence) ---------------------------------------------
const GO_STATE_CLS = { Confirmed: "bad", Likely: "warn", Suspected: "warn", Inconclusive: "muted", "Not detected": "ok" };

function goKv(rows) {
  return `<table class="cases c2-kv"><tbody>${rows.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td class="mono">${v}</td></tr>`).join("")}</tbody></table>`;
}

function goSummary(o) {
  const r = o.result || {};
  const b = r.binary || {};
  const bi = r.buildinfo || {};
  const pc = r.pclntab || {};
  const tr = r.traits || {};
  const e = (x) => escapeHtml(String(x));
  const traits = [tr.stripped ? "stripped (no DWARF / symbols)" : "", tr.packed ? `packed (${tr.packed.join(", ")})` : "",
    tr.high_entropy_section ? `high entropy ${tr.high_entropy_section.name} (${tr.high_entropy_section.entropy})` : "",
    tr.garble ? (tr.garble.random_package_share ? `Garble-style names (${Math.round(tr.garble.random_package_share * 100)}%)` : "built with Garble") : "",
    tr.metadata_altered ? `metadata: ${tr.metadata_altered}` : "", tr.pclntab_missing ? "runtime traces but no pclntab" : ""]
    .filter(Boolean);
  const ev = (r.evidence || []).map((x) => `<tr><td>${e(x.kind)}</td><td>${e(x.detail)}</td>
      <td class="mono">${x.offset_hex ? e(x.offset_hex) : ""}</td><td>${x.points ? `+${x.points}` : ""}</td>
      <td>${o.stored_path && x.offset != null ? hexJump(o.stored_path, x.offset, 16) : ""}</td></tr>`).join("");
  const gr = r.goresym || {};
  const ct = (r.contrast || {}).rows || [];
  const grHtml = !gr.available ? `<p class="hint-line">GoReSym: ${e(gr.detail || "not run")}</p>`
    : gr.note ? `<p class="hint-line">ℹ ${e(gr.note)}</p>`
    : gr.error ? `<p class="bad-text">GoReSym failed: ${e(gr.error)}</p>`
    : `<table class="cases"><thead><tr><th>Field</th><th>DocuTraceX</th><th>GoReSym</th><th></th></tr></thead><tbody>${
        ct.map((c) => `<tr><td>${e(c.field)}</td><td class="mono">${e(c.docutracex ?? "")}</td><td class="mono">${e(c.goresym ?? "")}</td>
          <td>${c.agree === true ? '<span class="badge badge-ok">agree</span>' : c.agree === false ? '<span class="badge badge-bad">differ</span>' : ""}</td></tr>`).join("")}
        <tr><td>functions</td><td></td><td class="mono">${e(gr.user_functions)} user</td><td></td></tr></tbody></table>`;
  return `${o.stored_path ? fileActions(o.stored_path) : ""}
      ${r.reason ? `<p class="hint-line">${e(r.reason)}</p>` : ""}
      <div class="cx-cols">
        <div>${goKv([["State", `<span class="badge badge-${GO_STATE_CLS[r.state] || "muted"}">${e(r.state || "?")}</span> score ${e(r.score ?? 0)}${r.confirmed_by ? ` · confirmed by ${e(r.confirmed_by)}` : ""}`],
          ["Go version", e(r.go_version || "")], ["Format", e(`${(b.format || "").toUpperCase()} ${b.arch || ""} ${b.bits ? b.bits + "-bit" : ""} ${b.os || ""}`)],
          ["Main module", e(bi.path || "")], ["Module version", e((bi.main || {}).version || "")],
          ["Go build ID", e(r.go_build_id || "")], ["GNU build ID", e(b.gnu_build_id || "")],
          ["pclntab", pc.magic ? e(`${pc.magic} (Go ${pc.version_range}) · ${pc.nfunc} functions · ptr ${pc.ptr_size} · @0x${(pc.offset || 0).toString(16)}${pc.section ? " · " + pc.section : ""}`) : ""],
          ["moduledata", r.moduledata ? e(`${r.moduledata.layout} @0x${r.moduledata.offset.toString(16)}`) : ""],
          ["Traits", traits.length ? e(traits.join(" · ")) : ""],
          ["Duplicate", o.duplicate_of ? e(`same file as ${o.duplicate_of}`) : ""]])}</div>
        <div>${cxSummaryBox(o.code, o.sha256, "go")}</div>
      </div>
      ${(o.hidden_texts || []).length ? `<details class="disclose" open><summary>Texts that Garble had encrypted (${o.hidden_texts.length})</summary>
        <p class="hint-line">Rebuilt without running the program: only the code right before each use, on a simulated processor.</p>
        <table class="cases"><thead><tr><th>Text</th><th>Function</th><th>Given to</th></tr></thead><tbody>${o.hidden_texts.map((h) => `<tr>
          <td class="mono">${e(h.value)}</td><td class="mono">${e(h.function)}</td><td class="mono">${e(h.calls || "")}</td></tr>`).join("")}</tbody></table></details>` : ""}
      <details class="disclose"><summary>Identification evidence (${(r.evidence || []).length})</summary>
        <table class="cases"><thead><tr><th>Kind</th><th>Detail</th><th>Offset</th><th>Points</th><th></th></tr></thead><tbody>${ev}</tbody></table></details>
      <details class="disclose"><summary>GoReSym contrast</summary>${grHtml}</details>`;
}

function goDeps(o) {
  const bi = (o.result || {}).buildinfo || {};
  const e = (x) => escapeHtml(String(x));
  const deps = bi.deps || [];
  const settings = Object.entries(bi.settings || {});
  if (!deps.length && !settings.length) return '<p class="hint-line">No BuildInfo dependencies (stripped, very old Go, or removed).</p>';
  return `${deps.length ? `<table class="cases"><thead><tr><th>Module</th><th>Version</th><th>Replaced by</th><th>Sum</th></tr></thead><tbody>${
      deps.map((d) => `<tr><td class="mono">${e(d.path || "")}</td><td class="mono">${e(d.version || "")}</td>
        <td class="mono">${e(d.replace || "")}</td><td class="mono">${e(d.sum || "")}</td></tr>`).join("")}</tbody></table>` : ""}
    ${settings.length ? `<h4 class="formats-title">Build settings (${settings.length})</h4>${goKv(settings.map(([k, v]) => [k, e(v)]))}` : ""}`;
}

function goObjectTabs(o, i) {
  const sha = o.sha256 || "";
  const g = `go-${i}`;
  const c = o.code || {};
  const deps = ((o.result || {}).buildinfo || {}).deps || [];
  return innerTabs(g, [
    { id: "summary", label: "Summary", html: goSummary(o) },
    { id: "functions", label: c.functions_analyzed ? `Functions (${c.functions_analyzed})` : "Functions", html: cxSlot(c, sha, "go", "functions", g) },
    { id: "code", label: "Code", html: cxSlot(c, sha, "go", "code", g) },
    { id: "strings", label: c.strings ? `Strings (${c.strings})` : "Strings", html: cxSlot(c, sha, "go", "strings", g) },
    { id: "graph", label: "Call graph", html: cxSlot(c, sha, "go", "graph", g) },
    { id: "resources", label: cxResLabel(c), html: cxSlot(c, sha, "go", "resources", g) },
    { id: "caps", label: cxCapsLabel(c), html: cxSlot(c, sha, "go", "caps", g) },
    { id: "crypto", label: cxCryptoLabel(c), html: cxSlot(c, sha, "go", "crypto", g) },
    { id: "types", label: o.types ? `Types (${o.types.user_types})` : "Types",
      html: o.types ? `<div class="gt" data-gt-sha="${escapeHtml(sha)}" data-gt-group="${escapeHtml(g)}" data-gt-code="${cxOk(c) ? 1 : 0}"><p class="hint-line">Loading…</p></div>`
                    : '<p class="hint-line">No type information (GoReSym not provisioned or it refused the file, and no methods in the function table).</p>' },
    { id: "deps", label: deps.length ? `Dependencies (${deps.length})` : "Dependencies",
      html: goDeps(o) + (cxOk(c) ? `<h4 class="formats-title">Declared versus code found</h4>${cxSlot(c, sha, "go", "depscheck", g)}` : "") },
  ]);
}

function paneGo(g) {
  const objs = (g.objects || []).filter((o) => (o.result || {}).state !== "Not detected");
  const warn = (g.warnings || []).map((w) => `<div class="hint-line">⚠ ${escapeHtml(w)}</div>`).join("")
    + (g.notes || []).map((w) => `<div class="hint-line">ℹ ${escapeHtml(w)}</div>`).join("");
  const intro = `<p class="hint-line">Go Malware Intelligence — static: identification (BuildInfo, pclntab, moduledata,
    build IDs, runtime; contrasted with GoReSym), recovered function names, priority and pseudocode (Rizin + rz-ghidra).
    ${g.objects_scanned || 0} native object(s) checked, <b>${(g.counts || {}).go || 0}</b> Go binary(ies).</p>`;
  const body = objs.length === 1 ? goObjectTabs(objs[0], 0)
    : innerTabs("go-objs", objs.map((o, i) => ({ id: `o${i}`, label: `${o.label}`.slice(-48), status: (GO_STATE_CLS[(o.result || {}).state] === "bad" ? "bad" : "skip"),
        statusLabel: (o.result || {}).state || "", html: goObjectTabs(o, i) })));
  return `<div class="ml-pane">${intro}${warn}${body}</div>`;
}

// --- Code analysis explorer (Go subtabs + native "Code" tab) -----------------------
// Summaries travel with the case; the function list, strings, APIs and each
// function's pseudocode / disassembly are fetched from the API when shown.
const _cx = { data: {}, fn: {}, sel: {}, flt: {}, loading: {} };
const CX_CAT_CLS = { process: "bad", exec: "bad", credentials: "bad", capture: "bad", network: "warn", crypto: "warn",
                     persistence: "warn", privileges: "warn", antianalysis: "warn", transform: "muted", files: "muted", recon: "muted" };
const cxHex = (n) => (n == null ? "" : "0x" + Number(n).toString(16));
const cxTraits = (ts) => (ts || []).map((t) => `<span class="badge cg-trait">${escapeHtml(t)}</span>`).join(" ");
const cxCats = (cs) => (cs || []).map((c) => `<span class="badge badge-${CX_CAT_CLS[c] || "muted"}">${escapeHtml(c)}</span>`).join(" ");

function cxOk(c) { return c && c.sha256 && (c.status === "ok" || c.status === "partial"); }

function cxSlot(c, sha, mode, part, group) {
  if (!cxOk(c)) {
    const st = (c && c.status) || "not run";
    return `<p class="hint-line">Code analysis ${escapeHtml(st)}${c && c.detail ? ": " + escapeHtml(c.detail) : ""}.
      ${st === "unavailable" ? "Install Rizin + rz-ghidra from Diagnostics (Retry) and re-analyse the case." : ""}</p>`;
  }
  return `<div class="cx" data-cx-sha="${escapeHtml(sha)}" data-cx-mode="${escapeHtml(mode)}" data-cx-part="${part}"
    data-cx-group="${escapeHtml(group)}"><p class="hint-line">Loading…</p></div>`;
}

function cxResLabel(c) {
  const r = (c && c.resources) || {};
  const n = (r.embed_files || 0) + (r.certificates || 0) + (r.private_keys || 0) + (r.compressed || 0) + (r.scripts || 0);
  return n ? `Resources (${n})` : "Resources";
}

function cxResources(d) {
  const r = d.resources || {};
  const e = (x) => escapeHtml(String(x ?? ""));
  const sz = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
  const emb = (r.embed || []).map((fs) => `<h4 class="formats-title">go:embed file system <span class="hint-line">@${cxHex(fs.fs_va)} · ${fs.files.length} entr${fs.files.length === 1 ? "y" : "ies"}</span></h4>
    <table class="cases"><thead><tr><th>Name</th><th>Size</th><th>SHA-256</th><th></th></tr></thead><tbody>${fs.files.map((f) => `<tr>
      <td class="mono">${e(f.name)} ${f.kind && f.kind !== "data" ? `<span class="badge badge-${f.kind === "executable" || f.kind === "script" ? "warn" : "muted"}">${e(f.kind)}</span>` : ""}</td><td>${f.dir ? "dir" : sz(f.size)}</td><td class="mono">${e((f.sha256 || "").slice(0, 16))}</td>
      <td>${f.stored_path ? fileActions(f.stored_path) : ""}</td></tr>`).join("")}</tbody></table>`).join("");
  const certs = (r.certificates || []).map((c) => `<tr><td>${c.private ? '<span class="badge badge-bad">private key</span>' : `<span class="badge badge-muted">${e(c.type.toUpperCase())}</span>`} ${e(c.label)}</td>
      <td class="mono">${e(c.subject || "")}${c.issuer && c.issuer !== c.subject ? `<div class="hint-line">issuer ${e(c.issuer)}</div>` : c.self_signed ? '<div class="hint-line">self-signed</div>' : ""}</td>
      <td class="mono">${e(c.not_before ? `${c.not_before.slice(0, 10)} → ${(c.not_after || "").slice(0, 10)}` : "")}</td>
      <td class="mono">${cxHex(c.offset)}</td></tr>`).join("");
  const comp = (r.compressed || []).map((c) => `<tr><td>${e(c.type)}</td><td class="mono">${cxHex(c.offset)}</td><td>${sz(c.size)} → ${sz(c.decompressed_size)}</td>
      <td class="mono">${e(c.head)}</td><td>${c.stored_path ? fileActions(c.stored_path) : '<span class="hint-line">small: not extracted</span>'}</td></tr>`).join("");
  const scr = (r.scripts || []).map((c) => `<tr><td><span class="badge badge-${c.language === "Go template" ? "muted" : "warn"}">${e(c.language)}</span></td>
      <td class="mono">${cxHex(c.offset)}</td><td>${sz(c.size)}</td><td class="mono cx-small">${e(c.preview)}</td>
      <td>${c.stored_path ? fileActions(c.stored_path) : ""}</td></tr>`).join("");
  if (!emb && !certs && !comp && !scr) return '<p class="hint-line">No embedded files, scripts, certificates, keys or compressed data found.</p>';
  return `<p class="hint-line">Found statically in the binary. Embedded files and decompressed streams are analysed as nested children (Nested panel).</p>
    ${emb}
    ${certs ? `<h4 class="formats-title">Certificates and keys</h4><table class="cases"><thead><tr><th>Type</th><th>Subject</th><th>Validity</th><th>Offset</th></tr></thead><tbody>${certs}</tbody></table>` : ""}
    ${scr ? `<h4 class="formats-title">Scripts and templates in string literals</h4><p class="hint-line">Go keeps literals back to back: a run can carry neighbouring strings.</p><table class="cases"><thead><tr><th>Language</th><th>Offset</th><th>Size</th><th>Start</th><th></th></tr></thead><tbody>${scr}</tbody></table>` : ""}
    ${comp ? `<h4 class="formats-title">Compressed data</h4><table class="cases"><thead><tr><th>Format</th><th>Offset</th><th>Size</th><th>First bytes</th><th></th></tr></thead><tbody>${comp}</tbody></table>` : ""}`;
}

function cxCapsLabel(c) {
  const r = (c && c.resources) || {};
  return r.capabilities ? `Capabilities (${r.capabilities})` : "Capabilities";
}

const CX_SEV = { critical: "bad", high: "bad", medium: "warn", low: "muted", info: "muted" };

function cxCaps(d) {
  const c = d.capabilities || {};
  const e = (x) => escapeHtml(String(x ?? ""));
  if (c.error) return `<p class="bad-text">Capability analysis failed: ${e(c.error)}</p>`;
  const caps = c.capabilities || [];
  const capaNote = c.capa_available ? "contrasted with capa (same ATT&CK technique)"
    : c.capa_status === "running" ? "capa is still running in the background: the contrast is added when it ends — reopen the case then"
    : `capa ${c.capa_status === "skipped" ? "was skipped on this object" : c.capa_status === "cancelled" ? "was cancelled" : c.capa_status === "interrupted" ? "was interrupted (app restarted)" : "did not run on this object"}: no contrast`;
  const rows = caps.map((x, i) => `<details class="disclose cx-cap"${i < 3 ? " open" : ""}>
      <summary><span class="badge badge-${CX_SEV[x.severity] || "muted"}">${e(x.severity)}</span>
        <b>${e(x.name)}</b> <span class="mono hint-line">${e(x.attack)}</span>
        <span class="badge badge-${x.confidence === "high" ? "ok" : "warn"}">${e(x.confidence)} confidence</span>
        ${x.capa === null || x.capa === undefined ? "" : x.capa.length ? `<span class="badge badge-muted" title="${e(x.capa.join(", "))}">also capa</span>` : '<span class="badge badge-muted">not in capa</span>'}
        <span class="hint-line">${x.functions.length} function(s)</span></summary>
      <div class="cx-cap-body">${x.functions.map((f) => `<div class="cx-cap-fn">
          <button type="button" class="cx-link" data-cx-open="${f.addr}">${e(f.name)}</button>
          <span class="badge badge-${f.confidence === "high" ? "ok" : "warn"}">${e(f.confidence)}</span>
          <div class="cx-cap-ev">${f.evidence.map((v) => `<span class="badge badge-muted">${e(v.kind)}</span> <span class="mono">${e(v.detail)}</span>`).join("<br>")}</div>
        </div>`).join("")}</div></details>`).join("");
  const capaOnly = (c.capa_only || []).map((x) => `<div><span class="mono">${e(x.attack)}</span> <span class="hint-line">${e(x.name)}</span></div>`).join("");
  return `<p class="hint-line">A capability is only reported when the code supports it: a call to the right Go package or API plus at least one more
      independent signal (another call, a string that function uses, a static decryption). Reachability from an entry point raises the confidence.
      High-confidence capabilities that capa does not already report become findings. ${e(capaNote)}.</p>
    ${rows || '<p class="hint-line">No capability with enough correlated evidence.</p>'}
    ${capaOnly ? `<details class="disclose"><summary>Only in capa (${(c.capa_only || []).length})</summary><div class="cx-cap-body">${capaOnly}</div></details>` : ""}`;
}

function cxCryptoLabel(c) {
  const r = (c && c.resources) || {};
  return r.decrypted ? `Crypto (${r.decrypted} decrypted)` : r.crypto_algorithms ? `Crypto (${r.crypto_algorithms})` : "Crypto";
}

const CX_STATUS = { recovered: "ok", reconstructed: "bad", inferred: "warn", "not recoverable": "muted" };
const cxStatus = (s) => `<span class="badge badge-${CX_STATUS[s] || "muted"}" title="${escapeHtml({
  recovered: "read directly from the file", reconstructed: "computed statically from data in the file",
  inferred: "deduced from the evidence", "not recoverable": "the data needed is not in the file" }[s] || "")}">${escapeHtml(s)}</span>`;

function cxCrypto(d) {
  const c = d.crypto || {};
  const e = (x) => escapeHtml(String(x ?? ""));
  const byName = Object.fromEntries((d.functions || []).map((f) => [f.name, f.addr]));
  const fn = (n) => (byName[n] != null ? `<button type="button" class="cx-link" data-cx-open="${byName[n]}">${e(n)}</button>` : `<span class="mono">${e(n)}</span>`);
  if (c.error) return `<p class="bad-text">Crypto analysis failed: ${e(c.error)}</p>`;
  const algos = (c.algorithms || []).map((a) => `<tr><td><b>${e(a.algorithm)}</b></td><td>${(a.evidence || []).map((x) =>
      `<span class="badge badge-muted" title="${e(x.detail)}">${e(x.kind)}</span> <span class="hint-line">${e(x.detail)}</span>`).join("<br>")}</td></tr>`).join("");
  const plains = (c.plaintexts || []).map((p) => `<div class="cx-plain">
      <div>${cxStatus(p.status)} <b>${e(p.method)}</b> in ${fn(p.function)} <span class="hint-line">data @${cxHex(p.data_va)} · ${p.size} bytes${
        p.key_va ? ` · key @${cxHex(p.key_va)}` : ""}${p.nonce_va ? ` · nonce @${cxHex(p.nonce_va)}` : ""}${
        (p.layers || []).length ? ` · layers: ${e(p.layers.join(" → "))} (${p.wrapped_size} → ${p.size} bytes)` : ""}</span>
        ${p.stored_path ? fileActions(p.stored_path) : ""}</div>
      <pre class="cx-code">${p.text ? e(p.text) : e((p.hex || "").replace(/(..)/g, "$1 ").slice(0, 3000))}</pre></div>`).join("");
  const keys = (c.keys || []).map((k) => `<tr><td>${fn(k.function)}</td><td>${e(k.label)}</td><td class="mono">${e(k.hex)}</td>
      <td>${k.entropy}</td><td class="mono">${cxHex(k.va)}</td><td>${cxStatus(k.status)}</td></tr>`).join("");
  const funcs = (c.functions || []).map((f) => `<tr><td>${fn(f.name)}</td><td>${(f.algorithms || []).map(e).join(", ")}</td>
      <td>${(f.roles || []).map((r) => `<span class="badge badge-muted">${e(r)}</span>`).join(" ")}</td>
      <td class="mono">${(f.calls || []).slice(0, 4).map(e).join("<br>")}</td>
      <td class="mono cx-small">${f.path ? f.path.map(e).join(" → ") : '<span class="hint-line">not reached from an entry point</span>'}</td></tr>`).join("");
  const kdfs = (c.kdf || []).map((k) => `<tr><td>${fn(k.function)}</td><td>${e(k.parameters || k.kdf)}</td>
      <td class="mono">${e(k.password || (k.passwords || []).join(", "))}</td><td class="mono">${e(k.salt != null ? k.salt : (k.salts || []).join(", "))}</td>
      <td class="mono">${e(k.key || "")}</td><td>${cxStatus(k.status)} <span class="hint-line">${e(k.detail || "")}</span></td></tr>`).join("");
  const notes = (c.not_recoverable || []).map((n) => `<div>${cxStatus(n.status)} ${fn(n.function)} <span class="hint-line">— ${e(n.detail)}</span></div>`).join("");
  const consts = (c.constants || []).map((k) => `<tr><td>${e(k.algorithm)}</td><td class="mono">${e(k.constant)}</td>
      <td class="mono">${cxHex(k.offset)}</td><td class="mono">${cxHex(k.va)}</td></tr>`).join("");
  if (!algos && !plains && !keys && !funcs) return '<p class="hint-line">No cryptography found (no known constants, crypto packages or APIs, key material or decoding loops).</p>';
  return `<p class="hint-line">Static only: algorithms come from constants, Go packages and imports; decryption re-implements the algorithm on bytes read from the file (nothing of the sample runs).
      ${cxStatus("recovered")} read from the file · ${cxStatus("reconstructed")} computed statically · ${cxStatus("inferred")} deduced · ${cxStatus("not recoverable")} data missing.</p>
    ${plains ? `<h4 class="formats-title">Decrypted data</h4>${plains}` : ""}
    ${kdfs ? `<h4 class="formats-title">Key derivation (KDF)</h4><p class="hint-line">Password / salt candidates the function references; a key is kept only when it opens data the same code references.</p><table class="cases"><thead><tr><th>Function</th><th>KDF</th><th>Password</th><th>Salt</th><th>Derived key</th><th>Status</th></tr></thead><tbody>${kdfs}</tbody></table>` : ""}
    ${algos ? `<h4 class="formats-title">Algorithms</h4><table class="cases"><thead><tr><th>Algorithm</th><th>Evidence</th></tr></thead><tbody>${algos}</tbody></table>` : ""}
    ${funcs ? `<h4 class="formats-title">Functions using cryptography</h4><table class="cases"><thead><tr><th>Function</th><th>Algorithms</th><th>Role</th><th>Calls</th><th>Path from the entry point</th></tr></thead><tbody>${funcs}</tbody></table>` : ""}
    ${keys ? `<h4 class="formats-title">Key material</h4><table class="cases"><thead><tr><th>Used by</th><th>Looks like</th><th>Bytes</th><th>Entropy</th><th>Address</th><th></th></tr></thead><tbody>${keys}</tbody></table>` : ""}
    ${notes ? `<h4 class="formats-title">Not recoverable</h4>${notes}` : ""}
    ${consts ? `<details class="disclose"><summary>Constants (${(c.constants || []).length})</summary><table class="cases"><thead><tr><th>Algorithm</th><th>Constant</th><th>Offset</th><th>Address</th></tr></thead><tbody>${consts}</tbody></table></details>` : ""}`;
}

function cxDepsCheck(d) {
  const x = d.dependencies;
  if (!x) return '<p class="hint-line">Not available for this object.</p>';
  const e = (v) => escapeHtml(String(v));
  const per = x.functions_per_module || {};
  return `<p class="hint-line">Modules declared in BuildInfo against the packages that have functions in pclntab.
      A declared module with no code may be unused or renamed (Garble); code from an undeclared package may be vendored or copied in.</p>
    <table class="cases"><tbody>
      <tr><th>Declared, with code</th><td>${(x.with_code || []).map((m) => `<div class="mono">${e(m)} <span class="hint-line">${per[m] || 0} function(s)</span></div>`).join("") || "—"}</td></tr>
      <tr><th>Declared, no code found</th><td>${(x.without_code || []).map((m) => `<div class="mono">${e(m)}</div>`).join("") || "—"}</td></tr>
      <tr><th>Worth a look</th><td>${(x.notable || []).map((m) => `<div class="mono">${e(m.module)} <span class="hint-line">${e(m.why)}</span></div>`).join("") || "—"}</td></tr>
      <tr><th>Standard library that says what it can do</th><td>${(x.std_notable || []).map((m) => `<div class="mono">${e(m.package)} <span class="hint-line">${e(m.why)} · ${m.functions} function(s)</span></div>`).join("") || "—"}</td></tr>
      <tr><th>Code from undeclared packages</th><td>${(x.undeclared || []).map(([m, n]) => `<div class="mono">${e(m)} <span class="hint-line">${n} function(s)</span></div>`).join("") || "—"}</td></tr>
    </tbody></table>`;
}

function cxSummaryBox(c, sha, mode) {
  if (!c) return '<p class="hint-line">Code analysis did not run on this object (re-analyse the case).</p>';
  if (!cxOk(c)) return cxSlot(c, sha, mode, "summary", "");
  const e = (x) => escapeHtml(String(x));
  const lim = c.limits || {};
  const top = (c.top || []).map((f) => `<tr><td>${f.score}</td>
      <td><button type="button" class="cx-link" data-cx-open="${f.addr}" data-cx-sha="${e(sha)}" data-cx-mode="${e(mode)}">${e(f.name)}</button></td>
      <td>${cxCats(f.categories)}</td></tr>`).join("");
  return `${goKv([["Code analysis", `<span class="badge badge-${c.status === "ok" ? "ok" : "warn"}">${e(c.status)}</span> ${e(c.engine || "")} ${c.rizin ? "· " + e(c.rizin) : ""}${c.cached ? ' <span class="badge badge-muted" title="the same binary was analysed in another case: its result was reused">cached</span>' : ""}`],
      ["Functions", e(`${c.functions_analyzed || 0} analysed${c.functions_total ? ` of ${c.functions_total}` : ""}`)],
      ["Decompiled", e(`${c.decompiled || 0} (priority order)`)],
      ["Decompiler", c.decompiler ? (/deobfuscation on/.test(c.decompiler)
        ? `${e(c.decompiler.replace(/ \(deobfuscation on.*$/, ""))} <span class="badge badge-ok" title="${e(c.decompiler)}">deobfuscation on: ${e((/deobfuscation on: ([^ —)]+)/.exec(c.decompiler) || [])[1] || "")}</span>`
        : e(c.decompiler)) : e("rz-ghidra")],
      ["Strings", e(c.strings || 0)],
      ["Rust code", c.rust ? e(`author ${c.rust.author} · standard library ${c.rust.std}${Object.keys(c.rust.crates || {}).length ? " · crates " + Object.entries(c.rust.crates).map(([k, v]) => `${k} ${v}`).join(", ") : ""}${c.rust.library ? ` · other libraries ${c.rust.library}` : ""} · probably the author's, or templates compiled for him ${c.rust.unknown} (from the source paths of their panic locations and their place in the file; library code is not decompiled automatically)`) : ""],
      ["Imported APIs", c.apis ? e(c.apis) : ""],
      ["FLOSS tight (priority)", (c.resources || {}).floss_priority_tight != null ? e(`${c.resources.floss_priority_tight} tight string(s) from the priority functions (large file: FLOSS skipped them on the whole binary)`) : ""],
      ["Garble strings", (c.resources || {}).garble_strings ? e(`${c.resources.garble_strings} rebuilt by emulating their decoding closures (Strings tab)`) : ""],
      ["Time", e(`${c.elapsed_s || 0} s${c.extended ? " (extended past the budget while still producing)" : ""} · budget ${lim.budget_min || "?"}–${lim.max_min || "?"} min · ${lim.mem_mb || "?"} MB`)],
      ["Result file", /^[0-9a-f]{64}$/.test(String(sha)) ? `<span class="mono">code/${e(sha)}.${e(mode)}.json</span>
        <button class="btn btn-ghost btn-sm" data-download="code/${e(sha)}.${e(mode)}.json" title="Download the whole analysis result (functions, pseudocode, strings, APIs) as JSON">↓ JSON</button>
        <button class="btn btn-ghost btn-sm" data-reveal="code/${e(sha)}.${e(mode)}.json" title="Open the folder that holds it">📁 Folder</button>` : e("—")]])}
    ${(c.warnings || []).map((w) => `<div class="hint-line">⚠ ${e(w)}</div>`).join("")}
    ${top ? `<h4 class="formats-title">Look here first</h4><table class="cases"><thead><tr><th>Score</th><th>Function</th><th>Behaviour</th></tr></thead><tbody>${top}</tbody></table>` : ""}`;
}

function cxKey(caseId, sha, mode) { return `${caseId}|${sha}|${mode}`; }

async function cxLoad(caseId, sha, mode) {
  const k = cxKey(caseId, sha, mode);
  if (_cx.data[k]) return _cx.data[k];
  if (!_cx.loading[k]) {
    _cx.loading[k] = fetch(`/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}`)
      .then((r) => (r.ok ? r.json() : r.json().then((j) => Promise.reject(new Error(j.detail || r.status)))))
      .then((d) => { _cx.data[k] = d; return d; })
      .finally(() => { delete _cx.loading[k]; });
  }
  return _cx.loading[k];
}

async function cxLoadFn(caseId, sha, mode, addr, decompile) {
  const k = `${cxKey(caseId, sha, mode)}|${addr}`;
  if (_cx.fn[k] && !decompile) return _cx.fn[k];
  const url = `/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}/fn/${addr}${decompile ? "/decompile" : ""}`;
  const r = await fetch(url, decompile ? { method: "POST" } : {});
  const j = await r.json();
  if (!r.ok) throw new Error(j.detail || r.status);
  _cx.fn[k] = j;
  return j;
}

function cxFnRows(d, flt) {
  const q = (flt.q || "").toLowerCase();
  let fns = d.functions || [];
  if (flt.user) fns = fns.filter((f) => f.user);
  if (flt.cat) fns = fns.filter((f) => (f.categories || []).includes(flt.cat));
  if (q) fns = fns.filter((f) => (f.name || "").toLowerCase().includes(q) || cxHex(f.addr).includes(q));
  const shown = fns.slice(0, 600);
  return `<p class="hint-line">${fns.length} function(s)${fns.length > shown.length ? `, first ${shown.length} shown` : ""} — sorted by priority.</p>
    <div class="cx-scroll"><table class="cases cx-fns"><thead><tr><th>#</th><th>Function</th><th>Address</th><th>Score</th><th>Behaviour</th>
      <th title="bytes">Size</th><th title="basic blocks">Blocks</th><th>Callers</th><th>Callees</th><th>Strings</th><th></th></tr></thead><tbody>${
    shown.map((f) => `<tr class="cx-row" data-cx-open="${f.addr}">
      <td>${f.rank || ""}</td><td class="mono cx-name" title="${escapeHtml((f.reasons || []).join("\n"))}">${escapeHtml(f.name)}${f.origin && f.origin !== "unknown" ? ` <span class="badge badge-muted">${escapeHtml(f.origin)}</span>` : ""}</td>
      <td class="mono">${cxHex(f.addr)}</td><td>${f.score || 0}</td><td>${cxCats(f.categories)} ${cxTraits(f.traits)}</td>
      <td>${f.size || ""}</td><td>${f.blocks || ""}</td><td>${f.callers || 0}</td><td>${f.callees || 0}</td><td>${f.strings || 0}</td>
      <td>${f.decompiled ? '<span class="badge badge-ok" title="pseudocode ready">C</span>' : ""}</td></tr>`).join("")}</tbody></table></div>`;
}

function cxFunctions(k, d) {
  const flt = _cx.flt[k] || (_cx.flt[k] = { q: "", cat: "", user: true });
  const cats = [...new Set((d.functions || []).flatMap((f) => f.categories || []))].sort();
  return `<div class="cx-toolbar">
      <input type="search" class="cx-q" placeholder="Filter by name or address" value="${escapeHtml(flt.q)}">
      <select class="cx-cat"><option value="">all behaviours</option>${cats.map((c) => `<option${c === flt.cat ? " selected" : ""}>${escapeHtml(c)}</option>`).join("")}</select>
      <label class="hint-line"><input type="checkbox" class="cx-user"${flt.user ? " checked" : ""}> program code only</label>
    </div><div class="cx-batch"></div><div class="cx-fnlist">${cxFnRows(d, flt)}</div>`;
}

function cxHighlightC(code) {
  const re = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|\b(0x[0-9a-fA-F]+|\d+)\b|\b(if|else|while|for|do|return|goto|break|continue|switch|case|default|sizeof)\b|\b(void|char|short|int|long|unsigned|signed|bool|float|double|struct|union|const|code|undefined\d*|u?int\d+_t|size_t|byte|uchar|ushort|uint|ulong)\b/g;
  let out = "", last = 0, m;
  while ((m = re.exec(code))) {
    out += escapeHtml(code.slice(last, m.index));
    const cls = m[1] ? "tk-com" : m[2] ? "tk-str" : m[3] ? "tk-num" : m[4] ? "tk-kw" : "tk-ty";
    out += `<span class="${cls}">${escapeHtml(m[0])}</span>`;
    last = re.lastIndex;
  }
  return out + escapeHtml(code.slice(last));
}

function cxDisasm(ops) {
  if (!ops || !ops.length) return '<p class="hint-line">No disassembly kept for this function (press “Decompile now” to fetch it).</p>';
  return `<pre class="cx-code">${ops.map((o) => {
    const t = o.type || "";
    const cls = /call/.test(t) ? "da-call" : /jmp|cjmp/.test(t) ? "da-jmp" : /ret/.test(t) ? "da-ret" : "";
    return `<span class="da-off">${cxHex(o.offset).padEnd(12)}</span><span class="da-bytes">${escapeHtml((o.bytes || "").slice(0, 20).padEnd(21))}</span><span class="${cls}">${escapeHtml(o.disasm || "")}</span>`;
  }).join("\n")}</pre>`;
}

function cxFnLinks(list, emptyText) {
  if (!list.length) return `<p class="hint-line">${emptyText}</p>`;
  return `<div class="cx-scroll cx-small">${list.map((x) => x.addr != null
    ? `<div><button type="button" class="cx-link" data-cx-open="${x.addr}">${escapeHtml(x.name)}</button></div>`
    : `<div class="mono">${escapeHtml(x.name)}</div>`).join("")}</div>`;
}

function cxFnView(k, d, f) {
  const e = (x) => escapeHtml(String(x));
  const dec = f.decompiled || {};
  const known = new Set((f.callees || []).map((c) => c.name));
  const ext = (f.callee_names || []).filter((n) => !known.has(n)).map((n) => ({ name: n }));
  const pseudo = dec.status === "ok"
    ? `<pre class="cx-code">${cxHighlightC(dec.code || "")}</pre>`
    : `<p class="hint-line">${dec.status === "failed" ? `Not decompiled: ${e(dec.detail || "")}` : e(f.decompile_note || "Not decompiled in the automatic pass.")}</p>
       <button type="button" class="btn btn-ghost btn-sm" data-cx-decompile="${f.addr}">Decompile now</button>`;
  return `<div class="cx-fnhead">
      <div><span class="mono cx-title">${e(f.name)}</span> <span class="hint-line">${f.file ? `<span class="mono">${e(f.file.split("/").slice(-2).join("/"))}${f.line ? `:${f.line}` : ""}</span> · ` : ""}${cxHex(f.addr)} · ${f.size || 0} bytes · ${f.blocks || 0} blocks
        · complexity ${f.complexity ?? "?"}${f.loops ? ` · ${f.loops} loop(s)` : ""}${f.xor_ops ? ` · ${f.xor_ops} XOR` : ""} · score ${f.score || 0} (#${f.rank || "?"})</span></div>
      <div>${cxCats(f.categories)} ${cxTraits(f.traits)} ${(f.reasons || []).map((r) => `<span class="hint-line">· ${e(r)}</span>`).join(" ")}</div>
      ${(f.spawns || []).length ? `<div class="hint-line">launches goroutine(s): ${f.spawns.map((x) => `<button type="button" class="cx-link" data-cx-open="${x.addr}">${e(x.name)}</button>`).join(" ")}</div>` : ""}
      ${(f.interface_targets || []).length ? `<div class="hint-line">interface call(s) resolved from the itab it loads: ${f.interface_targets.map((x) => `<button type="button" class="cx-link" data-cx-open="${x.addr}">${e(x.name)}</button>`).join(" ")}</div>` : ""}
      ${(f.closure_targets || []).length ? `<div class="hint-line">func value / closure call(s) resolved from the funcval it loads: ${f.closure_targets.map((x) => `<button type="button" class="cx-link" data-cx-open="${x.addr}">${e(x.name)}</button>`).join(" ")}</div>` : ""}
      ${f.indirect_calls ? `<div class="hint-line">${f.indirect_calls} indirect call(s) whose target is computed at run time${(f.interface_targets || []).length || (f.closure_targets || []).length ? " (see the resolved targets above)" : ": not resolved statically"}</div>` : ""}
    </div>
    <div class="cx-split">
      <div><h4 class="formats-title">Pseudocode <span class="hint-line">rz-ghidra${dec.on_demand ? " · on demand" : ""}</span></h4>${pseudo}</div>
      <div><h4 class="formats-title">Disassembly <span class="hint-line">Rizin</span></h4>${cxDisasm(f.ops)}</div>
    </div>
    <div class="cx-cols3">
      <div><h4 class="formats-title">Called by (${(f.callers || []).length})</h4>${cxFnLinks(f.callers || [], "No callers found (entry point, callback or indirect call).")}</div>
      <div><h4 class="formats-title">Calls (${(f.callees || []).length + ext.length})</h4>${cxFnLinks([...(f.callees || []), ...ext], "No direct calls.")}</div>
      <div><h4 class="formats-title">Strings (${(f.strings || []).length + (f.floss || []).length})</h4>${(f.strings || []).length || (f.floss || []).length
        ? `<div class="cx-scroll cx-small">${(f.strings || []).map((s) => `<div class="mono" title="${cxHex(s.addr)}">${e(s.value)}</div>`).join("")}${
            (f.floss || []).map((s) => `<div class="mono" title="FLOSS ${e(s.kind)} string"><span class="badge badge-warn">FLOSS ${e(s.kind)}</span> ${e(s.value)}</div>`).join("")}</div>`
        : '<p class="hint-line">No strings referenced.</p>'}</div>
    </div>`;
}

function cxCode(k, d) {
  const sel = _cx.sel[k] ?? ((d.functions || [])[0] || {}).addr;
  const opts = (d.functions || []).slice(0, 400).map((f) =>
    `<option value="${f.addr}"${f.addr === sel ? " selected" : ""}>#${f.rank} ${escapeHtml(f.name)} (${f.score})</option>`).join("");
  return `<div class="cx-toolbar"><select class="cx-pick">${opts}</select>
      <span class="hint-line">pick a function, or open one from Functions / Strings${d.apis && d.apis.length ? " / APIs" : ""}</span></div>
    <div class="cx-fn" data-cx-addr="${sel ?? ""}"><p class="hint-line">Loading…</p></div>`;
}

function cxStrings(k, d) {
  const flt = _cx.flt[k + "|s"] || (_cx.flt[k + "|s"] = { q: "" });
  const q = flt.q.toLowerCase();
  const byName = Object.fromEntries((d.functions || []).map((f) => [f.name, f.addr]));
  const all = (d.strings || []).filter((s) => !q || (s.value || "").toLowerCase().includes(q) || (s.function || "").toLowerCase().includes(q));
  const shown = all.slice(0, 1500);
  return `<div class="cx-toolbar"><input type="search" class="cx-sq" placeholder="Filter strings" value="${escapeHtml(flt.q)}"></div>
    ${d.floss_priority ? '<div class="cx-ffloss"></div>' : ""}
    <div class="cx-slist"><p class="hint-line">${all.length} string(s) referenced by the analysed code${all.length > shown.length ? `, first ${shown.length} shown` : ""}.</p>
    <div class="cx-scroll"><table class="cases"><thead><tr><th>String</th><th>Used in</th><th>Source</th><th>Address</th></tr></thead><tbody>${
      shown.map((s) => `<tr><td class="mono">${escapeHtml(s.value)}</td>
        <td>${byName[s.function] != null ? `<button type="button" class="cx-link" data-cx-open="${byName[s.function]}">${escapeHtml(s.function)}</button>` : escapeHtml(s.function || "")}</td>
        <td><span class="badge badge-${s.source && s.source !== "code" ? "warn" : "muted"}">${escapeHtml(s.source || "code")}</span></td>
        <td class="mono">${cxHex(s.addr)}</td></tr>`).join("")}</tbody></table></div></div>`;
}

function cxApis(k, d) {
  const byName = Object.fromEntries((d.functions || []).map((f) => [f.name, f.addr]));
  const apis = d.apis || [];
  if (!apis.length) return '<p class="hint-line">No import table (static binary, or imports resolved at run time).</p>';
  return `<p class="hint-line">${apis.length} imported function(s); the ones linked to a behaviour come first.</p>
    <div class="cx-scroll"><table class="cases"><thead><tr><th>Library</th><th>Function</th><th>Behaviour</th><th>Called from</th></tr></thead><tbody>${
    apis.map((a) => `<tr><td class="mono">${escapeHtml(a.lib || "")}</td><td class="mono">${escapeHtml(a.name)}${a.ordinal && !a.name ? "#" + a.ordinal : ""}</td>
      <td>${cxCats(a.categories)}</td><td>${(a.used_by || []).slice(0, 8).map((n) => byName[n] != null
        ? `<button type="button" class="cx-link" data-cx-open="${byName[n]}">${escapeHtml(n)}</button>` : escapeHtml(n)).join(" ")}${
        (a.used_by || []).length > 8 ? ` <span class="hint-line">+${a.used_by.length - 8}</span>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
}

async function cxRenderFn(el, caseId, sha, mode, addr, decompile) {
  const k = cxKey(caseId, sha, mode);
  const box = el.querySelector(".cx-fn");
  if (!box || addr == null || addr === "") { if (box) box.innerHTML = '<p class="hint-line">No functions.</p>'; return; }
  box.innerHTML = `<p class="hint-line">${decompile ? "Decompiling… (Rizin + rz-ghidra; this can take a while)" : "Loading…"}</p>`;
  try {
    const f = await cxLoadFn(caseId, sha, mode, addr, decompile);
    box.innerHTML = cxFnView(k, _cx.data[k], f);
    box.querySelectorAll("[data-cx-decompile]").forEach((b) => b.addEventListener("click", () =>
      cxRenderFn(el, caseId, sha, mode, Number(b.getAttribute("data-cx-decompile")), true)));
    cxWireOpen(box, caseId, sha, mode, el.getAttribute("data-cx-group"));
  } catch (err) {
    box.innerHTML = `<p class="bad-text">${escapeHtml(String(err.message || err))}</p>`;
  }
}

function cxOpen(caseId, sha, mode, group, addr) {
  const k = cxKey(caseId, sha, mode);
  _cx.sel[k] = Number(addr);
  const root = document.getElementById("comp-body") || document;
  const tab = group && root.querySelector(`.itab[data-itab-group="${CSS.escape(group)}"][data-itab="code"]`);
  if (tab) tab.click();
  root.querySelectorAll(`.cx[data-cx-part="code"][data-cx-sha="${CSS.escape(sha)}"][data-cx-mode="${CSS.escape(mode)}"]`).forEach((el) => {
    const pick = el.querySelector(".cx-pick");
    if (pick) pick.value = String(addr);
    cxRenderFn(el, caseId, sha, mode, Number(addr));
    el.scrollIntoView({ block: "nearest" });
  });
}

function cxWireOpen(scope, caseId, sha, mode, group) {
  scope.querySelectorAll("[data-cx-open]").forEach((b) => b.addEventListener("click", () =>
    cxOpen(caseId, sha, mode, group, b.getAttribute("data-cx-open"))));
}

// FLOSS's automatic run skips tight strings (they emulate every tight loop: minutes to
// hours); the code analysis ran them on its priority functions. "Deep FLOSS" runs them on
// every function in the background with NO time limit; it can be cancelled.
async function cxFullFloss(el, caseId, sha, mode, d, onDone) {
  const box = el.querySelector(".cx-ffloss");
  if (!box) return;
  const url = `/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}/floss-full`;
  const fp = d.floss_priority || {};
  const ago = (t) => { const s = Math.max(0, Math.round(Date.now() / 1000 - t)); return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`; };
  const draw = (st) => {
    if (st.state === "running") {
      box.innerHTML = st.waiting
        ? `<div class="hint-line"><span class="spin">●</span> Deep FLOSS is <b>waiting</b>: another FLOSS / capa job is running, and they use a lot of memory, so one runs at a time (${escapeHtml(st.detail || "")}). It starts on its own.
        <button class="btn btn-ghost btn-sm cx-ffcancel" type="button">Cancel</button></div>`
        : `<div class="hint-line"><span class="spin">●</span> Deep FLOSS running in the background — tight strings on every function, no time limit — for <b>${ago(st.started)}</b>${st.progress ? ` · <b>${escapeHtml(st.progress)}</b>` : ""}. You can leave this tab; new strings land in Strings when it ends.
        <button class="btn btn-ghost btn-sm cx-ffcancel" type="button">Cancel</button></div>`;
      const c = box.querySelector(".cx-ffcancel");
      c.addEventListener("click", async () => {
        c.disabled = true;
        try { await fetch(`${url}/cancel`, { method: "POST" }); } catch (_) { /* polled */ }
      });
      return;
    }
    const took = st.duration_s ? ` in ${Math.floor(st.duration_s / 60)}m ${String(Math.round(st.duration_s % 60)).padStart(2, "0")}s` : "";
    const last = st.state === "completed" ? ` · Deep FLOSS done${took}: <b>${st.added}</b> new string(s)`
      : st.state === "failed" ? ` · Deep FLOSS failed: ${escapeHtml(st.error || "")}`
      : st.state === "cancelled" ? ` · Deep FLOSS cancelled${took}`
      : st.state === "interrupted" ? " · Deep FLOSS interrupted (app restarted)" : "";
    const prio = fp.status === "background"
      ? `<span class="spin">●</span> FLOSS tight strings on the ${fp.functions || 0} priority function(s) are running in the <b>background</b> (${escapeHtml(fp.task_id || "")} in Tasks); they land here and in IOCs when it ends — reopen the case then.`
      : fp.status === "interrupted"
      ? `FLOSS tight strings on the ${fp.functions || 0} priority function(s) were interrupted: the app restarted while they ran in the background. Re-run the analysis, or Deep FLOSS.`
      : `FLOSS tight strings ran on the ${fp.functions || 0} priority function(s) only (${fp.strings || 0} found${fp.background ? ", in the background" : ""}); the automatic run skips them on the whole binary.`;
    box.innerHTML = `<div class="hint-line">${prio}${last}
      ${st.state === "completed" ? "" : '<button class="btn btn-ghost btn-sm cx-ffrun" type="button" title="Tight strings on every function, no time limit">Deep FLOSS…</button>'}</div>`;
    const b = box.querySelector(".cx-ffrun");
    if (b) b.addEventListener("click", async () => {
      const go = await showModal("Deep FLOSS",
        `<p>Runs FLOSS with <b>tight strings on every function</b>: strings built encrypted on the stack and decrypted in a tight loop inside the same function. FLOSS has to find and emulate every such loop.</p>
         <p><b>It can take a long time — from minutes to hours</b> on large, code-dense binaries (Go, Rust, Delphi, big C++), and it has <b>no time limit</b>: it runs until it ends or you cancel it. It uses one CPU core and a fair amount of memory.</p>
         <p>It runs in the background: you can leave this tab and keep working. The new strings are added to Strings and to their function, and the result is cached for this file.</p>`,
        [{ label: "Cancel", value: false }, { label: "Run Deep FLOSS", value: true, primary: true }]);
      if (!go) return;
      b.disabled = true;
      const r = await fetch(url, { method: "POST" });
      const j = await r.json();
      if (!r.ok) { box.innerHTML = `<p class="bad-text">${escapeHtml(j.detail || String(r.status))}</p>`; return; }
      poll(true);
    });
  };
  const poll = async (was) => {
    if (!box.isConnected) return;
    let st;
    try { st = await (await fetch(url)).json(); } catch (_) { return; }
    if (!box.isConnected) return;
    if (was && st.state === "completed") await onDone();
    draw(st);
    if (st.state === "running") setTimeout(() => poll(true), 5000);
  };
  poll(false);
}

// "Decompile all" runs on the server in the background: the tab can be left and
// re-opened (the job keeps going, its state is polled while this list is shown).
async function cxBatch(el, caseId, sha, mode, onProgress) {
  const box = el.querySelector(".cx-batch");
  if (!box) return;
  const url = `/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}/decompile-all`;
  let lastDone = -1;
  const draw = (st) => {
    const p = st.pending || {}, running = st.state === "running" || st.state === "cancelling";
    const pct = st.total ? Math.round(100 * (st.done || 0) / st.total) : 0;
    box.innerHTML = running
      ? `<div class="hint-line"><span class="spin">●</span> Decompiling in the background: <b>${st.done || 0} / ${st.total}</b>
          (${st.ok || 0} ok${st.failed ? `, ${st.failed} failed` : ""})${st.current ? ` · now ${escapeHtml(st.current.join(", "))}` : ""}
          — you can leave this tab. <button class="btn btn-small cx-bcancel"${st.state === "cancelling" ? " disabled" : ""}>${st.state === "cancelling" ? "Stopping…" : "Stop"}</button></div>
         <div class="cx-bprog"><div style="width:${pct}%"></div></div>`
      : `<div class="hint-line">${p.large ? `<button class="btn btn-small cx-ball" data-which="large">Decompile the ${p.large} large function(s)</button> ` : ""}${
          p.all ? `<button class="btn btn-small cx-ball" data-which="all">Decompile all ${p.all} without pseudocode</button> ` : ""}${
          !p.large && !p.all ? "Every program function has pseudocode." : "Runs in the background (one Rizin session per 5 functions); results appear as they land."}${
          st.state === "completed" && st.total ? ` · last run: ${st.ok} decompiled${st.failed ? `, ${st.failed} failed` : ""}` : ""}${
          st.state === "cancelled" ? " · last run stopped" : ""}${st.state === "interrupted" ? " · last run interrupted (app restarted)" : ""}${
          st.state === "failed" ? ` · last run failed: ${escapeHtml(st.error || "")}` : ""}</div>`;
    box.querySelectorAll(".cx-ball").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true;
      const r = await fetch(`${url}?which=${b.getAttribute("data-which")}`, { method: "POST" });
      const j = await r.json();
      if (!r.ok) { box.innerHTML = `<p class="bad-text">${escapeHtml(j.detail || String(r.status))}</p>`; return; }
      poll();
    }));
    const c = box.querySelector(".cx-bcancel");
    if (c) c.addEventListener("click", async () => { c.disabled = true; await fetch(url, { method: "DELETE" }); });
  };
  const poll = async () => {
    if (!box.isConnected) return;
    let st;
    try { st = await (await fetch(url)).json(); } catch (_) { return; }
    if (!box.isConnected) return;
    if ((st.done || 0) !== lastDone && lastDone >= 0) await onProgress();
    lastDone = st.done || 0;
    draw(st);
    if (st.state === "running" || st.state === "cancelling") setTimeout(poll, 4000);
  };
  poll();
}

async function cxRender(el, caseId) {
  const sha = el.getAttribute("data-cx-sha"), mode = el.getAttribute("data-cx-mode");
  const part = el.getAttribute("data-cx-part"), group = el.getAttribute("data-cx-group");
  const k = cxKey(caseId, sha, mode);
  let d;
  try { d = await cxLoad(caseId, sha, mode); } catch (err) {
    el.innerHTML = `<p class="bad-text">Could not load the code analysis: ${escapeHtml(String(err.message || err))}</p>`;
    return;
  }
  if (part === "functions") {
    el.innerHTML = cxFunctions(k, d);
    const flt = _cx.flt[k];
    const redraw = () => { el.querySelector(".cx-fnlist").innerHTML = cxFnRows(d, flt); cxWireOpen(el.querySelector(".cx-fnlist"), caseId, sha, mode, group); };
    el.querySelector(".cx-q").addEventListener("input", (ev) => { flt.q = ev.target.value; redraw(); });
    el.querySelector(".cx-cat").addEventListener("change", (ev) => { flt.cat = ev.target.value; redraw(); });
    el.querySelector(".cx-user").addEventListener("change", (ev) => { flt.user = ev.target.checked; redraw(); });
    cxWireOpen(el, caseId, sha, mode, group);
    cxBatch(el, caseId, sha, mode, async () => {          // reload the list when the background job lands functions
      delete _cx.data[k];
      Object.keys(_cx.fn).filter((x) => x.startsWith(k + "|")).forEach((x) => delete _cx.fn[x]);
      d = await cxLoad(caseId, sha, mode);
      if (el.isConnected) redraw();
    });
  } else if (part === "code") {
    el.innerHTML = cxCode(k, d);
    el.querySelector(".cx-pick").addEventListener("change", (ev) => { _cx.sel[k] = Number(ev.target.value); cxRenderFn(el, caseId, sha, mode, Number(ev.target.value)); });
    cxRenderFn(el, caseId, sha, mode, el.querySelector(".cx-fn").getAttribute("data-cx-addr"));
  } else if (part === "strings") {
    el.innerHTML = cxStrings(k, d);
    el.querySelector(".cx-sq").addEventListener("input", (ev) => {
      _cx.flt[k + "|s"].q = ev.target.value;
      const tmp = document.createElement("div");
      tmp.innerHTML = cxStrings(k, d);
      el.querySelector(".cx-slist").replaceWith(tmp.querySelector(".cx-slist"));
      cxWireOpen(el.querySelector(".cx-slist"), caseId, sha, mode, group);
    });
    cxWireOpen(el, caseId, sha, mode, group);
    cxFullFloss(el, caseId, sha, mode, d, async () => {       // new strings landed: reload this view
      delete _cx.data[k];
      Object.keys(_cx.fn).filter((x) => x.startsWith(k + "|")).forEach((x) => delete _cx.fn[x]);
      if (el.isConnected) cxRender(el, caseId);
    });
  } else if (part === "apis") {
    el.innerHTML = cxApis(k, d);
    cxWireOpen(el, caseId, sha, mode, group);
  } else if (part === "resources") {
    el.innerHTML = cxResources(d);
    wireFileActions(el, caseId);
  } else if (part === "caps") {
    el.innerHTML = cxCaps(d);
    cxWireOpen(el, caseId, sha, mode, group);
  } else if (part === "crypto") {
    el.innerHTML = cxCrypto(d);
    cxWireOpen(el, caseId, sha, mode, group);
    wireFileActions(el, caseId);
  } else if (part === "depscheck") {
    el.innerHTML = cxDepsCheck(d);
  } else if (part === "graph") {
    cgRender(el, caseId, sha, mode, group);
  }
}


// --- Call graph + CFG (SVG, layered layout; no external library) -------------------
const _cg = { data: {}, center: {}, cfg: {} };

async function cgLoad(caseId, sha, mode) {
  const k = cxKey(caseId, sha, mode);
  if (_cg.data[k]) return _cg.data[k];
  const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}/graph`);
  const j = await r.json();
  if (!r.ok) throw new Error(j.detail || r.status);
  j.byId = new Map(j.nodes.map((n) => [String(n.id), n]));
  j.out = new Map(); j.in = new Map();
  j.edges.forEach((e) => {
    const a = String(e.from), b = String(e.to);
    (j.out.get(a) || j.out.set(a, []).get(a)).push(e);
    (j.in.get(b) || j.in.set(b, []).get(b)).push(e);
  });
  _cg.data[k] = j;
  return j;
}

function cgShort(name, n) {
  name = String(name || "");
  return name.length > n ? "…" + name.slice(-(n - 1)) : name;
}

function cgEgo(g, center, depth) {
  // columns: callers (depth..1), center, callees (1..depth); at most 12 per column
  const cols = [[String(center)]];
  const seen = new Set(cols[0]);
  const step = (frontier, dir) => {
    const next = [];
    frontier.forEach((id) => ((dir < 0 ? g.in : g.out).get(id) || []).forEach((e) => {
      const o = String(dir < 0 ? e.from : e.to);
      if (!seen.has(o)) { seen.add(o); next.push(o); }
    }));
    return next;
  };
  let left = [String(center)], right = [String(center)];
  const L = [], R = [];
  for (let d = 0; d < depth; d++) {
    left = step(left, -1); right = step(right, 1);
    if (left.length) L.unshift(left); if (right.length) R.push(right);
  }
  return [...L, ...cols, ...R].map((c) => ({ ids: c.slice(0, 12), more: Math.max(0, c.length - 12) }));
}

function cgEgoSvg(g, center, depth) {
  const cols = cgEgo(g, center, depth);
  const W = 230, H = 34, GX = 70, GY = 12, PAD = 10;
  const pos = new Map();
  const maxRows = Math.max(...cols.map((c) => c.ids.length + (c.more ? 1 : 0)));
  const height = PAD * 2 + maxRows * (H + GY);
  cols.forEach((c, ci) => {
    const n = c.ids.length + (c.more ? 1 : 0);
    const y0 = PAD + (height - PAD * 2 - n * (H + GY)) / 2;
    c.ids.forEach((id, ri) => pos.set(id, { x: PAD + ci * (W + GX), y: y0 + ri * (H + GY) }));
    if (c.more) c.moreAt = { x: PAD + ci * (W + GX), y: y0 + c.ids.length * (H + GY) };
  });
  const width = PAD * 2 + cols.length * (W + GX) - GX;
  let edges = "";
  g.edges.forEach((e) => {
    const a = pos.get(String(e.from)), b = pos.get(String(e.to));
    if (!a || !b || a.x === b.x) return;
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
    if (x2 < x1) return;
    const mx = (x1 + x2) / 2;
    edges += `<path class="cg-edge${e.kind === "goroutine" ? " cg-go" : e.kind === "interface" || e.kind === "closure" ? " cg-if" : ""}" d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" marker-end="url(#cg-arrow)"/>`;
  });
  let boxes = "";
  pos.forEach((p, id) => {
    const n = g.byId.get(id) || { name: id };
    const cls = ["cg-node", id === String(center) ? "is-center" : "", n.external ? "is-ext" : "",
      (n.categories || []).length ? `cat-${CX_CAT_CLS[n.categories[0]] || "muted"}` : ""].join(" ");
    const tags = [...(n.categories || []), ...(n.traits || []).filter((t) => t !== "library")].slice(0, 3).join(" · ");
    boxes += `<g class="${cls}" data-cg-node="${escapeHtml(id)}" transform="translate(${p.x},${p.y})">
      <title>${escapeHtml(n.name)}${tags ? "\n" + escapeHtml(tags) : ""}${n.score ? `\nscore ${n.score}` : ""}</title>
      <rect width="${W}" height="${H}" rx="6"/>
      <text x="8" y="14" class="cg-name">${escapeHtml(cgShort(n.name, 34))}</text>
      <text x="8" y="27" class="cg-tags">${escapeHtml(tags || (n.external ? "library" : ""))}</text></g>`;
  });
  cols.forEach((c) => { if (c.more) boxes += `<text x="${c.moreAt.x + 8}" y="${c.moreAt.y + 20}" class="cg-tags">+${c.more} more</text>`; });
  return `<svg class="cg-svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
    <defs><marker id="cg-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="cg-arrowhead"/></marker></defs>
    ${edges}${boxes}</svg>`;
}

function cgCfgSvg(cfg, entry) {
  const blocks = cfg.blocks || [];
  if (!blocks.length) return '<p class="hint-line">No basic blocks.</p>';
  const by = new Map(blocks.map((b) => [b.addr, b]));
  const layer = new Map();
  const start = by.has(entry) ? entry : blocks[0].addr;
  layer.set(start, 0);
  const q = [start];
  while (q.length) {
    const u = q.shift();
    (cfg.edges || []).filter((e) => e.from === u).forEach((e) => {
      if (!layer.has(e.to)) { layer.set(e.to, layer.get(u) + 1); q.push(e.to); }
    });
  }
  let maxL = Math.max(...layer.values());
  blocks.forEach((b) => { if (!layer.has(b.addr)) layer.set(b.addr, ++maxL); });
  const rows = [];
  blocks.forEach((b) => { const l = layer.get(b.addr); (rows[l] = rows[l] || []).push(b); });
  const W = 300, LH = 14, GX = 30, GY = 40, PAD = 14, SHOW = 7;
  const hOf = (b) => 22 + LH * Math.min(SHOW + 1, (b.ops || []).length || 1);
  const pos = new Map();
  let y = PAD, width = 0;
  rows.forEach((r) => {
    if (!r) return;
    r.sort((a, b) => a.addr - b.addr);
    const h = Math.max(...r.map(hOf));
    r.forEach((b, i) => pos.set(b.addr, { x: PAD + i * (W + GX), y, h: hOf(b) }));
    width = Math.max(width, PAD * 2 + r.length * (W + GX) - GX);
    y += h + GY;
  });
  const height = y - GY + PAD + 20;
  width += 40;
  let edges = "";
  (cfg.edges || []).forEach((e) => {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) return;
    const cls = `cg-edge cfg-${e.kind}`;
    if (b.y > a.y) {
      const x1 = a.x + W / 2 + (e.kind === "fail" ? 40 : e.kind === "jump" ? -40 : 0), y1 = a.y + a.h;
      const x2 = b.x + W / 2, y2 = b.y;
      edges += `<path class="${cls}" d="M${x1},${y1} C${x1},${y1 + 25} ${x2},${y2 - 25} ${x2},${y2}" marker-end="url(#cfg-arrow)"/>`;
    } else {                                               // back edge: loop, drawn around the right side
      const x1 = a.x + W, y1 = a.y + a.h - 8, x2 = b.x + W, y2 = b.y + 8, bend = Math.max(x1, x2) + 30;
      edges += `<path class="${cls} cfg-back" d="M${x1},${y1} C${bend},${y1} ${bend},${y2} ${x2},${y2}" marker-end="url(#cfg-arrow)"/>`;
    }
  });
  let boxes = "";
  blocks.forEach((b) => {
    const p = pos.get(b.addr);
    const ops = b.ops || [];
    const lines = ops.slice(0, SHOW).map((o, i) => `<text x="8" y="${30 + i * LH}" class="cfg-op">${escapeHtml(cgShort(o.disasm || "", 44))}</text>`).join("");
    const more = ops.length > SHOW ? `<text x="8" y="${30 + SHOW * LH}" class="cg-tags">… ${b.ninstr - SHOW} more</text>` : "";
    boxes += `<g transform="translate(${p.x},${p.y})" class="cfg-block"><rect width="${W}" height="${p.h}" rx="5"/>
      <text x="8" y="14" class="cg-tags">${cxHex(b.addr)} · ${b.ninstr} instr.</text>${lines}${more}</g>`;
  });
  return `<svg class="cg-svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
    <defs><marker id="cfg-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="cg-arrowhead"/></marker></defs>
    ${edges}${boxes}</svg>`;
}

function cgPaths(g) {
  const nm = (id) => (g.byId.get(String(id)) || { name: String(id) }).name;
  if (!g.paths.length) return '<p class="hint-line">No function with a sensitive behaviour (network, execution, injection, persistence, crypto).</p>';
  return g.paths.map((p) => p.path
    ? `<div class="cg-path">${p.path.map((id) => `<button type="button" class="cx-link" data-cg-go="${escapeHtml(String(id))}">${escapeHtml(cgShort(nm(id), 40))}</button>`).join(' <span class="hint-line">→</span> ')}</div>`
    : `<div class="cg-path"><span class="mono">${escapeHtml(nm(p.target))}</span> <span class="hint-line">— ${escapeHtml(p.note)}</span></div>`).join("");
}

async function cgRender(el, caseId, sha, mode, group) {
  const k = cxKey(caseId, sha, mode);
  let g;
  try { g = await cgLoad(caseId, sha, mode); } catch (err) {
    el.innerHTML = `<p class="bad-text">Could not load the call graph: ${escapeHtml(String(err.message || err))}</p>`;
    return;
  }
  const userNodes = g.nodes.filter((n) => !n.external);
  if (!userNodes.length) { el.innerHTML = '<p class="hint-line">No functions.</p>'; return; }
  const center = _cg.center[k] ?? String((g.byId.get(String(_cx.sel[k])) || g.byId.get(String(g.roots[0])) || userNodes[0]).id);
  _cg.center[k] = center;
  const depth = _cg.depth || 2;
  const cn = g.byId.get(center) || {};
  const opts = userNodes.slice().sort((a, b) => b.score - a.score).slice(0, 400).map((n) =>
    `<option value="${escapeHtml(String(n.id))}"${String(n.id) === center ? " selected" : ""}>${escapeHtml(n.name)} (${n.score})</option>`).join("");
  el.innerHTML = `<div class="cx-toolbar"><select class="cg-pick">${opts}</select>
      <label class="hint-line">depth <select class="cg-depth">${[1, 2, 3].map((d) => `<option${d === depth ? " selected" : ""}>${d}</option>`).join("")}</select></label>
      <span class="hint-line">${g.nodes.length} nodes · ${g.edges.length} edges · ${g.unresolved} unresolved indirect call(s) — click a box to centre it, double-click to open it in Code</span></div>
    <div class="cg-legend hint-line"><span class="cg-key"></span> call <span class="cg-key cg-go"></span> goroutine (go f()) <span class="cg-key cg-if"></span> interface call (resolved from its itab)
      <span class="cg-key is-ext"></span> library / API · callers on the left, callees on the right</div>
    <div class="cg-wrap">${cgEgoSvg(g, center, depth)}</div>
    <h4 class="formats-title">Paths from the entry points to sensitive code</h4><div class="cx-scroll cx-small">${cgPaths(g)}</div>
    <h4 class="formats-title">Control flow — <span class="mono">${escapeHtml(cn.name || "")}</span>
      <span class="hint-line"><span class="cg-key cfg-jump"></span> taken <span class="cg-key cfg-fail"></span> not taken <span class="cg-key cfg-always"></span> always / back edge = loop</span></h4>
    <div class="cg-wrap cg-cfg"><p class="hint-line">${cn.external ? "Library function: no control flow (it is not part of the analysed code)." : "Loading…"}</p></div>`;
  const go = (id) => { _cg.center[k] = String(id); cgRender(el, caseId, sha, mode, group); };
  el.querySelector(".cg-pick").addEventListener("change", (ev) => go(ev.target.value));
  el.querySelector(".cg-depth").addEventListener("change", (ev) => { _cg.depth = Number(ev.target.value); go(center); });
  el.querySelectorAll("[data-cg-node]").forEach((n) => {
    n.addEventListener("click", () => go(n.getAttribute("data-cg-node")));
    n.addEventListener("dblclick", () => { const id = n.getAttribute("data-cg-node"); if (!id.startsWith("ext:")) cxOpen(caseId, sha, mode, group, id); });
  });
  el.querySelectorAll("[data-cg-go]").forEach((b) => b.addEventListener("click", () => go(b.getAttribute("data-cg-go"))));
  if (cn.external) return;
  const box = el.querySelector(".cg-cfg");
  const ck = `${k}|${center}`;
  try {
    let cfg = _cg.cfg[ck];
    if (!cfg) {
      const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/code/${sha}/${mode}/fn/${center}/cfg`);
      cfg = await r.json();
      if (!r.ok) throw new Error(cfg.detail || r.status);
      _cg.cfg[ck] = cfg;
    }
    if (_cg.center[k] !== center) return;
    box.innerHTML = cfg.status === "ok"
      ? `${cfg.truncated ? '<p class="hint-line">Large function: first blocks only.</p>' : ""}<p class="hint-line">${cfg.blocks.length} block(s), ${cfg.edges.length} edge(s), ${cfg.loops} back edge(s)</p>${cgCfgSvg(cfg, Number(center))}`
      : `<p class="hint-line">No control-flow graph: ${escapeHtml(cfg.detail || cfg.status)}</p>`;
  } catch (err) {
    box.innerHTML = `<p class="bad-text">${escapeHtml(String(err.message || err))}</p>`;
  }
}

// --- Go types (phase 2) ----------------------------------------------------------
const _gt = { data: {}, flt: {}, open: {} };

function gtRows(d, f, k) {
  const q = (f.q || "").toLowerCase();
  let ts = d.types || [];
  if (f.user) ts = ts.filter((t) => t.user);
  if (f.kind) ts = ts.filter((t) => (t.kind || "?") === f.kind);
  if (q) ts = ts.filter((t) => t.name.toLowerCase().includes(q) || (t.reconstructed || "").toLowerCase().includes(q)
                         || (t.methods || []).some((m) => m.method.toLowerCase().includes(q)));
  const shown = ts.slice(0, 800);
  return `<p class="hint-line">${ts.length} type(s)${ts.length > shown.length ? `, first ${shown.length} shown` : ""} — click one for its definition and methods.</p>
    <div class="cx-scroll"><table class="cases"><thead><tr><th>Type</th><th>Kind</th><th>Package</th><th>Fields</th><th>Methods</th><th>Source</th></tr></thead><tbody>${
    shown.map((t, i) => `<tr class="cx-row" data-gt-row="${i}"><td class="mono cx-name">${escapeHtml(t.name)}</td><td>${escapeHtml(t.kind || "?")}</td>
      <td class="mono">${escapeHtml(t.package || "")}</td><td>${t.fields || ""}</td><td>${(t.methods || []).length || ""}</td>
      <td><span class="badge badge-muted">${escapeHtml(t.source)}</span></td></tr>${_gt.open[k] === t.name ? `<tr><td colspan="6">${gtDetail(t, f.code)}</td></tr>` : ""}`).join("")}</tbody></table></div>`;
}

function gtDetail(t, code) {
  const ms = (t.methods || []).map((m) => `<div>${code && m.addr != null
      ? `<button type="button" class="cx-link" data-gt-open="${m.addr}">${escapeHtml(m.method)}</button>` : `<span class="mono">${escapeHtml(m.method)}</span>`}
      <span class="hint-line">${m.pointer ? "(*T)" : "(T)"} · ${cxHex(m.addr)}</span></div>`).join("");
  return `<div class="cx-split">
    <div><h4 class="formats-title">Definition <span class="hint-line">${t.va ? "type descriptor @" + cxHex(t.va) : "from method names only"}</span></h4>
      ${t.reconstructed ? `<pre class="cx-code">${cxHighlightC(t.reconstructed)}</pre>` : '<p class="hint-line">No reconstruction (GoReSym did not see this type).</p>'}</div>
    <div><h4 class="formats-title">Methods (${(t.methods || []).length})</h4>${ms ? `<div class="cx-scroll cx-small">${ms}</div>` : '<p class="hint-line">None in the function table.</p>'}
      ${(t.implements || []).length ? `<h4 class="formats-title">Implements</h4><div class="mono">${t.implements.map(escapeHtml).join("<br>")}</div>` : ""}
      ${(t.implemented_by || []).length ? `<h4 class="formats-title">Implemented by</h4><div class="mono">${t.implemented_by.map(escapeHtml).join("<br>")}</div>` : ""}</div></div>`;
}

async function gtRender(el, caseId) {
  const sha = el.getAttribute("data-gt-sha"), group = el.getAttribute("data-gt-group");
  const k = `${caseId}|${sha}`;
  try {
    if (!_gt.data[k]) {
      const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/golang/${sha}/types`);
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.status);
      _gt.data[k] = j;
    }
  } catch (err) { el.innerHTML = `<p class="bad-text">${escapeHtml(String(err.message || err))}</p>`; return; }
  const d = _gt.data[k], sm = d.summary || {};
  const f = _gt.flt[k] || (_gt.flt[k] = { q: "", kind: "", user: true });
  f.code = el.getAttribute("data-gt-code") === "1";
  const kinds = [...new Set((d.types || []).map((t) => t.kind || "?"))].sort();
  el.innerHTML = `<p class="hint-line">${sm.user_types || 0} program type(s) of ${sm.types || 0}, ${sm.interfaces || 0} interface(s),
      ${sm.with_methods || 0} with methods${sm.goresym ? " — definitions from GoReSym" : " — from method names (GoReSym did not parse this file)"}.</p>
    <div class="cx-toolbar"><input type="search" class="gt-q" placeholder="Filter types, fields or methods" value="${escapeHtml(f.q)}">
      <select class="gt-kind"><option value="">all kinds</option>${kinds.map((x) => `<option${x === f.kind ? " selected" : ""}>${escapeHtml(x)}</option>`).join("")}</select>
      <label class="hint-line"><input type="checkbox" class="gt-user"${f.user ? " checked" : ""}> program types only</label></div>
    <div class="gt-list">${gtRows(d, f, k)}</div>
    ${(d.files || []).length ? `<h4 class="formats-title">Source files (${(d.user_files || []).length} of the program, ${d.files.length} in total)</h4>
      <p class="hint-line">Paths recorded at build time: they can reveal the build machine, user name and project layout.</p>
      ${(d.build_paths || {}).users?.length || (d.build_paths || {}).project_dirs?.length ? `<p class="hint-line"><b>Built by</b> ${(d.build_paths.users || []).map((u) => `<span class="mono">${escapeHtml(u)}</span>`).join(", ") || "?"}
        ${(d.build_paths.project_dirs || []).length ? ` · project: ${d.build_paths.project_dirs.slice(0, 3).map((x) => `<span class="mono">${escapeHtml(x)}</span>`).join(", ")}` : ""} — the same account or path in another sample is a lead to link them.</p>` : (d.build_paths || {}).trimpath ? '<p class="hint-line">Built with <span class="mono">-trimpath</span>: no build-machine paths kept.</p>' : ""}
      <div class="cx-scroll cx-small">${(d.user_files || []).map((x) => `<div class="mono">${escapeHtml(x)}</div>`).join("") || '<span class="hint-line">Only Go toolchain / module-cache files.</span>'}</div>` : ""}`;
  const redraw = () => {
    el.querySelector(".gt-list").innerHTML = gtRows(d, f, k);
    wire();
  };
  const wire = () => {
    el.querySelectorAll("[data-gt-row]").forEach((tr) => tr.addEventListener("click", () => {
      const all = (d.types || []).filter((t) => (!f.user || t.user) && (!f.kind || (t.kind || "?") === f.kind));
      const q = (f.q || "").toLowerCase();
      const list = q ? all.filter((t) => t.name.toLowerCase().includes(q) || (t.reconstructed || "").toLowerCase().includes(q)
                        || (t.methods || []).some((m) => m.method.toLowerCase().includes(q))) : all;
      const t = list[Number(tr.getAttribute("data-gt-row"))];
      _gt.open[k] = _gt.open[k] === t.name ? null : t.name;
      redraw();
    }));
    el.querySelectorAll("[data-gt-open]").forEach((b) => b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      cxOpen(caseId, sha, "go", group, b.getAttribute("data-gt-open"));
    }));
  };
  el.querySelector(".gt-q").addEventListener("input", (ev) => { f.q = ev.target.value; redraw(); });
  el.querySelector(".gt-kind").addEventListener("change", (ev) => { f.kind = ev.target.value; redraw(); });
  el.querySelector(".gt-user").addEventListener("change", (ev) => { f.user = ev.target.checked; redraw(); });
  wire();
}

function wireCodeExplorers(root, caseId) {
  if (!caseId) return;
  root.querySelectorAll(".gt[data-gt-sha]").forEach((el) => gtRender(el, caseId));
  root.querySelectorAll(".cx[data-cx-sha]").forEach((el) => cxRender(el, caseId));
  // "Look here first" links in the summaries: open the function in the Code subtab of the same object
  root.querySelectorAll("button.cx-link[data-cx-sha]").forEach((b) => b.addEventListener("click", () => {
    const pane = b.closest(".ipane");
    const group = pane ? pane.getAttribute("data-ipane-group") : "";
    cxOpen(caseId, b.getAttribute("data-cx-sha"), b.getAttribute("data-cx-mode"), group, b.getAttribute("data-cx-open"));
  }));
}

// --- .NET (phase 1: metadata) ---------------------------------------------------------
function dnObject(o, i) {
  const r = o.result || {};
  const e = (x) => escapeHtml(String(x ?? ""));
  const g = `dn-${i}`;
  const a = r.assembly || {};
  const types = (r.types || []).filter((t) => t.name !== "<Module>");
  const summary = `${o.stored_path ? fileActions(o.stored_path) : ""}${goKv([
      ["Assembly", e(`${a.name || ""} ${a.version || ""}`)], ["Module", e(r.module || "")], ["Runtime", e(r.runtime || "")],
      ["Entry point", e(r.entry_point || "")], ["CLR flags", e((r.flags || []).join(", "))],
      ["References", e((r.references || []).map((x) => `${x.name} ${x.version}`).join(" · "))],
      ["Contents", e(`${(r.counts || {}).types || 0} types · ${(r.counts || {}).methods || 0} methods · ${(r.counts || {}).pinvoke || 0} P/Invoke · ${(r.counts || {}).resources || 0} resources · ${(r.counts || {}).strings || 0} strings`)],
      ["Obfuscators / packers", (r.obfuscators || []).map((x) => `<span class="badge badge-warn" title="${e(x.evidence)}">${e(x.name)}</span>`).join(" ")],
      ["Traits", e((r.traits || []).join(" · "))]])}`;
  const typesHtml = types.length ? `<div class="cx-scroll"><table class="cases"><thead><tr><th>Type</th><th>Methods</th></tr></thead><tbody>${
      types.map((t) => `<tr><td class="mono">${e(t.namespace ? t.namespace + "." : "")}<b>${e(t.name)}</b></td><td class="mono">${
        (t.methods || []).map((m) => `${e(m.name)}${m.pinvoke ? ` <span class="badge badge-warn">P/Invoke ${e(m.pinvoke.dll)}</span>` : ""}`).join("<br>")}</td></tr>`).join("")}</tbody></table></div>` : "";
  const pin = (r.pinvoke || []).map((p) => `<tr><td class="mono">${e(p.dll)}</td><td class="mono">${e(p.entry)}</td><td class="mono">${e(p.method)}</td>
      <td>${cxCats(p.categories)} ${p.injection ? '<span class="badge badge-bad">injection / shellcode</span>' : ""}</td></tr>`).join("");
  const apis = (r.apis || []).map((x) => `<tr><td class="mono">${e(x.type)}</td><td>${cxCats([x.category])} <span class="hint-line">${e(x.label)}</span></td>
      <td class="mono">${(x.members || []).map(e).join(", ")}</td></tr>`).join("");
  const apiHtml = `${pin ? `<h4 class="formats-title">P/Invoke (native APIs called from managed code)</h4><table class="cases"><thead><tr><th>DLL</th><th>Function</th><th>Declared as</th><th>Behaviour</th></tr></thead><tbody>${pin}</tbody></table>` : ""}
    ${apis ? `<h4 class="formats-title">Framework APIs referenced</h4><table class="cases"><thead><tr><th>Type</th><th>Behaviour</th><th>Members used</th></tr></thead><tbody>${apis}</tbody></table>` : ""}`;
  const res = (r.resources || []).map((x) => `<tr><td class="mono">${e(x.name)}</td><td>${x.size}</td>
      <td>${x.entropy >= 7.5 ? `<span class="badge badge-warn">${x.entropy}</span>` : x.entropy}</td><td class="mono">${e(x.head)}</td>
      <td class="mono">${e((x.sha256 || "").slice(0, 16))}</td><td>${x.costura ? '<span class="badge badge-muted">Costura (deflated)</span> ' : ""}${x.decrypted ? `<span class="badge badge-bad" title="${e(x.decrypted.how)}">decrypted → ${e(x.decrypted.type)}</span> ${x.decrypted.stored_path ? fileActions(x.decrypted.stored_path) : ""} ` : ""}${x.stored_path ? fileActions(x.stored_path) : ""}</td></tr>`).join("");
  const strs = (r.strings || []).map((x) => `<div class="mono">${e(x)}</div>`).join("");
  const cil = r.cil || {};
  const dec = (cil.decrypted || []).map((d) => `<tr><td class="mono"><b>${e(d.output)}</b></td><td class="mono cx-small">${e(d.input)}</td>
      <td class="mono cx-small">${e(d.decryptor)}<br><span class="hint-line">from ${e(d.caller)}</span></td><td class="cx-small">${e(d.how)}</td></tr>`).join("");
  const decHtml = dec ? `<h4 class="formats-title">Decrypted statically (${(cil.decrypted || []).length})</h4><p class="hint-line">Decryptor methods recognised from their CIL
      (xor, Base64, Rijndael / AES, MD5 of a key…) and re-implemented in Python over the literals their callers pass. Nothing of the assembly runs.</p>
      <div class="cx-scroll"><table class="cases"><thead><tr><th>Plain text</th><th>Encrypted</th><th>Decryptor</th><th>How</th></tr></thead><tbody>${dec}</tbody></table></div>` : "";
  const mi = (cil.interesting || []).map((m) => `<tr><td class="mono"><b>${e(m.method)}</b><div class="hint-line">${m.size} bytes of IL</div></td>
      <td>${cxCats(m.categories)}</td><td class="mono cx-small">${(m.calls || []).map(e).join("<br>")}</td>
      <td class="mono cx-small">${(m.strings || []).map(e).join("<br>")}${(m.arrays || []).map((x) => `<div class="hint-line">${e(x)}</div>`).join("")}</td></tr>`).join("");
  const cilHtml = cil.error ? `<p class="hint-line">⚠ ${e(cil.error)}</p>`
    : `<p class="hint-line">CIL of ${cil.methods || 0} method bodies decoded statically (dncil)${cil.errors ? `, ${cil.errors} unreadable` : ""}.
       Methods sorted by what they call: loaders, network, crypto, persistence… with the literals each one loads (<span class="mono">ldstr</span>).</p>
       ${mi ? `<div class="cx-scroll"><table class="cases"><thead><tr><th>Method</th><th>Behaviour</th><th>Calls</th><th>Strings</th></tr></thead><tbody>${mi}</tbody></table></div>`
         : '<p class="hint-line">No method calls anything notable.</p>'}`;
  const entries = (r.resources || []).filter((x) => x.entries).map((x) => `<h4 class="formats-title">${e(x.name)} <span class="hint-line">${e(x.resources_format || "")}</span></h4>
      <table class="cases"><thead><tr><th>Entry</th><th>Type</th><th>Size</th><th>Value</th></tr></thead><tbody>${x.entries.map((en) =>
        `<tr><td class="mono">${e(en.name)}</td><td class="mono">${e(en.type)}</td><td>${en.size ?? ""}</td><td class="mono">${
          en.value !== undefined ? e(String(en.value).slice(0, 300)) : ""}${en.pe ? ' <span class="badge badge-bad">PE</span>' : ""}${
          en.carved ? ` <span class="badge badge-muted">carved ${e(en.carved)}</span>` : ""}${
          en.stego ? ` <span class="badge badge-bad" title="${e(en.stego.how)}">hidden ${e(en.stego.type)} in pixels</span>${en.stego.stored_path ? fileActions(en.stego.stored_path) : ""}` : ""}${en.stored_path ? fileActions(en.stored_path) : ""}</td></tr>`).join("")}</tbody></table>`).join("");
  const withIl = (cil.interesting || []).filter((m) => (m.il || []).length);
  const codeHtml = withIl.length ? `<div class="dnd" data-dnd-sha="${e(o.sha256)}">
      <p class="hint-line">Readable IL of the methods worth reading first (dncil, decoded statically). <b>Decompile</b> runs
      ILSpy CLI in a separate process on the prioritised methods only (network, crypto, Process.Start, Assembly.Load,
      registry…); when an obfuscator was detected, de4dot cleans the assembly first with <span class="mono">--strtyp none</span>
      (renaming + control flow, strings untouched: nothing of the sample runs).</p>
      <p><button class="btn btn-sm" data-dnd-module="1">Decompile module (prioritised methods)</button>
      <span class="hint-line dnd-status"></span></p>
      ${withIl.map((m) => `<details class="disclose"><summary><span class="mono"><b>${e(m.method)}</b></span> ${cxCats(m.categories)}</summary>
        <p><button class="btn btn-sm" data-dnd-method="${e(m.method)}">Decompile</button></p>
        <div class="dnd-cs" data-dnd-for="${e(m.method)}"></div>
        <pre class="mono cx-small cx-scroll">${e(m.il.join("\n"))}</pre></details>`).join("")}</div>`
    : '<p class="hint-line">No method of interest to list.</p>';
  return innerTabs(g, [
    { id: "summary", label: "Summary", html: summary },
    { id: "types", label: `Types & methods (${types.length})`, html: typesHtml || '<p class="hint-line">No types.</p>' },
    { id: "cil", label: `Methods of interest (${(cil.interesting || []).length})`, html: cilHtml },
    { id: "code", label: `Code (IL / C#)`, html: codeHtml },
    { id: "apis", label: `P/Invoke & APIs (${(r.pinvoke || []).length + (r.apis || []).length})`, html: apiHtml.trim() || '<p class="hint-line">No P/Invoke and no notable framework API.</p>' },
    { id: "resources", label: `Resources (${(r.resources || []).length})`, html: res ? `<table class="cases"><thead><tr><th>Name</th><th>Size</th><th>Entropy</th><th>First bytes</th><th>SHA-256</th><th></th></tr></thead><tbody>${res}</tbody></table><p class="hint-line">Every resource is also analysed as a nested child (Nested panel); <span class="mono">.resources</span> files are opened and each binary entry becomes the child.</p>${entries}` : '<p class="hint-line">No managed resources.</p>' },
    { id: "strings", label: `Strings (${(r.strings || []).length}${(cil.decrypted || []).length ? ` + ${cil.decrypted.length} decrypted` : ""})`, html: strs || decHtml ? `${decHtml}<p class="hint-line">User strings (#US heap): the literals the code uses.</p><div class="cx-scroll cx-small">${strs}</div>` : '<p class="hint-line">No user strings (encrypted by an obfuscator?).</p>' },
  ]);
}

// On-demand decompilation (ILSpy CLI; de4dot --strtyp none first when obfuscated)
function dndShow(box, data) {
  const e = (x) => escapeHtml(String(x ?? ""));
  const st = box.querySelector(".dnd-status");
  const t = data.tools || {};
  if (st) st.textContent = !t.ilspy ? "ILSpy CLI not provisioned (Diagnostics → Retry ilspy): IL listing only."
    : `${data.source ? `Read from the ${data.source}.` : ""} ${data.de4dot ? `de4dot: ${data.de4dot}.` : ""} ${
        data.renamer ? `${data.renamer}.` : ""} ${data.rename_compare ? `Obfuscated names left — de4dot: ${
        data.rename_compare.obfuscated_left_de4dot}, own renamer: ${data.rename_compare.obfuscated_left_docutracex} (of ${
        data.rename_compare.obfuscated_in_original}).` : ""}`;
  box.querySelectorAll(".dnd-cs[data-dnd-for]").forEach((slot) => {
    const r = (data.methods || {})[slot.getAttribute("data-dnd-for")];
    if (!r) return;
    slot.innerHTML = r.code ? `<div class="hint-line">C# (ILSpy)${r.renamed ? ` — renamed to <span class="mono">${e(r.renamed)}</span>` : ""}${
        r.status === "partial" ? ` — ${e(r.detail)}` : ""}</div><pre class="mono cx-small cx-scroll">${e(r.code)}</pre>`
      : `<div class="hint-line">⚠ ${e(r.detail || r.status)}</div>`;
  });
}

function wireDotnetDecompile(root, caseId) {
  if (!caseId) return;
  root.querySelectorAll(".dnd[data-dnd-sha]").forEach((box) => {
    const sha = box.getAttribute("data-dnd-sha");
    const base = `/api/cases/${encodeURIComponent(caseId)}/dotnet/${sha}`;
    fetch(`${base}/decompiled`).then((r) => (r.ok ? r.json() : null)).then((d) => { if (d) dndShow(box, d); }).catch(() => {});
    const run = async (btn, payload) => {
      const st = box.querySelector(".dnd-status");
      btn.disabled = true;
      if (st) st.textContent = "Decompiling…";
      try {
        const r = await fetch(`${base}/decompile`, { method: "POST", headers: { "Content-Type": "application/json" },
                                                    body: JSON.stringify(payload) });
        const d = await r.json();
        if (!r.ok) throw new Error(d.detail || r.statusText);
        dndShow(box, d);
      } catch (err) {
        if (st) st.textContent = `⚠ ${err.message}`;
      } finally {
        btn.disabled = false;
      }
    };
    box.querySelectorAll("[data-dnd-method]").forEach((b) => b.addEventListener("click", () => run(b, { method: b.getAttribute("data-dnd-method") })));
    box.querySelectorAll("[data-dnd-module]").forEach((b) => b.addEventListener("click", () => run(b, { module: true })));
  });
}

function paneDotnet(dm) {
  const objs = (dm.objects || []).filter((o) => o.result && !o.result.error);
  const warn = (dm.warnings || []).map((w) => `<div class="hint-line">⚠ ${escapeHtml(w)}</div>`).join("");
  const body = objs.length === 1 ? dnObject(objs[0], 0)
    : innerTabs("dn-objs", objs.map((o, i) => ({ id: `o${i}`, label: `${o.label}`.slice(-48), html: dnObject(o, i) })));
  return `<div class="ml-pane"><p class="hint-line">.NET assemblies of the case (original and nested), read statically from their CLR
    metadata: identity, references, types and methods, P/Invoke, framework APIs, resources, user strings and obfuscators. Nothing is loaded or run.</p>
    ${warn}${body}</div>`;
}

function paneCode(cm) {
  const objs = (cm.objects || []).filter((o) => cxOk(o.code));
  const skipped = (cm.objects || []).filter((o) => !cxOk(o.code));
  const warn = (cm.warnings || []).map((w) => `<div class="hint-line">⚠ ${escapeHtml(w)}</div>`).join("");
  const tabsFor = (o, i) => {
    const c = o.code, g = `code-${i}`;
    return `${o.stored_path ? fileActions(o.stored_path) : ""}${innerTabs(g, [
      { id: "summary", label: "Summary", html: cxSummaryBox(c, o.sha256, "native") },
      { id: "functions", label: `Functions (${c.functions_analyzed || 0})`, html: cxSlot(c, o.sha256, "native", "functions", g) },
      { id: "code", label: "Code", html: cxSlot(c, o.sha256, "native", "code", g) },
      { id: "strings", label: `Strings (${c.strings || 0})`, html: cxSlot(c, o.sha256, "native", "strings", g) },
      { id: "apis", label: `APIs (${c.apis || 0})`, html: cxSlot(c, o.sha256, "native", "apis", g) },
      { id: "graph", label: "Call graph", html: cxSlot(c, o.sha256, "native", "graph", g) },
      { id: "resources", label: cxResLabel(c), html: cxSlot(c, o.sha256, "native", "resources", g) },
      { id: "caps", label: cxCapsLabel(c), html: cxSlot(c, o.sha256, "native", "caps", g) },
      { id: "crypto", label: cxCryptoLabel(c), html: cxSlot(c, o.sha256, "native", "crypto", g) },
    ])}`;
  };
  const body = !objs.length ? '<p class="hint-line">No native object could be analysed.</p>'
    : objs.length === 1 ? tabsFor(objs[0], 0)
    : innerTabs("code-objs", objs.map((o, i) => ({ id: `o${i}`, label: `${o.label}`.slice(-48), html: tabsFor(o, i) })));
  return `<div class="ml-pane"><p class="hint-line">Code analysis — static (Rizin + rz-ghidra): functions sorted by what
    they do, pseudocode and disassembly side by side, callers / callees, strings and imported APIs. Nothing is executed.</p>
    ${warn}${body}
    ${skipped.length ? `<details class="disclose"><summary>Not analysed (${skipped.length})</summary>${skipped.map((o) =>
      `<div class="hint-line"><span class="mono">${escapeHtml(o.label)}</span> — ${escapeHtml((o.code || {}).detail || (o.code || {}).status || "")}</div>`).join("")}</details>` : ""}</div>`;
}

// --- C2 / Beacons view ---------------------------------------------------------
// Implant configurations found statically in every object of the case (Cobalt
// Strike, Metasploit, Remcos, AsyncRAT / DcRAT / Quasar). Each one is already a
// finding (high); its C2 values are in the IOCs tab, ready for Check.
let _c2Case = null;

function c2Value(v) {
  if (Array.isArray(v)) return v.map((x) => `<div class="mono">${escapeHtml(String(x))}</div>`).join("");
  return `<span class="mono">${escapeHtml(String(v))}</span>`;
}

function c2Help(c2) {
  const fams = (c2 && c2.families) || ["Cobalt Strike", "Metasploit / Meterpreter", "Remcos", "AsyncRAT", "DcRAT", "QuasarRAT",
    "njRAT", "XWorm", "AgentTesla", "NanoCore", "RedLine / META", "Snake Keylogger", "Raccoon Stealer v2", "StealC", "Vidar",
    "Lumma Stealer", "Warzone / AveMaria", "DarkGate", "Brute Ratel C4", "Havoc (Demon)", "Kharon (AdaptixC2)", "Bumblebee", "Pure family", "IceXLoader", "Latrodectus", "GuLoader", "PlugX", "Sliver", "Merlin",
    "Mythic (Go agent)", "Go implant", "Aurora Stealer", "Titan Stealer", "eCh0raix", "macOS stealers (Atomic / MacSync)", "Discord-webhook grabbers", "RMM / remote access"];
  return `<div class="ml-pane">
    <p class="hint-line">Every object of the case — the original, everything extracted, nested children and decoded or decrypted
      stages — is searched for implant configurations, <b>statically</b>: nothing is executed. Families: ${escapeHtml(fams.join(", "))}.</p>
    <table class="cases"><thead><tr><th>Family</th><th>How the configuration is read</th></tr></thead><tbody>
      <tr><td>Cobalt Strike</td><td>Two parsers, compared: Didier Stevens' <span class="mono">1768.py</span> and Fox-IT's <span class="mono">dissect.cobaltstrike</span> (PE / DLL beacons, shellcode, memory dumps; 3.x to 4.12, custom XOR keys, guardrails). Besides C2, URIs and User-Agent: DNS channel, process injection, sleep mask / syscalls / Beacon Gate, <b>guardrails</b> (the user / computer / domain the beacon is keyed to), the team server's RSA key, domain fronting, and the rebuilt malleable profile. Stagers (block_api shellcode, also decoded from PowerShell / HTA payloads) by their request; traces without a configuration (default pipes, beacon DLL names, the PowerShell template) are reported as <i>indicators only</i>, never as a configuration. Watermark = licence id.</td></tr>
      <tr><td>Metasploit / Meterpreter</td><td>Stager shellcode recognised by its <span class="mono">block_api</span> prologue; IP / port / host / URI read from the connect-back code. Cobalt Strike stagers share the prologue.</td></tr>
      <tr><td>RMM / remote access</td><td>ScreenConnect, AnyDesk, TeamViewer, Atera, NetSupport, Splashtop, MeshCentral, Tactical RMM, SimpleHelp, RustDesk, NinjaOne, Datto, N-able, Kaseya… named from their strings (also inside MSI / setup installers), and the instance they are bound to: ScreenConnect relay, Atera account, NetSupport gateway, MeshCentral server, Tactical RMM API. Legitimate software: product only = indicators (low); bound to an instance = medium.</td></tr>
      <tr><td>Remcos</td><td>RC4-encrypted <span class="mono">SETTINGS</span> resource: C2 list (host:port:TLS), campaign, mutex.</td></tr>
      <tr><td>AsyncRAT · DcRAT · QuasarRAT</td><td>.NET settings strings encrypted with AES-256 + HMAC (PBKDF2 key from another settings string); older Quasar with AES-128. Second engine, compared: jeFF0Falltrades' <span class="mono">rat-king-parser</span> (also VenomRAT, Xeno RAT and clones; reads the <span class="mono">.cctor</span> of the settings class).</td></tr>
      <tr><td>njRAT</td><td>.NET settings in clear: host, port, campaign (base64), version, install name / folder, registry key, the <span class="mono">|'|'|</span> splitter.</td></tr>
      <tr><td>XWorm</td><td>.NET settings encrypted with AES-256-ECB, key derived from the mutex (MD5): hosts, port, splitter, USB name, Telegram token when present.</td></tr>
      <tr><td>AgentTesla (and look-alikes)</td><td>The exfiltration channel — SMTP server and accounts, FTP, Telegram-style bot token / chat — next to the credential paths it reads. Builds that encrypt their strings only show this in a memory dump.</td></tr>
      <tr><td>NanoCore</td><td>Identified by its type names; its settings are encrypted in a resource and are not decrypted (use a memory dump for the C2).</td></tr>
      <tr><td>RedLine · META</td><td>.NET <span class="mono">IP</span> / <span class="mono">ID</span> strings: base64 → XOR with a key string → base64. C2 (host:port) and build id.</td></tr>
      <tr><td>Snake Keylogger · 404</td><td>.NET strings DES-encrypted with MD5 of a key string: SMTP / FTP / Telegram exfiltration (servers, accounts, port).</td></tr>
      <tr><td>Raccoon Stealer v2</td><td>Strings base64 + RC4 with a key string from the binary: C2 URL, <span class="mono">machineId=</span> / <span class="mono">configId=</span>.</td></tr>
      <tr><td>Warzone · AveMaria</td><td><span class="mono">.bss</span> section: RC4 key + encrypted config with the C2 host and port.</td></tr>
      <tr><td>DarkGate</td><td>Settings in base64 with a custom alphabet stored next to them: C2 URLs (medium confidence: the format changes between versions).</td></tr>
      <tr><td>StealC</td><td>Strings base64 + RC4 with a key string from the binary (the same protection as Raccoon v2): the C2 host and its gate <span class="mono">/&lt;16 hex&gt;.php</span>.</td></tr>
      <tr><td>Vidar</td><td>Strings base64 + RC4 with a key string from the binary: the <b>dead drops</b> (Telegram channel, Steam profile) its C2 is read from — open them with a network check.</td></tr>
      <tr><td>Lumma Stealer</td><td>Each C2 domain base64 with its own 32-byte XOR key in front; the Steam / Telegram fallback; request fields and user agent as traces. Builds with ChaCha20 or flattened code: traces only.</td></tr>
      <tr><td>Brute Ratel C4</td><td>Badger configuration base64 + RC4 (the builder's default key first, then the binary's strings): C2 hosts and port, URIs, user agent.</td></tr>
      <tr><td>Havoc (Demon)</td><td>The Demon's configuration buffer (unencrypted build): sleep / jitter, injection, spawn-to, kill date, working hours, method, hosts and ports, TLS, user agent, headers, URIs, proxy; in current builds also sleep obfuscation, stack spoofing, proxy loading, indirect syscalls and the AMSI / ETW patch. SMB builds: the pipe.</td></tr>
      <tr><td>Kharon (AdaptixC2)</td><td>The agent's compiled-in web profile: hosts and ports, user agent, end points; agent ID, spawn-to program and pipe.</td></tr>
      <tr><td>Pure family</td><td>PureCrypter / PureLogs / PureHVNC / PureRAT (.NET): settings as protobuf, GZip-compressed and base64 in the strings, read with a generic protobuf reader: C2 host:port and the numbered fields. The strings are found even when .NET Reactor or Babel hides them.</td></tr>
      <tr><td>PlugX</td><td>The block of settings under RC4 (the key is the number before it): servers, campaign, decoy document.</td></tr>
      <tr><td>GuLoader</td><td>Its shellcode, in a data file of the installer: the key of the body, the strings it builds from constants (address, user agent) and the key of what it downloads.</td></tr>
      <tr><td>Latrodectus</td><td>Its strings, one record each (AES-256-CTR with the key of its decoder; XOR in the older ones): servers, campaign, RC4 key of the traffic, user agent.</td></tr>
      <tr><td>Bumblebee</td><td>RC4 with the key kept beside the settings: servers (told from the decoys by the port), port, botnet.</td></tr>
      <tr><td>IceXLoader</td><td>The string constants of a Nim program: addresses of the panel, version, mutex.</td></tr>
      <tr><td>Go implants</td><td>Sliver, Merlin, Mythic Go agents… identified by packages, functions and strings; C2 endpoints only with provenance.</td></tr>
      <tr><td>macOS stealers</td><td>Atomic (AMOS), MacSync and their relatives, written in AppleScript: where what they take is sent, the replacement wallets they download, build, version and API key.</td></tr>
      <tr><td>Discord-webhook grabbers</td><td>The webhook URL (exfiltration) and the stealer traits next to it.</td></tr>
    </tbody></table>
    <p class="hint-line">Open <b>Families</b> above for what each family is, how it arrives, what is read and its limits.</p>
    <p class="hint-line"><b>Limits:</b> a loader that only decrypts its payload in memory leaves no configuration in the file. If DocuTraceX
      unpacks / decodes that layer, the stage is searched too; otherwise upload a <b>memory dump</b> of the process (EDR, procdump): it is
      analysed statically as well.</p>
  </div>`;
}

// Where static analysis stops: the payload was reached but its configuration is not readable here, or a
// loader kept its payload encrypted. Shown first and loud: the next step is a dynamic analysis.
function c2DynamicBanner(c2) {
  const items = c2.dynamic || [];
  if (!items.length) return "";
  const li = items.map((d) => {
    const title = d.role === "payload"
      ? `<b>This is the final payload${d.family ? ` (${escapeHtml(d.family)})` : ""}.</b> Its configuration is not readable statically.`
      : d.role === "probable_payload"
        ? "<b>Probably the final payload</b> (family not recognised): no configuration was read from it."
        : "<b>Loader:</b> its payload is still encrypted inside it.";
    const blobs = (d.blobs || []).map((b) => `${escapeHtml(b.where)} · ${Math.round(b.size / 1024)} KB · entropy ${b.entropy}`).join("<br>");
    return `<li><div>${title} <span class="mono">${escapeHtml(d.object)}</span></div>
      <div class="muted">${escapeHtml(d.why)}</div>
      ${(d.tips || []).map((t) => `<div class="dyn-tip">⚑ ${escapeHtml(t)}</div>`).join("")}
      ${(d.anti_vm || []).length ? `<div class="dyn-tip">⚑ It checks for virtual machines / sandboxes (${d.anti_vm.map((x) => `<span class="mono">${escapeHtml(x)}</span>`).join(", ")}): use a hardened VM, or it may do nothing.</div>` : ""}
      ${blobs ? `<details class="disclose"><summary>Encrypted blobs</summary><div class="mono">${blobs}</div></details>` : ""}</li>`;
  }).join("");
  const todo = (items[0].todo || []).map((t) => `<li>${escapeHtml(t)}</li>`).join("");
  const soft = items.every((d) => d.role === "probable_payload");
  return `<div class="dyn-banner${soft ? " dyn-soft" : ""}" role="alert">
    <div class="dyn-title">⚠ ${soft ? "Static analysis probably stops here — check the final payload with a dynamic analysis"
      : "Static analysis stops here — get the configuration with a dynamic analysis"}</div>
    <ul class="dyn-items">${li}</ul>
    <div class="dyn-todo"><b>Next step (in a sandbox, apart from DocuTraceX):</b><ol>${todo}</ol></div></div>`;
}

function paneC2(c2, findings, caseId) {
  const byId = {};
  (findings || []).forEach((f) => { byId[f.id] = f; });
  const cfgs = c2.configs || [];
  const head = `<p class="hint-line">${c2.objects_scanned || 0} object(s) searched · <b>${cfgs.length}</b> configuration(s) found.
    Each configuration is a <b>finding</b> (Findings tab) and its C2 values are in the <b>IOCs</b> tab, ready to Check.
    Mark it here; the report lists the configurations you mark.
    ${caseId && (c2.configs || []).length ? ` <a class="btn btn-ghost btn-sm" href="/api/cases/${encodeURIComponent(caseId)}/c2.csv">Export CSV</a>` : ""}</p>`;
  const prot = (c2.protected || []).length
    ? `<div class="chain-banner"><b>Protected:</b><ul>${c2.protected.map((p) =>
        `<li><span class="mono">${escapeHtml(p.object)}</span>: ${p.protectors.map((x) => `<span class="badge badge-warn" title="${escapeHtml(x.evidence)}">${escapeHtml(x.name)}</span>`).join(" ")}
          <span class="muted">${escapeHtml(p.note)}</span>${(p.strings || []).length ? `<details class="disclose"><summary>${p.decrypted} decrypted string(s)</summary><div class="mono">${p.strings.map((x) => escapeHtml(String(x).slice(0, 200))).join("<br>")}</div></details>` : ""}</li>`).join("")}</ul></div>` : "";
  const dyn = c2DynamicBanner(c2);
  const cards = cfgs.map((c, i) => {
    const f = byId[c.finding_id];
    const s = c.summary || {};
    const rows = Object.entries(s).map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${c2Value(v)}</td></tr>`).join("");
    const all = Object.entries(c.fields || {}).map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td class="mono">${escapeHtml(String(v))}</td></tr>`).join("");
    const conf = c.confidence === "high" ? "badge-bad" : "badge-warn";
    const kv = (o) => Object.entries(o || {}).map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${c2Value(v)}</td></tr>`).join("");
    const secs = Object.entries(c.sections || {}).map(([name, o]) =>
      `<details class="disclose"${name === "Guardrails" || name === "Peer-to-peer" ? " open" : ""}><summary>${escapeHtml(name)}</summary>
        <table class="cases c2-kv"><tbody>${kv(o)}</tbody></table></details>`).join("");
    const tools = Object.entries(c.tools || {}).map(([name, t]) => {
      const st = t.status === "found" ? "badge-bad" : "badge-muted";
      return `<details class="disclose"><summary>${escapeHtml(t.tool || name)} <span class="badge ${st}">${escapeHtml(t.status || "")}</span></summary>
        ${t.method ? `<div class="hint-line">${escapeHtml(t.method)}</div>` : ""}${t.note ? `<div class="hint-line">${escapeHtml(t.note)}</div>` : ""}
        ${t.summary ? `<table class="cases c2-kv"><tbody>${kv(t.summary)}</tbody></table>` : ""}
        ${t.profile ? `<details class="disclose"><summary>Malleable C2 profile (rebuilt)</summary>
          <button type="button" class="btn btn-ghost btn-sm" data-c2-profile="${escapeHtml(encodeURIComponent(t.profile))}">Download .profile</button>
          <pre class="mono c2-pre">${escapeHtml(t.profile)}</pre></details>` : ""}</details>`;
    }).join("");
    const rel = (c.related || []).length ? `<div class="hint-line"><b>Seen in other cases:</b> ${c.related.map((r) =>
      `<span class="badge ${r.strength === "strong" ? "badge-bad" : "badge-warn"}">${escapeHtml(r.match)}</span> <button type="button" class="cx-link c2-rel" data-case="${escapeHtml(r.case)}">${escapeHtml(r.case)}</button> <span class="mono">${escapeHtml(r.object || "")}</span>`).join(" · ")}</div>` : "";
    const stCls = { extracted: "badge-ok", decrypted: "badge-ok", inferred: "badge-muted", conflicting: "badge-warn" };
    const norm = (c.normalized || []).length ? `<details class="disclose"><summary>Normalized fields (${c.normalized.length}) — status, source, confidence</summary>
      <table class="cases c2-kv"><thead><tr><th>Field</th><th>Value</th><th>Type</th><th>Status</th><th>Read by</th><th>Confidence</th></tr></thead><tbody>${
      c.normalized.map((n) => `<tr><th>${escapeHtml(n.name)}</th><td class="mono">${escapeHtml(String(n.value))}</td><td>${escapeHtml(n.type)}</td>
        <td><span class="badge ${stCls[n.status] || "badge-muted"}">${escapeHtml(n.status)}</span></td><td>${escapeHtml(n.extractor)}${n.extractor_version ? ` <span class="hint-line">(extractor v${escapeHtml(n.extractor_version)})</span>` : ""}</td>
        <td>${escapeHtml(n.confidence)}</td></tr>`).join("")}</tbody></table></details>` : "";
    const rawLink = c.raw_ref && caseId ? (() => { const [, run, file] = c.raw_ref.split("/");
      return ` · <a class="c2-raw" href="/api/cases/${encodeURIComponent(caseId)}/c2/runs/${encodeURIComponent(run)}/${encodeURIComponent(file)}" target="_blank">RAW (run ${escapeHtml(run)})</a>`; })() : "";
    const status = c.status ? `<span class="badge ${c.kind === "indicators" ? "badge-muted" : c.status.startsWith("partial") ? "badge-warn" : "badge-ok"}">${escapeHtml(c.status)}</span>` : "";
    return `<details class="disclose ml-item c2-card"${i < 3 ? " open" : ""}>
      <summary>
        <b>${escapeHtml(c.family)}</b> <span class="badge ${conf}">${escapeHtml(c.kind || "")}</span> ${status}
        <span class="mono">${escapeHtml(c.object || "")}</span>
        ${(s.C2 || s.Hosts || []).length ? `<span class="hint-line mono">${escapeHtml((s.C2 || s.Hosts).slice(0, 3).join(", "))}</span>` : ""}
      </summary>
      <div style="padding:8px 10px">
        ${rel}
        ${c.provenance ? `<div class="hint-line">Found in a derived object: <span class="mono">${escapeHtml(c.provenance)}</span></div>` : ""}
        <div class="hint-line">Read with: ${escapeHtml(c.method || "")} · confidence ${escapeHtml(c.confidence || "")}${rawLink}
          ${c.also_in ? ` · also in ${escapeHtml(c.also_in.join(", "))}` : ""}
          ${c.stored_path ? fileActions(c.stored_path) : ""}</div>
        ${c.note ? `<div class="hint-line">${escapeHtml(c.note)}</div>` : ""}
        <table class="cases c2-kv"><tbody>${rows}</tbody></table>
        ${secs}
        ${c.public_key ? `<details class="disclose"><summary>RSA public key (the team server's)</summary><pre class="mono c2-pre">${escapeHtml(c.public_key)}</pre></details>` : ""}
        ${norm}
        ${tools ? `<details class="disclose"><summary>Per tool (${Object.keys(c.tools).length})${c.agreement ? ` · ${escapeHtml(c.agreement)}` : ""}</summary>${tools}</details>` : ""}
        ${all ? `<details class="disclose"><summary>Full configuration (${Object.keys(c.fields).length} fields)</summary>
          <table class="cases c2-kv"><tbody>${all}</tbody></table></details>` : ""}
        <div style="margin-top:6px">${f ? markControlsHtml(f) : '<span class="hint-line">re-analyse the case to mark it</span>'}</div>
      </div>
    </details>`;
  }).join("");
  const empty = `<p class="hint-line">No implant configuration found in this case.</p>`;
  const labels = { extracted: "extracted", partial: "partial", indicators: "indicators", not_found: "not found",
                   not_applicable: "not applicable", unsupported_format: "unsupported", missing_dependency: "missing dependency",
                   error: "error" };
  const exStatus = c2.extractor_status || {};
  const exRows = (c2.registry || []).map((x) => {
    const st = exStatus[x.id] || {};
    return `<tr><td><b>${escapeHtml(x.name)}</b> <span class="hint-line">v${escapeHtml(x.version)}</span><div class="hint-line">${escapeHtml((x.formats || []).join(", "))}</div></td>
      <td>${escapeHtml((x.fields || []).join(", "))}${x.limits ? `<div class="hint-line">${escapeHtml(x.limits)}</div>` : ""}${
        ((x.dependency_status || {}).missing_required || []).length ? `<div class="bad-text">switched off — needs ${escapeHtml(x.dependency_status.missing_required.join("; "))}</div>` : ""}${
        ((x.dependency_status || {}).missing_optional || []).length ? `<div class="warn-text">works with less — missing ${escapeHtml(x.dependency_status.missing_optional.join("; "))}</div>` : ""}</td>
      <td>${Object.entries(st).map(([k, n]) => `<span class="badge ${k === "extracted" ? "badge-bad" : k === "error" || k === "missing_dependency" ? "badge-warn" : "badge-muted"}">${escapeHtml(labels[k] || k)} ${n}</span>`).join(" ")}</td></tr>`;
  }).join("");
  const interp = (c2.interpretations || []).slice(-5).map((i) => `${escapeHtml(i.at)} (${i.changed} changed)`).join(", ");
  const extractors = `<div class="ml-pane"><p class="hint-line">Every registered extractor runs on every object and says what happened.
      Run <span class="mono">${escapeHtml(c2.run_id || "—")}</span>${(c2.runs || []).length > 1 ? ` · earlier runs kept: ${(c2.runs || []).length - 1}` : ""}.
      Its RAW output (what each tool printed) is stored per object and never overwritten.</p>
    ${(c2.warnings || []).length ? `<ul class="hint-list">${c2.warnings.map((w) => `<li class="warn-text">${escapeHtml(w)}</li>`).join("")}</ul>` : ""}
    ${c2.registry ? `<table class="cases"><thead><tr><th>Extractor</th><th>Recovers</th><th>This run (objects)</th></tr></thead><tbody>${exRows}</tbody></table>` :
      '<p class="hint-line">Re-run the C2 search to see the extractors\' statuses.</p>'}
    ${caseId && c2.run_id ? `<p class="hint-line"><button class="btn btn-ghost btn-sm c2-reint" type="button">Re-interpret the RAW</button>
      re-reads the stored RAW with the current parsers (nothing is run again; the RAW is untouched; earlier interpretations are kept).
      ${interp ? `Done: ${interp}.` : ""}</p>` : ""}</div>`;
  return innerTabs("c2", [
    { id: "results", label: `Results (${cfgs.length})`, html: `<div class="ml-pane">${dyn}${head}${prot}${cfgs.length ? cards : empty}</div>` },
    { id: "extractors", label: "Extractors", html: extractors },
    { id: "help", label: "Help", html: c2Help(c2) },
  ]);
}

async function loadC2View(caseId) {
  const sel = document.getElementById("c2-case");
  const body = document.getElementById("c2-body");
  if (!sel || !body) return;
  loadC2Shared();
  loadLolrmm();
  loadHijacklibs();
  loadC2rules();
  loadC2Families();
  const id = await fillCaseSelect(sel, caseId || _c2Case || _openCaseId);
  _c2Case = id;
  if (!id) { body.innerHTML = '<p class="hint-line">Analyse a file first; implant configurations found in it show up here.</p>'; return; }
  body.innerHTML = '<p class="hint-line">Loading…</p>';
  try {
    const d = await fetch(`/api/cases/${encodeURIComponent(id)}/components`).then((r) => r.json());
    if (_c2Case !== id) return;
    const c2 = (d.modules || {}).c2;
    const findings = (d.findings || []).filter((f) => f.source === "c2");
    body.innerHTML = c2 ? paneC2(c2, findings, id)
      : innerTabs("c2", [
          { id: "results", label: "Results", html: '<p class="hint-line">The C2 search runs on demand: press <b>Search C2 configurations</b> to look for implant configurations in every object of this case (or only in the ones you tick under <b>Objects to scan</b>).</p>' },
          { id: "help", label: "Help", html: c2Help(null) }]);
    wireInnerTabs(body);
    wireMarks(body, id, (fid, mark) => { findings.forEach((f) => { if (f.id === fid) f.mark = mark; }); });
    wireFileActions(body, id);
  } catch (err) {
    body.innerHTML = `<p class="bad-text">Could not load the case: ${escapeHtml(String(err.message || err))}</p>`;
  }
}

async function loadHexView() {
  const sel = document.getElementById("hex-case");
  if (!sel) return;
  const id = await fillCaseSelect(sel, _hex.caseId);
  if (id !== _hex.caseId) hexResetCase(id);
  renderHexView();
}

function renderHexView() {
  const body = document.getElementById("hex-body");
  const sel = document.getElementById("hex-case");
  if (!body) return;
  if (sel && _hex.caseId && sel.value !== _hex.caseId) {
    if (![...sel.options].some((o) => o.value === _hex.caseId)) {
      sel.insertAdjacentHTML("afterbegin", `<option value="${escapeHtml(_hex.caseId)}">${escapeHtml(_hex.caseId)}</option>`);
    }
    sel.value = _hex.caseId;
  }
  if (!_hex.caseId) { body.innerHTML = '<p class="hint-line">Analyse a file first; every file of the case can then be opened here.</p>'; return; }
  body.innerHTML = paneHex();
  wireHex(body);
}

function setupMlHex() {
  const ms = document.getElementById("ml-case");
  if (ms) ms.addEventListener("change", () => { _mlCase = ms.value; loadMlView(ms.value); loadObjPicker("ml", ms.value); });
  const cs = document.getElementById("c2-case");
  if (cs) cs.addEventListener("change", () => { _c2Case = cs.value; loadC2View(cs.value); loadObjPicker("c2", cs.value); });
  const ys = document.getElementById("yara-case");
  if (ys) ys.addEventListener("change", () => loadObjPicker("yara", ys.value));
  // the picker follows the case the select shows when a tab is opened
  ["yara", "ml", "c2"].forEach((m) => {
    const box = document.getElementById(`${m}-objs`);
    if (box) box.addEventListener("toggle", () => {
      const sel = document.getElementById(`${m}-case`);
      if (box.open && sel && (!_objPick[m] || _objPick[m].cid !== sel.value)) loadObjPicker(m, sel.value);
    });
  });
  const mlRun = document.getElementById("ml-run");
  if (mlRun) mlRun.addEventListener("click", async () => {
    const sel = document.getElementById("ml-case");
    await runModuleOnCase("ml", sel && sel.value, document.getElementById("ml-run-status"), mlRun, "Scoring");
    loadMlView(sel && sel.value);
  });
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest && ev.target.closest("[data-c2-profile]");
    if (!b) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([decodeURIComponent(b.dataset.c2Profile)], { type: "text/plain" }));
    a.download = "beacon.profile";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  const c2Run = document.getElementById("c2-run");
  if (c2Run) c2Run.addEventListener("click", async () => {
    await runModuleOnCase("c2", cs && cs.value, document.getElementById("c2-run-status"), c2Run, "Searching");
    loadC2View(cs && cs.value);
  });
  const hs = document.getElementById("hex-case");
  if (hs) hs.addEventListener("change", () => { hexResetCase(hs.value); renderHexView(); quickNote("hex", hs); });
  if (ms) ms.addEventListener("change", () => quickNote("ml", ms));
  if (cs) cs.addEventListener("change", () => quickNote("c2", cs));
  if (ys) ys.addEventListener("change", () => quickNote("yara", ys));
  // a loose file: quick case, only that engine; the tab then shows it
  QUICK_DONE.yara = (async (id) => { await loadYaraCases(); ys.value = id; quickNote("yara", ys); await showYaraResults(id); });
  QUICK_DONE.ml = (async (id) => { _mlCase = id; await loadMlView(id); quickNote("ml", ms); });
  QUICK_DONE.c2 = (async (id) => { _c2Case = id; await loadC2View(id); quickNote("c2", cs); });
  QUICK_DONE.hex = (async (id) => { await fillCaseSelect(hs, id); hexResetCase(id); renderHexView(); quickNote("hex", hs); });
}

// Settings index and "manage in Settings" links: jump to a card, nothing is hidden.
function gotoSettings(id) {
  const tab = document.querySelector('.tab[data-view="settings"]');
  if (tab && tab.getAttribute("aria-selected") !== "true" && !tab.classList.contains("is-active")) tab.click();
  setTimeout(() => { const el = document.getElementById(id); if (el) el.scrollIntoView({ behavior: "smooth", block: "start" }); }, 60);
}
document.addEventListener("click", (ev) => {
  const a = ev.target.closest && ev.target.closest("[data-settings-jump], [data-goto-settings]");
  if (!a) return;
  ev.preventDefault();
  gotoSettings(a.getAttribute("data-settings-jump") || a.getAttribute("data-goto-settings"));
});

// --- Tab navigation ----------------------------------------------------------
function setupTabs() {
  const tabs = document.querySelectorAll(".tab");
  const views = document.querySelectorAll(".view");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-view");
      tabs.forEach((t) => t.classList.toggle("is-active", t === tab));
      views.forEach((v) => { v.hidden = v.getAttribute("data-view") !== target; });
      if (target === "diagnostics") loadDiagnostics();
      if (target === "marks") loadMarks(_openCaseId);
      if (target === "reputation") openReputation();
      if (target === "tasks") loadTasks();
      if (target === "cases") loadCases();
      if (target === "reports") loadReports(_openCaseId);
      if (target === "yara") loadYara().then(() => quickNote("yara", document.getElementById("yara-case")));
      if (target === "ml") loadMlView().then(() => quickNote("ml", document.getElementById("ml-case")));
      if (target === "c2") loadC2View().then(() => quickNote("c2", document.getElementById("c2-case")));
      if (target === "hex") loadHexView().then(() => quickNote("hex", document.getElementById("hex-case")));
      if (target === "dynamic") loadDynamic();
      if (target === "settings") loadSettings();
      if (target === "users") loadUsersView();
      if (target === "ai") loadAiCases();
    });
  });
}

// Settings → Network → AI endpoints on the internal network
async function setupAiEndpoints() {
  const box = document.getElementById("ai-endpoints"), msg = document.getElementById("ai-endpoints-msg");
  if (!box) return;
  try { box.value = (await (await fetch("/api/settings/ai-endpoints")).json()).endpoints.join("\n"); } catch (_) { /* optional */ }
  document.getElementById("ai-endpoints-save").addEventListener("click", async () => {
    try {
      const j = await jsonOrError(await fetch("/api/settings/ai-endpoints", { method: "PUT",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ endpoints: box.value }) }));
      box.value = j.endpoints.join("\n"); msg.className = "status ok-text"; msg.textContent = "saved";
    } catch (e) { msg.className = "status bad-text"; msg.textContent = e.message; }
  });
}

// Settings → Data: old cases, backup and restore of the configuration
function setupDataSettings() {
  const days = document.getElementById("ret-days");
  if (!days) return;
  const say = (id, ok, text) => { const m = document.getElementById(id); m.className = `status ${ok ? "ok-text" : "bad-text"}`; m.textContent = text; };
  const val = (id) => document.getElementById(id).value;
  fetch("/api/settings/retention").then((r) => r.json()).then((j) => { days.value = j.days || 0; }).catch(() => {});
  document.getElementById("ret-save").addEventListener("click", async () => {
    try {
      const n = Number(days.value);
      if (n > 0) {
        const j = await jsonOrError(await fetch(`/api/settings/retention?days=${encodeURIComponent(n)}`));
        if (!confirm(`Cases with no change in ${n} days will be deleted for good, now and from now on.\n\nToday that is ${j.old_now} case(s). Continue?`)) return;
      }
      const j = await jsonOrError(await fetch("/api/settings/retention", { method: "PUT",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ days: n }) }));
      say("ret-msg", true, j.days ? `saved: deleted after ${j.days} days` : "saved: never deleted");
    } catch (e) { say("ret-msg", false, e.message); }
  });
  document.getElementById("backup-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (val("bk-pass") !== val("bk-pass2")) { say("bk-msg", false, "The two passwords differ."); return; }
    say("bk-msg", true, "encrypting…");
    try {
      const r = await fetch("/api/settings/backup", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current: val("bk-current"), password: val("bk-pass") }) });
      if (!r.ok) { await jsonOrError(r); return; }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await r.blob());
      a.download = (/filename="([^"]+)"/.exec(r.headers.get("content-disposition") || "") || [])[1] || "docutracex.dtxbackup";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 60000);
      ev.target.reset();
      say("bk-msg", true, "Downloaded. Keep its password: it cannot be recovered.");
    } catch (e) { say("bk-msg", false, e.message); }
  });
  document.getElementById("restore-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!confirm("Replace the users, settings and keys with those of the backup? Everybody has to sign in again.")) return;
    const f = new FormData();
    f.append("file", document.getElementById("rs-file").files[0]);
    f.append("password", val("rs-pass"));
    f.append("current", val("rs-current"));
    say("rs-msg", true, "restoring…");
    try {
      const j = await jsonOrError(await fetch("/api/settings/restore", { method: "POST", body: f }));
      ev.target.reset();
      alert(`Configuration of ${(j.created || "").slice(0, 10)} restored. Restart DocuTraceX to use its certificate too, then sign in with the passwords of the backup.`);
      location.href = "/login";
    } catch (e) { say("rs-msg", false, e.message); }
  });
}

// Settings → Network → HTTPS certificate
async function loadTls() {
  const el = document.getElementById("tls-line");
  if (!el) return;
  const t = await fetch("/api/settings/tls").then((r) => r.json()).catch(() => null);
  if (!t) return;
  const now = location.protocol === "https:" ? "This page came over <b>HTTPS</b>." : "This page came over plain <b>HTTP</b>.";
  el.innerHTML = t.local_ca
    ? `${now} DocuTraceX serves a certificate of its own, issued by a CA made on this installation: a computer warns
       until it trusts that CA. <a class="btn btn-ghost btn-sm" href="/api/settings/tls/ca.crt">Download ca.crt</a>
       <a href="https://g92mz.github.io/DocuTraceX/https/" target="_blank" rel="noopener noreferrer">How to trust it</a>
       <br>For MCP clients and scripts made with Python, the public CAs and this one in one file:
       <a class="btn btn-ghost btn-sm" href="/api/settings/tls/bundle.pem">Download docutracex-bundle.pem</a>
       <a href="https://g92mz.github.io/DocuTraceX/https/#clients-made-with-python" target="_blank" rel="noopener noreferrer">How to use it</a>
       <br>SHA-256 of the CA (compare it with the console's before trusting it):
       <br><span class="mono">${escapeHtml(t.fingerprint)}</span>
       <br>Certificate for ${escapeHtml([...t.names, ...t.ips].join(", "))}, until ${escapeHtml((t.until || "").slice(0, 10))} (renewed on start).`
    : `${now} ${t.mode === "own certificate given" ? "It uses the certificate given with <span class=\"mono\">--cert</span>."
      : "There is no certificate: it is made when DocuTraceX listens on the network."}`;
}

// "Expand all" / "Collapse all": data-details-open|close = the <details> to act on, data-within =
// the block around the button (the page allows no inline handlers)
document.addEventListener("click", (ev) => {
  const b = ev.target.closest && ev.target.closest("[data-details-open], [data-details-close]");
  if (!b) return;
  const open = b.hasAttribute("data-details-open");
  const root = b.dataset.within ? b.closest(b.dataset.within) : document;
  if (root) root.querySelectorAll(open ? b.dataset.detailsOpen : b.dataset.detailsClose).forEach((d) => { d.open = open; });
});

const diagRefresh = document.getElementById("diag-refresh");
if (diagRefresh) diagRefresh.addEventListener("click", loadDiagnostics);
document.getElementById("diag-retry-close")?.addEventListener("click", () => {
  document.getElementById("diag-retry").hidden = true;
});
pollDiagRetry(); // resume showing a retry that is still running (e.g. after a reload)

setupTabs();
setupYara();
setupSettings();
loadTls();
setupAiEndpoints(); setupDataSettings();
setupAi();
setupMlHex();
setupCases();
renderFormats();
loadDiagnostics(); // initial load to set the nav indicator
loadCases();
loadConcurrency();

// "Similar objects" → open that case
document.addEventListener("click", (e) => {
  const a = e.target.closest && e.target.closest("[data-open-case]");
  if (!a) return;
  e.preventDefault();
  openComponents(a.getAttribute("data-open-case"));
});


// --- Users: your account, the user list and the audit trail (admin) ------------
let _me = { user: "", role: "" };

async function loadMe() {
  try {
    const r = await fetch("/api/auth/status");
    _me = await r.json();
  } catch (_e) { /* the page redirects on 401 */ }
  const n = document.getElementById("me-name");
  if (n) n.textContent = _me.user ? `${_me.user}${_me.role === "admin" ? " · admin" : ""}` : "";
  lockAdminControls(!!_me.user && _me.role !== "admin");
}

// What every user shares is changed by the admin only (the server refuses it too, authmw.py)
function lockAdminControls(locked) {
  document.body.classList.toggle("not-admin", locked);
  document.querySelectorAll("fieldset[data-admin-only]").forEach((f) => { f.disabled = locked; });
  document.querySelectorAll("input[data-admin-only], select[data-admin-only], button[data-admin-only], textarea[data-admin-only]").forEach((c) => {
    c.disabled = locked;
    if (locked) c.title = "Only the admin can change this";
  });
}

async function jsonOrError(r) {
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || j.error || r.statusText);
  return j;
}

async function loadUsersView() {
  await loadMe();
  document.getElementById("acct-name").textContent = _me.user;
  document.getElementById("acct-role").textContent = _me.role;
  tfaShow();
  const admin = _me.role === "admin";
  document.getElementById("users-admin").hidden = !admin;
  if (!admin) return;
  await renderUsers();
  await renderAudit();
}

// Two-step sign-in of your own account: password → QR → a code turns it on → recovery codes
let _tfaPending = false;
function tfaShow() {
  const on = !!_me.two_factor;
  document.getElementById("tfa-state").textContent = on ? "on" : "off";
  document.getElementById("tfa-code-row").hidden = !(on || _tfaPending);
  document.getElementById("tfa-go").textContent = on ? "Turn off" : _tfaPending ? "Confirm the code" : "Turn on…";
  if (!_tfaPending) document.getElementById("tfa-qr").hidden = true;
}

async function tfaGo() {
  const msg = document.getElementById("tfa-msg"), pw = document.getElementById("tfa-pw"), code = document.getElementById("tfa-code");
  const call = async (what, body) => jsonOrError(await fetch(`/api/auth/2fa/${what}`, { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }));
  msg.className = "status"; msg.textContent = "";
  try {
    if (_me.two_factor) {
      await call("off", { password: pw.value, code: code.value });
      _me.two_factor = false; msg.textContent = "Two-step sign-in is off.";
      document.getElementById("tfa-codes").hidden = true;
    } else if (!_tfaPending) {
      const j = await call("start", { password: pw.value });
      _tfaPending = true;
      const box = document.getElementById("tfa-qr");
      box.hidden = false;
      box.innerHTML = `<p class="hint-line">Scan it with the app, or type this key: <span class="mono">${escapeHtml(j.secret.replace(/(.{4})/g, "$1 "))}</span>.
        Then write the code it shows.</p><img src="${j.qr}" alt="QR of the key" width="220" height="220">`;
    } else {
      const j = await call("confirm", { code: code.value });
      _tfaPending = false; _me.two_factor = true;
      const box = document.getElementById("tfa-codes");
      box.hidden = false;
      box.innerHTML = `<p><b>Keep these recovery codes</b> (a password manager, on paper). Each one replaces the phone once.
        They are not shown again.</p><pre class="text-sample">${escapeHtml(j.recovery_codes.join("\n"))}</pre>`;
      msg.className = "status ok-text"; msg.textContent = "Two-step sign-in is on.";
    }
    code.value = ""; if (!_tfaPending) pw.value = "";
  } catch (e) { msg.className = "status bad-text"; msg.textContent = e.message; }
  tfaShow();
}
document.getElementById("tfa-go")?.addEventListener("click", tfaGo);

async function renderUsers() {
  const box = document.getElementById("users-table");
  try {
    const j = await jsonOrError(await fetch("/api/users"));
    const rows = j.users.map((u) => `<tr data-user="${escapeHtml(u.username)}">
      <td class="mono">${escapeHtml(u.username)}</td>
      <td><select class="u-role" ${u.username === "admin" ? "disabled" : ""}>
        <option value="user"${u.role === "user" ? " selected" : ""}>user</option>
        <option value="admin"${u.role === "admin" ? " selected" : ""}>admin</option></select></td>
      <td>${u.active ? '<span class="badge badge-ok">active</span>' : '<span class="badge badge-warn">disabled</span>'}</td>
      <td>${escapeHtml((u.last_login || "").replace("T", " "))}</td>
      <td>${escapeHtml((u.created || "").replace("T", " "))}</td>
      <td class="row" style="gap:6px">
        <button class="btn btn-ghost btn-sm u-pw" type="button">Set password</button>
        ${u.two_factor ? '<button class="btn btn-ghost btn-sm u-2fa" type="button" title="For who lost the phone and the recovery codes">Reset two-step</button>' : ""}
        ${u.username === "admin" ? "" : `<button class="btn btn-ghost btn-sm u-active" type="button">${u.active ? "Disable" : "Enable"}</button>
        <button class="btn btn-ghost btn-sm u-del" type="button">Delete</button>`}
      </td></tr>`).join("");
    box.innerHTML = table(["User", "Role", "State", "Last sign-in", "Created", ""], rows);
    box.querySelectorAll("tr[data-user]").forEach((tr) => {
      const name = tr.getAttribute("data-user");
      const put = async (body) => {
        try { await jsonOrError(await fetch(`/api/users/${encodeURIComponent(name)}`, {
          method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }));
          setStatus(`${name} updated`, "ok"); renderUsers(); renderAudit();
        } catch (e) { setStatus(e.message, "bad"); }
      };
      tr.querySelector(".u-role").addEventListener("change", (ev) => put({ role: ev.target.value }));
      tr.querySelector(".u-pw").addEventListener("click", () => {
        const pw = prompt(`New password for ${name} (their sessions are closed):`);
        if (pw) put({ password: pw });
      });
      tr.querySelector(".u-2fa")?.addEventListener("click", () => {
        if (confirm(`Turn two-step sign-in off for ${name}? Their password alone will be enough until they turn it on again.`)) put({ reset_2fa: true });
      });
      const act = tr.querySelector(".u-active");
      if (act) act.addEventListener("click", () => put({ active: act.textContent.trim() === "Enable" }));
      const del = tr.querySelector(".u-del");
      if (del) del.addEventListener("click", async () => {
        if (!confirm(`Delete user ${name}? Their cases and marks stay.`)) return;
        try { await jsonOrError(await fetch(`/api/users/${encodeURIComponent(name)}`, { method: "DELETE" }));
          setStatus(`${name} deleted`, "ok"); renderUsers(); renderAudit();
        } catch (e) { setStatus(e.message, "bad"); }
      });
    });
  } catch (e) { box.innerHTML = `<p class="hint-line bad-text">${escapeHtml(e.message)}</p>`; }
}

function setStatus(text, kind) {
  const st = document.getElementById("users-status");
  st.className = `status ${kind === "ok" ? "ok-text" : "bad-text"}`;
  st.textContent = text;
}

function auditQuery() {
  const q = new URLSearchParams();
  for (const [k, id] of [["user", "audit-user"], ["action", "audit-action"], ["case", "audit-case"]]) {
    const v = document.getElementById(id).value.trim();
    if (v) q.set(k, v);
  }
  return q.toString();
}

async function renderAudit() {
  const box = document.getElementById("audit-table");
  const q = auditQuery();
  document.getElementById("audit-csv").href = `/api/audit.csv${q ? `?${q}` : ""}`;
  try {
    const j = await jsonOrError(await fetch(`/api/audit?limit=500${q ? `&${q}` : ""}`));
    if (!j.entries.length) { box.innerHTML = '<p class="hint-line">Nothing recorded yet.</p>'; return; }
    const rows = j.entries.map((e) => `<tr>
      <td class="mono">${escapeHtml((e.time || "").replace("T", " "))}</td>
      <td class="mono">${escapeHtml(e.user || "")}</td>
      <td>${escapeHtml(e.action || "")}${e.detail ? ` <span class="muted">· ${escapeHtml(e.detail)}</span>` : ""}</td>
      <td class="mono">${e.case ? `<a href="#" class="audit-case" data-case="${escapeHtml(e.case)}">${escapeHtml(e.case)}</a>` : ""}</td>
      <td class="mono">${escapeHtml(String(e.status ?? ""))}</td>
      <td class="mono">${escapeHtml(e.addr || "")}</td></tr>`).join("");
    box.innerHTML = table(["Time", "User", "Action", "Case", "Status", "From"], rows);
    box.querySelectorAll(".audit-case").forEach((a) => a.addEventListener("click", (ev) => {
      ev.preventDefault(); openComponents(a.getAttribute("data-case"));
    }));
  } catch (e) { box.innerHTML = `<p class="hint-line bad-text">${escapeHtml(e.message)}</p>`; }
}

(function wireUsers() {
  const own = document.getElementById("own-pw-form");
  if (own) own.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = document.getElementById("own-pw-msg");
    const nw = document.getElementById("own-pw-new").value;
    if (nw !== document.getElementById("own-pw-new2").value) {
      msg.className = "status bad-text"; msg.textContent = "The two new passwords differ."; return;
    }
    try {
      await jsonOrError(await fetch("/api/auth/password", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current: document.getElementById("own-pw-cur").value, new: nw }) }));
      msg.className = "status ok-text"; msg.textContent = "Password changed (your other sessions were closed).";
      own.reset();
    } catch (e) { msg.className = "status bad-text"; msg.textContent = e.message; }
  });
  const nu = document.getElementById("user-new-form");
  if (nu) nu.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = document.getElementById("user-new-msg");
    try {
      const u = await jsonOrError(await fetch("/api/users", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: document.getElementById("user-new-name").value,
          password: document.getElementById("user-new-pw").value, role: document.getElementById("user-new-role").value }) }));
      msg.className = "status ok-text"; msg.textContent = `${u.username} created`;
      nu.reset(); renderUsers(); renderAudit();
    } catch (e) { msg.className = "status bad-text"; msg.textContent = e.message; }
  });
  const al = document.getElementById("audit-load");
  if (al) al.addEventListener("click", renderAudit);
  const lo = document.getElementById("logout-btn");
  if (lo) lo.addEventListener("click", async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    location.href = "/login";
  });
  const closeSessions = async (everyone) => {
    if (!confirm(everyone ? "Close everybody's sessions? You will have to sign in again too." : "Close all your sessions, this one included?")) return;
    await fetch("/api/auth/logout-all", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ everyone }) });
    location.href = "/login";
  };
  document.getElementById("logout-all")?.addEventListener("click", () => closeSessions(false));
  document.getElementById("logout-everyone")?.addEventListener("click", () => closeSessions(true));
  loadMe();
})();


// --- Version: a newer one on GitHub lights up the header; Update (admin); what's new -----
const VERSION_NOW = (document.getElementById("version-chip")?.textContent || "").trim().replace(/^v/, "");
let _versionState = null;

function changelogHtml(entries) {
  // the CHANGELOG.md subset we write: "## X — date (#n)", a bold title, "- " bullets, `code`, **bold**, *italic*
  const inline = (t) => escapeHtml(t).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[\s(])\*([^*\s][^*]*?)\*(?=[\s.,;:)]|$)/g, "$1<i>$2</i>");
  return `<div class="changelog">${entries.map((e) => {
    const rest = e.title.replace(e.version, "").replace(/^\s*[—-]\s*/, "");
    let html = `<h4><span class="cl-ver">v${escapeHtml(e.version)}</span><span class="cl-date">${escapeHtml(rest)}</span></h4>`;
    let list = false;
    for (const raw of e.body.split("\n")) {
      const line = raw.trim();
      if (!line) continue;
      if (line.startsWith("- ")) {
        if (!list) { html += "<ul>"; list = true; }
        html += `<li>${inline(line.slice(2))}</li>`;
      } else {
        if (list) { html += "</ul>"; list = false; }
        html += `<p>${inline(line)}</p>`;
      }
    }
    return html + (list ? "</ul>" : "");
  }).join("")}</div>`;
}

function wideModal(on) {
  document.querySelector("#modal .modal-box")?.classList.toggle("modal-wide", on);
}

async function checkVersion(again = 0) {
  let st;
  try { st = await fetch("/api/version").then((r) => r.json()); } catch (_e) { return; }
  _versionState = st;
  const chip = document.getElementById("version-chip");
  const btn = document.getElementById("update-btn");
  if (!chip) return;
  chip.title = st.update_available ? chip.title : `DocuTraceX ${st.current} · ${_checkedWhen(st)} · click to check for updates`;
  if (st.update_available) {
    chip.classList.add("version-new");
    chip.textContent = `v${st.current} → v${st.latest}`;
    chip.title = `DocuTraceX ${st.latest} is available (you have ${st.current}). Click to see what changes.`;
    if (btn) btn.hidden = _me.role !== "admin";
  } else if (st.checking && again < 6) {
    setTimeout(() => checkVersion(again + 1), 5000);   // the first check runs in the background
  }
}

function _checkedWhen(st) {
  if (!st || !st.checked_utc) return "not checked yet";
  const d = new Date(st.checked_utc);
  const same = d.toDateString() === new Date().toDateString();
  return "last checked " + (same ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleString());
}

// The version chip, always clickable: what's new when there is a newer version, otherwise
// "up to date" with Check now (asks GitHub at once).
async function showVersionPanel() {
  if (_versionState && _versionState.update_available) return showUpcoming();
  const st = _versionState || {};
  const err = st.error ? `<p class="bad-text">The last check failed: ${escapeHtml(st.error)}</p>` : "";
  const auto = st.check_enabled === false ? "<p>The automatic check is off; Check now still asks GitHub.</p>" : "";
  const v = await showModal(`DocuTraceX v${escapeHtml(st.current || VERSION_NOW)}`,
    `<p>${st.latest ? "You're up to date" : "No newer version known"} · ${_checkedWhen(st)}.</p>${err}${auto}`,
    [{ label: "Close", value: "close" }, { label: "Check now", value: "check", primary: true }]);
  if (v === "check") checkNow();
}

async function checkNow() {
  const chip = document.getElementById("version-chip");
  const label = chip ? chip.textContent : "";
  if (chip) { chip.textContent = "checking…"; chip.disabled = true; }
  let st = null;
  try {
    st = await fetch("/api/version?refresh=true").then((r) => r.json());
    for (let i = 0; st.checking && i < 40; i++) {           // GitHub answers in a second or two; give up after ~30 s
      await new Promise((res) => setTimeout(res, 750));
      st = await fetch("/api/version").then((r) => r.json());
    }
  } catch (e) { st = { ...(_versionState || {}), error: e.message }; }
  if (chip) { chip.textContent = label; chip.disabled = false; }
  _versionState = st;
  await checkVersion();
  showVersionPanel();
}

async function showUpcoming() {
  if (!_versionState || !_versionState.update_available) return;
  let up = { entries: [] };
  try { up = await fetch("/api/version/upcoming").then((r) => r.json()); } catch (_e) { /* offline */ }
  const admin = _me.role === "admin";
  const how = `<p>To update, stop DocuTraceX and run <code>python run.py</code> again (it asks before updating)` +
    (admin ? ", or press <b>Update</b>: it stops DocuTraceX, updates without asking and starts it again." : ".") + "</p>";
  const body = (up.entries.length ? changelogHtml(up.entries) : "<p>The list of changes could not be read from GitHub.</p>") + how;
  wideModal(true);
  const actions = [{ label: "Close", value: "close" }];
  if (admin) actions.push({ label: "Update now", value: "update", primary: true });
  const v = await showModal(`DocuTraceX ${_versionState.latest} is available`, body, actions);
  wideModal(false);
  if (v === "update") runUpdate();
}

async function runUpdate() {
  const st = _versionState || {};
  let tasks = 0;
  try { tasks = (await fetch("/api/tasks").then((r) => r.json())).active || 0; } catch (_e) { /* ignore */ }
  const warn = tasks ? `<p class="bad-text"><b>${tasks} analysis task(s) are still running</b> and will be cut off (run them again afterwards).</p>` : "";
  const ok = await showModal(`Update to ${st.latest || "the latest version"}?`,
    `<p>DocuTraceX stops, <code>run.py --update</code> updates it without asking, re-provisions the toolchain and starts it again on the same address. Everyone using it is disconnected for a minute or two; this page reloads by itself.</p>
     <p>Cases, rules, settings and tools are kept.</p>${warn}`,
    [{ label: "Cancel", value: false }, { label: tasks ? "Stop the tasks and update" : "Update", value: true, primary: true }]);
  if (!ok) return;
  let r;
  try {
    r = await fetch("/api/version/update", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ force: !!tasks }) });
  } catch (e) { await showModal("Update not started", `<p>${escapeHtml(e.message)}</p>`, [{ label: "OK", value: 1 }]); return; }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    await showModal("Update not started", `<p>${escapeHtml(j.detail || j.error || r.statusText)}</p>`, [{ label: "OK", value: 1 }]);
    return;
  }
  waitForRestart(j.from || VERSION_NOW, j.log || "");
}

function waitForRestart(from, log) {
  const w = document.createElement("div");
  w.className = "update-wait";
  w.innerHTML = `<div class="modal-box"><h3>Updating DocuTraceX…</h3>
    <p id="update-wait-msg">Stopping, updating and starting again. This page reloads when it is back.</p></div>`;
  document.body.appendChild(w);
  const t0 = Date.now();
  let down = false;
  const tick = async () => {
    try {
      const h = await fetch("/health", { cache: "no-store" }).then((r) => r.json());
      if (down || h.version !== from) {
        if (h.version !== from || Date.now() - t0 > 20000) { location.reload(); return; }
      }
    } catch (_e) { down = true; }
    if (Date.now() - t0 > 15 * 60 * 1000) {
      document.getElementById("update-wait-msg").innerHTML =
        `It is taking long. Check the window or log of the update${log ? ` (<code>${escapeHtml(log)}</code>)` : ""}, or run <code>python run.py</code> again.`;
      return;
    }
    setTimeout(tick, 2000);
  };
  setTimeout(tick, 2500);
}

async function showWhatsNew() {
  let wn;
  try { wn = await fetch("/api/version/whatsnew").then((r) => r.json()); } catch (_e) { return; }
  if (!wn.entries || !wn.entries.length) return;
  wideModal(true);
  await showModal(`What's new since v${wn.since}`,
    `<p>DocuTraceX was updated to <b>v${escapeHtml(wn.current)}</b>. Changes since the version you had:</p>${changelogHtml(wn.entries)}`,
    [{ label: "Got it", value: 1, primary: true }]);
  wideModal(false);
  fetch("/api/version/seen", { method: "POST" }).catch(() => {});
}

(async function initVersion() {
  document.getElementById("version-chip")?.addEventListener("click", showVersionPanel);
  document.getElementById("update-btn")?.addEventListener("click", runUpdate);
  await loadMe();
  checkVersion();
  showWhatsNew();
})();


/* ---------- Dynamic analysis (WSL) ---------- */
const DYN = { pane: "run",  distro: "", ready: false, timer: null };

async function dynJson(url, opts) {
  const r = await fetch(url, opts);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.detail || d.error || `HTTP ${r.status}`);
  return d;
}
const dynPut = (url, body) => dynJson(url, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const dynPost = (url, body) => dynJson(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

function dynPane(name) {
  DYN.pane = name;
  document.querySelectorAll("#dyn-subtabs .subtab").forEach((b) => b.classList.toggle("is-active", b.dataset.dynTab === name));
  document.querySelectorAll("[data-dyn-pane]").forEach((p) => { p.hidden = p.dataset.dynPane !== name; });
  if (name === "results") dynRuns(document.getElementById("dyn-res-case").value);
}

// the Results tab follows the case picked to run (and can show any other)
async function dynResCase(id) {
  const sel = document.getElementById("dyn-res-case");
  const got = await fillCaseSelect(sel, id);
  if (DYN.pane === "results") dynRuns(got);
  return got;
}

async function loadDynamic() {
  const on = (await dynJson("/api/dynamic/enabled").catch(() => ({ enabled: false }))).enabled;
  document.getElementById("dyn-enabled").checked = on;
  document.getElementById("dyn-off").hidden = on;
  document.getElementById("dyn-body").hidden = !on;
  if (!on) { clearInterval(DYN.timer); DYN.timer = null; return; }
  dynDistros(); dynSetup(); dynImages(); dynCases(DYN.pick || undefined); DYN.pick = null;
  if (!DYN.timer) DYN.timer = setInterval(() => {
    if (document.querySelector('.view[data-view="dynamic"]').hidden) return;
    dynImages(); dynLive();
  }, 3000);
  dynLive();
}

async function dynDistros() {
  const box = document.getElementById("dyn-distros");
  const d = await dynJson("/api/dynamic/distros").catch((e) => ({ available: false, distros: [], error: e.message }));
  if (!d.distros.length) { box.innerHTML = `<p class="hint-line">${escapeHtml(d.error || "No WSL distros.")}</p>`; return; }
  box.innerHTML = `<table class="cases"><thead><tr><th></th><th>Distro</th><th>State</th><th>WSL</th><th></th></tr></thead><tbody>${
    d.distros.map((x) => `<tr><td><input type="radio" name="dyn-distro" value="${escapeHtml(x.name)}"${x.selectable ? "" : " disabled"}${x.name === DYN.distro ? " checked" : ""}></td>
      <td>${escapeHtml(x.name)}${x.default ? ' <span class="badge badge-muted">default</span>' : ""}</td><td>${escapeHtml(x.state)}</td><td>${x.version}</td>
      <td class="hint-line">${escapeHtml(x.reason || "")}</td></tr>`).join("")}</tbody></table>
    <button id="dyn-check" class="btn btn-ghost btn-sm" type="button">Run the hardening checks</button>`;
  box.querySelectorAll('input[name="dyn-distro"]').forEach((r) => r.addEventListener("change", () => {
    DYN.distro = r.value; DYN.ready = false; dynImageBtn(); document.getElementById("dyn-checks").innerHTML = "";
  }));
  document.getElementById("dyn-check").addEventListener("click", dynChecks);
}

async function dynChecks() {
  const box = document.getElementById("dyn-checks");
  if (!DYN.distro) { box.innerHTML = '<p class="hint-line">Pick a distro first.</p>'; return; }
  box.innerHTML = '<p class="hint-line">Checking (the distro starts if it was stopped)…</p>';
  const d = await dynJson(`/api/dynamic/distros/${encodeURIComponent(DYN.distro)}/checks`).catch((e) => ({ ready: false, checks: [], error: e.message }));
  DYN.ready = !!d.ready; dynImageBtn();
  box.innerHTML = (d.error ? `<p class="hint-line">${escapeHtml(d.error)}</p>` : "") + `<ul class="dyn-checks">${
    d.checks.map((c) => `<li><span class="badge ${c.ok ? "badge-ok" : c.warn ? "badge-muted" : "badge-bad"}" title="${c.warn ? "Windows-side setting (affects every distro): a warning, it does not block" : ""}">${c.ok ? "✓" : c.warn ? "⚠" : "✗"}</span> <b>${escapeHtml(c.label)}</b> — ${escapeHtml(c.detail)}${
      c.fix ? `<div class="hint-line">Fix: <code>${escapeHtml(c.fix)}</code></div>` : ""}</li>`).join("")}</ul>${
    d.checks.length ? `<p class="hint-line">${d.ready ? `✓ Ready: you can create the image.${d.checks.some((c) => c.warn && !c.ok) ? " The ⚠ do not block: they are global WSL settings or things WSL sets for the whole VM, and each run is isolated from them (see 'Each run is isolated')." : ""}` : "Fix the ✗ checks, restart the distro and check again (⚠ are warnings and do not block)."}</p>` : ""}`;
}

function dynImageBtn() { document.getElementById("dyn-image").disabled = !(DYN.distro && DYN.ready); }

// the preparation steps: one card each (number, title, text, the file to download, the commands with a Copy
// button); the optional ones marked, the maintenance ones (run again, start from scratch) apart at the end
async function dynSetup() {
  const box = document.getElementById("dyn-steps");
  if (box.dataset.done) return;
  const d = await dynJson("/api/dynamic/setup").catch(() => ({ steps: [] }));
  const card = (s, n) => `<li class="dyn-step${s.kind ? ` dyn-step-${s.kind}` : ""}">
    <div class="dyn-step-head">${n ? `<span class="dyn-step-n">${n}</span>` : ""}<span class="dyn-step-title">${escapeHtml(s.title)}</span>${
      s.kind === "optional" ? ' <span class="badge badge-muted">optional</span>' : ""}</div>
    ${s.text ? `<p class="dyn-step-text">${escapeHtml(s.text)}</p>` : ""}
    ${s.download ? `<a class="btn btn-primary dyn-step-dl" href="${escapeHtml(s.download)}" download="${escapeHtml(s.download_name || "prepare_dtx.sh")}">⬇ Download ${escapeHtml(s.download_name || "prepare_dtx.sh")}</a>` : ""}
    ${s.command ? `<div class="dyn-cmdbox"><pre class="dyn-cmd">${escapeHtml(s.command)}</pre><button class="btn btn-ghost btn-sm dyn-copy" type="button" data-copy="${escapeHtml(s.command)}">Copy</button></div>` : ""}
  </li>`;
  const main = d.steps.filter((s) => s.kind !== "later");
  const later = d.steps.filter((s) => s.kind === "later");
  box.innerHTML = `<ol class="dyn-steps">${main.map((s, i) => card(s, i + 1)).join("")}</ol>${
    later.length ? `<h4 class="dyn-steps-later">Later</h4><ol class="dyn-steps">${later.map((s) => card(s, 0)).join("")}</ol>` : ""}`;
  box.querySelectorAll(".dyn-copy").forEach((b) => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); }
    catch (e) {                              // no clipboard API (http, old browser): select the text instead
      const r = document.createRange(); r.selectNodeContents(b.previousElementSibling);
      const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); document.execCommand("copy");
    }
    b.textContent = "Copied ✓"; setTimeout(() => { b.textContent = "Copy"; }, 1500);
  }));
  box.dataset.done = "1";
}

const dynSize = (n) => n > 1 << 30 ? `${(n / (1 << 30)).toFixed(2)} GB` : `${(n / (1 << 20)).toFixed(1)} MB`;

async function dynPythons() {
  const box = document.getElementById("dyn-pynote");
  const p = await dynJson("/api/dynamic/pythons").catch(() => null);
  const notes = (p && p.notes) || [];
  box.hidden = !notes.length;
  box.innerHTML = notes.map((n) => `⚠ ${escapeHtml(n)}`).join("<br>");
}

async function dynImages() {
  const d = await dynJson("/api/dynamic/images").catch(() => null);
  if (!d) return;
  dynPythons();
  const setup = document.getElementById("dyn-setup");     // no image yet: the preparation steps start open
  if (setup && !d.images.length && !setup.dataset.auto) { setup.open = true; setup.dataset.auto = "1"; dynSetup(); }
  const dir = document.getElementById("dyn-dir");
  if (document.activeElement !== dir) dir.value = d.dir;
  const j = d.job || {};
  document.getElementById("dyn-job").textContent = j.state === "running" ? `Creating the image of ${j.distro}: ${j.step || ""} ${j.bytes ? dynSize(j.bytes) : ""}${j.vhd_error ? ` — why not a virtual disk: ${j.vhd_error}` : ""}`
    : j.state === "failed" ? `The image of ${j.distro} failed: ${j.error}` : j.state === "done" ? `Image of ${j.distro} created.` : "";
  document.getElementById("dyn-images").innerHTML = d.images.length ? `<table class="cases"><thead><tr><th>Image</th><th>Created</th><th>Size</th><th>SHA-256</th><th>Tools</th><th></th></tr></thead><tbody>${
    d.images.map((i) => `<tr><td>${escapeHtml(i.file)}${i.present ? "" : ' <span class="badge badge-bad">missing</span>'}</td><td>${escapeHtml(i.created)}</td><td>${dynSize(i.size)}</td>
      <td class="mono" title="${escapeHtml(i.sha256)}">${escapeHtml(i.sha256.slice(0, 16))}…</td><td>${escapeHtml(Object.entries(i.tools || {}).map(([k, v]) => `${k} ${v}`).join(", "))}</td>
      <td><button class="btn btn-ghost btn-sm" type="button" data-dyn-del="${escapeHtml(i.sha256)}" data-dyn-del-name="${escapeHtml(i.file)}">Delete</button></td></tr>`).join("")}</tbody></table><p class="hint-line">Runs use the image picked in step 3 (the newest by default).</p>`
    : '<p class="hint-line">No image yet: prepare a distro, pass the checks and press Crear imagen.</p>';
  document.querySelectorAll("#dyn-images [data-dyn-del]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`Delete the image ${b.dataset.dynDelName}? Runs already done keep their results; new runs need another image.`)) return;
    const st = document.getElementById("dyn-job");
    try { await dynJson(`/api/dynamic/images/${encodeURIComponent(b.dataset.dynDel)}`, { method: "DELETE" }); st.textContent = `Image ${b.dataset.dynDelName} deleted.`; }
    catch (e) { st.textContent = e.message; }
    dynImages();
  }));
  const sel = document.getElementById("dyn-run-image");
  const present = d.images.filter((i) => i.present);
  const key = present.map((i) => i.sha256).join(",");
  if (sel.dataset.key !== key) {                 // rebuild only when the list changes (keeps the choice)
    const prev = sel.value;
    sel.innerHTML = present.map((i, n) => `<option value="${escapeHtml(i.sha256)}">${escapeHtml(i.distro)} — ${escapeHtml(i.created)}${n === 0 ? " (newest)" : ""}</option>`).join("")
      || '<option value="">no image yet</option>';
    if (present.some((i) => i.sha256 === prev)) sel.value = prev;
    sel.dataset.key = key;
  }
}

async function dynCases(pick) {
  const sel = document.getElementById("dyn-case");
  const id = await fillCaseSelect(sel, pick);
  const files = id ? (await dynJson(`/api/cases/${encodeURIComponent(id)}/hex/files`).catch(() => ({ files: [] }))).files : [];
  document.getElementById("dyn-file").innerHTML = files.map((f) => `<option value="${escapeHtml(f.path)}">${escapeHtml(f.label)}</option>`).join("");
  document.getElementById("dyn-with").innerHTML = files.map((f) => `<option value="${escapeHtml(f.path)}">${escapeHtml(f.label)}</option>`).join("");
  dynPlan(id);
  dynResCase(id);
}

// The run as the case's dropper script does it: the program it launches, its files under the names it gave them.
async function dynPlan(id) {
  const box = document.getElementById("dyn-plan");
  DYN.names = null;
  box.hidden = true; box.innerHTML = "";
  const p = id ? (await dynJson(`/api/dynamic/plan/${encodeURIComponent(id)}`).catch(() => ({}))).plan : null;
  if (!p) return;
  box.innerHTML = `<p><strong>As the dropper runs it</strong> <span class="hint-line">— ${escapeHtml(p.why)}</span></p>
    <table class="cases"><thead><tr><th>File in the case</th><th>Runs as</th><th></th></tr></thead><tbody>${p.files.map((f) => `<tr>
      <td class="mono">${escapeHtml(f.rel.split("/").pop())}</td><td class="mono">${escapeHtml(f.as)}</td>
      <td>${f.main ? '<span class="badge badge-bad">main</span>' : f.pe ? `<span class="badge badge-muted">${escapeHtml(f.pe)}</span>` : ""}</td></tr>`).join("")}</tbody></table>
    <p class="hint-line">${p.arguments ? `arguments <span class="mono">${escapeHtml(p.arguments)}</span>` : "no arguments"}${p.export ? ` · export <span class="mono">${escapeHtml(p.export)}</span>` : ""}</p>
    <button id="dyn-plan-use" class="btn btn-primary btn-sm" type="button">Set up this run</button> <span class="hint-line">fills the run above; check it and press Run</span>`;
  box.hidden = false;
  if (DYN.pickedNow) { box.scrollIntoView({ block: "center" }); DYN.pickedNow = false; }
  document.getElementById("dyn-plan-use").addEventListener("click", () => {
    document.getElementById("dyn-file").value = p.main;
    const want = new Set(p.with);
    [...document.getElementById("dyn-with").options].forEach((o) => { o.selected = want.has(o.value); });
    document.getElementById("dyn-args").value = p.arguments || "";
    document.getElementById("dyn-export").value = p.export || "";
    DYN.names = p.names;
    document.getElementById("dyn-status").textContent = "Run set up as the dropper does it: press Run.";
  });
}

async function dynRuns(id) {
  const box = document.getElementById("dyn-runs");
  if (!id) { box.innerHTML = ""; return; }
  const d = await dynJson(`/api/dynamic/runs/${encodeURIComponent(id)}`).catch(() => ({ runs: [] }));
  const link = (rel, t) => `<a href="/api/cases/${encodeURIComponent(id)}/file?path=${encodeURIComponent(rel)}">${t}</a>`;
  box.innerHTML = d.runs.length ? `<table class="cases"><thead><tr><th>File</th><th>State</th><th>Tool</th><th>Time</th><th>Finished</th><th></th></tr></thead><tbody>${
    d.runs.map((r) => `<tr><td>${escapeHtml(r.file)}</td><td><span class="badge ${r.state === "done" ? "badge-ok" : r.state === "failed" ? "badge-bad" : "badge-muted"}">${escapeHtml(r.state)}</span>${r.summary && r.summary.needs_arguments ? ' <span class="badge badge-warn" title="It ended on its usage message: open the trace">needs arguments</span>' : ""}${
      r.error ? `<div class="hint-line">${escapeHtml(r.error)}</div>` : ""}${(r.warnings || []).map((w) => `<div class="hint-line">⚠ ${escapeHtml(w)}</div>`).join("")}</td><td>${escapeHtml(r.tool || "")}</td><td>${r.elapsed != null ? `${r.elapsed}s` : ""}</td><td>${escapeHtml(r.finished_utc || "")}</td>
      <td>${r.summary ? `<button class="btn btn-ghost btn-sm" type="button" data-dyn-trace="${escapeHtml(r.run_id)}">Trace</button> ` : ""}${link(`dynamic/${r.run_id}/trace.json`, "trace.json")} · ${link(`dynamic/${r.run_id}/run.json`, "run.json")}${r.dropped_zip ? " · " + link(`dynamic/${r.run_id}/dropped.zip`, "dropped.zip") : ""}${r.memdump_zip ? " · " + link(`dynamic/${r.run_id}/memdump.zip`, "memdump.zip") : ""}</td></tr>`).join("")}</tbody></table><div id="dyn-trace"></div>`
    : '<p class="hint-line">No runs in this case yet.</p>';
  box.querySelectorAll("[data-dyn-trace]").forEach((b) => b.addEventListener("click", () => dynTrace(id, b.dataset.dynTrace)));
}

async function dynTrace(id, rid) {
  const box = document.getElementById("dyn-trace");
  box.innerHTML = '<p class="hint-line">Loading the trace…</p>';
  let t;
  try { t = await dynJson(`/api/dynamic/runs/${encodeURIComponent(id)}/${encodeURIComponent(rid)}/trace`); }
  catch (e) { box.innerHTML = `<p class="hint-line">${escapeHtml(e.message)}</p>`; return; }
  const s = t.summary || {};
  const tbl = (head, rows) => rows.length ? `<table class="cases"><thead><tr>${head.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead><tbody>${
    rows.map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c == null ? "" : String(c))}</td>`).join("")}</tr>`).join("")}</tbody></table>` : '<p class="hint-line">(none)</p>';
  const sec = (title, n, body, open) => `<details class="dyn-sec"${open ? " open" : ""}><summary><b>${escapeHtml(title)}</b> (${n})</summary>${body}</details>`;
  const cats = Object.entries(t.categories || {}).sort((a, b) => b[1] - a[1]);
  const base = `/api/cases/${encodeURIComponent(id)}/file?path=`;
  box.innerHTML = `<h3>Trace of ${escapeHtml(rid)} <span class="badge badge-muted">seen in emulation</span></h3>
    <p class="hint-line">${escapeHtml(t.tool || "")} · ${s.elapsed ?? "?"}s · ${(s.calls || 0).toLocaleString()} API calls (${s.unique_apis || 0} distinct) · ${(s.instructions || 0).toLocaleString()} instructions${s.stopped ? " · stopped" : ""}</p>
    ${t.usage_hint ? `<p class="hint-line"><span class="badge badge-warn">needs arguments</span> It read its command line and ended with exit code ${escapeHtml(String(t.usage_hint.exit_code))} after ${t.usage_hint.calls} API calls: ${
      t.usage_hint.given ? `it printed its usage although it was given arguments${t.arguments ? ` (<code>${escapeHtml(t.arguments)}</code>)` : ""}, so it did not accept them.` : "this run is its usage message, not what it does."}${
      t.usage_hint.usage ? ` Its own line: <code>${escapeHtml(t.usage_hint.usage)}</code>.` : ""}${
      t.usage_hint.suggested ? ` Run it again with the arguments <code>${escapeHtml(t.usage_hint.suggested)}</code>.` : " Run it again with other arguments."}</p>` : ""}
    <div class="dyn-cats">${cats.map(([c, n]) => `<button class="btn btn-ghost btn-sm" type="button" data-dyn-cat="${escapeHtml(c)}">${escapeHtml(c)} ${n}</button>`).join("")}
      <button class="btn btn-ghost btn-sm" type="button" data-dyn-cat="">all</button></div>
    ${sec("Highlights", (t.highlights || []).length, tbl(["#", "Category", "What"], (t.highlights || []).map((h) => [h.i, h.cat, h.text])), true)}
    <details class="dyn-sec" open><summary><b>Timeline</b> (${(t.timeline || []).length}) <span class="hint-line">as Sysmon / Windows events, in the order the run did it — emulated time, not a time of day</span></summary>
      <div class="dyn-cats" id="dyn-tl-ids"></div><div id="dyn-tl"></div>
      <a class="btn btn-ghost btn-sm" href="/api/dynamic/runs/${encodeURIComponent(id)}/${encodeURIComponent(rid)}/timeline.jsonl" download>Download the timeline (JSONL, Sysmon fields)</a></details>
    ${t.partial ? `<p class="hint-line">⚠ Partial: ${escapeHtml(t.partial)}.</p>` : ""}
    ${t.arguments ? `<p class="hint-line">Arguments: <span class="mono">${escapeHtml(t.arguments)}</span></p>` : ""}
    ${(t.renamed || []).length ? `<p class="hint-line">Renamed for the program to find them: ${t.renamed.map(escapeHtml).join("; ")}</p>` : ""}
    ${(t.responses || []).length || (t.served || []).length ? `<p class="hint-line">Simulated responses${(t.responses || []).length ? `: ${t.responses.map((r) => `${escapeHtml(r.file)} for <span class="mono">${escapeHtml(r.match)}</span>`).join("; ")}` : ""}${
      (t.served || []).length ? ` — served ${t.served.length}: ${t.served.slice(0, 8).map((x) => `<span class="mono">${escapeHtml(x.url)}</span> ← ${escapeHtml(x.file)}`).join(", ")}` : " — none was asked for"}</p>` : ""}
    ${(t.companions || []).length ? sec("Files run together", t.companions.length, tbl(["File", "Size", "Used by the sample"], t.companions.map((c) => [c.name, c.size, [c.loaded ? "loaded as a DLL" : "", c.read ? "read" : ""].filter(Boolean).join(", ")])), true) : ""}
    ${t.exports ? sec("Exports", t.exports.functions, `<p class="hint-line">${t.exports.requested ? `Ran the export you picked: <b>${escapeHtml(t.exports.requested)}</b>.` : "Ran the likely ones first."} ${t.exports.not_run ? `${t.exports.not_run} exported function(s) not run.` : ""}</p><p class="mono">${escapeHtml((t.exports.ran || []).join(", "))}</p>`, !!t.exports.not_run) : ""}
    ${sec("Files", (t.files || []).length, tbl(["#", "Operation", "Path", "Size", "Written"], (t.files || []).map((x) => [x.i, x.op, x.path, x.size, x.sample])))}
    ${sec("Registry", (t.registry || []).length, tbl(["#", "Operation", "Key", "Value", "Data"], (t.registry || []).map((x) => [x.i, x.op, x.path, x.value_name, x.data])))}
    ${sec("Network", (t.network || []).length, tbl(["#", "Operation", "Host / query", "Port", "Proto", "Data"], (t.network || []).map((x) => [x.i, x.op, x.query || x.server, x.port, x.proto, x.data])))}
    ${sec("Processes / threads", (t.processes || []).length, tbl(["Operation", "Path", "Command line", "PID"], (t.processes || []).map((x) => [x.op, x.path, x.command_line, x.pid])))}
    ${sec("Modules loaded", (t.modules || []).length, tbl(["Name", "Path", "Base"], (t.modules || []).map((x) => [x.name, x.path, x.base])))}
    ${sec("APIs resolved with GetProcAddress", (t.resolved || []).length, `<p class="mono">${escapeHtml((t.resolved || []).join(", "))}</p>`)}
    ${sec("Memory", (t.memory || []).length, tbl(["#", "Operation", "Base", "Size", "Permissions"], (t.memory || []).map((x) => [x.i, x.op, x.base, x.size, x.permissions])))}
    ${sec("Dumps", (t.dumps || []).length, (t.dumps || []).length ? `<table class="cases"><thead><tr><th>Dump</th><th>Source</th><th>Size</th><th>SHA-256</th><th>YARA</th><th>C2</th></tr></thead><tbody>${
      t.dumps.map((d) => `<tr><td><a href="${base}${encodeURIComponent(`dynamic/${rid}/dumps/${d.name}`)}">${escapeHtml(d.name)}</a></td><td>${escapeHtml(d.source)}</td><td>${d.size}</td><td class="mono">${escapeHtml(d.sha256)}</td>
        <td>${escapeHtml((d.yara || []).join(", "))}</td><td>${escapeHtml((d.c2 || []).map((c) => `${c.family}: ${(c.c2 || []).join(", ")}`).join("; "))}</td></tr>`).join("")}</tbody></table>` : '<p class="hint-line">(none)</p>', true)}
    ${t.memdump ? sec("Process memory dump", (t.memdump.regions || []).length, `${(t.memdump.regions || []).length ? `<table class="cases"><thead><tr><th>Region</th><th>Origin</th><th>Perms</th><th>Size</th><th>Tag</th><th>YARA</th><th>C2</th></tr></thead><tbody>${
      t.memdump.regions.map((x) => `<tr><td><a href="${base}${encodeURIComponent(`dynamic/${rid}/memdump/${x.file}`)}">${escapeHtml(x.base)}</a></td><td>${escapeHtml(x.origin)}</td><td>${escapeHtml(x.perms || "")}</td><td>${x.size}</td><td>${escapeHtml(x.tag)}</td>
        <td>${escapeHtml((x.yara || []).join(", "))}</td><td>${escapeHtml((x.c2 || []).map((c) => `${c.family}: ${(c.c2 || []).join(", ")}`).join("; "))}</td></tr>`).join("")}</tbody></table>` : '<p class="hint-line">(no region)</p>'}${
      (t.memdump.skipped || []).length ? `<p class="hint-line">Not dumped: ${escapeHtml(t.memdump.skipped.join("; "))}</p>` : ""}
      <p class="hint-line">Also analysed as children in <b>Nested</b> (the case is re-analysed after the run). <a href="${base}${encodeURIComponent(`dynamic/${rid}/memdump.zip`)}">memdump.zip</a></p>`, true) : ""}
    ${sec("IOCs seen in emulation", (t.iocs || []).length, tbl(["Type", "Value", "Where"], (t.iocs || []).map((i) => [i.type, i.value, ((i.occurrences || [])[0] || {}).location || ""])), true)}
    ${sec("Strings in memory (emulator environment removed)", ((t.strings || {}).ansi || []).length + ((t.strings || {}).unicode || []).length, `<pre class="dyn-cmd">${escapeHtml([...((t.strings || {}).ansi || []), ...((t.strings || {}).unicode || [])].join("\n"))}</pre>`)}
    ${sec("Errors and exceptions", (t.errors || []).length + (t.exceptions || []).length, tbl(["Type", "Message / code", "PC", "API"], [...(t.errors || []), ...(t.exceptions || [])].map((e) => [e.type || e.op, e.message || e.exception_code, e.pc, e.api])))}
    <details class="dyn-sec" open><summary><b>API calls</b> (${(t.calls || []).length})</summary>
      <input id="dyn-call-filter" class="dyn-dir" type="search" placeholder="Filter by API or argument">
      <div id="dyn-calls"></div></details>
    <a class="btn btn-ghost btn-sm" href="${base}${encodeURIComponent(`dynamic/${rid}/trace.json`)}" download>Download the trace (JSON)</a>`;
  let cat = "";
  const calls = () => {
    const q = (document.getElementById("dyn-call-filter").value || "").toLowerCase();
    const rows = (t.calls || []).filter((c) => (!cat || c.cat === cat) && (!q || `${c.api} ${c.args.join(" ")}`.toLowerCase().includes(q)));
    document.getElementById("dyn-calls").innerHTML = `<p class="hint-line">${rows.length} calls${rows.length > 2000 ? " (first 2,000 shown; the JSON has all)" : ""}</p>` +
      tbl(["#", "Category", "API", "Arguments", "Return", "PC", "×"], rows.slice(0, 2000).map((c) => [c.i, c.cat, c.api, c.args.join(", "), c.ret, c.pc, c.calls > 1 ? c.calls : ""]));
  };
  // timeline: one row per event, filter by EventID; persistence / injection marked
  const tl = t.timeline || [];
  const tlMain = (e) => e.CommandLine || e.TargetFilename || e.TargetObject || e.DestinationHostname || e.Url || e.QueryName
    || e.ImageLoaded || e.ScriptBlockFile || e.Function || e.TargetProcessId || "";
  const tlMore = (e) => [e.Details && `= ${e.Details}`, e.Url && e.DestinationHostname && e.Url, e.DestinationPort && `port ${e.DestinationPort}`,
    e.Arguments, e.Source].filter(Boolean).join(" · ");
  let tlId = "";
  const tlDraw = () => {
    const rows = tl.filter((e) => !tlId || String(e.EventID) === tlId);
    document.getElementById("dyn-tl").innerHTML = rows.length ? `<table class="cases dyn-tl"><thead><tr><th>#</th><th>EventID</th><th>Event</th><th>What</th><th>Details</th><th></th></tr></thead><tbody>${
      rows.slice(0, 3000).map((e) => `<tr${(e.Tags || []).length ? ' class="dyn-tl-mark"' : ""}><td>${e.Sequence}</td><td>${e.EventID}</td><td>${escapeHtml(e.Event || "")}</td>
        <td class="mono">${escapeHtml(String(tlMain(e)))}</td><td>${escapeHtml(tlMore(e))}</td><td>${(e.Tags || []).map((g) => `<span class="badge badge-bad">${escapeHtml(g)}</span>`).join(" ")}</td></tr>`).join("")}</tbody></table>${
      rows.length > 3000 ? '<p class="hint-line">First 3,000 shown; the JSONL has all.</p>' : ""}` : '<p class="hint-line">(nothing the run did maps to a Windows event)</p>';
  };
  const ids = {};
  tl.forEach((e) => { ids[e.EventID] = (ids[e.EventID] || 0) + 1; });
  document.getElementById("dyn-tl-ids").innerHTML = Object.entries(ids).map(([k, n]) => `<button class="btn btn-ghost btn-sm" type="button" data-dyn-tl="${k}">${k} · ${escapeHtml((tl.find((e) => String(e.EventID) === k) || {}).Event || "")} ${n}</button>`).join("")
    + (tl.length ? '<button class="btn btn-ghost btn-sm" type="button" data-dyn-tl="">all</button>' : "");
  box.querySelectorAll("[data-dyn-tl]").forEach((b) => b.addEventListener("click", () => { tlId = b.dataset.dynTl; tlDraw(); }));
  tlDraw();
  box.querySelectorAll("[data-dyn-cat]").forEach((b) => b.addEventListener("click", () => { cat = b.dataset.dynCat; calls(); }));
  document.getElementById("dyn-call-filter").addEventListener("input", calls);
  calls();
}

async function dynLive() {
  const d = await dynJson("/api/tasks").catch(() => ({ tasks: [] }));
  const live = (d.tasks || []).filter((t) => t.type === "dynamic" && ["queued", "running", "cancelling"].includes(t.state));
  const box = document.getElementById("dyn-live");
  box.innerHTML = live.map((t) => `<div class="dyn-live"><span class="badge badge-muted">${escapeHtml(t.state)}</span> <b>${escapeHtml(t.filename)}</b>
    <span class="mono">${escapeHtml((t.steps[0] || {}).detail || "")}</span>
    <button class="btn btn-ghost btn-sm" type="button" data-dyn-stop="${escapeHtml(t.id)}">Stop</button></div>`).join("");
  box.querySelectorAll("[data-dyn-stop]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true; await fetch(`/api/tasks/${encodeURIComponent(b.dataset.dynStop)}/cancel`, { method: "POST" });
  }));
  if (DYN.wasLive && !live.length) dynRuns(document.getElementById("dyn-res-case").value);
  DYN.wasLive = live.length > 0;
  const badge = document.getElementById("dyn-running");
  badge.hidden = !live.length; badge.textContent = live.length ? `${live.length} running` : "";
}

function dynRespRow() {
  const box = document.getElementById("dyn-resp");
  const row = document.createElement("div");
  row.className = "dyn-form dyn-resp-row";
  const id = `dyn-resp-${Date.now()}-${box.children.length}`;
  row.innerHTML = `<input type="file" id="${id}" class="file-native">
    <label for="${id}" class="btn btn-ghost btn-sm">Choose file…</label><span class="file-name">no file chosen</span>
    <label class="hint-line" title="The downloads it answers: a part of the URL (factura-sync.example.net/stage2), an extension (.bin) or empty for any URL. The most specific one wins.">for URLs containing
      <input type="text" class="dyn-min dyn-resp-match" style="width:240px" maxlength="300" placeholder="(empty: any URL)"></label>
    <button class="btn btn-ghost btn-sm" type="button" title="Remove this response">✕</button>`;
  const fin = row.querySelector("input[type=file]");
  fin.addEventListener("change", () => { row.querySelector(".file-name").textContent = fin.files[0] ? fin.files[0].name : "no file chosen"; });
  row.querySelector("button").addEventListener("click", () => row.remove());
  box.appendChild(row);
}

async function dynResponses() {
  const out = [];
  for (const row of document.querySelectorAll("#dyn-resp .dyn-resp-row")) {
    const f = row.querySelector("input[type=file]").files[0];
    if (!f) continue;
    const bytes = new Uint8Array(await f.arrayBuffer());
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    out.push({ name: f.name, match: row.querySelector(".dyn-resp-match").value.trim(), data_b64: btoa(bin) });
  }
  return out;
}

(function dynWire() {
  const sw = document.getElementById("dyn-enabled");
  if (!sw) return;
  sw.addEventListener("change", async () => { await dynPut("/api/dynamic/enabled", { on: sw.checked }).catch(() => {}); loadDynamic(); });
  document.getElementById("dyn-dir-save").addEventListener("click", async () => {
    const st = document.getElementById("dyn-job");
    try { await dynPut("/api/dynamic/images/dir", { path: document.getElementById("dyn-dir").value }); st.textContent = "Folder saved."; }
    catch (e) { st.textContent = e.message; }
  });
  document.getElementById("dyn-image").addEventListener("click", async () => {
    const st = document.getElementById("dyn-job");
    try { await dynPost("/api/dynamic/images", { distro: DYN.distro }); dynImages(); } catch (e) { st.textContent = e.message; }
  });
  document.getElementById("dyn-case").addEventListener("change", (e) => dynCases(e.target.value));
  document.querySelectorAll("#dyn-subtabs .subtab").forEach((b) => b.addEventListener("click", () => dynPane(b.dataset.dynTab)));
  const fin = document.getElementById("dyn-file-in");
  fin.addEventListener("change", () => {
    const n = fin.files.length;
    document.getElementById("dyn-file-name").textContent = !n ? "no file chosen" : n === 1 ? fin.files[0].name
      : `${n} files: ${[...fin.files].slice(0, 4).map((x) => x.name).join(", ")}${n > 4 ? ", …" : ""}`;
  });
  document.getElementById("dyn-res-case").addEventListener("change", (e) => dynRuns(e.target.value));
  document.getElementById("dyn-resp-add").addEventListener("click", dynRespRow);
  const status = document.getElementById("dyn-status");
  document.getElementById("dyn-run").addEventListener("click", async () => {
    try {
      const r = await dynPost("/api/dynamic/runs", { analysis_id: document.getElementById("dyn-case").value,
        path: document.getElementById("dyn-file").value, minutes: +document.getElementById("dyn-min").value || 30,
        image: document.getElementById("dyn-run-image").value, memdump: document.getElementById("dyn-memdump").checked,
        export: document.getElementById("dyn-export").value.trim(),
        arguments: document.getElementById("dyn-args").value.trim(), names: DYN.names || {},
        with_files: [...document.getElementById("dyn-with").selectedOptions].map((o) => o.value),
        responses: await dynResponses(), builtin_responses: document.getElementById("dyn-builtin").checked });
      status.textContent = `Queued (${r.task.id}): follow it in Results.`; dynLive();
      await dynResCase(document.getElementById("dyn-case").value); dynPane("results");
    } catch (e) { status.textContent = e.message; }
  });
  // several files: one upload each (each its case and its run), one after another, so they queue in order
  document.getElementById("dyn-upload").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target, files = [...f.file.files];
    if (files.length > 1 && f.together.checked) {
      status.textContent = "Run together takes one archive (the set): zip the files, or untick it to run each one on its own.";
      return;
    }
    const cases = [], skipped = [], failed = [], opened = [];
    for (const [i, file] of files.entries()) {
      status.textContent = `Uploading ${files.length > 1 ? `${i + 1}/${files.length}: ` : ""}${file.name}…`;
      try {
        const d = await dynUploadOne(f, file);
        cases.push(...d.cases); skipped.push(...d.skipped);
        if (d.unwrapped && f.unwrap.value === "auto") opened.push(file.name);
      } catch (e) {
        if (files.length === 1) { status.textContent = e.message; return; }
        failed.push(`${file.name} (${e.message})`);
      }
    }
    status.textContent = `${cases.length} case(s) created and queued${opened.length ? ` (opened as archives of samples: ${opened.join(", ")})` : ""}${skipped.length ? `; skipped: ${skipped.map((s) => s.name || s).join(", ")}` : ""}${
      failed.length ? `; not uploaded: ${failed.join("; ")}` : ""}.`;
    if (!cases.length) return;
    f.reset(); f.unwrap.value = "auto"; f.static.checked = true; document.getElementById("dyn-file-name").textContent = "no file chosen";
    await dynCases(cases[cases.length - 1].analysis_id); dynPane("results");
    dynLive();
  });
  async function dynUploadOne(f, file) {
    const fd = new FormData(f);
    fd.set("file", file, file.name);
    fd.set("unwrap", f.together.checked ? "true" : f.unwrap.value); fd.set("static", f.static.checked ? "true" : "false");
    fd.set("together", f.together.checked ? "true" : "false");
    fd.set("image", document.getElementById("dyn-run-image").value);
    fd.set("memdump", document.getElementById("dyn-memdump").checked ? "true" : "false");
    fd.set("export", document.getElementById("dyn-export").value.trim());
    fd.set("arguments", document.getElementById("dyn-args").value.trim());
    fd.set("minutes", String(+document.getElementById("dyn-min").value || 30));
    fd.set("responses", JSON.stringify(await dynResponses()));
    fd.set("builtin_responses", document.getElementById("dyn-builtin").checked ? "true" : "false");
    return dynJson("/api/dynamic/upload", { method: "POST", body: fd });
  }
})();
