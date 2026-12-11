"use strict";

const RULE_FRIENDLY_NAMES = {
  BRUTE_FORCE: "Brute Force Attack",
  TAKEOVER: "Account Takeover",
  PORT_SCAN: "Port Scan",
  OFF_HOURS: "Off-Hours Login",
};

const RULE_DESCRIPTIONS = {
  BRUTE_FORCE: (p1, p2) => `Triggers when an IP has ${p1} failed logins within ${p2} seconds.`,
  TAKEOVER: (p1, p2) => `Triggers when an IP has ${p1} failed logins within ${p2} seconds followed by a successful login.`,
  PORT_SCAN: (p1, p2) => `Triggers when an IP connects to ${p1} distinct ports within ${p2} seconds.`,
  OFF_HOURS: (p1, p2) => `Triggers on a successful login between hour ${p1}:00 and ${p2}:00.`,
};

const RULE_PLAIN_MEANING = {
  BRUTE_FORCE: "Repeated wrong passwords — someone or a bot may be guessing credentials.",
  TAKEOVER: "Failed login attempts succeeded — strong sign that an account was compromised.",
  PORT_SCAN: "Rapid probing of multiple network ports to discover running services.",
  OFF_HOURS: "Sign-in during late-night hours — verify if this user or service was expected.",
};

const RULE_PARAM_LABELS = {
  BRUTE_FORCE: ["Failed Logins (n)", "Window (sec)"],
  TAKEOVER: ["Failed Logins (n)", "Window (sec)"],
  PORT_SCAN: ["Distinct Ports (n)", "Window (sec)"],
  OFF_HOURS: ["Start Hour (0-23)", "End Hour (1-24)"],
};

const RULE_PRESETS = {
  balanced: [
    { name: "BRUTE_FORCE", p1: 3, p2: 60, severity: "HIGH" },
    { name: "TAKEOVER", p1: 3, p2: 60, severity: "CRITICAL" },
    { name: "PORT_SCAN", p1: 5, p2: 10, severity: "MEDIUM" },
    { name: "OFF_HOURS", p1: 0, p2: 5, severity: "LOW" },
  ],
  strict: [
    { name: "BRUTE_FORCE", p1: 2, p2: 120, severity: "HIGH" },
    { name: "TAKEOVER", p1: 2, p2: 120, severity: "CRITICAL" },
    { name: "PORT_SCAN", p1: 3, p2: 30, severity: "HIGH" },
    { name: "OFF_HOURS", p1: 0, p2: 6, severity: "MEDIUM" },
  ],
  relaxed: [
    { name: "BRUTE_FORCE", p1: 5, p2: 45, severity: "MEDIUM" },
    { name: "TAKEOVER", p1: 4, p2: 60, severity: "CRITICAL" },
    { name: "PORT_SCAN", p1: 6, p2: 10, severity: "LOW" },
    { name: "OFF_HOURS", p1: 1, p2: 4, severity: "LOW" },
  ],
};

const SEVERITY_POINTS = {
  CRITICAL: 10,
  HIGH: 5,
  MEDIUM: 3,
  LOW: 1,
};

const state = {
  data: null,
  activeTab: "overview",
  severityFilter: "ALL",
  typeFilter: "ALL",
  searchText: "",
  cppSearchMatches: null,
  selectedHeatCell: null, // { type, bucketIdx, label }
  draftRules: [],
  inspectedIp: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

let toastTimer = null;
function showToast(msg, kind = "info") {
  const el = $("toast");
  el.textContent = msg;
  el.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

function setBusy(busy, label = "Running C++ Engine...") {
  const badge = $("engine-badge");
  const text = $("engine-badge-text");
  badge.classList.toggle("busy", busy);
  text.textContent = busy ? label : "C++ Engine Ready";
}

async function apiGet(url) {
  setBusy(true, "Loading...");
  try {
    const res = await fetch(url);
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  } finally {
    setBusy(false);
  }
}

async function apiPost(url, body = {}) {
  setBusy(true, "Running C++ Engine...");
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  } finally {
    setBusy(false);
  }
}

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
  $("theme-icon-sun").classList.toggle("hidden", !isDark);
  $("theme-icon-moon").classList.toggle("hidden", isDark);
  $("theme-label").textContent = isDark ? "Light" : "Dark";
  try {
    localStorage.setItem("minisiem_theme", theme);
  } catch {
    // Ignore storage restriction
  }
}

function initTheme() {
  let saved = "light";
  try {
    saved = localStorage.getItem("minisiem_theme") || "light";
  } catch {
    saved = "light";
  }
  applyTheme(saved);
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
}

function renderWorkflow(data) {
  const hasEvents = Boolean(data.load_events && data.load_events.ok);
  const hasRules = Boolean(data.load_rules && data.load_rules.ok);
  const hasDet = Boolean(data.detection && data.detection.ok);
  const alerts = data.alerts || [];

  $("step-1").classList.toggle("done", hasEvents && hasRules);
  $("step-2").classList.toggle("done", hasDet);
  $("step-3").classList.toggle("done", alerts.length > 0 && Boolean(data.report_text));

  if (hasEvents && hasRules) {
    $("step-1-desc").textContent = `${data.load_events.loaded} events & ${data.load_rules.loaded} rules loaded.`;
  } else {
    $("step-1-desc").textContent = "Choose or upload a .csv log and .txt rules below.";
  }

  if (hasDet) {
    const blockedCount = (data.blocklist || []).length;
    $("step-2-desc").textContent = `${alerts.length} alert(s) found, ${blockedCount} IP(s) blocked.`;
  } else {
    $("step-2-desc").textContent = "Click Run Detection to correlate events against rules.";
  }
}

function renderSources(data) {
  const evSelect = $("select-events");
  const ruSelect = $("select-rules");

  evSelect.innerHTML = data.files.event_files
    .map((f) => `<option value="${escapeHtml(f)}" ${f === data.events_file ? "selected" : ""}>${escapeHtml(f)}</option>`)
    .join("") || '<option value="">No .csv files found</option>';

  ruSelect.innerHTML = data.files.rule_files
    .map((f) => `<option value="${escapeHtml(f)}" ${f === data.rules_file ? "selected" : ""}>${escapeHtml(f)}</option>`)
    .join("") || '<option value="">No .txt rule files found</option>';

  const evHint = $("events-status");
  if (data.load_events) {
    evHint.textContent = data.load_events.message;
    evHint.classList.toggle("warn", data.load_events.skipped > 0 || !data.load_events.ok);
  } else {
    evHint.textContent = "No events file loaded.";
    evHint.classList.add("warn");
  }

  const ruHint = $("rules-status");
  if (data.load_rules) {
    ruHint.textContent = data.load_rules.message.split("\n").pop();
    ruHint.classList.toggle("warn", data.load_rules.rejected > 0 || !data.load_rules.ok);
  } else {
    ruHint.textContent = "No rules file loaded.";
    ruHint.classList.add("warn");
  }
}

function renderKpis(data) {
  const evLoaded = data.load_events ? data.load_events.loaded : 0;
  const evSkipped = data.load_events ? data.load_events.skipped : 0;
  $("kpi-events").textContent = evLoaded;
  $("kpi-events-sub").textContent = evSkipped > 0 ? `${evSkipped} skipped line(s)` : "All log lines valid";
  $("tab-badge-events").textContent = evLoaded;

  const alerts = data.alerts || [];
  const critCount = alerts.filter((a) => a.severity === "CRITICAL").length;
  const highCount = alerts.filter((a) => a.severity === "HIGH").length;
  $("kpi-alerts").textContent = alerts.length;
  $("kpi-alerts").classList.toggle("danger", critCount > 0 || highCount > 0);
  $("tab-badge-alerts").textContent = alerts.length;

  if (alerts.length === 0) {
    $("kpi-alerts-sub").textContent = "No security alerts";
  } else {
    const parts = [];
    if (critCount) parts.push(`${critCount} Critical`);
    if (highCount) parts.push(`${highCount} High`);
    $("kpi-alerts-sub").textContent = parts.length ? parts.join(" · ") : `${alerts.length} alert(s)`;
  }

  const blocked = data.blocklist || [];
  $("kpi-blocked").textContent = blocked.length;
  $("kpi-blocked").classList.toggle("danger", blocked.length > 0);
  $("kpi-blocked-sub").textContent = blocked.length ? blocked.join(", ") : "No IPs blocked (score < 10)";

  const ruLoaded = data.load_rules ? data.load_rules.loaded : 0;
  $("kpi-rules").textContent = ruLoaded;
  $("kpi-rules-sub").textContent = data.rules_file || "No rules file";
}

function renderSeverityBreakdown(allAlerts) {
  const wrap = $("severity-bar-wrap");
  const bar = $("severity-bar");
  const legend = $("severity-legend");
  if (!allAlerts.length) {
    wrap.classList.add("hidden");
    return;
  }
  wrap.classList.remove("hidden");

  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const colors = {
    CRITICAL: "var(--crit)",
    HIGH: "var(--high)",
    MEDIUM: "var(--med)",
    LOW: "var(--low)",
  };
  const counts = {};
  for (const s of order) counts[s] = 0;
  for (const a of allAlerts) {
    if (counts[a.severity] !== undefined) counts[a.severity]++;
  }

  bar.innerHTML = order
    .filter((s) => counts[s] > 0)
    .map((s) => {
      const pct = ((counts[s] / allAlerts.length) * 100).toFixed(2);
      return `<button class="sev-seg sev-seg-${s}" style="width:${pct}%" data-sev-pick="${s}" type="button" title="${s}: ${counts[s]} alert(s) — click to filter"></button>`;
    })
    .join("");

  legend.innerHTML = order
    .filter((s) => counts[s] > 0)
    .map((s) => `
      <button class="sev-leg-btn" data-sev-pick="${s}" type="button">
        <span class="sev-leg-dot" style="background:${colors[s]}"></span>
        <span>${s}: <strong>${counts[s]}</strong></span>
      </button>
    `)
    .join("");
}

function setSeverityFilter(sev) {
  state.severityFilter = sev;
  $("severity-filters").querySelectorAll(".pill").forEach((p) => {
    p.classList.toggle("active", p.dataset.sev === sev);
  });
  if (state.data) renderAlerts(state.data);
}

function renderAlerts(data) {
  const container = $("alerts-list");
  const allAlerts = data.alerts || [];
  renderSeverityBreakdown(allAlerts);

  const filtered = state.severityFilter === "ALL"
    ? allAlerts
    : allAlerts.filter((a) => a.severity === state.severityFilter);

  if (allAlerts.length === 0) {
    container.innerHTML = `<div class="empty-state">No alerts raised for the current events and rules. Try adjusting thresholds in <strong>Rules &amp; Report</strong>.</div>`;
    return;
  }

  if (filtered.length === 0) {
    container.innerHTML = `<div class="empty-state">No <strong>${escapeHtml(state.severityFilter)}</strong> alerts found.</div>`;
    return;
  }

  container.innerHTML = filtered
    .map((a) => {
      const friendly = RULE_FRIENDLY_NAMES[a.rule] || a.rule;
      const plain = RULE_PLAIN_MEANING[a.rule] || "";
      return `
        <div class="alert-item sev-${escapeHtml(a.severity)}">
          <div class="alert-top">
            <div class="alert-meta">
              <span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
              <span class="rule-name">${escapeHtml(friendly)}</span>
              <span class="rule-code">${escapeHtml(a.rule)}</span>
              <span class="time-pill">${escapeHtml(a.time)}</span>
            </div>
            <div class="alert-meta">
              <button class="ip-link" data-inspect-ip="${escapeHtml(a.ip)}" title="Investigate ${escapeHtml(a.ip)}" type="button">
                ${escapeHtml(a.ip)}
              </button>
              <span class="muted">user: <strong>${escapeHtml(a.user)}</strong></span>
            </div>
          </div>
          <div class="alert-reason">${escapeHtml(a.reason)}</div>
          <div class="alert-plain">
            <span>${escapeHtml(plain)}</span>
            <button class="investigate-btn" data-inspect-ip="${escapeHtml(a.ip)}" type="button">Investigate IP &rarr;</button>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderRisk(data) {
  const tbody = $("risk-tbody");
  const rows = (data.risk && data.risk.rows) || [];
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No flagged IPs yet.</td></tr>`;
  } else {
    tbody.innerHTML = rows
      .map((r) => {
        const pct = Math.min(100, Math.round((r.score / 15) * 100));
        return `
          <tr class="clickable-row" data-inspect-ip="${escapeHtml(r.ip)}" title="Click to inspect ${escapeHtml(r.ip)}">
            <td>
              <button class="ip-link" data-inspect-ip="${escapeHtml(r.ip)}" type="button">${escapeHtml(r.ip)}</button>
            </td>
            <td>${r.alerts}</td>
            <td>
              <div class="score-bar-wrap">
                <strong>${r.score}</strong>
                <div class="score-bar" title="${r.score} points (block threshold: 10)">
                  <div class="score-bar-fill ${r.blocked ? "blocked" : ""}" style="width:${pct}%"></div>
                </div>
              </div>
            </td>
            <td>
              <span class="status-pill ${r.blocked ? "status-blocked" : "status-monitored"}">
                ${r.blocked ? "BLOCKED" : "monitored"}
              </span>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  $("blocklist-note").textContent = (data.risk && data.risk.message) || "";
  const chips = $("blocklist-chips");
  const bl = data.blocklist || [];
  if (bl.length === 0) {
    chips.innerHTML = `<span class="muted">Blocklist is currently empty.</span>`;
  } else {
    chips.innerHTML = bl
      .map((ip) => `<button class="chip-blocked" data-inspect-ip="${escapeHtml(ip)}" type="button" title="Inspect blocked IP ${escapeHtml(ip)}">${escapeHtml(ip)}</button>`)
      .join("");
  }
}

function renderHeatmap(data) {
  const wrap = $("heatmap-container");
  const hm = data.heatmap;
  if (!hm || !hm.rows || hm.rows.length === 0) {
    wrap.innerHTML = `<div class="empty-state">Load an events log to view the 24-hour heatmap.</div>`;
    return;
  }

  let maxVal = 1;
  const colTotals = new Array(hm.buckets.length).fill(0);
  for (const r of hm.rows) {
    r.counts.forEach((c, idx) => {
      if (c > maxVal) maxVal = c;
      colTotals[idx] += c;
    });
  }

  const headHtml = hm.buckets.map((b) => `<th>${escapeHtml(b)}</th>`).join("");
  const rowsHtml = hm.rows
    .map((r) => {
      const rowTotal = r.counts.reduce((acc, v) => acc + v, 0);
      const cells = r.counts
        .map((cnt, idx) => {
          const intensity = cnt === 0 ? 0 : 0.16 + 0.72 * (cnt / maxVal);
          const bg = cnt === 0 ? "var(--surface-alt)" : `rgba(37, 99, 235, ${intensity.toFixed(2)})`;
          const fg = cnt > maxVal * 0.5 && cnt > 0 ? "#ffffff" : "var(--text)";
          const isSel =
            state.selectedHeatCell &&
            state.selectedHeatCell.type === r.type &&
            state.selectedHeatCell.bucketIdx === idx;
          return `
            <td>
              <button
                class="heat-cell ${isSel ? "selected" : ""}"
                style="width:100%; background:${bg}; color:${fg};"
                data-heat-type="${escapeHtml(r.type)}"
                data-heat-bucket="${idx}"
                data-heat-label="${escapeHtml(hm.buckets[idx])}"
                type="button"
                title="${cnt} ${r.type} event(s) in ${hm.buckets[idx]}"
              >${cnt}</button>
            </td>
          `;
        })
        .join("");
      return `<tr><th class="row-label">${escapeHtml(r.type)}</th>${cells}<td class="total-cell">${rowTotal}</td></tr>`;
    })
    .join("");

  const grandTotal = colTotals.reduce((acc, v) => acc + v, 0);
  const totalsRow = `
    <tr>
      <th class="row-label">Total</th>
      ${colTotals.map((t) => `<td class="total-cell">${t}</td>`).join("")}
      <td class="total-cell">${grandTotal}</td>
    </tr>
  `;

  wrap.innerHTML = `
    <table class="heatmap-grid">
      <thead><tr><th class="row-label">Event Type</th>${headHtml}<th class="total-col">Total</th></tr></thead>
      <tbody>${rowsHtml}${totalsRow}</tbody>
    </table>
  `;

  renderHeatmapDrilldown(data);
}

function renderHeatmapDrilldown(data) {
  const box = $("heatmap-drilldown");
  const clearBtn = $("btn-clear-heatmap-filter");
  if (!state.selectedHeatCell) {
    box.classList.add("hidden");
    clearBtn.classList.add("hidden");
    return;
  }

  clearBtn.classList.remove("hidden");
  box.classList.remove("hidden");
  const { type, bucketIdx, label } = state.selectedHeatCell;
  const startH = bucketIdx * 4;
  const endH = startH + 3;

  const matching = (data.events || []).filter((e) => {
    if (!e.valid || e.type !== type) return false;
    const h = parseInt(e.time.slice(0, 2), 10);
    return h >= startH && h <= endH;
  });

  if (matching.length === 0) {
    box.innerHTML = `<h3>${escapeHtml(type)} events (${escapeHtml(label)})</h3><div class="empty-state">No events in this time window.</div>`;
    return;
  }

  const rows = matching
    .map((e) => `
      <tr>
        <td class="mono">${e.line}</td>
        <td class="mono">${escapeHtml(e.time)}</td>
        <td><button class="ip-link" data-inspect-ip="${escapeHtml(e.ip)}" type="button">${escapeHtml(e.ip)}</button></td>
        <td>${escapeHtml(e.user)}</td>
        <td><span class="type-badge type-${escapeHtml(e.type)}">${escapeHtml(e.type)}</span></td>
        <td class="mono">${escapeHtml(e.detail)}</td>
      </tr>
    `)
    .join("");

  box.innerHTML = `
    <h3>${matching.length} ${escapeHtml(type)} event(s) during ${escapeHtml(label)}</h3>
    <div class="table-wrap">
      <table class="data-table">
        <thead><tr><th>Line</th><th>Time</th><th>IP Address</th><th>User</th><th>Type</th><th>Detail</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

function renderTypeFilterCounts(events) {
  const counts = { ALL: events.length, LOGIN_FAIL: 0, LOGIN_OK: 0, CONN: 0, PRIV_ESC: 0 };
  for (const e of events) {
    if (e.valid && counts[e.type] !== undefined) counts[e.type]++;
  }
  $("type-filters").querySelectorAll(".pill").forEach((pill) => {
    const t = pill.dataset.type;
    const label = t === "ALL" ? "All Types" : t;
    pill.textContent = `${label} (${counts[t] ?? 0})`;
  });
}

function renderEvents(data) {
  const tbody = $("events-tbody");
  const banner = $("search-banner");
  const resetBtn = $("btn-clear-search");
  const q = state.searchText.trim().toLowerCase();
  const allEvents = data.events || [];
  renderTypeFilterCounts(allEvents);

  let list = allEvents;

  if (state.cppSearchMatches !== null) {
    banner.classList.remove("hidden");
    banner.textContent = `C++ CLI Search Result: ${state.cppSearchMatches.summary}`;
    resetBtn.classList.remove("hidden");
    list = state.cppSearchMatches.matches.map((m, i) => ({
      line: i + 1,
      valid: true,
      ...m,
    }));
  } else {
    banner.classList.add("hidden");
    resetBtn.classList.toggle("hidden", !q && state.typeFilter === "ALL");
    if (state.typeFilter !== "ALL") {
      list = list.filter((e) => e.type === state.typeFilter);
    }
    if (q) {
      list = list.filter((e) =>
        [e.time, e.ip, e.user, e.type, e.detail, e.raw || ""].some((v) =>
          String(v).toLowerCase().includes(q)
        )
      );
    }
  }

  $("events-showing-count").textContent = `Showing ${list.length} of ${allEvents.length}`;

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No matching events found.</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .map((e) => `
      <tr>
        <td class="mono">${e.line}</td>
        <td class="mono">${escapeHtml(e.time || "—")}</td>
        <td>
          ${e.ip ? `<button class="ip-link" data-inspect-ip="${escapeHtml(e.ip)}" type="button">${escapeHtml(e.ip)}</button>` : "—"}
        </td>
        <td>${escapeHtml(e.user || "—")}</td>
        <td>
          <span class="type-badge type-${escapeHtml(e.valid ? e.type : "INVALID")}">
            ${escapeHtml(e.valid ? e.type : "SKIPPED")}
          </span>
        </td>
        <td class="mono">${escapeHtml(e.valid ? e.detail : e.raw)}</td>
      </tr>
    `)
    .join("");
}

function renderRulesEditor() {
  const container = $("rules-editor-list");
  if (state.draftRules.length === 0) {
    container.innerHTML = `<div class="empty-state">No rules defined. Click "+ Add Rule" or pick a Quick Preset above.</div>`;
    return;
  }

  container.innerHTML = state.draftRules
    .map((r, idx) => {
      const labels = RULE_PARAM_LABELS[r.name] || ["Param 1", "Param 2"];
      const descFn = RULE_DESCRIPTIONS[r.name];
      const desc = descFn ? descFn(r.p1, r.p2) : "Custom rule parameters.";
      const friendly = RULE_FRIENDLY_NAMES[r.name] || r.name;
      return `
        <div class="rule-row-card" data-rule-idx="${idx}">
          <div class="rule-card-title">
            <span>${escapeHtml(friendly)}</span>
            <span class="sev-badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)} (+${SEVERITY_POINTS[r.severity] || 0} pts)</span>
          </div>
          <div class="rule-row-top">
            <div class="field">
              <label>Rule Type</label>
              <select class="rule-field" data-field="name">
                ${["BRUTE_FORCE", "TAKEOVER", "PORT_SCAN", "OFF_HOURS"]
                  .map((n) => `<option value="${n}" ${r.name === n ? "selected" : ""}>${n}</option>`)
                  .join("")}
              </select>
            </div>
            <div class="field">
              <label>${escapeHtml(labels[0])}</label>
              <input class="rule-field" data-field="p1" type="number" min="0" value="${Number(r.p1)}" />
            </div>
            <div class="field">
              <label>${escapeHtml(labels[1])}</label>
              <input class="rule-field" data-field="p2" type="number" min="0" value="${Number(r.p2)}" />
            </div>
            <div class="field">
              <label>Severity</label>
              <select class="rule-field" data-field="severity">
                ${["LOW", "MEDIUM", "HIGH", "CRITICAL"]
                  .map((s) => `<option value="${s}" ${r.severity === s ? "selected" : ""}>${s}</option>`)
                  .join("")}
              </select>
            </div>
            <button class="btn btn-danger-soft btn-sm btn-del-rule" type="button" title="Remove rule">Remove</button>
          </div>
          <div class="rule-desc-hint">${escapeHtml(desc)}</div>
        </div>
      `;
    })
    .join("");
}

function renderReport(data) {
  const pre = $("report-preview");
  if (data.report_text && data.report_text.trim()) {
    pre.textContent = data.report_text;
  } else {
    pre.textContent = 'Click "Generate Report" to export and preview incident_report.txt.';
  }
  $("cli-log").textContent = data.cli_output || "(No CLI output yet)";
}

function openIpInspector(ip) {
  if (!state.data || !ip) return;
  state.inspectedIp = ip;
  const data = state.data;
  const ipAlerts = (data.alerts || []).filter((a) => a.ip === ip);
  const ipEvents = (data.events || []).filter((e) => e.ip === ip);
  const riskRow = ((data.risk && data.risk.rows) || []).find((r) => r.ip === ip);
  const isBlocked = Boolean(riskRow ? riskRow.blocked : (data.blocklist || []).includes(ip));
  const score = riskRow ? riskRow.score : 0;

  $("ip-modal-title").textContent = ip;
  const statusEl = $("ip-modal-status");
  if (isBlocked) {
    statusEl.className = "status-pill status-blocked";
    statusEl.textContent = "BLOCKED";
  } else if (riskRow) {
    statusEl.className = "status-pill status-monitored";
    statusEl.textContent = "monitored";
  } else {
    statusEl.className = "status-pill status-clean";
    statusEl.textContent = "No alerts";
  }

  $("ip-modal-subtitle").textContent = `${ipEvents.length} logged event(s) · ${ipAlerts.length} triggered alert(s)`;

  const scoreParts = ipAlerts.map((a) => `${a.rule} (+${SEVERITY_POINTS[a.severity] || 0})`);
  let advice = "No suspicious rules triggered for this IP under current settings.";
  if (isBlocked) {
    advice = `High-risk activity detected (score ${score} ≥ 10). This IP is blocked in blocklist.txt. Check affected accounts and reset compromised passwords.`;
  } else if (ipAlerts.length > 0) {
    advice = `Suspicious behavior flagged (score ${score}/10). Keep monitoring this IP or tighten rule thresholds if this behavior is unexpected.`;
  }

  const alertsHtml = ipAlerts.length
    ? ipAlerts
        .map((a) => `
          <div class="alert-item sev-${escapeHtml(a.severity)}">
            <div class="alert-top">
              <div class="alert-meta">
                <span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
                <span class="rule-name">${escapeHtml(RULE_FRIENDLY_NAMES[a.rule] || a.rule)}</span>
                <span class="time-pill">${escapeHtml(a.time)}</span>
              </div>
              <span class="muted">user: <strong>${escapeHtml(a.user)}</strong></span>
            </div>
            <div class="alert-reason">${escapeHtml(a.reason)}</div>
          </div>
        `)
        .join("")
    : `<div class="muted">No alerts triggered for this IP.</div>`;

  const eventsHtml = ipEvents.length
    ? `
      <div class="table-wrap table-scroll" style="max-height: 240px;">
        <table class="data-table">
          <thead><tr><th>Line</th><th>Time</th><th>User</th><th>Type</th><th>Port / Detail</th></tr></thead>
          <tbody>
            ${ipEvents
              .map((e) => `
                <tr>
                  <td class="mono">${e.line}</td>
                  <td class="mono">${escapeHtml(e.time)}</td>
                  <td>${escapeHtml(e.user)}</td>
                  <td><span class="type-badge type-${escapeHtml(e.type)}">${escapeHtml(e.type)}</span></td>
                  <td class="mono">${escapeHtml(e.detail)}</td>
                </tr>
              `)
              .join("")}
          </tbody>
        </table>
      </div>
    `
    : `<div class="muted">No log events found for this IP.</div>`;

  $("ip-modal-body").innerHTML = `
    <div class="inv-summary">
      <div class="inv-stat">
        <div class="inv-stat-label">Risk Score</div>
        <div class="inv-stat-val">${score} <span class="muted" style="font-size:0.8rem">/ 10+ block</span></div>
      </div>
      <div class="inv-stat">
        <div class="inv-stat-label">Alerts Raised</div>
        <div class="inv-stat-val">${ipAlerts.length}</div>
      </div>
      <div class="inv-stat">
        <div class="inv-stat-label">Total Events</div>
        <div class="inv-stat-val">${ipEvents.length}</div>
      </div>
    </div>

    <div class="inv-advice">
      <strong>What this means:</strong> ${escapeHtml(advice)}
      ${scoreParts.length ? `<div class="muted" style="margin-top:4px;">Score breakdown: ${escapeHtml(scoreParts.join(" + "))} = ${score} pts</div>` : ""}
    </div>

    <div>
      <h3 class="inv-section-title">Triggered Alerts</h3>
      <div class="alerts-list">${alertsHtml}</div>
    </div>

    <div>
      <h3 class="inv-section-title">Chronological Event Timeline</h3>
      ${eventsHtml}
    </div>
  `;

  $("ip-modal").classList.remove("hidden");
}

function closeIpInspector() {
  $("ip-modal").classList.add("hidden");
  state.inspectedIp = null;
}

function openGuideModal() {
  $("guide-modal").classList.remove("hidden");
}

function closeGuideModal() {
  $("guide-modal").classList.add("hidden");
}

function applyState(data, { syncDraftRules = true } = {}) {
  state.data = data;
  if (syncDraftRules) {
    state.draftRules = (data.rules || [])
      .filter((r) => r.valid)
      .map((r) => ({ name: r.name, p1: r.p1, p2: r.p2, severity: r.severity }));
  }
  renderWorkflow(data);
  renderSources(data);
  renderKpis(data);
  renderAlerts(data);
  renderRisk(data);
  renderHeatmap(data);
  renderEvents(data);
  renderRulesEditor();
  renderReport(data);
}

async function refreshAll() {
  const data = await apiGet("/api/state");
  applyState(data);
}

async function handleUpload(kind, file) {
  if (!file) return;
  const content = await file.text();
  const data = await apiPost("/api/upload", { kind, filename: file.name, content });
  state.cppSearchMatches = null;
  state.selectedHeatCell = null;
  applyState(data);
  showToast(`Loaded ${file.name} via C++ engine.`, "success");
}

function initWorkflowToggle() {
  const steps = $("workflow-steps");
  const btn = $("btn-toggle-workflow");
  let hidden = false;
  try {
    hidden = localStorage.getItem("minisiem_hide_guide") === "1";
  } catch {
    hidden = false;
  }
  const sync = () => {
    steps.classList.toggle("hidden", hidden);
    btn.textContent = hidden ? "Show Guide" : "Hide Guide";
  };
  sync();
  btn.addEventListener("click", () => {
    hidden = !hidden;
    try {
      localStorage.setItem("minisiem_hide_guide", hidden ? "1" : "0");
    } catch {
      // Ignore
    }
    sync();
  });
}

function initEvents() {
  initTheme();
  initWorkflowToggle();

  // Theme toggle
  $("btn-theme").addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(current === "dark" ? "light" : "dark");
  });

  // Guide modal
  $("btn-guide").addEventListener("click", openGuideModal);
  $("btn-close-guide").addEventListener("click", closeGuideModal);
  $("btn-guide-ok").addEventListener("click", closeGuideModal);
  $("guide-modal").addEventListener("click", (e) => {
    if (e.target === $("guide-modal")) closeGuideModal();
  });

  // IP Inspector modal
  $("btn-close-ip-modal").addEventListener("click", closeIpInspector);
  $("btn-ip-done").addEventListener("click", closeIpInspector);
  $("ip-modal").addEventListener("click", (e) => {
    if (e.target === $("ip-modal")) closeIpInspector();
  });
  $("btn-ip-open-events").addEventListener("click", () => {
    if (!state.inspectedIp) return;
    const ip = state.inspectedIp;
    closeIpInspector();
    state.cppSearchMatches = null;
    state.typeFilter = "ALL";
    state.searchText = ip;
    $("event-search").value = ip;
    $("type-filters").querySelectorAll(".pill").forEach((p) => p.classList.toggle("active", p.dataset.type === "ALL"));
    if (state.data) renderEvents(state.data);
    switchTab("events");
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeIpInspector();
      closeGuideModal();
    }
  });

  // Workflow shortcuts
  $("step-2").addEventListener("click", () => $("btn-run").click());
  $("step-3").addEventListener("click", () => {
    const alerts = state.data && state.data.alerts;
    if (alerts && alerts.length > 0) {
      openIpInspector(alerts[0].ip);
    } else {
      switchTab("rules");
    }
  });

  // Tabs
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // KPI card shortcuts
  document.querySelectorAll(".kpi-card").forEach((card) => {
    card.addEventListener("click", () => switchTab(card.dataset.jump));
  });

  // Source dropdowns
  $("select-events").addEventListener("change", async (e) => {
    try {
      state.cppSearchMatches = null;
      state.selectedHeatCell = null;
      const data = await apiPost("/api/select", { events_file: e.target.value });
      applyState(data);
      showToast(`Switched events file to ${e.target.value}.`, "info");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("select-rules").addEventListener("change", async (e) => {
    try {
      const data = await apiPost("/api/select", { rules_file: e.target.value });
      applyState(data);
      showToast(`Switched rules file to ${e.target.value}.`, "info");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Uploads
  $("upload-events").addEventListener("change", async (e) => {
    try {
      await handleUpload("events", e.target.files[0]);
      e.target.value = "";
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("upload-rules").addEventListener("change", async (e) => {
    try {
      await handleUpload("rules", e.target.files[0]);
      e.target.value = "";
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Run detection
  $("btn-run").addEventListener("click", async () => {
    try {
      const data = await apiPost("/api/run");
      applyState(data);
      const count = data.detection ? data.detection.alert_count : 0;
      showToast(`Detection complete — ${count} alert(s) raised.`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Export report (header & report tab)
  const triggerExport = async () => {
    try {
      const data = await apiPost("/api/export");
      applyState(data);
      switchTab("rules");
      showToast("Incident report exported to incident_report.txt.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  };
  $("btn-export").addEventListener("click", triggerExport);
  $("btn-generate-report").addEventListener("click", triggerExport);

  $("btn-copy-report").addEventListener("click", async () => {
    const text = $("report-preview").textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      showToast("Incident report copied to clipboard.", "success");
    } catch {
      showToast("Could not copy automatically — use Download .txt instead.", "info");
    }
  });

  // Severity filter pills & bar clicks
  $("severity-filters").addEventListener("click", (e) => {
    const btn = e.target.closest(".pill");
    if (!btn) return;
    setSeverityFilter(btn.dataset.sev);
  });

  $("severity-bar-wrap").addEventListener("click", (e) => {
    const seg = e.target.closest("[data-sev-pick]");
    if (!seg) return;
    const picked = seg.dataset.sevPick;
    setSeverityFilter(state.severityFilter === picked ? "ALL" : picked);
  });

  // Global IP investigation clicks (alerts, risk rows, blocklist, heatmap, events)
  document.body.addEventListener("click", (e) => {
    const target = e.target.closest("[data-inspect-ip]");
    if (!target) return;
    openIpInspector(target.dataset.inspectIp);
  });

  // Heatmap cell clicks
  $("heatmap-container").addEventListener("click", (e) => {
    const cell = e.target.closest(".heat-cell");
    if (!cell || !state.data) return;
    state.selectedHeatCell = {
      type: cell.dataset.heatType,
      bucketIdx: Number(cell.dataset.heatBucket),
      label: cell.dataset.heatLabel,
    };
    renderHeatmap(state.data);
  });

  $("btn-clear-heatmap-filter").addEventListener("click", () => {
    state.selectedHeatCell = null;
    if (state.data) renderHeatmap(state.data);
  });

  // Events Explorer: instant search & C++ search
  $("event-search").addEventListener("input", (e) => {
    state.cppSearchMatches = null;
    state.searchText = e.target.value;
    if (state.data) renderEvents(state.data);
  });

  $("btn-cpp-search").addEventListener("click", async () => {
    const query = $("event-search").value.trim();
    if (!query) {
      showToast("Enter an exact IP or username first.", "info");
      return;
    }
    try {
      const res = await apiPost("/api/search", { query });
      state.cppSearchMatches = res;
      if (state.data) renderEvents(state.data);
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("btn-clear-search").addEventListener("click", () => {
    state.cppSearchMatches = null;
    state.searchText = "";
    state.typeFilter = "ALL";
    $("event-search").value = "";
    $("type-filters").querySelectorAll(".pill").forEach((p) => p.classList.toggle("active", p.dataset.type === "ALL"));
    if (state.data) renderEvents(state.data);
  });

  $("type-filters").addEventListener("click", (e) => {
    const btn = e.target.closest(".pill");
    if (!btn) return;
    state.cppSearchMatches = null;
    state.typeFilter = btn.dataset.type;
    $("type-filters").querySelectorAll(".pill").forEach((p) => p.classList.toggle("active", p === btn));
    if (state.data) renderEvents(state.data);
  });

  // Toggle + Add Event form & quick-fill sample chips
  $("btn-toggle-add-event").addEventListener("click", () => {
    $("add-event-form").classList.toggle("hidden");
  });

  document.querySelectorAll("[data-ev-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.evPreset;
      if (kind === "fail") {
        $("ev-time").value = "23:56:10";
        $("ev-ip").value = "203.0.113.55";
        $("ev-user").value = "admin";
        $("ev-type").value = "LOGIN_FAIL";
        $("ev-detail").value = "22";
      } else if (kind === "conn") {
        $("ev-time").value = "23:56:20";
        $("ev-ip").value = "198.51.100.4";
        $("ev-user").value = "-";
        $("ev-type").value = "CONN";
        $("ev-detail").value = "8080";
      } else if (kind === "priv") {
        $("ev-time").value = "23:56:30";
        $("ev-ip").value = "10.0.0.15";
        $("ev-user").value = "tariq";
        $("ev-type").value = "PRIV_ESC";
        $("ev-detail").value = "0";
      } else if (kind === "ok") {
        $("ev-time").value = "23:56:40";
        $("ev-ip").value = "10.0.0.5";
        $("ev-user").value = "sara";
        $("ev-type").value = "LOGIN_OK";
        $("ev-detail").value = "443";
      }
    });
  });

  $("add-event-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const event = {
        time: $("ev-time").value.trim(),
        ip: $("ev-ip").value.trim(),
        user: $("ev-user").value.trim() || "-",
        type: $("ev-type").value,
        detail: $("ev-detail").value.trim() || "0",
      };
      const data = await apiPost("/api/events/add", { event });
      state.cppSearchMatches = null;
      applyState(data);
      $("add-event-form").reset();
      $("ev-user").value = "-";
      $("ev-detail").value = "22";
      showToast("Event appended and detection re-run.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Rule Editor interactions & presets
  document.querySelectorAll("[data-rule-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.rulePreset;
      const preset = RULE_PRESETS[key];
      if (!preset) return;
      state.draftRules = preset.map((r) => ({ ...r }));
      renderRulesEditor();
      showToast(`Applied "${btn.textContent}" preset — click Save & Re-run to test it.`, "info");
    });
  });

  $("rules-editor-list").addEventListener("input", (e) => {
    const card = e.target.closest(".rule-row-card");
    if (!card) return;
    const idx = Number(card.dataset.ruleIdx);
    const field = e.target.dataset.field;
    if (!field || !state.draftRules[idx]) return;
    state.draftRules[idx][field] = field === "p1" || field === "p2" ? Number(e.target.value) : e.target.value;
    if (field === "name" || field === "severity") {
      renderRulesEditor();
    } else {
      const r = state.draftRules[idx];
      const hint = card.querySelector(".rule-desc-hint");
      if (hint && RULE_DESCRIPTIONS[r.name]) {
        hint.textContent = RULE_DESCRIPTIONS[r.name](r.p1, r.p2);
      }
    }
  });

  $("rules-editor-list").addEventListener("click", (e) => {
    const delBtn = e.target.closest(".btn-del-rule");
    if (!delBtn) return;
    const card = delBtn.closest(".rule-row-card");
    const idx = Number(card.dataset.ruleIdx);
    state.draftRules.splice(idx, 1);
    renderRulesEditor();
  });

  $("btn-add-rule").addEventListener("click", () => {
    state.draftRules.push({ name: "BRUTE_FORCE", p1: 3, p2: 60, severity: "HIGH" });
    renderRulesEditor();
  });

  $("btn-save-rules").addEventListener("click", async () => {
    try {
      const data = await apiPost("/api/rules/save", {
        rules_file: state.data ? state.data.rules_file : "rules.txt",
        rules: state.draftRules,
      });
      applyState(data);
      showToast("Rules saved and detection re-run.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // C++ CLI Log toggle
  $("btn-toggle-cli").addEventListener("click", () => {
    const log = $("cli-log");
    const hidden = log.classList.toggle("hidden");
    $("btn-toggle-cli").textContent = hidden ? "Show C++ CLI Log" : "Hide C++ CLI Log";
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initEvents();
  try {
    await refreshAll();
  } catch (err) {
    showToast(`Failed to connect to MiniSIEM backend: ${err.message}`, "error");
  }
});
