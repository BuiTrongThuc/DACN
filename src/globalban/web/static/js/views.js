import { esc, openDrawer, openModal, closeModal, showToast } from "./drawer.js";
import { renderSparkline, renderHorizontalBars, renderConfusionMatrixSvg, renderBenchmarkBarSvg } from "./charts.js";
import { t, getLang } from "./i18n.js";

function severityPill(sev, score) {
  const s = String(sev || "INFO").toUpperCase();
  let cls = "gb-pill-neutral";
  if (s === "CRITICAL" || s === "ALERT") cls = "gb-pill-critical";
  else if (s === "HIGH") cls = "gb-pill-high";
  else if (s === "MEDIUM" || s === "WARN" || s === "WARNING") cls = "gb-pill-warn";
  else if (s === "PREVENTED" || s.includes("CHẶN")) cls = "gb-pill-live";
  else if (s === "EVENT" || s === "INFO") cls = "gb-pill-info";
  const scoreTxt = score !== undefined && score !== null && score !== "" ? ` · ${score}` : "";
  return `<span class="gb-pill ${cls}">${esc(s)}${esc(scoreTxt)}</span>`;
}

function preventionPill(item) {
  if (item.was_executed) {
    return `<span class="gb-pill gb-pill-live">ENFORCED</span>`;
  }
  const summary = String(item.prevention_summary || "");
  if (summary.toUpperCase().includes("DRY-RUN")) {
    return `<span class="gb-pill gb-pill-dryrun">DRY-RUN</span>`;
  }
  return `<span class="gb-pill gb-pill-neutral">DETECT ONLY</span>`;
}

function modePill(modeCategory, badgeText) {
  const m = String(modeCategory || "").toLowerCase();
  let cls = "gb-pill-neutral";
  if (m === "live") cls = "gb-pill-live";
  else if (m === "dry_run") cls = "gb-pill-dryrun";
  else if (m === "rollback") cls = "gb-pill-info";
  else if (m === "rejected") cls = "gb-pill-critical";
  return `<span class="gb-pill ${cls}">${esc(badgeText || m.toUpperCase())}</span>`;
}

/* ==========================================================================
   1. OVERVIEW
   ========================================================================== */
export function renderOverview(container, state, actions) {
  const snap = state.snapshot;
  if (!snap) {
    container.innerHTML = `<div class="gb-loading-state"><div class="gb-spinner"></div><span>${esc(t("loading_console"))}</span></div>`;
    return;
  }

  const kpis = snap.kpis || {};
  const mon = snap.monitor || {};
  const ai = snap.ai || {};
  const lang = getLang();
  const pipeline = Array.isArray(snap.pipeline) ? snap.pipeline : [];
  const mitre = Array.isArray(snap.mitre_heatmap) ? snap.mitre_heatmap : [];
  const events = Array.isArray(snap.recent_events) ? snap.recent_events : [];
  const logs = Array.isArray(snap.log_lines) ? snap.log_lines : [];

  const logQuery = (state.overviewLogFilter || "").toLowerCase();
  const filteredLogs = logQuery ? logs.filter((l) => String(l.text || "").toLowerCase().includes(logQuery)) : logs;

  const fmtMetricPct = (v, isRatio = false) => {
    if (v == null) return "—";
    const num = Number(v);
    const pct = isRatio ? (num <= 1 ? num * 100 : num) : (num > 0 && num < 1 ? num * 100 : num);
    return `${pct.toFixed(1)}%`;
  };
  const f1Txt = fmtMetricPct(kpis.benchmark_f1, true);
  const precTxt = fmtMetricPct(kpis.benchmark_precision, false);
  const recTxt = fmtMetricPct(kpis.benchmark_recall, false);
  const fprTxt = fmtMetricPct(kpis.benchmark_fpr, false);

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_overview"))}</h1>
        <p class="gb-page-sub">${esc(t("overview_sub"))}</p>
      </div>
      <div class="gb-page-actions">
        <span class="gb-pill gb-pill-neutral mono">${esc(mon.config_path || "config/config.yaml")}</span>
        <button class="gb-btn gb-btn-sm" id="ov-open-triage">${esc(t("nav_triage"))}</button>
        <button class="gb-btn gb-btn-sm" id="ov-refresh" type="button">↺ ${esc(t("refresh"))}</button>
      </div>
    </div>

    <div class="gb-kpi-grid">
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-cyan);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">${esc(t("kpi_events"))}</span></div>
        <div class="gb-kpi-main">
          <span class="gb-kpi-value tabular">${Number(kpis.events_total || 0)}</span>
          ${renderSparkline(kpis.sparkline_events, "#38BDF8")}
        </div>
        <div class="gb-kpi-sub">${esc((mon.channels || []).join(", ") || "Security, Sysmon, PowerShell, System")}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-critical);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">${esc(t("kpi_alerts"))}</span></div>
        <div class="gb-kpi-main">
          <span class="gb-kpi-value tabular">${Number(kpis.alerts_total || 0)}</span>
          ${renderSparkline(kpis.sparkline_alerts, "#F43F5E")}
        </div>
        <div class="gb-kpi-sub">Critical: ${Number(kpis.critical_total || 0)}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-live);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">${esc(t("kpi_prevented"))}</span></div>
        <div class="gb-kpi-main">
          <span class="gb-kpi-value tabular">${Number(kpis.prevented_total || 0)}</span>
          <span class="gb-pill ${mon.live_mode ? "gb-pill-live" : "gb-pill-dryrun"}">${mon.live_mode ? "LIVE" : "DRY-RUN"}</span>
        </div>
        <div class="gb-kpi-sub">PolicyGate + Anti-Self-DoS</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-warn);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">${esc(t("kpi_ai"))}</span></div>
        <div class="gb-kpi-main">
          <span class="gb-kpi-value" style="font-size:17px;">${esc(ai.model || "qwen2.5:7b-instruct")}</span>
        </div>
        <div class="gb-kpi-sub mono">${esc(ai.status || "Local AI")} · ${esc(ai.base_url || "")}</div>
      </div>
    </div>

    <div class="gb-split-60-40">
      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">${esc(t("pipeline_title"))}</span>
          <span class="gb-pill ${mon.live_mode ? "gb-pill-live" : "gb-pill-dryrun"}">
            ${mon.live_mode ? "Policy-first | dry_run: false" : "Policy-first | dry_run: true (Safe)"}
          </span>
        </div>
        <div class="gb-pipeline">
          ${pipeline
            .map((st) => {
              const title = lang === "en" ? st.title_en || st.title : st.title || st.title_en;
              const clickable = st.route ? "is-clickable" : "";
              return `
                <button class="gb-stage-card ${clickable}" data-stage-route="${esc(st.route || "")}">
                  <div class="gb-stage-top">
                    <span class="gb-stage-num">${esc(st.id || "")}</span>
                    <span class="gb-stage-count tabular">${st.count != null ? Number(st.count) : "—"}</span>
                  </div>
                  <span class="gb-stage-title">${esc(title)}</span>
                  <span class="gb-stage-detail">${esc(st.detail || "")}</span>
                </button>
              `;
            })
            .join("")}
        </div>
      </section>

      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">${esc(t("mitre_title"))}</span>
          <button class="gb-pill gb-pill-info mono" id="ov-open-benchmark" type="button" title="Mở Purple Benchmark">F1 ${esc(f1Txt)} · P ${esc(precTxt)} · R ${esc(recTxt)} · FPR ${esc(fprTxt)} ↗</button>
        </div>
        <div class="gb-mitre-grid">
          ${
            mitre.length
              ? mitre
                  .slice(0, 8)
                  .map((m) => {
                    const sev = String(m.severity || "medium").toLowerCase();
                    return `
                      <button class="gb-mitre-tile sev-${esc(sev)}" data-mitre-ask="${esc(m.id)}">
                        <div class="gb-mitre-tile-top">
                          <span class="gb-mitre-id">${esc(m.id)}</span>
                          <span class="gb-mitre-count tabular">${Number(m.count || 0)}</span>
                        </div>
                        <span class="gb-mitre-name" title="${esc(m.name)}">${esc(m.name || m.tactic || "")}</span>
                      </button>
                    `;
                  })
                  .join("")
              : `<div class="gb-empty-state" style="grid-column:1/-1;padding:18px;">${esc(t("no_data"))}</div>`
          }
        </div>
      </section>
    </div>

    <section class="gb-card">
      <div class="gb-card-header">
        <span class="gb-card-title">${esc(t("recent_events"))}</span>
        <span class="mono" style="font-size:11px;color:var(--gb-text-muted);">${events.length} items</span>
      </div>
      <div class="gb-table-wrap" style="max-height:260px;">
        <table class="gb-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Event ID</th>
              <th>Source / Host</th>
              <th>User</th>
              <th>Severity</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            ${
              events.length
                ? events
                    .slice(0, 50)
                    .map(
                      (ev, idx) => `
                        <tr class="is-clickable" data-ov-ev-idx="${idx}">
                          <td class="mono tabular">${esc(ev.time || "-")}</td>
                          <td class="mono">${esc(ev.event_id || "-")}</td>
                          <td class="mono">${esc(ev.host || ev.source_ip || "-")}</td>
                          <td>${esc(ev.user || "-")}</td>
                          <td>${severityPill(ev.severity, ev.score)}</td>
                          <td class="gb-cell-truncate" title="${esc(ev.details || "")}">${esc(ev.details || "-")}</td>
                        </tr>
                      `
                    )
                    .join("")
                : `<tr><td colspan="6"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>

    <section class="gb-card">
      <div class="gb-card-header">
        <span class="gb-card-title">${esc(t("engine_console"))}</span>
        <div class="gb-filter-group">
          <input class="gb-input" id="ov-log-filter" type="search" placeholder="Filter logs..." value="${esc(state.overviewLogFilter || "")}" style="width:200px;">
          <button class="gb-btn gb-btn-sm" id="ov-log-clear">Clear</button>
          <button class="gb-btn gb-btn-sm" id="ov-log-export">Export</button>
          <button class="gb-btn gb-btn-sm gb-btn-ghost" id="ov-log-toggle">${state.overviewLogCollapsed ? "Expand" : "Collapse"}</button>
        </div>
      </div>
      ${
        state.overviewLogCollapsed
          ? ""
          : `<div class="gb-terminal" id="ov-log-terminal">${
              filteredLogs.length
                ? filteredLogs
                    .slice(-150)
                    .map((l) => `<div class="gb-log-${esc(l.level || "normal")}">${esc(l.text || "")}</div>`)
                    .join("")
                : `<span style="color:var(--gb-text-muted);">${esc(t("no_data"))}</span>`
            }</div>`
      }
    </section>
  `;

  container.querySelector("#ov-open-triage")?.addEventListener("click", () => actions.navigate("triage"));
  container.querySelector("#ov-refresh")?.addEventListener("click", (e) => actions.resetWorkspace(e.currentTarget));
  container.querySelector("#ov-open-benchmark")?.addEventListener("click", () => actions.navigate("benchmark"));
  container.querySelectorAll("[data-stage-route]").forEach((btn) => {
    const route = btn.getAttribute("data-stage-route");
    if (route) btn.addEventListener("click", () => actions.navigate(route));
  });
  container.querySelectorAll("[data-mitre-ask]").forEach((btn) => {
    const id = btn.getAttribute("data-mitre-ask");
    btn.addEventListener("click", () => actions.askCopilotAbout(`Phân tích kỹ thuật MITRE ${id}`));
  });
  container.querySelectorAll("[data-ov-ev-idx]").forEach((row) => {
    row.addEventListener("click", () => {
      const ev = events[Number(row.getAttribute("data-ov-ev-idx"))];
      if (!ev) return;
      openDrawer({
        eyebrow: "EVENT FORENSIC INSPECTOR",
        title: `Event ${ev.event_id || "-"} · ${ev.severity || "INFO"}`,
        bodyHtml: `
          <div class="gb-kv-grid">
            <span class="gb-kv-key">Timestamp</span><span class="gb-kv-val mono">${esc(ev.time || "-")}</span>
            <span class="gb-kv-key">Host / Source</span><span class="gb-kv-val mono">${esc(ev.host || ev.source_ip || "-")}</span>
            <span class="gb-kv-key">User</span><span class="gb-kv-val">${esc(ev.user || "-")}</span>
            <span class="gb-kv-key">Severity</span><span class="gb-kv-val">${severityPill(ev.severity, ev.score)}</span>
            <span class="gb-kv-key">MITRE</span><span class="gb-kv-val mono">${esc((ev.mitre || []).join(", ") || "-")}</span>
          </div>
          <div class="gb-field"><label>Summary / Details</label><div class="gb-terminal">${esc(ev.details || "-")}</div></div>
          ${ev.raw ? `<div class="gb-field"><label>Raw Record</label><div class="gb-terminal">${esc(JSON.stringify(ev.raw, null, 2))}</div></div>` : ""}
        `,
        footerHtml: `<button class="gb-btn gb-btn-primary" id="drawer-ask-ev">${esc(t("ask_copilot"))}</button>`,
      });
      document.getElementById("drawer-ask-ev")?.addEventListener("click", () => {
        closeDrawer();
        actions.askCopilotAbout(`Giải thích sự kiện EventID ${ev.event_id || ""} trên ${ev.host || ev.source_ip || "host"}: ${ev.details || ""}`);
      });
    });
  });

  container.querySelector("#ov-log-filter")?.addEventListener("input", (e) => {
    state.overviewLogFilter = e.target.value;
    actions.rerender();
  });
  container.querySelector("#ov-log-clear")?.addEventListener("click", () => actions.clearMonitorLogs());
  container.querySelector("#ov-log-toggle")?.addEventListener("click", () => {
    state.overviewLogCollapsed = !state.overviewLogCollapsed;
    actions.rerender();
  });
  container.querySelector("#ov-log-export")?.addEventListener("click", async () => {
    const content = logs.map((l) => l.text).join("\n");
    const defaultName = `globalban-monitor-${Date.now()}.log`;
    if (window.pywebview?.api?.save_text_file) {
      try {
        const savedPath = await window.pywebview.api.save_text_file(defaultName, content);
        if (savedPath) showToast(`Saved: ${savedPath}`, "ok");
        return;
      } catch {
        // fallback to browser download
      }
    }
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = defaultName;
    a.click();
    showToast("Exported monitor logs", "ok");
  });
}

/* ==========================================================================
   2. THREAT TRIAGE & LIVE RED TEAM
   ========================================================================== */
export function renderTriage(container, state, actions) {
  const data = state.liveData || { running: false, status: "Stopped", kpis: {}, items: [] };
  const kpis = data.kpis || {};
  const items = Array.isArray(data.items) ? data.items : [];
  const sevFilter = state.triageSeverity || "";
  const query = (state.triageQuery || "").toLowerCase();

  const filtered = items.filter((item) => {
    if (sevFilter === "PREVENTED" && !item.was_executed) return false;
    if (sevFilter && sevFilter !== "PREVENTED" && String(item.severity || "").toUpperCase() !== sevFilter) return false;
    if (query) {
      const hay = `${item.host} ${item.username} ${item.event_ids} ${item.prevention_summary} ${(item.reasons || []).join(" ")}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_triage"))}</h1>
        <p class="gb-page-sub">${esc(t("triage_sub"))}</p>
      </div>
      <div class="gb-page-actions">
        <span class="gb-pill ${data.running ? "gb-pill-live" : "gb-pill-neutral"}">
          <span class="gb-dot"></span>${esc(data.status || (data.running ? "RUNNING" : "STOPPED"))}
        </span>
        <button class="gb-btn ${data.running ? "gb-btn-danger" : "gb-btn-success"}" id="tr-toggle-live">
          ${data.running ? `■ ${esc(t("stop_live"))}` : `▶ ${esc(t("start_live"))}`}
        </button>
        <button class="gb-btn gb-btn-warn" id="tr-unblock-red" title="Gỡ chặn nhanh IP Red Team trên Windows Firewall">🔓 Unblock IP</button>
        <button class="gb-btn" id="tr-refresh">↺ ${esc(t("refresh"))}</button>
      </div>
    </div>

    ${
      data.remote_ingest_banner
        ? `<div class="gb-banner is-info"><span>${esc(data.remote_ingest_banner)}</span><span class="mono">${esc(data.remote_ingest_url || "")}</span></div>`
        : ""
    }

    <div class="gb-kpi-grid">
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-critical);">
        <span class="gb-kpi-label">Total Signals</span>
        <span class="gb-kpi-value tabular">${Number(kpis.total || 0)}</span>
      </div>
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-live);">
        <span class="gb-kpi-label">Executed Preventions</span>
        <span class="gb-kpi-value tabular">${Number(kpis.prevented || 0)}</span>
      </div>
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-high);">
        <span class="gb-kpi-label">Critical (&gt;=90)</span>
        <span class="gb-kpi-value tabular">${Number(kpis.critical || 0)}</span>
      </div>
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-cyan);">
        <span class="gb-kpi-label">Latest Location</span>
        <span class="gb-kpi-value" style="font-size:16px;">${esc(kpis.last_location || "—")}</span>
      </div>
    </div>

    <section class="gb-card">
      <div class="gb-card-header">
        <div class="gb-filter-group">
          ${["", "CRITICAL", "HIGH", "PREVENTED", "EVENT"]
            .map(
              (f) => `<button class="gb-chip ${sevFilter === f ? "is-active" : ""}" data-tr-sev="${f}">${f || "ALL"}</button>`
            )
            .join("")}
        </div>
        <input class="gb-input" id="tr-search" type="search" placeholder="Search host, user, EventID, reason..." value="${esc(state.triageQuery || "")}" style="width:260px;">
      </div>

      <div class="gb-table-wrap" style="max-height:460px;">
        <table class="gb-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Severity</th>
              <th>Host / User</th>
              <th>Event IDs</th>
              <th>MITRE</th>
              <th>Enforcement</th>
              <th>Behavioral Reasons</th>
            </tr>
          </thead>
          <tbody>
            ${
              filtered.length
                ? filtered
                    .map((item, idx) => {
                      const mitreTags = (item.mitre_attack || []).slice(0, 2).map((m) => `<span class="gb-pill gb-pill-info">${esc(m.id || m)}</span>`).join(" ");
                      return `
                        <tr class="is-clickable" data-tr-idx="${idx}">
                          <td class="mono tabular">${esc(item.timestamp || "-")}</td>
                          <td>${severityPill(item.severity, item.score)}</td>
                          <td class="mono">${esc(item.location_display || item.host || "-")}</td>
                          <td class="mono">${esc(Array.isArray(item.event_ids) ? item.event_ids.join(", ") : item.event_ids || "-")}</td>
                          <td>${mitreTags || '<span style="color:var(--gb-text-muted);">—</span>'}</td>
                          <td>${preventionPill(item)}</td>
                          <td class="gb-cell-truncate" title="${esc(item.detail || "")}">${esc(item.detail || (item.reasons || []).join("; ") || "-")}</td>
                        </tr>
                      `;
                    })
                    .join("")
                : `<tr><td colspan="7"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelector("#tr-toggle-live")?.addEventListener("click", () => actions.toggleLiveMonitor(Boolean(data.running)));
  container.querySelector("#tr-unblock-red")?.addEventListener("click", () => promptUnblockIpModal(state, actions));
  container.querySelector("#tr-refresh")?.addEventListener("click", (e) => actions.resetWorkspace(e.currentTarget));
  container.querySelectorAll("[data-tr-sev]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.triageSeverity = btn.getAttribute("data-tr-sev") || "";
      actions.rerender();
    });
  });
  container.querySelector("#tr-search")?.addEventListener("input", (e) => {
    state.triageQuery = e.target.value;
    actions.rerender();
  });

  container.querySelectorAll("[data-tr-idx]").forEach((row) => {
    row.addEventListener("click", () => {
      const item = filtered[Number(row.getAttribute("data-tr-idx"))];
      if (!item) return;
      const mitreHtml = (item.mitre_attack || [])
        .map((m) => `<span class="gb-pill gb-pill-info">${esc(m.id || m)}${m.name ? ` · ${esc(m.name)}` : ""}</span>`)
        .join(" ");
      const payloads = (item.decoded_payloads || [])
        .map((p) => {
          if (typeof p === "string") return p;
          if (p && typeof p === "object") {
            const label = p.method ? `[${p.method}] ` : "";
            return `${label}${p.decoded || JSON.stringify(p)}`;
          }
          return String(p);
        })
        .join("\n");
      openDrawer({
        eyebrow: "LIVE RED TEAM FORENSIC DRAWER",
        title: `${item.location_display || item.host || "Host"} · ${item.severity || "ALERT"}`,
        bodyHtml: `
          <div class="gb-kv-grid">
            <span class="gb-kv-key">Timestamp</span><span class="gb-kv-val mono">${esc(item.timestamp || "-")}</span>
            <span class="gb-kv-key">Score</span><span class="gb-kv-val">${severityPill(item.severity, item.score)}</span>
            <span class="gb-kv-key">Host</span><span class="gb-kv-val mono">${esc(item.host || "-")}</span>
            <span class="gb-kv-key">Username</span><span class="gb-kv-val mono">${esc(item.username || "—")}</span>
            <span class="gb-kv-key">Event IDs</span><span class="gb-kv-val mono">${esc(Array.isArray(item.event_ids) ? item.event_ids.join(", ") : item.event_ids || "-")}</span>
            <span class="gb-kv-key">Prevention</span><span class="gb-kv-val">${preventionPill(item)} <span style="margin-left:6px;">${esc(item.prevention_summary || "")}</span></span>
          </div>
          ${mitreHtml ? `<div class="gb-field"><label>MITRE ATT&amp;CK</label><div style="display:flex;flex-wrap:wrap;gap:6px;">${mitreHtml}</div></div>` : ""}
          <div class="gb-field"><label>UEBA &amp; Behavioral Reasons</label><div class="gb-terminal">${esc((item.reasons || []).join("\n") || item.detail || "-")}</div></div>
          ${payloads ? `<div class="gb-field"><label>Decoded Payloads / Commands</label><div class="gb-terminal">${esc(payloads)}</div></div>` : ""}
          ${item.raw ? `<div class="gb-field"><label>Raw Signal JSON</label><div class="gb-terminal">${esc(JSON.stringify(item.raw, null, 2))}</div></div>` : ""}
        `,
        footerHtml: `
          <button class="gb-btn" id="drawer-go-prev">${esc(t("nav_prevention"))}</button>
          <button class="gb-btn gb-btn-primary" id="drawer-ask-tr">${esc(t("ask_copilot"))}</button>
        `,
      });
      document.getElementById("drawer-go-prev")?.addEventListener("click", () => {
        closeDrawer();
        actions.navigate("prevention");
      });
      document.getElementById("drawer-ask-tr")?.addEventListener("click", () => {
        closeDrawer();
        actions.askCopilotAbout(
          `Giải thích cảnh báo mới nhất trên máy ${item.host || ""} (user: ${item.username || "unknown"}, score: ${item.score || 0}) và chuỗi bằng chứng.`
        );
      });
    });
  });
}

/* ==========================================================================
   3. AI SOC COPILOT (Non-clipping fixed viewport + structured cards)
   ========================================================================== */
export function renderCopilot(container, state, actions) {
  const messages = Array.isArray(state.chatMessages) ? state.chatMessages : [];
  const suggestions =
    state.chatSuggestions && state.chatSuggestions.length
      ? state.chatSuggestions
      : [
          "Hôm nay có hành vi gì bất thường không?",
          "Trạng thái hồ sơ UEBA Baseline hiện tại thế nào?",
          "Phân tích kỹ thuật MITRE T1059.001 PowerShell",
        ];

  container.innerHTML = `
    <div class="gb-copilot-wrap">
      <div class="gb-page-head" style="flex-shrink:0;">
        <div>
          <h1 class="gb-page-title">${esc(t("nav_copilot"))}</h1>
          <p class="gb-page-sub">${esc(t("copilot_sub"))}</p>
        </div>
        <div class="gb-page-actions">
          <button class="gb-btn gb-btn-sm" id="cp-clear">${esc(t("clear_chat"))}</button>
        </div>
      </div>

      <div class="gb-copilot-canvas" id="cp-canvas">
        ${
          messages.length
            ? messages.map((msg, idx) => renderChatMessage(msg, idx)).join("")
            : `
              <div class="gb-empty-state" style="margin:auto;">
                <span class="gb-pill gb-pill-ai">12 Allowlisted Tools + 7 Cybersecurity Skills + Local RAG</span>
                <p style="max-width:460px;">${esc(t("copilot_sub"))}</p>
              </div>
            `
        }
        ${
          state.chatBusy
            ? `<div class="gb-msg-agent"><div class="gb-loading-state" style="padding:12px;flex-direction:row;"><div class="gb-spinner"></div><span>ReAct Local AI đang điều tra bằng 12 tools...</span></div></div>`
            : ""
        }
      </div>

      <div class="gb-copilot-dock">
        <div class="gb-copilot-smart-row">
          <div class="gb-copilot-suggestions">
            <span style="font-size:11.5px;color:var(--gb-text-muted);font-weight:600;">${esc(t("suggestions_label"))}</span>
            ${suggestions
              .slice(0, 3)
              .map((q) => `<button class="gb-chip" data-cp-suggest="${esc(q)}">${esc(q)}</button>`)
              .join("")}
          </div>
          ${
            state.chatLastQa
              ? `
                <div class="gb-filter-group">
                  <button class="gb-btn gb-btn-sm" data-cp-rate="up" title="Helpful">👍 Hữu ích</button>
                  <button class="gb-btn gb-btn-sm" data-cp-rate="down" title="Needs improvement">👎 Chưa đúng</button>
                </div>
              `
              : ""
          }
        </div>
        <div class="gb-copilot-input-row">
          <input class="gb-input" id="cp-input" type="text" placeholder="${esc(t("copilot_placeholder"))}" value="${esc(state.chatDraft || "")}" ${state.chatBusy ? "disabled" : ""}>
          <button class="gb-btn gb-btn-primary" id="cp-send" ${state.chatBusy ? "disabled" : ""}>${esc(t("send"))} ➔</button>
        </div>
      </div>
    </div>
  `;

  const canvas = container.querySelector("#cp-canvas");
  if (canvas) canvas.scrollTop = canvas.scrollHeight;

  const input = container.querySelector("#cp-input");
  const submit = () => {
    const text = (input?.value || "").trim();
    if (!text || state.chatBusy) return;
    state.chatDraft = "";
    actions.sendCopilot(text);
  };
  input?.addEventListener("input", (e) => {
    state.chatDraft = e.target.value;
  });
  input?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit();
  });
  container.querySelector("#cp-send")?.addEventListener("click", submit);
  container.querySelector("#cp-clear")?.addEventListener("click", () => actions.clearCopilot());
  container.querySelectorAll("[data-cp-suggest]").forEach((btn) => {
    btn.addEventListener("click", () => actions.sendCopilot(btn.getAttribute("data-cp-suggest") || ""));
  });
  container.querySelectorAll("[data-cp-mitre]").forEach((btn) => {
    btn.addEventListener("click", () => actions.sendCopilot(`Phân tích kỹ thuật MITRE ${btn.getAttribute("data-cp-mitre")}`));
  });
  container.querySelectorAll("[data-cp-rate]").forEach((btn) => {
    btn.addEventListener("click", () => actions.rateCopilot(btn.getAttribute("data-cp-rate") || "up"));
  });
}

function renderChatMessage(msg) {
  if (msg.role === "user") {
    return `<div class="gb-msg-user">${esc(msg.text)}</div>`;
  }
  const sec = msg.sections || {};
  const mitre = Array.isArray(msg.mitre_techniques) ? msg.mitre_techniques : [];
  const steps = Array.isArray(msg.react_steps) ? msg.react_steps : [];
  const hasSections = sec.severity || sec.explanation || sec.evidence || sec.next_steps;

  return `
    <article class="gb-msg-agent">
      <div class="gb-msg-agent-head">
        <span class="gb-pill gb-pill-ai">AI SOC COPILOT · ${esc(msg.model_used || "local")}</span>
        <span class="mono" style="font-size:11px;color:var(--gb-text-muted);">${esc(msg.meta || "")}</span>
      </div>
      ${
        hasSections
          ? `
            <div class="gb-agent-sections">
              ${sec.severity ? `<div><div class="gb-agent-sec-label">Mức độ / Severity</div><div class="gb-agent-sec-body">${esc(sec.severity)}</div></div>` : ""}
              ${sec.explanation ? `<div><div class="gb-agent-sec-label">Giải thích / Explanation</div><div class="gb-agent-sec-body">${esc(sec.explanation)}</div></div>` : ""}
              ${sec.evidence ? `<div><div class="gb-agent-sec-label">Bằng chứng / Evidence</div><div class="gb-agent-sec-body">${esc(sec.evidence)}</div></div>` : ""}
              ${
                mitre.length || sec.mitre
                  ? `<div><div class="gb-agent-sec-label">Kỹ thuật MITRE ATT&amp;CK</div><div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;">${
                      mitre.length
                        ? mitre.map((m) => `<button class="gb-chip" data-cp-mitre="${esc(m)}">${esc(m)}</button>`).join("")
                        : `<span class="gb-agent-sec-body">${esc(sec.mitre)}</span>`
                    }</div></div>`
                  : ""
              }
              ${sec.next_steps ? `<div><div class="gb-agent-sec-label">Bước tiếp theo / Next Steps</div><div class="gb-agent-sec-body">${esc(sec.next_steps)}</div></div>` : ""}
            </div>
          `
          : `<div class="gb-agent-sec-body">${esc(msg.answer || "")}</div>`
      }
      ${
        steps.length
          ? `
            <details class="gb-trace-accordion">
              <summary>ReAct Tool Trace (${steps.length} tool calls)</summary>
              <div class="gb-trace-steps">
                ${steps
                  .map(
                    (s) => `
                      <div class="gb-trace-step">
                        <div><strong>${esc(s.step)}. Tool:</strong> ${esc(s.action)}</div>
                        ${s.action_input ? `<div style="color:var(--gb-text-secondary);">Input: ${esc(typeof s.action_input === "string" ? s.action_input : JSON.stringify(s.action_input))}</div>` : ""}
                        ${s.observation ? `<div style="color:var(--gb-live);">Observation: ${esc(typeof s.observation === "string" ? s.observation : JSON.stringify(s.observation))}</div>` : ""}
                      </div>
                    `
                  )
                  .join("")}
              </div>
            </details>
          `
          : ""
      }
    </article>
  `;
}

/* ==========================================================================
   4. PREVENTION CENTER
   ========================================================================== */
export function renderPrevention(container, state, actions) {
  const data = state.preventionData || { summary: {}, mechanisms: [], firewall_status: {}, items: [] };
  const sum = data.summary || {};
  const mechs = Array.isArray(data.mechanisms) ? data.mechanisms : [];
  const fw = data.firewall_status || {};
  const items = Array.isArray(data.items) ? data.items : [];

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_prevention"))}</h1>
        <p class="gb-page-sub">${esc(t("prevention_sub"))}</p>
      </div>
      <div class="gb-page-actions">
        <button class="gb-btn gb-btn-primary" id="pv-fw-check">🔍 ${esc(t("check_fw"))}</button>
        <button class="gb-btn gb-btn-danger" id="pv-approve-block">🛡️ ${esc(t("approve_block"))}</button>
        <button class="gb-btn gb-btn-warn" id="pv-unblock-ip">🔓 Unblock / Rollback</button>
        <button class="gb-btn" id="pv-refresh">↺ ${esc(t("refresh"))}</button>
      </div>
    </div>

    <div class="gb-kpi-grid cols-5">
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-cyan);"><span class="gb-kpi-label">Total Actions</span><span class="gb-kpi-value tabular">${Number(sum.total || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-live);"><span class="gb-kpi-label">Live Enforced</span><span class="gb-kpi-value tabular">${Number(sum.live || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-dryrun);"><span class="gb-kpi-label">Dry-Run</span><span class="gb-kpi-value tabular">${Number(sum.dry_run || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-warn);"><span class="gb-kpi-label">Rolled Back</span><span class="gb-kpi-value tabular">${Number(sum.rollback || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-critical);"><span class="gb-kpi-label">Windows Firewall</span><span class="gb-kpi-value" style="font-size:15px;">${esc(fw.summary || "Click Inspect")}</span></div>
    </div>

    <section class="gb-card">
      <div class="gb-card-header">
        <span class="gb-card-title">6 PREVENTION MECHANISMS (CLICK TO FILTER)</span>
        <button class="gb-btn gb-btn-sm" id="pv-mech-all">Show All</button>
      </div>
      <div class="gb-mech-strip">
        ${mechs
          .map(
            (m) => `
              <button class="gb-mech-card ${state.prevAction === m.action_type ? "is-active" : ""}" data-pv-mech="${esc(m.action_type)}">
                <div class="gb-stage-top">
                  <span style="font-weight:700;font-size:12px;color:var(--gb-text-primary);">${esc(m.short_label)}</span>
                  <span class="mono tabular" style="color:var(--gb-cyan);font-weight:700;">${Number(m.count || 0)}</span>
                </div>
                <span class="mono" style="font-size:10.5px;color:var(--gb-text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(m.layer || "")}</span>
              </button>
            `
          )
          .join("")}
      </div>
      ${(() => {
        const selectedMech = state.prevAction ? mechs.find((m) => m.action_type === state.prevAction) : null;
        if (!selectedMech) return "";
        return `
          <div class="gb-card" style="margin-top:12px;background:var(--gb-bg-elevated);border-color:var(--gb-cyan-border);">
            <div class="gb-card-header" style="margin-bottom:8px;">
              <span class="gb-card-title" style="color:var(--gb-cyan);">${esc(selectedMech.title_vi || selectedMech.short_label)} [${esc(selectedMech.action_type)}]</span>
              <span class="gb-pill gb-pill-info">${esc(selectedMech.mitre_examples || "")}</span>
            </div>
            <div class="gb-kv-grid">
              <span class="gb-kv-key">Trigger</span><span class="gb-kv-val">${esc(selectedMech.trigger_events || "-")}</span>
              <span class="gb-kv-key">Mechanism</span><span class="gb-kv-val">${esc(selectedMech.how_it_stops || "-")}</span>
              <span class="gb-kv-key">OS Command</span><span class="gb-kv-val mono" style="color:var(--gb-live);">${esc(selectedMech.command_template || "-")}</span>
              <span class="gb-kv-key">Guardrail</span><span class="gb-kv-val">${esc(selectedMech.safety_guardrail || "-")}</span>
              <span class="gb-kv-key">Rollback</span><span class="gb-kv-val mono">${esc(selectedMech.rollback_hint || "-")}</span>
            </div>
          </div>
        `;
      })()}
    </section>

    <section class="gb-card">
      <div class="gb-card-header">
        <div class="gb-filter-group">
          ${[
            ["", "All Modes"],
            ["live", "Live"],
            ["dry_run", "Dry-Run"],
            ["rollback", "Rollback"],
            ["rejected", "Rejected"],
          ]
            .map(([val, lbl]) => `<button class="gb-chip ${state.prevMode === val ? "is-active" : ""}" data-pv-mode="${val}">${lbl}</button>`)
            .join("")}
        </div>
        <input class="gb-input" id="pv-search" type="search" placeholder="Search IP, host, user, command..." value="${esc(state.prevQuery || "")}" style="width:240px;">
      </div>

      <div class="gb-table-wrap" style="max-height:420px;">
        <table class="gb-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Status</th>
              <th>Mechanism</th>
              <th>Target</th>
              <th>Location</th>
              <th>OS Command</th>
            </tr>
          </thead>
          <tbody>
            ${
              items.length
                ? items
                    .map(
                      (it, idx) => `
                        <tr class="is-clickable" data-pv-idx="${idx}">
                          <td class="mono tabular">${esc(it.timestamp || "-")}</td>
                          <td>${modePill(it.mode_category, it.status_badge)}</td>
                          <td>${esc(it.mechanism_label || it.action_type)}</td>
                          <td class="mono">${esc(it.target || "-")}</td>
                          <td class="mono">${esc(it.location || "-")}</td>
                          <td class="mono gb-cell-truncate">${esc(it.command_str || "-")}</td>
                        </tr>
                      `
                    )
                    .join("")
                : `<tr><td colspan="6"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelector("#pv-fw-check")?.addEventListener("click", () => actions.checkFirewall());
  container.querySelector("#pv-approve-block")?.addEventListener("click", () => promptBlockIpModal(actions));
  container.querySelector("#pv-unblock-ip")?.addEventListener("click", () => promptUnblockIpModal(state, actions));
  container.querySelector("#pv-refresh")?.addEventListener("click", (e) => actions.resetWorkspace(e.currentTarget));
  container.querySelector("#pv-mech-all")?.addEventListener("click", () => {
    state.prevAction = "";
    actions.refreshPrevention();
  });
  container.querySelectorAll("[data-pv-mech]").forEach((b) => {
    b.addEventListener("click", () => {
      const at = b.getAttribute("data-pv-mech") || "";
      state.prevAction = state.prevAction === at ? "" : at;
      actions.refreshPrevention();
    });
  });
  container.querySelectorAll("[data-pv-mode]").forEach((b) => {
    b.addEventListener("click", () => {
      state.prevMode = b.getAttribute("data-pv-mode") || "";
      actions.refreshPrevention();
    });
  });
  let prevSearchTimer = null;
  container.querySelector("#pv-search")?.addEventListener("input", (e) => {
    state.prevQuery = e.target.value;
    clearTimeout(prevSearchTimer);
    prevSearchTimer = setTimeout(() => actions.refreshPrevention(), 160);
  });
  container.querySelectorAll("[data-pv-idx]").forEach((row) => {
    row.addEventListener("click", () => {
      const it = items[Number(row.getAttribute("data-pv-idx"))];
      if (!it) return;
      openDrawer({
        eyebrow: "4-STEP PREVENTION FORENSICS",
        title: `${it.mechanism_label} · ${it.target || "-"}`,
        bodyHtml: `
          <div class="gb-kv-grid">
            <span class="gb-kv-key">Status</span><span class="gb-kv-val">${modePill(it.mode_category, it.status_badge)}</span>
            <span class="gb-kv-key">Location</span><span class="gb-kv-val mono">${esc(it.location || "-")}</span>
            <span class="gb-kv-key">Rule Name</span><span class="gb-kv-val mono">${esc(it.rule_name || "-")}</span>
            <span class="gb-kv-key">Hash</span><span class="gb-kv-val mono">${esc(it.record_hash || "-")}</span>
          </div>
          <div class="gb-field"><label>OS Command</label><div class="gb-terminal">${esc(it.command_str || "-")}</div></div>
          <div class="gb-field"><label>4-Step Forensic Breakdown</label><div class="gb-terminal" style="max-height:320px;">${esc(it.explanation_4steps || "-")}</div></div>
        `,
        footerHtml: `
          <button class="gb-btn" id="pv-copy-cmd">Copy Command</button>
          ${it.action_type === "block_ip" && it.target && it.target !== "-" ? `<button class="gb-btn gb-btn-warn" id="pv-do-rollback">Rollback ${esc(it.target)}</button>` : ""}
        `,
      });
      document.getElementById("pv-copy-cmd")?.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(it.command_str || "");
          showToast("Command copied", "ok");
        } catch {
          showToast("Clipboard unavailable", "warn");
        }
      });
      document.getElementById("pv-do-rollback")?.addEventListener("click", () => {
        closeDrawer();
        actions.rollbackIp(it.target);
      });
    });
  });
}

/* ==========================================================================
   5. AUDIT & ROLLBACK
   ========================================================================== */
export function renderAudit(container, state, actions) {
  const data = state.auditData || { chain_status: {}, records: [] };
  const chain = data.chain_status || {};
  const records = Array.isArray(data.records) ? data.records : [];

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_audit"))}</h1>
        <p class="gb-page-sub">${esc(t("audit_sub"))}</p>
      </div>
      <div class="gb-page-actions">
        <button class="gb-btn gb-btn-danger" id="au-approve-block">🛡️ ${esc(t("approve_block"))}</button>
        <button class="gb-btn gb-btn-warn" id="au-unblock-ip">🔓 Unblock IP</button>
        <button class="gb-btn gb-btn-success" id="au-verify">🔒 ${esc(t("verify_chain"))}</button>
        <button class="gb-btn" id="au-refresh">↺ ${esc(t("refresh"))}</button>
      </div>
    </div>

    <div class="gb-banner ${chain.ok ? "is-ok" : "is-info"}">
      <span><strong>SHA-256 Audit Chain:</strong> ${esc(chain.message || `${chain.count || records.length} records loaded`)}</span>
      <span class="mono">${esc(data.path || "globalban-audit.jsonl")}</span>
    </div>

    <section class="gb-card">
      <div class="gb-table-wrap" style="max-height:520px;">
        <table class="gb-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Event</th>
              <th>Location (Host / User / EID)</th>
              <th>Action</th>
              <th>Target</th>
              <th>Hash Prefix</th>
            </tr>
          </thead>
          <tbody>
            ${
              records.length
                ? records
                    .map(
                      (r, idx) => `
                        <tr class="is-clickable" data-au-idx="${idx}">
                          <td class="mono tabular">${esc(r.timestamp || "-")}</td>
                          <td class="mono">${esc(r.event || "-")}</td>
                          <td class="mono">${esc(r.location || "-")}</td>
                          <td><span class="gb-pill ${r.is_prevented ? "gb-pill-live" : "gb-pill-neutral"}">${esc(r.action_summary || "-")}</span></td>
                          <td class="mono">${esc(r.target || "-")}</td>
                          <td class="mono" style="color:var(--gb-cyan);">${esc((r.record_hash || "").slice(0, 12) || "—")}</td>
                        </tr>
                      `
                    )
                    .join("")
                : `<tr><td colspan="6"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelector("#au-approve-block")?.addEventListener("click", () => promptBlockIpModal(actions));
  container.querySelector("#au-unblock-ip")?.addEventListener("click", () => promptUnblockIpModal(state, actions));
  container.querySelector("#au-verify")?.addEventListener("click", () => actions.verifyAudit());
  container.querySelector("#au-refresh")?.addEventListener("click", (e) => actions.resetWorkspace(e.currentTarget));
  container.querySelectorAll("[data-au-idx]").forEach((row) => {
    row.addEventListener("click", () => {
      const r = records[Number(row.getAttribute("data-au-idx"))];
      if (!r) return;
      openDrawer({
        eyebrow: "TAMPER-EVIDENT AUDIT RECORD",
        title: `${r.event || "audit"} · ${r.target || r.location || "-"}`,
        bodyHtml: `
          <div class="gb-kv-grid">
            <span class="gb-kv-key">Timestamp</span><span class="gb-kv-val mono">${esc(r.timestamp || "-")}</span>
            <span class="gb-kv-key">Action</span><span class="gb-kv-val">${esc(r.action_summary || "-")}</span>
            <span class="gb-kv-key">Target</span><span class="gb-kv-val mono">${esc(r.target || "-")}</span>
            <span class="gb-kv-key">Prev Hash</span><span class="gb-kv-val mono">${esc(r.prev_hash || "GENESIS")}</span>
            <span class="gb-kv-key">Record Hash</span><span class="gb-kv-val mono" style="color:var(--gb-live);">${esc(r.record_hash || "-")}</span>
          </div>
          <div class="gb-field"><label>Structured Details (JSON)</label><div class="gb-terminal" style="max-height:340px;">${esc(JSON.stringify(r.details || {}, null, 2))}</div></div>
        `,
        footerHtml: r.target && r.target !== "-" ? `<button class="gb-btn gb-btn-warn" id="au-do-rollback">↩ Rollback ${esc(r.target)}</button>` : "",
      });
      document.getElementById("au-do-rollback")?.addEventListener("click", () => {
        closeDrawer();
        actions.rollbackIp(r.target);
      });
    });
  });
}

/* ==========================================================================
   6. TELEMETRY STREAM
   ========================================================================== */
export function renderTelemetry(container, state, actions) {
  const data = state.telemetryData || { events_observed: 0, risk_signals: 0, unique_sources: 0, top_sources: [], channels: [], baseline: {}, events: [] };
  const base = data.baseline || {};
  const events = Array.isArray(data.events) ? data.events : [];

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_telemetry"))}</h1>
        <p class="gb-page-sub">${esc(t("telemetry_sub"))}</p>
      </div>
      <button class="gb-btn" id="tl-refresh">↺ ${esc(t("refresh"))}</button>
    </div>

    <div class="gb-kpi-grid cols-3">
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-cyan);"><span class="gb-kpi-label">Events Observed</span><span class="gb-kpi-value tabular">${Number(data.events_observed || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-critical);"><span class="gb-kpi-label">Risk Signals</span><span class="gb-kpi-value tabular">${Number(data.risk_signals || 0)}</span></div>
      <div class="gb-kpi-card" style="--kpi-accent:var(--gb-warn);"><span class="gb-kpi-label">Unique Sources</span><span class="gb-kpi-value tabular">${Number(data.unique_sources || 0)}</span></div>
    </div>

    <div class="gb-split-50-50">
      <section class="gb-card">
        <div class="gb-card-header"><span class="gb-card-title">TOP SOURCE IPS / HOSTS</span></div>
        ${renderHorizontalBars(data.top_sources || [], t("no_data"))}
      </section>

      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">UEBA BASELINE &amp; CHANNELS</span>
          <span class="gb-pill ${base.exists ? "gb-pill-live" : "gb-pill-neutral"}">${base.exists ? "Baseline Active" : "Not Built"}</span>
        </div>
        <div class="gb-kv-grid" style="margin-bottom:12px;">
          <span class="gb-kv-key">Hosts Profiled</span><span class="gb-kv-val mono tabular">${Number(base.hosts_count || 0)}</span>
          <span class="gb-kv-key">Users Profiled</span><span class="gb-kv-val mono tabular">${Number(base.users_count || 0)}</span>
          <span class="gb-kv-key">Commands Learned</span><span class="gb-kv-val mono tabular">${Number(base.commands_count || 0)}</span>
        </div>
        ${renderHorizontalBars(data.channels || [], t("no_data"))}
      </section>
    </div>

    <section class="gb-card">
      <div class="gb-card-header"><span class="gb-card-title">LIVE EVENT STREAM</span></div>
      <div class="gb-table-wrap" style="max-height:320px;">
        <table class="gb-table">
          <thead><tr><th>Time</th><th>Event ID</th><th>Source</th><th>User</th><th>Severity</th><th>Details</th></tr></thead>
          <tbody>
            ${
              events.length
                ? events
                    .slice(0, 60)
                    .map(
                      (ev) => `
                        <tr>
                          <td class="mono tabular">${esc(ev.time || "-")}</td>
                          <td class="mono">${esc(ev.event_id || "-")}</td>
                          <td class="mono">${esc(ev.source_ip || ev.host || "-")}</td>
                          <td>${esc(ev.user || "-")}</td>
                          <td>${severityPill(ev.severity, ev.score)}</td>
                          <td class="gb-cell-truncate">${esc(ev.details || "-")}</td>
                        </tr>
                      `
                    )
                    .join("")
                : `<tr><td colspan="6"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelector("#tl-refresh")?.addEventListener("click", (e) => actions.resetWorkspace(e.currentTarget));
}

/* ==========================================================================
   6B. PURPLE BENCHMARK (SIGMA vs UEBA vs COMBINED + REACT)
   ========================================================================== */
export function renderBenchmark(container, state, actions) {
  const data = state.benchmarkData;
  if (!data) {
    container.innerHTML = `<div class="gb-loading-state"><div class="gb-spinner"></div><span>Đang tải dữ liệu Benchmark bên Blue Team...</span></div>`;
    return;
  }

  const hasReal = Boolean(data.real_handoff_evaluation && data.real_handoff_evaluation.methods);
  const mode = hasReal && state.benchmarkDataset === "real" ? "real" : "standard";
  const active = mode === "real" ? data.real_handoff_evaluation : data;

  const methods = active.methods || {};
  const sm = methods.sigma || {};
  const um = methods.ueba || {};
  const cm = methods.combined_sigma_ueba || {};
  const rows = Array.isArray(active.case_by_case) ? active.case_by_case : [];
  const disc = active.discrepancy_analysis || {};
  const uebaOnly = Array.isArray(disc.ueba_caught_sigma_missed) ? disc.ueba_caught_sigma_missed : [];
  const sigmaOnly = Array.isArray(disc.sigma_caught_ueba_missed) ? disc.sigma_caught_ueba_missed : [];
  const fpSuppressed = Array.isArray(disc.sigma_false_positives_suppressed) ? disc.sigma_false_positives_suppressed : [];
  const dynRules = Array.isArray(data.self_evolving_dynamic_sigma?.auto_generated_rules)
    ? data.self_evolving_dynamic_sigma.auto_generated_rules
    : [];
  const aiExps = Array.isArray(data.ai_explanations) ? data.ai_explanations : [];

  const fmtPct100 = (v) => (v != null ? `${Number(v).toFixed(2)}%` : "—");
  const fmtF1Pct = (v) => (v != null ? `${(Number(v) <= 1 ? Number(v) * 100 : Number(v)).toFixed(2)}%` : "—");

  const barRows = [
    { label: "Static Sigma", pct: Number(sm.recall ?? 0), color: "var(--gb-warn)" },
    { label: "UEBA Scorer", pct: Number(um.recall ?? 0), color: "var(--gb-cyan)" },
    { label: "Combined+ReAct", pct: Number(cm.recall ?? 0), color: "var(--gb-live)" },
    ...rows.slice(0, 8).map((r) => ({
      label: r.technique_id || r.case_id,
      pct: r.expected === "MALICIOUS"
        ? (r.combined_status === "TP" ? 100 : 0)
        : (r.combined_status === "TN" ? 100 : 0),
    })),
  ];

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_benchmark"))} — Sigma vs UEBA vs Combined</h1>
        <p class="gb-page-sub">${esc(t("benchmark_sub"))}</p>
      </div>
      <div class="page-actions gb-page-actions">
        ${
          hasReal
            ? `<div class="gb-filter-group">
                 <button class="gb-chip ${mode === "standard" ? "is-active" : ""}" data-ben-ds="standard">Standard Suite (${esc(data.cases ?? rows.length)} cases)</button>
                 <button class="gb-chip ${mode === "real" ? "is-active" : ""}" data-ben-ds="real">Real Red Handoff (${esc(data.real_handoff_evaluation.cases)} cases)</button>
               </div>`
            : ""
        }
        <button class="gb-btn gb-btn-primary" id="ben-run-btn">${esc(t("run_benchmark"))}</button>
        <button class="gb-btn" id="ben-export-md">${esc(t("export_benchmark_md"))}</button>
      </div>
    </div>

    ${
      hasReal && mode === "real"
        ? `<div class="gb-banner is-info">
             <span><strong>Real Red Team Handoff:</strong> Đang chấm điểm trên <code>${esc(active.source_file || "data/atomic/cases.jsonl")}</code> (${esc(active.cases)} cases, ${esc(active.total_events ?? 0)} sự kiện Windows EVTX thực tế).</span>
             <span class="mono">Real F1: ${fmtF1Pct(active.real_f1)}</span>
           </div>`
        : ""
    }

    <div class="gb-kpi-grid cols-5">
      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-live);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">Precision (Combined)</span></div>
        <div class="gb-kpi-main"><span class="gb-kpi-value tabular" style="color:var(--gb-live);">${fmtPct100(cm.precision)}</span></div>
        <div class="gb-kpi-sub">Sigma ${fmtPct100(sm.precision)} · UEBA ${fmtPct100(um.precision)}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-live);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">Recall (Combined)</span></div>
        <div class="gb-kpi-main"><span class="gb-kpi-value tabular" style="color:var(--gb-live);">${fmtPct100(cm.recall)}</span></div>
        <div class="gb-kpi-sub">Sigma ${fmtPct100(sm.recall)} · UEBA ${fmtPct100(um.recall)}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-cyan);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">F1-Score (Combined)</span></div>
        <div class="gb-kpi-main"><span class="gb-kpi-value tabular" style="color:var(--gb-cyan);">${fmtF1Pct(cm.f1)}</span></div>
        <div class="gb-kpi-sub">Sigma ${fmtF1Pct(sm.f1)} vs UEBA ${fmtF1Pct(um.f1)}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-warn);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">False Positive Rate</span></div>
        <div class="gb-kpi-main"><span class="gb-kpi-value tabular" style="color:var(--gb-warn);">${fmtPct100(cm.fpr)}</span></div>
        <div class="gb-kpi-sub">FP=${esc(cm.fp ?? 0)} / TN=${esc(cm.tn ?? 0)}</div>
      </div>

      <div class="gb-kpi-card" style="--kpi-accent: var(--gb-dryrun);">
        <div class="gb-kpi-top"><span class="gb-kpi-label">Total Benchmark Cases</span></div>
        <div class="gb-kpi-main"><span class="gb-kpi-value tabular">${esc(active.cases ?? rows.length)}</span></div>
        <div class="gb-kpi-sub">Mal: ${esc(active.malicious_cases ?? 0)} · Ben: ${esc(active.benign_cases ?? 0)}</div>
      </div>
    </div>

    <div class="gb-kpi-grid cols-3">
      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">1. Static Sigma (14 Rules)</span>
          <span class="gb-pill gb-pill-warn">SIGNATURE</span>
        </div>
        <div class="mono" style="font-size:22px;font-weight:700;color:var(--gb-warn);">F1: ${fmtF1Pct(sm.f1)}</div>
        <div style="font-size:12px;color:var(--gb-text-secondary);margin-top:6px;">
          TP=${esc(sm.tp ?? 0)} · FP=${esc(sm.fp ?? 0)} · FN=${esc(sm.fn ?? 0)} · TN=${esc(sm.tn ?? 0)} · Avg ${esc(sm.avg_detection_time_ms ?? 0)} ms
        </div>
      </section>

      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">2. UEBA Behavioral Scorer</span>
          <span class="gb-pill gb-pill-info">BEHAVIOR</span>
        </div>
        <div class="mono" style="font-size:22px;font-weight:700;color:var(--gb-cyan);">F1: ${fmtF1Pct(um.f1)}</div>
        <div style="font-size:12px;color:var(--gb-text-secondary);margin-top:6px;">
          TP=${esc(um.tp ?? 0)} · FP=${esc(um.fp ?? 0)} · FN=${esc(um.fn ?? 0)} · TN=${esc(um.tn ?? 0)} · Avg ${esc(um.avg_detection_time_ms ?? 0)} ms
        </div>
      </section>

      <section class="gb-card" style="border-color:var(--gb-live-border);">
        <div class="gb-card-header">
          <span class="gb-card-title">3. Combined (Sigma + UEBA + 4-Mode ReAct)</span>
          <span class="gb-pill gb-pill-live">BLUE ENGINE</span>
        </div>
        <div class="mono" style="font-size:22px;font-weight:700;color:var(--gb-live);">F1: ${fmtF1Pct(cm.f1)}</div>
        <div style="font-size:12px;color:var(--gb-text-secondary);margin-top:6px;">
          TP=${esc(cm.tp ?? 0)} · FP=${esc(cm.fp ?? 0)} · FN=${esc(cm.fn ?? 0)} · TN=${esc(cm.tn ?? 0)} · Avg ${esc(cm.avg_detection_time_ms ?? 0)} ms
        </div>
      </section>
    </div>

    <div class="gb-split-50-50">
      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">Confusion Matrix (Combined Blue Engine)</span>
          <span class="mono" style="font-size:11px;color:var(--gb-text-muted);">TP / FP / FN / TN</span>
        </div>
        ${renderConfusionMatrixSvg(cm)}
      </section>

      <section class="gb-card">
        <div class="gb-card-header">
          <span class="gb-card-title">Detection Recall &amp; Case Accuracy</span>
          <span class="mono" style="font-size:11px;color:var(--gb-text-muted);">Methods &amp; Techniques</span>
        </div>
        ${renderBenchmarkBarSvg(barRows)}
      </section>
    </div>

    ${
      dynRules.length
        ? `<section class="gb-card">
             <div class="gb-card-header">
               <span class="gb-card-title">Self-Evolving Dynamic Sigma Rules (${esc(data.self_evolving_dynamic_sigma?.yaml_file || "rules/dynamic_sigma_generated.yml")})</span>
               <span class="gb-pill gb-pill-live">${dynRules.length} Hot-Reloaded Rules</span>
             </div>
             <div style="display:flex;flex-direction:column;gap:6px;">
               ${dynRules.map((ar) => `
                 <div class="gb-banner">
                   <span><strong class="mono" style="color:var(--gb-cyan);">${esc(ar.rule_id)}</strong> (${esc(ar.mitre_technique)}) — ${esc(ar.title || ar.created_from_case)}</span>
                   <span class="gb-pill ${ar.hot_reload_verified ? "gb-pill-live" : "gb-pill-warn"}">${ar.hot_reload_verified ? `Verified ${esc(ar.subsequent_match_time_ms)} ms` : "Pending"}</span>
                 </div>
               `).join("")}
             </div>
           </section>`
        : ""
    }

    <section class="gb-card">
      <div class="gb-card-header">
        <span class="gb-card-title">So sánh từng Case (Bấm dòng để xem phân tích ReAct, UEBA &amp; Dynamic Sigma)</span>
        <span class="mono" style="font-size:11px;color:var(--gb-text-muted);">${rows.length} cases</span>
      </div>
      <div class="gb-table-wrap">
        <table class="gb-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th>MITRE</th>
              <th>Expected</th>
              <th>Static Sigma</th>
              <th>UEBA Score</th>
              <th>Combined + ReAct</th>
              <th>Phân tích lệch chuẩn</th>
            </tr>
          </thead>
          <tbody>
            ${
              rows.length
                ? rows.map((r, idx) => `
                    <tr class="is-clickable" data-ben-row="${idx}">
                      <td class="mono" style="color:var(--gb-cyan);">${esc(r.case_id)}</td>
                      <td class="mono">${esc(r.technique_id)}</td>
                      <td><span class="gb-pill ${r.expected === "MALICIOUS" ? "gb-pill-critical" : "gb-pill-info"}">${esc(r.expected)}</span></td>
                      <td><span class="gb-pill ${r.sigma_status === "TP" ? "gb-pill-live" : r.sigma_status === "TN" ? "gb-pill-info" : "gb-pill-warn"}">${esc(r.sigma_result)} (${esc(r.sigma_status)})</span></td>
                      <td class="mono"><strong>${esc(r.ueba_score)}</strong>/100 (${esc(r.ueba_status)})</td>
                      <td><span class="gb-pill ${r.combined_status === "TP" || r.combined_status === "TN" ? "gb-pill-live" : "gb-pill-critical"}">${esc(r.combined_result)} (${esc(r.combined_status)})</span></td>
                      <td class="gb-cell-truncate" title="${esc(r.ueba_details || "")}">${esc(r.ueba_details || "—")}</td>
                    </tr>
                  `).join("")
                : `<tr><td colspan="7"><div class="gb-empty-state">${esc(t("no_data"))}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelectorAll("[data-ben-ds]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.benchmarkDataset = btn.getAttribute("data-ben-ds") || "standard";
      actions.rerender();
    });
  });

  container.querySelector("#ben-run-btn")?.addEventListener("click", () => actions.runBenchmark());

  container.querySelector("#ben-export-md")?.addEventListener("click", () => {
    const md = data.markdown_report || `# GLOBALBAN BLUE TEAM BENCHMARK\n\nF1=${cm.f1 ?? "—"}, Precision=${cm.precision ?? "—"}%, Recall=${cm.recall ?? "—"}%\n`;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "COMPARISON_SIGMA_UEBA_COMBINED.md";
    a.click();
  });

  container.querySelectorAll("tr[data-ben-row]").forEach((tr) => {
    tr.addEventListener("click", () => {
      const idx = Number(tr.getAttribute("data-ben-row"));
      const row = rows[idx];
      if (!row) return;
      const uItem = uebaOnly.find((x) => x.case_id === row.case_id);
      const sItem = sigmaOnly.find((x) => x.case_id === row.case_id);
      const fpItem = fpSuppressed.find((x) => x.case_id === row.case_id);
      const expl = aiExps.find((x) => x.case_id === row.case_id);

      let bannerHtml = "";
      if (uItem) {
        bannerHtml = `<div class="gb-banner is-ok"><div><strong>UEBA &amp; ReAct bắt được khi Sigma bỏ sót:</strong> ${esc(uItem.reason_sigma_missed)}</div></div>`;
      } else if (sItem) {
        bannerHtml = `<div class="gb-banner is-info"><div><strong>Sigma &amp; ReAct #4 bắt sự kiện đơn lẻ Critical:</strong> ${esc(sItem.reason_ueba_missed)}</div></div>`;
      } else if (fpItem) {
        bannerHtml = `<div class="gb-banner is-ok"><div><strong>ReAct #4 khử báo động giả (FP) của Sigma:</strong> ${esc(fpItem.explanation)}</div></div>`;
      }

      openDrawer({
        eyebrow: `BLUE BENCHMARK · ${row.technique_id || "CASE"}`,
        title: row.name || row.case_id,
        bodyHtml: `
          ${bannerHtml}
          <div class="gb-kv-grid">
            <span class="gb-kv-key">Case ID</span><span class="gb-kv-val mono">${esc(row.case_id)}</span>
            <span class="gb-kv-key">Expected</span><span class="gb-kv-val">${esc(row.expected)}</span>
            <span class="gb-kv-key">Static Sigma</span><span class="gb-kv-val">${esc(row.sigma_result)} (${esc(row.sigma_status)}) · ${esc(row.sigma_details || "-")}</span>
            <span class="gb-kv-key">UEBA Scorer</span><span class="gb-kv-val mono">${esc(row.ueba_score)}/100 (${esc(row.ueba_result)} / ${esc(row.ueba_status)})</span>
            <span class="gb-kv-key">Combined + ReAct</span><span class="gb-kv-val">${esc(row.combined_result)} (${esc(row.combined_score)}/100 · ${esc(row.react_verdict_type || "")})</span>
            <span class="gb-kv-key">ReAct Patterns</span><span class="gb-kv-val mono">${esc((row.react_patterns || []).join(", ") || "-")}</span>
            <span class="gb-kv-key">Dynamic Sigma</span><span class="gb-kv-val mono">${esc(row.dynamic_sigma_evolved_rule || "—")}</span>
          </div>
          <div class="gb-field"><label>Chi tiết lệch chuẩn UEBA</label><div class="gb-terminal">${esc(row.ueba_details || "Khớp thói quen lịch sử")}</div></div>
          ${expl ? `<div class="gb-field"><label>AI SOC Explainer</label><div class="gb-terminal">${esc(expl.explanation_markdown || "")}</div></div>` : ""}
        `,
        footerHtml: `<button class="gb-btn gb-btn-primary" id="ben-ask-copilot">${esc(t("ask_copilot"))}</button>`,
      });
      document.getElementById("ben-ask-copilot")?.addEventListener("click", () => {
        closeDrawer();
        actions.askCopilotAbout(`Giải thích kết quả benchmark case ${row.case_id} (${row.technique_id}): Sigma=${row.sigma_result}, UEBA=${row.ueba_score}/100, Combined=${row.combined_result}`);
      });
    });
  });
}

/* ==========================================================================
   7. PROXY & SETTINGS
   ========================================================================== */
export function renderSettings(container, state, actions) {
  const snap = state.snapshot || {};
  const mon = snap.monitor || {};
  const ai = snap.ai || {};
  const hw = snap.hardware || {};
  const px = state.proxyData || snap.proxy || { running: false, bind_host: "127.0.0.1", port: 8080, upstream: "http://localhost:11434/v1", lines: [] };
  const openModels = Array.isArray(ai.open_models) ? ai.open_models : ["qwen2.5:7b-instruct", "deepseek-r1:7b", "qwen2.5-coder:3b-instruct"];

  container.innerHTML = `
    <div class="gb-page-head">
      <div>
        <h1 class="gb-page-title">${esc(t("nav_settings"))}</h1>
        <p class="gb-page-sub">${esc(t("settings_sub"))}</p>
      </div>
      <div class="gb-page-actions">
        <div class="gb-filter-group" aria-label="${esc(t("theme_section"))}">
          <button class="gb-chip ${state.theme === "light" ? "is-active" : ""}" id="st-theme-light" type="button">${esc(t("theme_light_full"))}</button>
          <button class="gb-chip ${state.theme !== "light" ? "is-active" : ""}" id="st-theme-dark" type="button">${esc(t("theme_dark_full"))}</button>
        </div>
      </div>
    </div>

    <div class="gb-split-50-50">
      <section class="gb-card" style="display:flex;flex-direction:column;gap:14px;">
        <div class="gb-card-header" style="margin-bottom:0;"><span class="gb-card-title">LOCAL AI RUNTIME (100% OFFLINE) &amp; POLICY GATE</span></div>

        <div class="gb-field">
          <label>Config YAML Path</label>
          <div style="display:flex;gap:8px;">
            <input class="gb-input mono" id="st-cfg-path" value="${esc(mon.config_path || "config/config.yaml")}" style="flex:1;">
            ${window.pywebview?.api?.browse_config_file ? `<button class="gb-btn" id="st-cfg-browse">Browse</button>` : ""}
            <button class="gb-btn" id="st-cfg-save">Apply</button>
          </div>
        </div>

        <div class="gb-field">
          <label>Local AI Model Presets</label>
          <div class="gb-filter-group">
            ${openModels.map((m) => `<button class="gb-chip ${ai.model === m ? "is-active" : ""}" data-st-model="${esc(m)}">${esc(m)}</button>`).join("")}
          </div>
        </div>

        <div class="gb-field">
          <label>Active Model</label>
          <input class="gb-input mono" id="st-ai-model" value="${esc(ai.model || "qwen2.5:7b-instruct")}">
        </div>

        <div class="gb-field">
          <label>Local / Lab Endpoint URL (Cloud endpoints rejected)</label>
          <input class="gb-input mono" id="st-ai-url" value="${esc(ai.base_url || "http://localhost:11434/v1")}">
        </div>

        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
          <input type="checkbox" id="st-ai-enabled" ${ai.enabled !== false ? "checked" : ""}>
          <span>Enable Local AI Advisory &amp; ReAct Investigation</span>
        </label>

        <div style="display:flex;gap:8px;justify-content:flex-end;">
          <button class="gb-btn gb-btn-primary" id="st-ai-save">Save AI Settings</button>
        </div>

        <div class="gb-card" style="background:var(--gb-bg-elevated);padding:12px;">
          <div class="gb-card-title" style="margin-bottom:8px;">LOCAL LAB HARDWARE</div>
          <div class="gb-kv-grid">
            <span class="gb-kv-key">OS</span><span class="gb-kv-val">${esc(hw.os || "Windows 11")}</span>
            <span class="gb-kv-key">CPU</span><span class="gb-kv-val">${esc(hw.cpu || "AMD Ryzen 5 7535HS")}</span>
            <span class="gb-kv-key">RAM / GPU</span><span class="gb-kv-val">${esc(hw.ram_gb || 16)} GB · ${esc(hw.gpu || "RTX 2050 4GB")}</span>
          </div>
        </div>
      </section>

      <section class="gb-card" style="display:flex;flex-direction:column;gap:14px;">
        <div class="gb-card-header" style="margin-bottom:0;">
          <span class="gb-card-title">PRIVACY EGRESS PROXY</span>
          <span class="gb-pill ${px.running ? "gb-pill-live" : "gb-pill-neutral"}">${esc(px.status || (px.running ? "Running" : "Stopped"))}</span>
        </div>

        <div style="display:grid;grid-template-columns:1fr 90px;gap:10px;">
          <div class="gb-field"><label>Bind Host</label><input class="gb-input mono" id="px-bind" value="${esc(px.bind_host || "127.0.0.1")}"></div>
          <div class="gb-field"><label>Port</label><input class="gb-input mono" id="px-port" value="${esc(px.port || 8080)}"></div>
        </div>

        <div class="gb-field"><label>Upstream AI Relay</label><input class="gb-input mono" id="px-upstream" value="${esc(px.upstream || "http://localhost:11434/v1")}"></div>

        <div class="gb-filter-group">
          <button class="gb-btn ${px.running ? "gb-btn-danger" : "gb-btn-success"}" id="px-toggle">${px.running ? "Stop Proxy" : "Start Proxy"}</button>
          <button class="gb-btn" id="px-route-ai">Route AI via Proxy</button>
        </div>

        <div class="gb-field">
          <label>Proxy Output (${esc(px.local_hostname || "localhost")})</label>
          <div class="gb-terminal" style="height:210px;">${
            (px.lines || []).length ? (px.lines || []).map((l) => `<div>${esc(l)}</div>`).join("") : '<span style="color:var(--gb-text-muted);">Proxy idle.</span>'
          }</div>
        </div>
      </section>
    </div>
  `;

  container.querySelector("#st-cfg-browse")?.addEventListener("click", async () => {
    try {
      const selected = await window.pywebview?.api?.browse_config_file();
      if (selected) {
        const inputEl = container.querySelector("#st-cfg-path");
        if (inputEl) inputEl.value = selected;
        await actions.setConfigPath(selected);
      }
    } catch (err) {
      showToast(err.message || "Could not open file picker", "error");
    }
  });
  container.querySelector("#st-cfg-save")?.addEventListener("click", () => {
    actions.setConfigPath(container.querySelector("#st-cfg-path").value.trim());
  });
  container.querySelectorAll("[data-st-model]").forEach((btn) => {
    btn.addEventListener("click", () => {
      container.querySelector("#st-ai-model").value = btn.getAttribute("data-st-model") || "";
    });
  });
  container.querySelector("#st-ai-save")?.addEventListener("click", () => {
    actions.saveAiSettings({
      enabled: container.querySelector("#st-ai-enabled").checked,
      model: container.querySelector("#st-ai-model").value.trim(),
      base_url: container.querySelector("#st-ai-url").value.trim(),
    });
  });
  container.querySelector("#px-toggle")?.addEventListener("click", () => {
    if (px.running) {
      actions.stopProxy();
    } else {
      actions.startProxy(
        container.querySelector("#px-bind").value.trim(),
        container.querySelector("#px-port").value.trim(),
        container.querySelector("#px-upstream").value.trim()
      );
    }
  });
  container.querySelector("#st-theme-light")?.addEventListener("click", () => actions.setTheme("light"));
  container.querySelector("#st-theme-dark")?.addEventListener("click", () => actions.setTheme("dark"));
  container.querySelector("#px-route-ai")?.addEventListener("click", () => actions.routeAiViaProxy());
}

/* ==========================================================================
   MODALS
   ========================================================================== */
export function promptBlockIpModal(actions) {
  openModal({
    title: "🛡️ Phê duyệt Chặn IP (Windows Defender Firewall)",
    bodyHtml: `
      <p style="color:var(--gb-text-secondary);">Hành động này sẽ đi qua PolicyGate &amp; PolicyGuard trước khi thực thi rule trên Windows Firewall.</p>
      <div class="gb-field"><label>Target IP Address</label><input class="gb-input mono" id="modal-ip-input" placeholder="e.g. 192.168.52.134"></div>
      <div class="gb-field"><label>Auto-Unblock TTL (giây — đặt 180 khi Demo sân khấu, 0 = giữ nguyên)</label><input class="gb-input mono" id="modal-ip-ttl" type="number" min="0" max="86400" value="0"></div>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
        <input type="checkbox" id="modal-ip-live">
        <span style="color:var(--gb-critical);font-weight:600;">Execute LIVE Firewall Rule (dry_run = false)</span>
      </label>
    `,
    footerHtml: `
      <button class="gb-btn" id="modal-ip-cancel">Cancel</button>
      <button class="gb-btn gb-btn-danger" id="modal-ip-confirm">Approve &amp; Block</button>
    `,
  });
  document.getElementById("modal-ip-cancel")?.addEventListener("click", closeModal);
  document.getElementById("modal-ip-confirm")?.addEventListener("click", () => {
    const ip = (document.getElementById("modal-ip-input")?.value || "").trim();
    const ttl = Number(document.getElementById("modal-ip-ttl")?.value || 0);
    const live = Boolean(document.getElementById("modal-ip-live")?.checked);
    if (!ip) return showToast("Please enter an IP address", "warn");
    closeModal();
    actions.approveBlockIp(ip, live, ttl);
  });
}

export function promptUnblockIpModal(state, actions) {
  let suggestedIp = "";
  const liveItems = Array.isArray(state?.liveData?.items) ? state.liveData.items : [];
  for (const item of liveItems) {
    const m = String(item.host || item.location_display || "").match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/);
    if (m && m[1]) {
      suggestedIp = m[1];
      break;
    }
  }
  const liveDefault = Boolean(state?.snapshot?.monitor?.live_mode);
  openModal({
    title: "🔓 Gỡ chặn IP / Rollback Windows Firewall (Stage Demo)",
    bodyHtml: `
      <p style="color:var(--gb-text-secondary);">Xóa rule <code>GlobalBan-AutoBlock-&lt;IP&gt;</code> trên Windows Defender Firewall để mở lại kết nối cho máy Red Team tiếp tục demo.</p>
      <div class="gb-field"><label>IP Red Team cần gỡ chặn</label><input class="gb-input mono" id="modal-unblock-ip" value="${esc(suggestedIp)}" placeholder="e.g. 192.168.52.134"></div>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
        <input type="checkbox" id="modal-unblock-live" ${liveDefault ? "checked" : ""}>
        <span style="color:var(--gb-live);font-weight:600;">Xóa rule thật trên Windows Firewall (cần quyền Admin)</span>
      </label>
    `,
    footerHtml: `
      <button class="gb-btn" id="modal-unblock-cancel">Cancel</button>
      <button class="gb-btn gb-btn-warn" id="modal-unblock-all">🔓 Gỡ toàn bộ GlobalBan-AutoBlock-*</button>
      <button class="gb-btn gb-btn-primary" id="modal-unblock-confirm">Gỡ chặn IP này</button>
    `,
  });
  document.getElementById("modal-unblock-cancel")?.addEventListener("click", closeModal);
  document.getElementById("modal-unblock-all")?.addEventListener("click", () => {
    const live = Boolean(document.getElementById("modal-unblock-live")?.checked);
    closeModal();
    actions.unblockAllFirewall(live);
  });
  document.getElementById("modal-unblock-confirm")?.addEventListener("click", () => {
    const ip = (document.getElementById("modal-unblock-ip")?.value || "").trim();
    const live = Boolean(document.getElementById("modal-unblock-live")?.checked);
    if (!ip) return showToast("Nhập địa chỉ IP hoặc bấm Gỡ toàn bộ", "warn");
    closeModal();
    actions.rollbackIp(ip, live, true);
  });
}

export function openAiQuickModal(snapshot, actions) {
  const ai = snapshot?.ai || {};
  openModal({
    title: "Local AI Runtime Settings",
    bodyHtml: `
      <div class="gb-field"><label>Model</label><input class="gb-input mono" id="qm-model" value="${esc(ai.model || "qwen2.5:7b-instruct")}"></div>
      <div class="gb-field"><label>Endpoint (Local / Lab only)</label><input class="gb-input mono" id="qm-url" value="${esc(ai.base_url || "http://localhost:11434/v1")}"></div>
      <label style="display:flex;align-items:center;gap:8px;"><input type="checkbox" id="qm-en" ${ai.enabled !== false ? "checked" : ""}><span>Enable Local AI</span></label>
    `,
    footerHtml: `
      <button class="gb-btn" id="qm-cancel">Cancel</button>
      <button class="gb-btn gb-btn-primary" id="qm-save">Save</button>
    `,
  });
  document.getElementById("qm-cancel")?.addEventListener("click", closeModal);
  document.getElementById("qm-save")?.addEventListener("click", () => {
    const payload = {
      enabled: Boolean(document.getElementById("qm-en")?.checked),
      model: (document.getElementById("qm-model")?.value || "").trim(),
      base_url: (document.getElementById("qm-url")?.value || "").trim(),
    };
    closeModal();
    actions.saveAiSettings(payload);
  });
}
