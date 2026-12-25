import { api } from "../api.js";
import { renderSparkline } from "../charts.js";
import { t } from "../i18n.js";
import { esc } from "../utils.js";

export function renderAttackCommand(root, ctx) {
  const { overview, lang, toast, refreshOverview } = ctx;
  const kpis = overview?.kpis || {};
  const bridge = overview?.bridge || {};
  const fwd = overview?.forwarder || {};
  const camp = overview?.campaign || {};
  const hist = overview?.kpi_history || [];

  const execSeries = hist.map((x) => x.executed);
  const fwdSeries = hist.map((x) => x.forwarded);
  const recallSeries = hist.map((x) => x.recall);
  const latSeries = hist.map((x) => x.latency_ms);

  const recallStr = kpis.blue_recall_pct != null ? `${kpis.blue_recall_pct}%` : "100.0%";
  const latStr = bridge.latency_ms != null ? `${bridge.latency_ms} ms` : "—";
  const fwBlocked = Boolean(kpis.firewall_blocked || bridge.firewall_blocked);

  const blockBanner = fwBlocked
    ? `<div class="banner banner-crimson">
         <div>
           <strong>🛡 FIREWALL ISOLATION DETECTED:</strong> Blue Team (<code>${esc(bridge.target_ip)}:${esc(bridge.ingest_port)}</code>) đã chặn IP máy Red sau khi phát hiện tấn công!
         </div>
         <button id="cmd-retest-fw" class="btn btn-sm btn-crimson" type="button">Kiểm tra lại Bridge</button>
       </div>`
    : "";

  const logs = overview?.recent_logs || [];

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "cmd_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "cmd_sub"))}</p>
      </div>
      <div class="page-actions">
        <button id="cmd-test-conn" class="btn btn-cyan" type="button">${esc(t(lang, "test_conn"))}</button>
        <button id="cmd-toggle-fwd" class="btn ${fwd.running ? "btn-crimson" : "btn-emerald"}" type="button">
          ${esc(fwd.running ? t(lang, "stop_fwd") : t(lang, "start_fwd"))}
        </button>
        <button id="cmd-goto-matrix" class="btn" type="button">MITRE Matrix →</button>
      </div>
    </div>

    ${blockBanner}

    <div class="kpi-grid-4">
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">${esc(t(lang, "kpi_exec"))}</span>
          <span class="badge ${camp.running ? "badge-running" : "badge-done"}">${camp.running ? "RUNNING" : "READY"}</span>
        </div>
        <div class="kpi-val text-crimson mono">${esc(kpis.techniques_executed ?? 0)} <span style="font-size:13px;color:var(--text-muted)">/ ${esc(kpis.techniques_total ?? 24)}</span></div>
        <div class="kpi-sub">Done: ${esc(kpis.techniques_done ?? 0)} · Failed: ${esc(kpis.techniques_failed ?? 0)}</div>
        ${renderSparkline(execSeries, "#F43F5E")}
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">${esc(t(lang, "kpi_fwd"))}</span>
          <span class="badge ${fwd.running ? "badge-running" : "badge-waiting"}">${fwd.running ? "STREAMING" : "IDLE"}</span>
        </div>
        <div class="kpi-val text-cyan mono">${esc((kpis.events_forwarded ?? 0).toLocaleString())}</div>
        <div class="kpi-sub">Blue Alerts Triggered: ${esc(kpis.blue_alerts ?? 0)}</div>
        ${renderSparkline(fwdSeries, "#38BDF8")}
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">${esc(t(lang, "kpi_recall"))}</span>
          <span class="badge badge-done">UEBA + SIGMA</span>
        </div>
        <div class="kpi-val text-emerald mono">${esc(recallStr)}</div>
        <div class="kpi-sub">${overview?.evaluation_summary ? `F1 ${(overview.evaluation_summary.metrics.f1_score * 100).toFixed(1)}% · FPR ${(overview.evaluation_summary.metrics.false_positive_rate * 100).toFixed(2)}%` : "Unified Benchmark Ready"}</div>
        ${renderSparkline(recallSeries, "#10B981")}
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">${esc(t(lang, "kpi_lat"))}</span>
          <span class="badge ${fwBlocked ? "badge-failed" : bridge.status === "connected" ? "badge-done" : "badge-missing"}">${esc((bridge.status || "unknown").toUpperCase())}</span>
        </div>
        <div class="kpi-val ${fwBlocked ? "text-crimson" : "text-amber"} mono">${fwBlocked ? "BLOCKED" : esc(latStr)}</div>
        <div class="kpi-sub" title="${esc(bridge.message || "")}">${esc(bridge.message || "Chưa kiểm tra")}</div>
        ${renderSparkline(latSeries, fwBlocked ? "#F43F5E" : "#F59E0B")}
      </div>
    </div>

    <div class="card" style="margin-bottom:14px;">
      <div class="card-header">
        <h2 class="card-title">${esc(t(lang, "flow_title"))}</h2>
        <span class="mono text-muted" style="font-size:11px;">POST http://${esc(bridge.target_ip || "192.168.17.1")}:${esc(bridge.ingest_port || 8765)}/api/v1/ingest/xml</span>
      </div>
      <div class="flow-box">
        <div class="flow-node ${camp.running ? "node-active" : ""}">
          <div class="flow-node-title">1. Attack Execution</div>
          <div class="flow-node-sub">run_campaign.py · 24 MITRE Techniques (9 Tactics)</div>
          <div class="mono text-crimson" style="font-size:11px;margin-top:4px;">${camp.running ? `Executing ${esc(camp.progress?.current_step || "...")}` : `Ready (${esc(kpis.techniques_done ?? 0)}/24 done)`}</div>
        </div>
        <div class="flow-arrow">
          <svg width="32" height="16" viewBox="0 0 32 16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="2" y1="8" x2="27" y2="8"></line>
            <polyline points="22 3 28 8 22 13"></polyline>
          </svg>
        </div>
        <div class="flow-node ${fwd.running ? "node-active" : ""}">
          <div class="flow-node-title">2. EVTX / red_forwarder.py</div>
          <div class="flow-node-sub">Sub-second Get-WinEvent FilterHashtable (5 channels)</div>
          <div class="mono text-cyan" style="font-size:11px;margin-top:4px;">${fwd.running ? "Streaming Real-Time" : "Standby"} · AR=${fwd.active_response ? "ON" : "OFF"}</div>
        </div>
        <div class="flow-arrow ${fwBlocked ? "blocked" : ""}">
          <svg width="32" height="16" viewBox="0 0 32 16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="2" y1="8" x2="27" y2="8"></line>
            <polyline points="22 3 28 8 22 13"></polyline>
          </svg>
        </div>
        <div class="flow-node ${fwBlocked ? "node-blocked" : bridge.status === "connected" ? "node-active" : ""}">
          <div class="flow-node-title">3. Blue GlobalBan :${esc(bridge.ingest_port || 8765)}</div>
          <div class="flow-node-sub">X-GlobalBan-Token · UEBA + Sigma + Firewall</div>
          <div class="mono ${fwBlocked ? "text-crimson" : bridge.status === "connected" ? "text-emerald" : "text-amber"}" style="font-size:11px;margin-top:4px;">
            ${fwBlocked ? "RED IP BLOCKED BY BLUE" : esc((bridge.status || "unknown").toUpperCase())} (${esc(latStr)})
          </div>
        </div>
      </div>
    </div>

    <div class="terminal-wrap">
      <div class="terminal-toolbar">
        <div style="display:flex;align-items:center;gap:10px;">
          <span class="card-title">${esc(t(lang, "term_title"))}</span>
          <input id="cmd-log-filter" class="input" style="width:220px;height:26px;" placeholder="Lọc log (T1059, FORWARDER, ERROR...)" value="${esc(ctx.logFilter || "")}" />
        </div>
        <div style="display:flex;gap:6px;">
          <button id="cmd-export-log" class="btn btn-sm" type="button">${esc(t(lang, "export_logs"))}</button>
          <button id="cmd-clear-log" class="btn btn-sm" type="button">${esc(t(lang, "clear_logs"))}</button>
        </div>
      </div>
      <div id="cmd-terminal-body" class="terminal-body">
        ${renderLogLines(logs, ctx.logFilter || "")}
      </div>
    </div>
  `;

  const termEl = root.querySelector("#cmd-terminal-body");
  if (termEl) termEl.scrollTop = termEl.scrollHeight;

  root.querySelector("#cmd-test-conn")?.addEventListener("click", async () => {
    try {
      const res = await api("/api/forwarder/test-connection", { method: "POST", body: JSON.stringify({}) });
      toast(`Bridge ${res.status.toUpperCase()}: ${res.message}`, res.status === "connected" ? "success" : "warn");
      await refreshOverview();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  root.querySelector("#cmd-retest-fw")?.addEventListener("click", () => root.querySelector("#cmd-test-conn")?.click());

  root.querySelector("#cmd-toggle-fwd")?.addEventListener("click", async () => {
    try {
      if (fwd.running) {
        await api("/api/forwarder/stop", { method: "POST" });
        toast("Đã dừng red_forwarder.py", "warn");
      } else {
        await api("/api/forwarder/start", { method: "POST", body: JSON.stringify({}) });
        toast("Đã khởi chạy red_forwarder.py", "success");
      }
      await refreshOverview();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#cmd-goto-matrix")?.addEventListener("click", () => ctx.navigate("matrix"));

  root.querySelector("#cmd-log-filter")?.addEventListener("input", (e) => {
    ctx.logFilter = e.target.value;
    if (termEl) {
      termEl.innerHTML = renderLogLines(ctx.overview?.recent_logs || [], ctx.logFilter);
      termEl.scrollTop = termEl.scrollHeight;
    }
  });

  root.querySelector("#cmd-clear-log")?.addEventListener("click", async () => {
    await api("/api/logs/clear", { method: "POST" });
    await refreshOverview();
  });

  root.querySelector("#cmd-export-log")?.addEventListener("click", () => {
    const lines = (ctx.overview?.recent_logs || []).map((l) => `[${l.time}] [${l.source}] ${l.message}`).join("\n");
    const blob = new Blob([lines], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `globalban-redteam-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.log`;
    a.click();
  });
}

export function renderLogLines(logs, filterText) {
  const q = String(filterText || "").trim().toLowerCase();
  const filtered = q
    ? logs.filter((l) => `${l.source} ${l.message}`.toLowerCase().includes(q))
    : logs;
  if (!filtered.length) {
    return `<div class="text-muted">Chưa có dòng log phù hợp.</div>`;
  }
  return filtered.map((l) => `
    <div class="log-line">
      <span class="log-ts">${esc(l.time || "")}</span>
      <span class="log-src">[${esc(l.source || "SYS")}]</span>
      <span class="log-msg level-${esc(l.level || "info")}">${esc(l.message || "")}</span>
    </div>
  `).join("");
}
