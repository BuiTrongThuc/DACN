import { api } from "./api.js";
import { setLang, t } from "./i18n.js";
import { openModal, closeModal, showToast, esc } from "./drawer.js";
import {
  renderOverview,
  renderTriage,
  renderCopilot,
  renderPrevention,
  renderAudit,
  renderTelemetry,
  renderBenchmark,
  renderSettings,
  openAiQuickModal,
} from "./views.js";

const ROUTE_TITLES = {
  overview: "nav_overview",
  triage: "nav_triage",
  copilot: "nav_copilot",
  benchmark: "nav_benchmark",
  prevention: "nav_prevention",
  audit: "nav_audit",
  telemetry: "nav_telemetry",
  settings: "nav_settings",
};

const THEME_STORAGE_KEY = "globalban-theme";

function readStoredTheme() {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore storage access issues
  }
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function syncThemeButtons(theme) {
  document.querySelectorAll(".gb-theme-btn").forEach((b) => {
    b.classList.toggle("is-active", b.getAttribute("data-theme-choice") === theme);
  });
}

function applyTheme(theme) {
  const normalized = theme === "light" ? "light" : "dark";
  state.theme = normalized;
  document.documentElement.setAttribute("data-theme", normalized);
  syncThemeButtons(normalized);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, normalized);
  } catch {
    // ignore storage access issues
  }
  try {
    window.pywebview?.api?.set_theme?.(normalized);
  } catch {
    // ignore outside desktop shell
  }
}

const state = {
  route: "overview",
  theme: readStoredTheme(),
  snapshot: null,
  liveData: null,
  preventionData: null,
  auditData: null,
  telemetryData: null,
  benchmarkData: null,
  benchmarkDataset: "standard",
  proxyData: null,
  overviewLogFilter: "",
  overviewLogCollapsed: false,
  triageSeverity: "",
  triageQuery: "",
  prevMode: "",
  prevAction: "",
  prevQuery: "",
  chatMessages: [],
  chatSuggestions: [],
  chatLastQa: null,
  chatDraft: "",
  chatBusy: false,
};

const viewport = document.getElementById("view-container");
const shell = document.getElementById("app-shell");

function updateChrome() {
  const snap = state.snapshot;
  if (!snap) return;
  const mon = snap.monitor || {};
  const ai = snap.ai || {};
  const kpis = snap.kpis || {};

  // Command bar title
  document.getElementById("cmd-view-title").textContent = t(ROUTE_TITLES[state.route] || "nav_overview");

  // Engine status pill
  const enginePill = document.getElementById("cmd-engine-pill");
  const engineText = document.getElementById("cmd-engine-text");
  enginePill.className = `gb-pill ${mon.running ? "gb-pill-live" : "gb-pill-neutral"}`;
  engineText.textContent = mon.status_label || (mon.running ? t("running") : t("stopped"));

  // Policy mode pill
  const policyPill = document.getElementById("cmd-policy-pill");
  const policyText = document.getElementById("cmd-policy-text");
  if (mon.live_mode) {
    policyPill.className = "gb-pill gb-pill-live";
    policyText.textContent = t("live_badge");
  } else {
    policyPill.className = "gb-pill gb-pill-dryrun";
    policyText.textContent = t("dry_run_badge");
  }

  // AI pill
  const aiPill = document.getElementById("cmd-ai-pill");
  const aiText = document.getElementById("cmd-ai-text");
  aiPill.className = `gb-pill ${ai.enabled ? "gb-pill-ai" : "gb-pill-neutral"}`;
  const shortModel = String(ai.model || "qwen2.5:7b").split("-instruct")[0];
  aiText.textContent = ai.enabled ? `AI: ${shortModel}` : "AI: Off";

  // Primary Start/Stop CTA
  const monBtn = document.getElementById("cmd-monitor-btn");
  const monBtnText = document.getElementById("cmd-monitor-btn-text");
  const monBtnIcon = monBtn.querySelector(".gb-btn-icon");
  if (mon.running) {
    monBtn.className = "gb-btn gb-btn-danger gb-btn-sm";
    monBtnIcon.textContent = "■";
    monBtnText.textContent = t("stop_monitor");
  } else {
    monBtn.className = "gb-btn gb-btn-primary gb-btn-sm";
    monBtnIcon.textContent = "▶";
    monBtnText.textContent = t("start_monitor");
  }

  // Sidebar health box
  const healthBox = document.getElementById("sidebar-health-box");
  const healthLabel = document.getElementById("sidebar-health-label");
  healthBox.className = "gb-sidebar-health";
  if (mon.running && mon.live_mode) {
    healthBox.classList.add("is-live");
    healthLabel.textContent = t("system_live");
  } else if (mon.running) {
    healthBox.classList.add("is-running");
    healthLabel.textContent = t("system_running");
  } else {
    healthLabel.textContent = t("system_ready");
  }

  // Triage badge (luôn đồng bộ giữa Live Red Team và Overview snapshot)
  const triageBadge = document.getElementById("nav-badge-triage");
  const alertCount = Number(
    state.route === "triage" && state.liveData?.kpis?.total != null
      ? state.liveData.kpis.total
      : kpis.alerts_total || 0
  );
  if (alertCount > 0) {
    triageBadge.textContent = alertCount > 99 ? "99+" : String(alertCount);
    triageBadge.classList.remove("is-hidden");
  } else {
    triageBadge.classList.add("is-hidden");
  }
}

function renderActiveView() {
  const activeEl = document.activeElement;
  const focusId = activeEl && activeEl.id && viewport.contains(activeEl) ? activeEl.id : null;
  const selStart = focusId && typeof activeEl.selectionStart === "number" ? activeEl.selectionStart : null;
  const selEnd = focusId && typeof activeEl.selectionEnd === "number" ? activeEl.selectionEnd : null;

  viewport.classList.toggle("is-copilot-mode", state.route === "copilot");
  document.querySelectorAll("#sidebar-nav .gb-nav-item").forEach((btn) => {
    if (btn.getAttribute("data-route") === state.route) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });
  updateChrome();

  switch (state.route) {
    case "overview":
      renderOverview(viewport, state, actions);
      break;
    case "triage":
      renderTriage(viewport, state, actions);
      break;
    case "copilot":
      renderCopilot(viewport, state, actions);
      break;
    case "prevention":
      renderPrevention(viewport, state, actions);
      break;
    case "audit":
      renderAudit(viewport, state, actions);
      break;
    case "telemetry":
      renderTelemetry(viewport, state, actions);
      break;
    case "benchmark":
      renderBenchmark(viewport, state, actions);
      break;
    case "settings":
      renderSettings(viewport, state, actions);
      break;
  }

  if (focusId) {
    const restored = document.getElementById(focusId);
    if (restored) {
      restored.focus({ preventScroll: true });
      if (selStart !== null && typeof restored.setSelectionRange === "function") {
        try {
          restored.setSelectionRange(selStart, selEnd ?? selStart);
        } catch {
          // ignore input types without selection range
        }
      }
    }
  }
}

async function loadRouteData(route) {
  try {
    if (route === "overview" || !state.snapshot) {
      state.snapshot = await api.getOverview();
      if (state.snapshot.language) {
        setLang(state.snapshot.language);
        syncLangButtons(state.snapshot.language);
      }
    }
    if (route === "triage") {
      state.liveData = await api.getLiveAlerts({ limit: 150 });
    } else if (route === "prevention") {
      state.preventionData = await api.getPrevention({
        mode: state.prevMode,
        action: state.prevAction,
        query: state.prevQuery,
      });
    } else if (route === "audit") {
      state.auditData = await api.getAudit(300);
    } else if (route === "telemetry") {
      state.telemetryData = await api.getTelemetry();
    } else if (route === "benchmark") {
      state.benchmarkData = await api.getBenchmark();
    } else if (route === "settings") {
      state.proxyData = await api.getProxy();
    }
  } catch (err) {
    showToast(err.message || "Failed to load data", "error");
  }
  renderActiveView();
}

function syncLangButtons(lang) {
  document.querySelectorAll(".gb-lang-btn").forEach((b) => {
    b.classList.toggle("is-active", b.getAttribute("data-lang") === lang);
  });
}

async function runWithRefreshFeedback(btn, task, formatOkMessage) {
  const prevHtml = btn ? btn.innerHTML : "";
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span aria-hidden="true">⟳</span> Đang làm mới...`;
  }
  try {
    const result = await task();
    renderActiveView();
    if (formatOkMessage) {
      const timeStr = new Date().toLocaleTimeString("vi-VN", { hour12: false });
      showToast(`${formatOkMessage(result)} (${timeStr})`, "ok");
    }
    return result;
  } catch (err) {
    showToast(err?.message || "Không thể làm mới dữ liệu", "error");
    return null;
  } finally {
    if (btn && btn.isConnected) {
      btn.disabled = false;
      btn.innerHTML = prevHtml;
    }
  }
}

const actions = {
  navigate(route) {
    state.route = route;
    loadRouteData(route);
  },
  rerender() {
    renderActiveView();
  },
  async setTheme(theme) {
    applyTheme(theme);
    try {
      state.snapshot = await api.setTheme(state.theme);
    } catch {
      // ignore transient backend sync failure; local theme is already applied
    }
    renderActiveView();
  },
  async toggleMonitor() {
    try {
      const running = Boolean(state.snapshot?.monitor?.running);
      state.snapshot = running ? await api.stopMonitor() : await api.startMonitor();
      showToast(running ? "Monitor stopped" : "Monitor started", "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async clearMonitorLogs() {
    try {
      state.snapshot = await api.clearMonitorLogs();
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async toggleLiveMode() {
    const next = !Boolean(state.snapshot?.monitor?.live_mode);
    if (next && !window.confirm("Bật chế độ LIVE có thể thực thi rule trên Windows Defender Firewall. Tiếp tục?")) {
      return;
    }
    try {
      state.snapshot = await api.setLiveMode(next);
      showToast(next ? "LIVE mode enabled" : "Safe Dry-Run mode enabled", next ? "warn" : "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async resetWorkspace(btn = null) {
    return runWithRefreshFeedback(
      btn,
      async () => {
        state.snapshot = await api.resetWorkspace(true);
        const [liveRes, prevRes, audRes, telRes] = await Promise.all([
          api.getLiveAlerts({ limit: 150 }).catch(() => null),
          api.getPrevention({ mode: state.prevMode, action: state.prevAction, query: state.prevQuery }).catch(() => null),
          api.getAudit(300).catch(() => null),
          api.getTelemetry().catch(() => null),
        ]);
        if (liveRes) state.liveData = liveRes;
        if (prevRes) state.preventionData = prevRes;
        if (audRes) state.auditData = audRes;
        if (telRes) state.telemetryData = telRes;
        return state.snapshot;
      },
      () => "Đã làm mới và xóa sạch dữ liệu phiên cũ về 0"
    );
  },
  async refreshOverview(btn = null, manual = false) {
    return runWithRefreshFeedback(
      manual ? btn : null,
      async () => {
        state.snapshot = await api.getOverview();
        return state.snapshot;
      },
      manual
        ? (snap) =>
            `Đã làm mới Tổng quan: ${Number(snap?.kpis?.events_total || 0)} sự kiện, ${Number(snap?.kpis?.alerts_total || 0)} cảnh báo`
        : null
    );
  },
  async refreshLive(btn = null, manual = false) {
    return runWithRefreshFeedback(
      manual ? btn : null,
      async () => {
        const [liveRes, snapRes] = await Promise.all([
          api.getLiveAlerts({ limit: 150 }),
          api.getOverview().catch(() => state.snapshot),
        ]);
        state.liveData = liveRes;
        if (snapRes) state.snapshot = snapRes;
        return liveRes;
      },
      manual
        ? (liveRes) =>
            `Đã làm mới Live Red Team: ${Number(liveRes?.kpis?.total || 0)} cảnh báo / ${(liveRes?.items || []).length} dòng hiển thị`
        : null
    );
  },
  async toggleLiveMonitor(isRunning) {
    try {
      if (isRunning) {
        await api.stopLiveMonitor();
        showToast("Live Monitor stopped", "info");
      } else {
        await api.startLiveMonitor();
        showToast("Live Monitor started", "ok");
      }
      await actions.refreshLive();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async refreshPrevention(btn = null, manual = false) {
    return runWithRefreshFeedback(
      manual ? btn : null,
      async () => {
        const [prevRes, snapRes] = await Promise.all([
          api.getPrevention({
            mode: state.prevMode,
            action: state.prevAction,
            query: state.prevQuery,
          }),
          api.getOverview().catch(() => state.snapshot),
        ]);
        state.preventionData = prevRes;
        if (snapRes) state.snapshot = snapRes;
        return prevRes;
      },
      manual
        ? (prevRes) =>
            `Đã làm mới Trung tâm Ngăn chặn: ${Number(prevRes?.summary?.total || 0)} hành động`
        : null
    );
  },
  async checkFirewall() {
    try {
      const res = await api.checkFirewall();
      if (state.preventionData) {
        state.preventionData.firewall_status = { checked: true, ok: res.ok, summary: res.label || res.summary, rules: res.rules };
      }
      openModal({
        title: "🔍 Windows Defender Firewall Inspector (GlobalBan-*)",
        bodyHtml: `
          <div class="gb-banner ${res.ok ? "is-ok" : "is-error"}">${esc(res.summary || res.label || "")}</div>
          <div class="gb-terminal" style="max-height:320px;">${
            (res.rules || []).length ? esc(JSON.stringify(res.rules, null, 2)) : "No active GlobalBan-* firewall rules found."
          }</div>
        `,
        footerHtml: `<button class="gb-btn" id="fw-close">Close</button>`,
      });
      document.getElementById("fw-close")?.addEventListener("click", closeModal);
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async approveBlockIp(ip, live, ttlSeconds = 0) {
    try {
      const res = await api.approveBlockIp(ip, live, ttlSeconds);
      showToast(res.message || `Processed IP block for ${ip}`, res.ok === false ? "error" : "ok");
      if (state.route === "audit") await actions.refreshAudit();
      if (state.route === "prevention") await actions.refreshPrevention();
      if (state.route === "triage") await actions.refreshLive();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async rollbackIp(ip, live = null, skipConfirm = false) {
    if (!skipConfirm && !window.confirm(`Xác nhận hoàn tác (Rollback / Unblock) rule Firewall cho IP ${ip}?`)) return;
    try {
      const res = await api.rollbackAuditIp(ip, live);
      showToast(res.message || `Rollback executed for ${ip}`, res.ok === false ? "error" : "ok");
      if (state.route === "audit") await actions.refreshAudit();
      if (state.route === "prevention") await actions.refreshPrevention();
      if (state.route === "triage") await actions.refreshLive();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async unblockAllFirewall(live = null) {
    try {
      const res = await api.unblockAllFirewall(live);
      showToast(res.message || "Unblocked active GlobalBan firewall rules", res.ok === false ? "error" : "ok");
      if (state.route === "audit") await actions.refreshAudit();
      if (state.route === "prevention") await actions.refreshPrevention();
      if (state.route === "triage") await actions.refreshLive();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async refreshAudit(btn = null, manual = false) {
    return runWithRefreshFeedback(
      manual ? btn : null,
      async () => {
        const [audRes, snapRes] = await Promise.all([
          api.getAudit(300),
          api.getOverview().catch(() => state.snapshot),
        ]);
        state.auditData = audRes;
        if (snapRes) state.snapshot = snapRes;
        return audRes;
      },
      manual
        ? (audRes) => `Đã làm mới Nhật ký Audit: ${(audRes?.records || []).length} bản ghi`
        : null
    );
  },
  async verifyAudit() {
    try {
      const res = await api.verifyAuditChain();
      showToast(res.message || (res.ok ? "SHA-256 Chain VALID" : "Chain verification failed"), res.ok ? "ok" : "error");
      await actions.refreshAudit();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async refreshTelemetry(btn = null, manual = false) {
    return runWithRefreshFeedback(
      manual ? btn : null,
      async () => {
        const [telRes, snapRes] = await Promise.all([
          api.getTelemetry(),
          api.getOverview().catch(() => state.snapshot),
        ]);
        state.telemetryData = telRes;
        if (snapRes) state.snapshot = snapRes;
        return telRes;
      },
      manual
        ? (telRes) =>
            `Đã làm mới Luồng Telemetry: ${Number(telRes?.events_observed || 0)} sự kiện, ${Number(telRes?.risk_signals || 0)} cảnh báo`
        : null
    );
  },
  async runBenchmark() {
    try {
      showToast("Đang chạy Benchmark (Sigma vs UEBA vs Combined + ReAct)...", "warn");
      state.benchmarkData = await api.runBenchmark();
      state.snapshot = await api.getOverview();
      const f1 = state.benchmarkData?.methods?.combined_sigma_ueba?.f1;
      showToast(`Hoàn tất chấm điểm Blue Benchmark (F1=${f1 ?? "—"})`, "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async setConfigPath(path) {
    try {
      state.snapshot = await api.setConfigPath(path);
      showToast("Config path updated", "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async saveAiSettings(payload) {
    try {
      state.snapshot = await api.saveAiSettings(payload);
      showToast("AI settings saved", "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async startProxy(bindHost, port, upstream) {
    try {
      state.proxyData = await api.startProxy(bindHost, port, upstream);
      showToast("Egress proxy started", "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async stopProxy() {
    try {
      state.proxyData = await api.stopProxy();
      showToast("Egress proxy stopped", "info");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  async routeAiViaProxy() {
    try {
      state.proxyData = await api.routeAiViaProxy();
      state.snapshot = await api.getOverview();
      showToast("Local AI routed through privacy proxy", "ok");
      renderActiveView();
    } catch (err) {
      showToast(err.message, "error");
    }
  },
  askCopilotAbout(question) {
    state.route = "copilot";
    renderActiveView();
    actions.sendCopilot(question);
  },
  async sendCopilot(question) {
    if (!question.trim() || state.chatBusy) return;
    state.chatMessages.push({ role: "user", text: question });
    state.chatBusy = true;
    renderActiveView();
    try {
      const res = await api.askCopilot(question);
      state.chatMessages.push({ role: "agent", ...res });
      state.chatSuggestions = res.follow_up_suggestions || [];
      state.chatLastQa = {
        query: question,
        answer: res.answer || "",
        intent: res.intent || "",
        model_used: res.model_used || "",
      };
    } catch (err) {
      state.chatMessages.push({ role: "agent", answer: `Error: ${err.message}`, model_used: "error" });
      showToast(err.message, "error");
    } finally {
      state.chatBusy = false;
      renderActiveView();
    }
  },
  async clearCopilot() {
    await api.clearCopilot();
    state.chatMessages = [];
    state.chatLastQa = null;
    renderActiveView();
  },
  async rateCopilot(rating) {
    if (!state.chatLastQa) return;
    try {
      await api.submitFeedback({ ...state.chatLastQa, rating });
      showToast(rating === "up" ? "Feedback recorded (👍)" : "Feedback recorded (👎)", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  },
};

/* Global Bindings */
document.querySelectorAll("#sidebar-nav .gb-nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    const route = btn.getAttribute("data-route");
    if (route) actions.navigate(route);
  });
});

document.getElementById("btn-toggle-sidebar").addEventListener("click", () => {
  shell.classList.toggle("is-collapsed");
});

document.getElementById("cmd-monitor-btn").addEventListener("click", () => actions.toggleMonitor());
document.getElementById("cmd-policy-pill").addEventListener("click", () => actions.toggleLiveMode());
document.getElementById("cmd-ai-pill").addEventListener("click", () => openAiQuickModal(state.snapshot, actions));

document.querySelectorAll(".gb-theme-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    actions.setTheme(btn.getAttribute("data-theme-choice") || "dark");
  });
});

window.addEventListener("pywebviewready", () => {
  try {
    window.pywebview?.api?.set_theme?.(state.theme);
  } catch {
    // ignore
  }
});

document.querySelectorAll(".gb-lang-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const lang = btn.getAttribute("data-lang") || "vi";
    setLang(lang);
    syncLangButtons(lang);
    try {
      state.snapshot = await api.setLanguage(lang);
    } catch {
      // ignore if offline
    }
    renderActiveView();
  });
});

/* SSE Live Updates */
api.connectStream((type, payload) => {
  if (type === "snapshot" && payload) {
    state.snapshot = payload;
    if (state.route === "overview") {
      renderActiveView();
    } else {
      updateChrome();
    }
  } else if (type === "log" && state.snapshot) {
    state.snapshot.log_lines = state.snapshot.log_lines || [];
    state.snapshot.log_lines.push(payload);
    if (state.snapshot.log_lines.length > 300) state.snapshot.log_lines.shift();
    if (state.route === "overview") renderActiveView();
  } else if (type === "proxy_log" && state.proxyData) {
    state.proxyData.lines = state.proxyData.lines || [];
    const logLine = payload.line || payload.text || "";
    if (logLine) state.proxyData.lines.push(logLine);
    if (payload.status) state.proxyData.status = payload.status;
    if (state.route === "settings") renderActiveView();
  }
});

/* Live Auto-Refresh for Red Team / Prevention / Overview telemetry written by external receiver/live_monitor */
let livePollBusy = false;
setInterval(async () => {
  if (livePollBusy) return;
  const drawerOpen = !document.getElementById("forensic-drawer")?.classList.contains("is-hidden");
  const modalOpen = !document.getElementById("modal-backdrop")?.classList.contains("is-hidden");
  if (drawerOpen || modalOpen) return;

  if (state.route === "triage") {
    livePollBusy = true;
    try {
      const next = await api.getLiveAlerts({ limit: 150 });
      const prevSig = `${state.liveData?.running}:${state.liveData?.kpis?.total}:${state.liveData?.items?.length}:${state.liveData?.items?.[0]?.id}:${state.liveData?.items?.[0]?.timestamp}`;
      const nextSig = `${next?.running}:${next?.kpis?.total}:${next?.items?.length}:${next?.items?.[0]?.id}:${next?.items?.[0]?.timestamp}`;
      if (prevSig !== nextSig) {
        state.liveData = next;
        if (state.snapshot && state.snapshot.kpis && next?.kpis) {
          state.snapshot.kpis.alerts_total = Number(next.kpis.total || 0);
          state.snapshot.kpis.prevented_total = Number(next.kpis.prevented || 0);
          state.snapshot.kpis.critical_total = Number(next.kpis.critical || 0);
        }
        renderActiveView();
      }
    } catch {
      // ignore transient poll error
    } finally {
      livePollBusy = false;
    }
  } else if (state.route === "prevention") {
    livePollBusy = true;
    try {
      const next = await api.getPrevention({
        mode: state.prevMode,
        action: state.prevAction,
        query: state.prevQuery,
      });
      const prevSig = `${state.preventionData?.summary?.total}:${state.preventionData?.items?.length}:${state.preventionData?.items?.[0]?.timestamp}`;
      const nextSig = `${next?.summary?.total}:${next?.items?.length}:${next?.items?.[0]?.timestamp}`;
      if (prevSig !== nextSig) {
        state.preventionData = next;
        renderActiveView();
      }
    } catch {
      // ignore transient poll error
    } finally {
      livePollBusy = false;
    }
  } else if (state.route === "overview") {
    livePollBusy = true;
    try {
      const previousSignature = JSON.stringify([
        state.snapshot?.kpis,
        state.snapshot?.recent_events?.[0]?.id,
        state.snapshot?.recent_events?.[0]?.time,
      ]);
      const next = await api.getOverview();
      const nextSignature = JSON.stringify([
        next?.kpis,
        next?.recent_events?.[0]?.id,
        next?.recent_events?.[0]?.time,
      ]);
      state.snapshot = next;
      if (previousSignature !== nextSignature) renderActiveView();
    } catch {
      // ignore transient poll error
    } finally {
      livePollBusy = false;
    }
  }
}, 3000);

/* Initial Boot */
applyTheme(state.theme);
loadRouteData("overview");
