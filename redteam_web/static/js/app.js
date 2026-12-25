import { api, openEventStream } from "./api.js";
import { t } from "./i18n.js";
import { renderAttackCommand, renderLogLines } from "./views/attack_command.js";
import { renderAtomicHandoff } from "./views/atomic_handoff.js";
import { renderBridgeSettings } from "./views/bridge_settings.js";
import { renderMitreMatrix } from "./views/mitre_matrix.js";
import { renderPurpleBenchmark } from "./views/purple_benchmark.js";
import { renderXmlLab } from "./views/xml_lab.js";

const state = {
  route: "command",
  lang: "vi",
  overview: null,
  techniquesData: null,
  evalSummary: null,
  logFilter: "",
  matrixSearch: "",
  xmlEid: "ALL",
  xmlOnlyMalicious: false,
  xmlSearch: "",
  atomicOutput: "",
  lastPortProbe: {},
};

const viewContainer = document.getElementById("view-container");
const drawerBackdrop = document.getElementById("drawer-backdrop");
const drawerPanel = document.getElementById("drawer-panel");
const drawerKicker = document.getElementById("drawer-kicker");
const drawerTitle = document.getElementById("drawer-title");
const drawerBody = document.getElementById("drawer-body");
const toastRoot = document.getElementById("toast-root");

function toast(message, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast toast-${kind}`;
  el.textContent = message;
  toastRoot.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function openDrawer(kicker, title, html, bindFn) {
  drawerKicker.textContent = kicker;
  drawerTitle.textContent = title;
  drawerBody.innerHTML = html;
  drawerBackdrop.classList.remove("hidden");
  drawerPanel.classList.remove("hidden");
  drawerPanel.setAttribute("aria-hidden", "false");
  if (bindFn) bindFn(drawerPanel);
}

function closeDrawer() {
  drawerBackdrop.classList.add("hidden");
  drawerPanel.classList.add("hidden");
  drawerPanel.setAttribute("aria-hidden", "true");
}

document.getElementById("drawer-close").addEventListener("click", closeDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);

function applyI18nChrome() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) el.textContent = t(state.lang, key);
  });
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-lang") === state.lang);
  });
}

function syncCommandBar() {
  const ov = state.overview;
  if (!ov) return;
  const s = ov.settings || {};
  const br = ov.bridge || {};
  const fwd = ov.forwarder || {};
  const camp = ov.campaign || {};

  // Bridge Pill
  const pillBridge = document.getElementById("pill-bridge");
  const pillBridgeText = document.getElementById("pill-bridge-text");
  pillBridge.className = "status-pill";
  if (br.firewall_blocked || br.status === "blocked") {
    pillBridge.classList.add("pill-blocked");
    pillBridgeText.textContent = `Blue ${s.target_ip}:${s.ingest_port} · BLOCKED`;
  } else if (br.status === "connected") {
    pillBridge.classList.add("pill-connected");
    pillBridgeText.textContent = `Blue ${s.target_ip}:${s.ingest_port} · Connected`;
  } else {
    pillBridge.classList.add("pill-offline");
    pillBridgeText.textContent = `Blue ${s.target_ip}:${s.ingest_port} · ${br.status === "offline" ? "Offline" : "Ready"}`;
  }

  // Mode Pill
  const pillMode = document.getElementById("pill-mode");
  const pillModeText = document.getElementById("pill-mode-text");
  pillMode.className = `status-pill ${s.approved ? "pill-live" : "pill-safe"}`;
  pillModeText.textContent = s.approved ? t(state.lang, "mode_live") : t(state.lang, "mode_safe");

  // Forwarder Pill
  const pillFwd = document.getElementById("pill-forwarder");
  const pillFwdText = document.getElementById("pill-forwarder-text");
  pillFwd.className = `status-pill ${fwd.running ? "pill-active" : "pill-muted"}`;
  pillFwdText.textContent = fwd.running ? t(state.lang, "fwd_on") : t(state.lang, "fwd_off");

  // Primary Campaign CTA
  const ctaBtn = document.getElementById("btn-global-campaign");
  const ctaLbl = document.getElementById("btn-global-campaign-label");
  if (camp.running) {
    ctaBtn.className = "btn-cta btn-amber";
    ctaLbl.textContent = `${t(state.lang, "stop_campaign")} (${camp.progress?.current || 0}/${camp.progress?.total || 24})`;
  } else {
    ctaBtn.className = "btn-cta btn-crimson";
    ctaLbl.textContent = t(state.lang, "launch_campaign");
  }

  // Sidebar footer
  document.getElementById("sb-target-ip").textContent = `${s.target_ip}:${s.ingest_port}`;
  const doneCount = ov.kpis?.techniques_done ?? 0;
  document.getElementById("sb-campaign-state").textContent = camp.running
    ? `Running ${camp.progress?.current || 0}/${camp.progress?.total || 24}`
    : `Idle · ${doneCount}/24`;
}

async function refreshOverview() {
  state.overview = await api("/api/overview");
  if (state.overview?.settings?.language) {
    state.lang = state.overview.settings.language;
  }
  applyI18nChrome();
  syncCommandBar();
}

const ctx = {
  get overview() { return state.overview; },
  set overview(v) { state.overview = v; },
  get techniquesData() { return state.techniquesData; },
  set techniquesData(v) { state.techniquesData = v; },
  get evalSummary() { return state.evalSummary; },
  set evalSummary(v) { state.evalSummary = v; },
  get lang() { return state.lang; },
  get logFilter() { return state.logFilter; },
  set logFilter(v) { state.logFilter = v; },
  get matrixSearch() { return state.matrixSearch; },
  set matrixSearch(v) { state.matrixSearch = v; },
  get xmlEid() { return state.xmlEid; },
  set xmlEid(v) { state.xmlEid = v; },
  get xmlOnlyMalicious() { return state.xmlOnlyMalicious; },
  set xmlOnlyMalicious(v) { state.xmlOnlyMalicious = v; },
  get xmlSearch() { return state.xmlSearch; },
  set xmlSearch(v) { state.xmlSearch = v; },
  get atomicOutput() { return state.atomicOutput; },
  set atomicOutput(v) { state.atomicOutput = v; },
  get lastPortProbe() { return state.lastPortProbe; },
  set lastPortProbe(v) { state.lastPortProbe = v; },
  toast,
  openDrawer,
  closeDrawer,
  refreshOverview,
  navigate,
};

async function renderCurrentView() {
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.classList.toggle("active", item.getAttribute("data-route") === state.route);
  });
  try {
    if (state.route === "command") {
      renderAttackCommand(viewContainer, ctx);
    } else if (state.route === "matrix") {
      await renderMitreMatrix(viewContainer, ctx);
    } else if (state.route === "benchmark") {
      await renderPurpleBenchmark(viewContainer, ctx);
    } else if (state.route === "xmllab") {
      await renderXmlLab(viewContainer, ctx);
    } else if (state.route === "atomic") {
      await renderAtomicHandoff(viewContainer, ctx);
    } else if (state.route === "bridge") {
      renderBridgeSettings(viewContainer, ctx);
    }
  } catch (err) {
    viewContainer.innerHTML = `<div class="banner banner-crimson"><strong>Render Error:</strong> ${err.message}</div>`;
  }
}

function navigate(route) {
  state.route = route;
  renderCurrentView();
}

// Sidebar navigation
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    const r = btn.getAttribute("data-route");
    if (r) navigate(r);
  });
});

// Language switcher
document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const nextLang = btn.getAttribute("data-lang");
    if (!nextLang) return;
    state.lang = nextLang;
    applyI18nChrome();
    syncCommandBar();
    renderCurrentView();
    try {
      await api("/api/settings", { method: "POST", body: JSON.stringify({ language: nextLang }) });
    } catch {
      // ignore
    }
  });
});

// Global Command Bar interactions
document.getElementById("pill-bridge").addEventListener("click", async () => {
  try {
    const res = await api("/api/forwarder/test-connection", { method: "POST", body: JSON.stringify({}) });
    state.lastPortProbe = res.ports || {};
    toast(`Blue Bridge: ${res.status.toUpperCase()} (${res.latency_ms} ms)`, res.status === "connected" ? "success" : "warn");
    await refreshOverview();
    if (state.route === "command" || state.route === "bridge") renderCurrentView();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("pill-mode").addEventListener("click", async () => {
  const cur = Boolean(state.overview?.settings?.approved);
  try {
    await api("/api/settings", { method: "POST", body: JSON.stringify({ approved: !cur }) });
    await refreshOverview();
    toast(!cur ? "Đã bật chế độ LIVE APPROVED (--approved)" : "Đã chuyển về SIMULATION SAFE", !cur ? "warn" : "success");
    renderCurrentView();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("pill-forwarder").addEventListener("click", async () => {
  const running = Boolean(state.overview?.forwarder?.running);
  try {
    if (running) {
      await api("/api/forwarder/stop", { method: "POST" });
      toast("Đã tắt red_forwarder.py", "warn");
    } else {
      await api("/api/forwarder/start", { method: "POST", body: JSON.stringify({}) });
      toast("Đã bật red_forwarder.py", "success");
    }
    await refreshOverview();
    if (state.route === "command" || state.route === "bridge") renderCurrentView();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("btn-global-campaign").addEventListener("click", async () => {
  const running = Boolean(state.overview?.campaign?.running);
  try {
    if (running) {
      await api("/api/campaign/stop", { method: "POST" });
      toast("Đã gửi lệnh dừng chiến dịch!", "warn");
    } else {
      if (!state.overview?.settings?.approved) {
        toast("Hãy bật chế độ LIVE CAMPAIGN (nhấn pill SIMULATION SAFE) trước khi chạy toàn bộ 24 kỹ thuật!", "warn");
        return;
      }
      await api("/api/campaign/start", { method: "POST", body: JSON.stringify({}) });
      toast("Đã phát động chiến dịch 24 kỹ thuật MITRE ATT&CK!", "success");
    }
    await refreshOverview();
    renderCurrentView();
  } catch (err) {
    toast(err.message, "error");
  }
});

async function bootstrap() {
  await refreshOverview();
  await renderCurrentView();

  // Real-time SSE listener
  openEventStream(
    (type, payload) => {
      if (type === "hello") {
        state.overview = payload.data;
        syncCommandBar();
        if (state.route === "command") renderAttackCommand(viewContainer, ctx);
        return;
      }
      if (type === "log") {
        const entry = payload.data;
        if (state.overview) {
          state.overview.recent_logs = [...(state.overview.recent_logs || []).slice(-299), entry];
        }
        const termEl = document.getElementById("cmd-terminal-body");
        if (termEl && state.route === "command") {
          termEl.innerHTML = renderLogLines(state.overview?.recent_logs || [], state.logFilter);
          termEl.scrollTop = termEl.scrollHeight;
        }
        return;
      }
      if (type === "technique_status" || type === "techniques_reset") {
        api("/api/techniques").then((d) => {
          state.techniquesData = d;
          if (state.route === "matrix") renderMitreMatrix(viewContainer, ctx);
        }).catch(() => {});
        refreshOverview().then(() => {
          if (state.route === "command") renderAttackCommand(viewContainer, ctx);
        }).catch(() => {});
        return;
      }
      if (type === "campaign_status" || type === "forwarder_status" || type === "bridge_status" || type === "settings_updated") {
        refreshOverview().then(() => {
          if (state.route === "command" || state.route === "bridge") renderCurrentView();
        }).catch(() => {});
        return;
      }
      if (type === "evaluation_done") {
        state.evalSummary = payload.data;
        refreshOverview().then(() => {
          if (state.route === "benchmark") renderCurrentView();
        }).catch(() => {});
      }
    },
    (connected) => {
      const sseEl = document.getElementById("sb-sse-state");
      if (sseEl) {
        sseEl.textContent = connected ? "Connected" : "Reconnecting...";
        sseEl.className = `meta-v ${connected ? "text-emerald" : "text-amber"}`;
      }
    },
  );
}

bootstrap().catch((err) => toast(err.message, "error"));
