const metaToken = document.querySelector('meta[name="gb-token"]')?.getAttribute("content") || "";

function getToken() {
  if (metaToken) return metaToken;
  const params = new URLSearchParams(window.location.search);
  return params.get("token") || "";
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getToken();
  if (token) {
    headers.set("X-GlobalBan-Token", token);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(path, { cache: "no-store", ...options, headers });
  const text = await res.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }
  if (!res.ok) {
    throw new Error(data.detail || data.message || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  getOverview: () => request("/api/overview"),
  startMonitor: () => request("/api/monitor/start", { method: "POST" }),
  stopMonitor: () => request("/api/monitor/stop", { method: "POST" }),
  clearMonitorLogs: () => request("/api/monitor/clear-logs", { method: "POST" }),
  resetWorkspace: (clear_audit = true) =>
    request("/api/workspace/reset", { method: "POST", body: JSON.stringify({ clear_audit }) }),

  setLiveMode: (enabled) => request("/api/config/live-mode", { method: "POST", body: JSON.stringify({ enabled }) }),
  setLanguage: (language) => request("/api/config/language", { method: "POST", body: JSON.stringify({ language }) }),
  setTheme: (theme) => request("/api/config/theme", { method: "POST", body: JSON.stringify({ theme }) }),
  saveAiSettings: (payload) => request("/api/config/ai", { method: "POST", body: JSON.stringify(payload) }),
  setConfigPath: (path) => request("/api/config/path", { method: "POST", body: JSON.stringify({ path }) }),

  getLiveAlerts: ({ limit = 150, severity = "", query = "" } = {}) => {
    const qs = new URLSearchParams({ limit: String(limit), severity, query });
    return request(`/api/live/alerts?${qs.toString()}`);
  },
  startLiveMonitor: () => request("/api/live/start", { method: "POST" }),
  stopLiveMonitor: () => request("/api/live/stop", { method: "POST" }),

  getPrevention: ({ mode = "", action = "", query = "" } = {}) => {
    const qs = new URLSearchParams({ mode, action, query });
    return request(`/api/prevention?${qs.toString()}`);
  },
  checkFirewall: () => request("/api/prevention/firewall-check", { method: "POST" }),
  rollbackPrevention: (ip, live = null) =>
    request("/api/prevention/rollback", { method: "POST", body: JSON.stringify({ ip, live }) }),
  unblockAllFirewall: (live = null) =>
    request("/api/prevention/unblock-all", { method: "POST", body: JSON.stringify({ live }) }),

  getAudit: (limit = 300) => request(`/api/audit?limit=${limit}`),
  verifyAuditChain: () => request("/api/audit/verify", { method: "POST" }),
  approveBlockIp: (ip, live = null, ttl_seconds = 0) =>
    request("/api/audit/approve-block", {
      method: "POST",
      body: JSON.stringify({ ip, live, ttl_seconds: Number(ttl_seconds || 0) }),
    }),
  rollbackAuditIp: (ip, live = null) =>
    request("/api/audit/rollback", { method: "POST", body: JSON.stringify({ ip, live }) }),

  getTelemetry: () => request("/api/telemetry"),

  getBenchmark: () => request("/api/benchmark"),
  runBenchmark: () => request("/api/benchmark/run", { method: "POST" }),

  getProxy: () => request("/api/proxy"),
  startProxy: (bind_host, port, upstream) =>
    request("/api/proxy/start", { method: "POST", body: JSON.stringify({ bind_host, port: Number(port), upstream }) }),
  stopProxy: () => request("/api/proxy/stop", { method: "POST" }),
  routeAiViaProxy: () => request("/api/proxy/route-ai", { method: "POST" }),

  askCopilot: (question) => request("/api/copilot/ask", { method: "POST", body: JSON.stringify({ question }) }),
  clearCopilot: () => request("/api/copilot/clear", { method: "POST" }),
  submitFeedback: (payload) => request("/api/copilot/feedback", { method: "POST", body: JSON.stringify(payload) }),

  connectStream(onEvent, onError) {
    const token = getToken();
    const url = token ? `/api/stream?token=${encodeURIComponent(token)}` : "/api/stream";
    const es = new EventSource(url);
    for (const type of ["snapshot", "log", "proxy_log", "heartbeat"]) {
      es.addEventListener(type, (evt) => {
        try {
          onEvent(type, JSON.parse(evt.data));
        } catch {
          // ignore malformed payload
        }
      });
    }
    es.onerror = () => {
      if (onError) onError();
    };
    return es;
  },
};
