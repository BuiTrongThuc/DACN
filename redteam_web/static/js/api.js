const urlParams = new URLSearchParams(window.location.search);
const urlToken = urlParams.get("token") || "";
if (urlToken && window.history && typeof window.history.replaceState === "function") {
  urlParams.delete("token");
  const cleanQs = urlParams.toString();
  const cleanUrl = `${window.location.pathname}${cleanQs ? `?${cleanQs}` : ""}${window.location.hash}`;
  window.history.replaceState(null, "", cleanUrl);
}

export async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (urlToken) {
    headers.set("X-GlobalBan-Token", urlToken);
  }
  if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers,
  });
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!resp.ok) {
    const msg = (data && (data.detail || data.message)) || `HTTP ${resp.status}`;
    throw new Error(msg);
  }
  return data;
}

export function openEventStream(onEvent, onStatus) {
  const qs = urlToken ? `?token=${encodeURIComponent(urlToken)}` : "";
  const es = new EventSource(`/api/stream${qs}`, { withCredentials: true });
  es.onopen = () => onStatus && onStatus(true);
  es.onerror = () => onStatus && onStatus(false);

  const types = [
    "hello",
    "log",
    "logs_cleared",
    "technique_status",
    "techniques_reset",
    "campaign_status",
    "bridge_status",
    "forwarder_status",
    "settings_updated",
    "evaluation_done",
    "atomic_done",
  ];
  for (const type of types) {
    es.addEventListener(type, (evt) => {
      try {
        const parsed = JSON.parse(evt.data);
        onEvent(type, parsed);
      } catch {
        // ignore malformed chunk
      }
    });
  }
  return es;
}
