import { api } from "../api.js";
import { t } from "../i18n.js";
import { esc } from "../utils.js";

export function renderBridgeSettings(root, ctx) {
  const { lang, toast, refreshOverview } = ctx;
  const s = ctx.overview?.settings || {};
  const fwd = ctx.overview?.forwarder || {};
  const bridge = ctx.overview?.bridge || {};
  const ports = ctx.lastPortProbe || {};

  const targetIp = s.target_ip || "192.168.17.1";
  const ingestPort = s.ingest_port || 8765;
  const httpsPort = s.https_port || 8500;
  const token = s.ingest_token || "globalban-lab-2026";

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "bridge_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "bridge_sub"))}</p>
      </div>
      <div class="page-actions">
        <button id="brg-test" class="btn btn-cyan" type="button">${esc(t(lang, "test_conn"))}</button>
        <button id="brg-fwd-toggle" class="btn ${fwd.running ? "btn-crimson" : "btn-emerald"}" type="button">
          ${esc(fwd.running ? t(lang, "stop_fwd") : t(lang, "start_fwd"))}
        </button>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Cấu hình kết nối Blue Team (Safe-Guard 192.168.* / 127.0.0.1)</h2>
          <span class="badge ${bridge.status === "connected" ? "badge-done" : "badge-missing"}">${esc((bridge.status || "unknown").toUpperCase())}</span>
        </div>

        <div class="form-grid" style="margin-bottom:12px;">
          <div class="field">
            <label>Target Blue IP (mặc định 192.168.17.1)</label>
            <input id="cfg-ip" class="input input-mono" value="${esc(targetIp)}" />
          </div>
          <div class="field">
            <label>HTTP Ingest Port (red_forwarder.py)</label>
            <input id="cfg-port" class="input input-mono" type="number" value="${esc(ingestPort)}" />
          </div>
          <div class="field">
            <label>HTTPS EVTX Receiver Port (forward_logs_to_blueteam.ps1)</label>
            <input id="cfg-https-port" class="input input-mono" type="number" value="${esc(httpsPort)}" />
          </div>
          <div class="field">
            <label>Campaign Cooldown (giây)</label>
            <input id="cfg-cooldown" class="input input-mono" type="number" step="0.5" min="0.5" max="60" value="${esc(s.cooldown ?? 2.0)}" />
          </div>
        </div>

        <div class="field" style="margin-bottom:12px;">
          <label>X-GlobalBan-Token (khớp config/config.yaml bên máy Blue Team)</label>
          <input id="cfg-token" class="input input-mono" value="${esc(token)}" />
        </div>

        <div class="switch-row" style="margin-bottom:10px;">
          <div>
            <div style="font-weight:600;">Active Response (--active-response)</div>
            <div class="text-muted" style="font-size:11px;">Cho phép red_forwarder.py thực thi lệnh cô lập allowlisted (taskkill / schtasks / sc) từ Blue Team</div>
          </div>
          <input id="cfg-ar" type="checkbox" ${s.active_response ? "checked" : ""} style="width:18px;height:18px;accent-color:var(--crimson);" />
        </div>

        <div class="switch-row" style="margin-bottom:10px;">
          <div>
            <div style="font-weight:600;">Auto-Export EVTX &amp; SHA-256 (Handoff)</div>
            <div class="text-muted" style="font-size:11px;">Tự động xuất EVTX lọc theo XPath thời gian, băm SHA-256 và lưu cases.jsonl sau mỗi kỹ thuật Live</div>
          </div>
          <input id="cfg-export-evtx" type="checkbox" ${s.export_evtx !== false ? "checked" : ""} style="width:18px;height:18px;accent-color:var(--crimson);" />
        </div>

        <div class="switch-row" style="margin-bottom:14px;">
          <div>
            <div style="font-weight:600;">Approved Live Execution (--approved)</div>
            <div class="text-muted" style="font-size:11px;">Cho phép chạy kỹ thuật tấn công thực sự (bên cạnh Dry-Run Safe Mode)</div>
          </div>
          <input id="cfg-approved" type="checkbox" ${s.approved ? "checked" : ""} style="width:18px;height:18px;accent-color:var(--crimson);" />
        </div>

        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button id="cfg-save" class="btn btn-crimson" type="button">${esc(t(lang, "save_settings"))}</button>
          <button id="cfg-probe" class="btn" type="button">Probe Ports (8765 / 8500 / 445)</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2 class="card-title">VMware NAT (VMnet8) &amp; Dual-VM Checklist</h2>
          <span class="mono text-cyan" style="font-size:11px;">192.168.17.xxx ↔ 192.168.17.1</span>
        </div>

        <div class="kpi-grid-4" style="grid-template-columns:repeat(3,minmax(0,1fr));margin-bottom:12px;">
          <div class="card" style="padding:10px;background:var(--bg-terminal);">
            <div class="kpi-label">HTTP :${esc(ingestPort)}</div>
            <div class="mono ${ports.http_8765 ? "text-emerald" : "text-muted"}" style="font-weight:700;margin-top:4px;">${ports.http_8765 == null ? "—" : ports.http_8765 ? "OPEN" : "CLOSED"}</div>
          </div>
          <div class="card" style="padding:10px;background:var(--bg-terminal);">
            <div class="kpi-label">HTTPS :${esc(httpsPort)}</div>
            <div class="mono ${ports.https_8500 ? "text-emerald" : "text-muted"}" style="font-weight:700;margin-top:4px;">${ports.https_8500 == null ? "—" : ports.https_8500 ? "OPEN" : "CLOSED"}</div>
          </div>
          <div class="card" style="padding:10px;background:var(--bg-terminal);">
            <div class="kpi-label">SMB :445</div>
            <div class="mono ${ports.smb_445 ? "text-emerald" : "text-muted"}" style="font-weight:700;margin-top:4px;">${ports.smb_445 == null ? "—" : ports.smb_445 ? "OPEN" : "CLOSED"}</div>
          </div>
        </div>

        <div class="field" style="margin-bottom:10px;">
          <label>1. Chạy Forwarder độc lập trên VMware (HTTP Ingest → Blue main)</label>
          <pre class="code-block text-cyan">python redteam-harness/red_forwarder.py --server http://${esc(targetIp)}:${esc(ingestPort)} --token ${esc(token)}${s.active_response ? " --active-response" : ""}</pre>
        </div>

        <div class="field" style="margin-bottom:10px;">
          <label>2. Forward EVTX qua HTTPS (:8500) với Schema v1.0</label>
          <pre class="code-block text-amber">.\tools\forward_logs_to_blueteam.ps1 -BlueTeamIP ${esc(targetIp)} -Port ${esc(httpsPort)} -Send</pre>
        </div>

        <div class="field">
          <label>3. Kiểm tra nhanh trên máy thật (Blue Team) &amp; VMnet8</label>
          <pre class="code-block text-muted">1) Máy thật chạy: .venv\\Scripts\\python.exe live_monitor.py --live
2) Mở Firewall cổng 8765: scripts\\setup_host_vmware_bridge.ps1
3) Kiểm tra VMnet8 IP: ipconfig | findstr 192.168
4) Test từ VM Red: Test-NetConnection ${esc(targetIp)} -Port ${esc(ingestPort)}</pre>
        </div>
      </div>
    </div>
  `;

  async function saveFromForm() {
    const payload = {
      target_ip: root.querySelector("#cfg-ip").value.trim(),
      ingest_port: Number(root.querySelector("#cfg-port").value),
      https_port: Number(root.querySelector("#cfg-https-port").value),
      cooldown: Number(root.querySelector("#cfg-cooldown").value),
      ingest_token: root.querySelector("#cfg-token").value.trim(),
      active_response: root.querySelector("#cfg-ar").checked,
      export_evtx: root.querySelector("#cfg-export-evtx").checked,
      approved: root.querySelector("#cfg-approved").checked,
    };
    await api("/api/settings", { method: "POST", body: JSON.stringify(payload) });
    await refreshOverview();
  }

  root.querySelector("#cfg-save")?.addEventListener("click", async () => {
    try {
      await saveFromForm();
      toast("Đã lưu cấu hình Bridge & Forwarder", "success");
      renderBridgeSettings(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  async function probeNow() {
    await saveFromForm();
    const res = await api("/api/forwarder/test-connection", { method: "POST", body: JSON.stringify({}) });
    ctx.lastPortProbe = res.ports || {};
    toast(`Bridge ${res.status.toUpperCase()} (${res.latency_ms} ms): ${res.message}`, res.status === "connected" ? "success" : "warn");
    await refreshOverview();
    renderBridgeSettings(root, ctx);
  }

  root.querySelector("#brg-test")?.addEventListener("click", () => probeNow().catch((e) => toast(e.message, "error")));
  root.querySelector("#cfg-probe")?.addEventListener("click", () => probeNow().catch((e) => toast(e.message, "error")));

  root.querySelector("#brg-fwd-toggle")?.addEventListener("click", async () => {
    try {
      await saveFromForm();
      if (fwd.running) {
        await api("/api/forwarder/stop", { method: "POST" });
        toast("Đã tắt red_forwarder.py", "warn");
      } else {
        await api("/api/forwarder/start", { method: "POST", body: JSON.stringify({}) });
        toast("Đã khởi chạy red_forwarder.py", "success");
      }
      await refreshOverview();
      renderBridgeSettings(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });
}
