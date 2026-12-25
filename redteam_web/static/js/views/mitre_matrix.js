import { api } from "../api.js";
import { t } from "../i18n.js";
import { badgeForStatus, esc } from "../utils.js";

export async function renderMitreMatrix(root, ctx) {
  const { lang, toast, openDrawer, closeDrawer } = ctx;
  const data = ctx.techniquesData || await api("/api/techniques");
  ctx.techniquesData = data;

  const settings = ctx.overview?.settings || {};
  const techniques = data.techniques || [];
  const tactics = data.tactics || [];

  const q = (ctx.matrixSearch || "").trim().toLowerCase();
  const filtered = q
    ? techniques.filter((x) => `${x.step_id} ${x.technique_id} ${x.name} ${x.tactic}`.toLowerCase().includes(q))
    : techniques;

  const sectionsHtml = tactics.map((tac) => {
    const items = filtered.filter((x) => x.tactic === tac);
    if (!items.length) return "";
    const label = items[0]?.tactic_label || tac;
    return `
      <section class="tactic-section">
        <div class="tactic-header">
          <span class="tactic-name">${esc(label)} <span class="text-muted" style="font-weight:500;">(${esc(tac)})</span></span>
          <span class="mono text-muted" style="font-size:11px;">${items.length} techniques</span>
        </div>
        <div class="tech-grid">
          ${items.map((tech) => `
            <article class="tech-card status-${esc(tech.status)}" data-step="${esc(tech.step_id)}">
              <div class="tech-top">
                <span class="tech-id">${esc(tech.technique_id)}</span>
                ${badgeForStatus(tech.status)}
              </div>
              <div class="tech-name">${esc(tech.name)}</div>
              <div class="tech-bottom">
                <div class="eid-list">
                  ${(tech.expected_events || []).map((eid) => `<span class="eid-tag">EID ${esc(eid)}</span>`).join("")}
                </div>
                <span class="text-muted" style="font-size:10.5px;">${tech.requires_target_ip ? "Network" : "Host"}</span>
              </div>
            </article>
          `).join("")}
        </div>
      </section>
    `;
  }).join("");

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "matrix_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "matrix_sub"))}</p>
      </div>
      <div class="page-actions">
        <input id="mtx-search" class="input" style="width:220px;" placeholder="Tìm T1059, Brute Force, Discovery..." value="${esc(ctx.matrixSearch || "")}" />
        <label class="status-pill ${settings.approved ? "pill-live" : "pill-safe"}" style="cursor:pointer;">
          <input id="mtx-approved" type="checkbox" ${settings.approved ? "checked" : ""} style="accent-color:var(--crimson);" />
          <span>${settings.approved ? "Approved (Live)" : "Dry-Run Safe"}</span>
        </label>
        <button id="mtx-reset" class="btn" type="button">${esc(t(lang, "reset_badges"))}</button>
      </div>
    </div>

    ${sectionsHtml || `<div class="card text-muted">Không có kỹ thuật nào khớp bộ lọc.</div>`}
  `;

  root.querySelector("#mtx-search")?.addEventListener("input", (e) => {
    ctx.matrixSearch = e.target.value;
    renderMitreMatrix(root, ctx);
  });

  root.querySelector("#mtx-approved")?.addEventListener("change", async (e) => {
    try {
      await api("/api/settings", { method: "POST", body: JSON.stringify({ approved: e.target.checked }) });
      await ctx.refreshOverview();
      renderMitreMatrix(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#mtx-reset")?.addEventListener("click", async () => {
    ctx.techniquesData = await api("/api/campaign/reset", { method: "POST" });
    toast("Đã đặt lại trạng thái 24 kỹ thuật", "success");
    renderMitreMatrix(root, ctx);
  });

  root.querySelectorAll(".tech-card").forEach((el) => {
    el.addEventListener("click", () => {
      const stepId = el.getAttribute("data-step");
      const tech = techniques.find((x) => x.step_id === stepId);
      if (tech) openTechniqueDrawer(tech);
    });
  });

  function openTechniqueDrawer(tech) {
    const targetIp = ctx.overview?.settings?.target_ip || "192.168.17.1";
    const isApproved = Boolean(ctx.overview?.settings?.approved);
    const bodyHtml = `
      <div class="card" style="padding:12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <span class="mono text-cyan" style="font-weight:700;">${esc(tech.case_id)}</span>
          ${badgeForStatus(tech.status)}
        </div>
        <p style="margin:0;color:var(--text-secondary);font-size:12.5px;">${esc(tech.description.replace("{target_ip}", targetIp))}</p>
      </div>

      <div class="field">
        <label>Command / Payload Preview</label>
        <pre class="code-block text-cyan">${esc(tech.command_preview.replace("{target_ip}", targetIp))}</pre>
      </div>

      <div class="form-grid">
        <div class="field">
          <label>Target Blue IP (192.168.* / 127.0.0.1)</label>
          <input id="drw-target-ip" class="input input-mono" value="${esc(targetIp)}" />
        </div>
        <div class="field">
          <label>Expected Event IDs</label>
          <div class="eid-list" style="padding-top:4px;">
            ${(tech.expected_events || []).map((eid) => `<span class="eid-tag">Event ${esc(eid)}</span>`).join("")}
          </div>
        </div>
      </div>

      <div class="switch-row">
        <div>
          <div style="font-weight:600;font-size:12.5px;">Xác nhận phê duyệt (--approved)</div>
          <div class="text-muted" style="font-size:11px;">Bắt buộc bật để thực thi trực tiếp trên Windows</div>
        </div>
        <input id="drw-approved" type="checkbox" ${isApproved ? "checked" : ""} style="width:18px;height:18px;accent-color:var(--crimson);" />
      </div>

      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button id="drw-dry-run" class="btn btn-amber" type="button">Dry-Run Preview</button>
        <button id="drw-exec-live" class="btn btn-crimson" type="button">Execute Single Technique</button>
        <button id="drw-forward-now" class="btn btn-cyan" type="button">Forward Logs Now</button>
      </div>

      ${tech.last_output ? `
        <div class="field">
          <label>Last Execution Result (${esc(tech.last_run_utc || "")})</label>
          <pre class="code-block text-emerald">${esc(tech.last_output)}</pre>
        </div>
      ` : ""}
    `;

    openDrawer(`${tech.tactic_label} · ${tech.technique_id}`, tech.name, bodyHtml, (panel) => {
      panel.querySelector("#drw-dry-run")?.addEventListener("click", async () => {
        try {
          const ip = panel.querySelector("#drw-target-ip").value.trim();
          const res = await api("/api/campaign/single", {
            method: "POST",
            body: JSON.stringify({ step_id: tech.step_id, target_ip: ip, dry_run: true }),
          });
          toast(`Dry-Run: ${res.command_preview}`, "warn");
        } catch (err) {
          toast(err.message, "error");
        }
      });

      panel.querySelector("#drw-exec-live")?.addEventListener("click", async () => {
        try {
          const ip = panel.querySelector("#drw-target-ip").value.trim();
          const appFlag = panel.querySelector("#drw-approved").checked;
          await api("/api/settings", { method: "POST", body: JSON.stringify({ target_ip: ip, approved: appFlag }) });
          await api("/api/campaign/single", {
            method: "POST",
            body: JSON.stringify({ step_id: tech.step_id, target_ip: ip, approved: appFlag, dry_run: false }),
          });
          toast(`Đã kích hoạt ${tech.step_id} -> ${ip}`, "success");
          closeDrawer();
          await ctx.refreshOverview();
        } catch (err) {
          toast(err.message, "error");
        }
      });

      panel.querySelector("#drw-forward-now")?.addEventListener("click", async () => {
        try {
          const ip = panel.querySelector("#drw-target-ip").value.trim();
          const res = await api("/api/forwarder/start", {
            method: "POST",
            body: JSON.stringify({ target_ip: ip }),
          });
          toast(res.already_running ? "Forwarder đang stream tới Blue Team" : `Đã bật Forwarder -> ${res.server_url}`, "success");
          await ctx.refreshOverview();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }
}
