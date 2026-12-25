import { api } from "../api.js";
import { t } from "../i18n.js";
import { esc, highlightXml } from "../utils.js";

const EID_CHIPS = ["ALL", "4624", "4625", "4688", "4104", "1", "13", "4698", "7045"];

export async function renderXmlLab(root, ctx) {
  const { lang, toast, openDrawer } = ctx;
  const activeEid = ctx.xmlEid || "ALL";
  const onlyMal = Boolean(ctx.xmlOnlyMalicious);
  const search = ctx.xmlSearch || "";

  const qs = new URLSearchParams({
    limit: "250",
    only_malicious: String(onlyMal),
    search,
  });
  if (activeEid !== "ALL") qs.set("event_id", activeEid);

  const data = await api(`/api/dataset/records?${qs.toString()}`);
  const records = data.records || [];
  const counts = data.event_id_counts || {};

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "xml_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "xml_sub"))}</p>
      </div>
      <div class="page-actions">
        <button id="xml-export" class="btn" type="button">Export XML/JSONL</button>
      </div>
    </div>

    <div class="card" style="margin-bottom:14px;">
      <div class="card-header">
        <h2 class="card-title">WindowsAttackLogGenerator — Tham số sinh Dataset</h2>
        <span class="mono text-muted" style="font-size:11px;">Total cached: ${esc((data.total_records ?? 0).toLocaleString())} events</span>
      </div>
      <div style="display:flex;align-items:flex-end;gap:10px;flex-wrap:wrap;">
        <div class="field" style="width:130px;">
          <label>Campaigns / Scenario</label>
          <input id="gen-campaigns" class="input input-mono" type="number" min="1" max="200" value="5" />
        </div>
        <div class="field" style="width:130px;">
          <label>Benign Events</label>
          <input id="gen-benign" class="input input-mono" type="number" min="0" max="5000" value="150" />
        </div>
        <div class="field" style="width:130px;">
          <label>Admin Noise (FPR)</label>
          <input id="gen-fp" class="input input-mono" type="number" min="0" max="500" value="20" />
        </div>
        <div class="field" style="width:110px;">
          <label>Seed</label>
          <input id="gen-seed" class="input input-mono" type="number" min="1" max="99999" value="42" />
        </div>
        <button id="xml-generate-btn" class="btn btn-crimson" type="button">${esc(t(lang, "gen_dataset"))}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-header" style="flex-wrap:wrap;gap:10px;">
        <div class="chip-bar">
          ${EID_CHIPS.map((eid) => {
            const c = eid === "ALL" ? data.total_records : (counts[eid] || 0);
            return `<button type="button" class="chip ${activeEid === eid ? "active" : ""}" data-eid="${esc(eid)}">${esc(eid)}${c ? ` (${c})` : ""}</button>`;
          }).join("")}
        </div>
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--crimson);font-weight:600;cursor:pointer;">
            <input id="xml-only-mal" type="checkbox" ${onlyMal ? "checked" : ""} style="accent-color:var(--crimson);" />
            Chỉ tấn công
          </label>
          <input id="xml-search" class="input" style="width:210px;" placeholder="Tìm EventID, MITRE, Scenario..." value="${esc(search)}" />
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Event ID</th>
              <th>Phân loại</th>
              <th>MITRE</th>
              <th>Kịch bản</th>
              <th>Rule kỳ vọng</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            ${records.length ? records.map((r) => `
              <tr class="clickable" data-rec-idx="${esc(r.index)}">
                <td class="mono text-muted">${esc(r.index)}</td>
                <td class="mono text-cyan"><strong>${esc(r.event_id)}</strong></td>
                <td><span class="badge ${r.is_malicious ? "badge-malicious" : "badge-benign"}">${r.is_malicious ? "MALICIOUS" : "BENIGN"}</span></td>
                <td class="mono">${esc(r.mitre_technique_id)}</td>
                <td>${esc(r.scenario)}</td>
                <td class="mono text-muted">${esc((r.expected_rule_ids || []).join(", ") || "—")}</td>
                <td class="mono text-muted">${esc((r.timestamp || "").slice(0, 19).replace("T", " "))}</td>
              </tr>
            `).join("") : `<tr><td colspan="7" class="text-muted">Không có bản ghi nào khớp bộ lọc.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;

  root.querySelector("#xml-generate-btn")?.addEventListener("click", async () => {
    try {
      const payload = {
        campaigns_per_scenario: Number(root.querySelector("#gen-campaigns").value || 5),
        benign_count: Number(root.querySelector("#gen-benign").value || 150),
        fp_noise_count: Number(root.querySelector("#gen-fp").value || 20),
        seed: Number(root.querySelector("#gen-seed").value || 42),
      };
      toast("Đang sinh dataset XML & chấm điểm...", "warn");
      ctx.evalSummary = await api("/api/dataset/generate", { method: "POST", body: JSON.stringify(payload) });
      toast("Đã sinh xong dataset mới!", "success");
      await ctx.refreshOverview();
      renderXmlLab(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#xml-export")?.addEventListener("click", async () => {
    try {
      const res = await api("/api/dataset/export", { method: "POST" });
      toast(`Đã xuất ${res.total_records} bản ghi -> ${res.xml_path}`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelectorAll(".chip[data-eid]").forEach((btn) => {
    btn.addEventListener("click", () => {
      ctx.xmlEid = btn.getAttribute("data-eid") || "ALL";
      renderXmlLab(root, ctx);
    });
  });

  root.querySelector("#xml-only-mal")?.addEventListener("change", (e) => {
    ctx.xmlOnlyMalicious = e.target.checked;
    renderXmlLab(root, ctx);
  });

  let timer = null;
  root.querySelector("#xml-search")?.addEventListener("input", (e) => {
    ctx.xmlSearch = e.target.value;
    clearTimeout(timer);
    timer = setTimeout(() => renderXmlLab(root, ctx), 220);
  });

  root.querySelectorAll("tr[data-rec-idx]").forEach((tr) => {
    tr.addEventListener("click", async () => {
      const idx = Number(tr.getAttribute("data-rec-idx"));
      try {
        const res = await api("/api/xml/inspect", { method: "POST", body: JSON.stringify({ index: idx }) });
        const parsed = res.parsed || {};
        const fields = parsed.fields || {};
        const targetIp = ctx.overview?.settings?.target_ip || "192.168.17.1";
        const bodyHtml = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="mono text-cyan">EventID ${esc(parsed.event_id || "?")} · ${esc(parsed.computer || "")}</span>
            <button id="drw-push-blue" class="btn btn-cyan" type="button">Đẩy thử nghiệm sang Blue Team (${esc(targetIp)})</button>
          </div>
          <div class="field">
            <label>Trường trích xuất (Parsed Fields)</label>
            <div class="table-wrap">
              <table class="data-table">
                <tbody>
                  ${Object.entries(fields).map(([k, v]) => `<tr><td class="mono text-amber" style="width:160px;">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join("") || `<tr><td class="text-muted">Không có trường EventData</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
          <div class="field">
            <label>Windows Event XML (Syntax Highlighted)</label>
            <pre class="code-block">${highlightXml(res.pretty_xml || res.xml)}</pre>
          </div>
          <div class="field">
            <label>Ground Truth Metadata</label>
            <pre class="code-block text-muted">${esc(JSON.stringify(res.metadata || {}, null, 2))}</pre>
          </div>
        `;
        openDrawer(`XML INSPECTOR · RECORD #${idx}`, `EventID ${parsed.event_id || "?"}`, bodyHtml, (panel) => {
          panel.querySelector("#drw-push-blue")?.addEventListener("click", async () => {
            try {
              const pushRes = await api("/api/forwarder/push-xml", {
                method: "POST",
                body: JSON.stringify({ record_index: idx }),
              });
              const r = pushRes.response || {};
              toast(`Đã đẩy tới ${pushRes.server_url}: accepted=${r.accepted ?? 1}, alerts=${r.alerts_triggered ?? 0}`, "success");
              await ctx.refreshOverview();
            } catch (err) {
              toast(err.message, "error");
            }
          });
        });
      } catch (err) {
        toast(err.message, "error");
      }
    });
  });
}
