import { api } from "../api.js";
import { t } from "../i18n.js";
import { esc } from "../utils.js";

export async function renderAtomicHandoff(root, ctx) {
  const { lang, toast } = ctx;
  const data = await api("/api/atomic/list");
  const sum = data.summary || {};
  const cases = data.handoff_cases || [];
  const tests = data.atomic_tests || [];
  const approved = Boolean(ctx.overview?.settings?.approved);

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "atomic_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "atomic_sub"))}</p>
      </div>
      <div class="page-actions">
        <button id="atm-preflight" class="btn btn-cyan" type="button">${esc(t(lang, "run_preflight"))}</button>
        <button id="atm-validate" class="btn btn-emerald" type="button">${esc(t(lang, "run_validate"))}</button>
        <button id="atm-export-handoff" class="btn btn-crimson" type="button">${esc(t(lang, "run_export_handoff"))}</button>
      </div>
    </div>

    <div class="kpi-grid-4">
      <div class="kpi-card">
        <span class="kpi-label">Total Handoff Cases</span>
        <div class="kpi-val mono">${esc(sum.total_cases ?? 0)}</div>
        <div class="kpi-sub">${esc(data.artifacts_dir || "")}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">SHA-256 PASS</span>
        <div class="kpi-val text-emerald mono">${esc(sum.pass ?? 0)}</div>
        <div class="kpi-sub">Verified EVTX + CSV match</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">MISSING</span>
        <div class="kpi-val text-amber mono">${esc(sum.missing ?? 0)}</div>
        <div class="kpi-sub">Thiếu EVTX hoặc CSV cục bộ</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">TAMPERED</span>
        <div class="kpi-val text-crimson mono">${esc(sum.tampered ?? 0)}</div>
        <div class="kpi-sub">Sai lệch chữ ký SHA-256</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Handoff Integrity Audit (cases.jsonl + hashes/*.csv)</h2>
          <span class="badge ${sum.tampered === 0 ? "badge-done" : "badge-failed"}">${sum.tampered === 0 ? "NO TAMPERING" : "ALERT"}</span>
        </div>
        <div class="table-wrap" style="max-height:340px;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Case ID</th>
                <th>MITRE</th>
                <th>Hash CSV</th>
                <th>Status</th>
                <th>Chi tiết</th>
              </tr>
            </thead>
            <tbody>
              ${cases.map((c) => `
                <tr>
                  <td class="mono text-cyan">${esc(c.case_id)}</td>
                  <td class="mono">${esc(c.technique_id)}</td>
                  <td class="mono text-muted">${c.hash_csv_exists ? esc(c.hash_csv) : "Missing"}</td>
                  <td><span class="badge badge-${esc(c.status.toLowerCase())}">${esc(c.status)}</span></td>
                  <td class="text-muted" style="font-size:11px;">${esc(c.detail)}</td>
                </tr>
              `).join("") || `<tr><td colspan="5" class="text-muted">Chưa có bản ghi cases.jsonl</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Approved Atomic Red Team Tests (${esc(tests.length)})</h2>
          <span class="badge ${approved ? "badge-live" : "badge-safe"}">${approved ? "APPROVED" : "SAFE MODE"}</span>
        </div>
        <div class="table-wrap" style="max-height:340px;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Technique</th>
                <th>Name</th>
                <th>Events</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${tests.map((at) => `
                <tr>
                  <td class="mono text-cyan">${esc(at.technique_id)}</td>
                  <td>${esc(at.name)}</td>
                  <td class="mono text-muted">${esc(at.expected_events.join(","))}</td>
                  <td>
                    <button class="btn btn-sm btn-crimson atm-run-btn" data-case="${esc(at.case_id)}" data-tech="${esc(at.technique_id)}" type="button">Run</button>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2 class="card-title">Preflight / Validate Handoff Output</h2>
      </div>
      <pre id="atm-output" class="code-block text-emerald" style="min-height:140px;max-height:260px;">${esc(ctx.atomicOutput || "Nhấn [Chạy Preflight] hoặc [Kiểm tra Handoff] để xem kết quả chi tiết...")}</pre>
    </div>
  `;

  root.querySelector("#atm-preflight")?.addEventListener("click", async () => {
    try {
      toast("Đang chạy scripts/preflight.ps1...", "warn");
      const res = await api("/api/atomic/preflight", { method: "POST" });
      ctx.atomicOutput = res.output || `(exit=${res.returncode})`;
      root.querySelector("#atm-output").textContent = ctx.atomicOutput;
      toast("Preflight hoàn tất", res.returncode === 0 ? "success" : "warn");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#atm-validate")?.addEventListener("click", async () => {
    try {
      toast("Đang đối chiếu SHA-256...", "warn");
      const res = await api("/api/atomic/validate-handoff", { method: "POST" });
      ctx.atomicOutput = res.output || `(exit=${res.returncode})`;
      root.querySelector("#atm-output").textContent = ctx.atomicOutput;
      toast(res.passed ? "Handoff PASS 100%!" : "Phát hiện thiếu/sai lệch file handoff (xem chi tiết)", res.passed ? "success" : "warn");
      await renderAtomicHandoff(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#atm-export-handoff")?.addEventListener("click", async () => {
    try {
      toast("Đang đóng gói blue_handoff_cases.jsonl...", "warn");
      const res = await api("/api/atomic/export-handoff", { method: "POST" });
      ctx.atomicOutput = res.output || `(exit=${res.returncode})`;
      toast(res.passed ? `Đã xuất gói bàn giao: ${res.output_path}` : "Xuất gói bàn giao có cảnh báo (xem chi tiết)", res.passed ? "success" : "warn");
      await renderAtomicHandoff(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelectorAll(".atm-run-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const caseId = btn.getAttribute("data-case");
      const techId = btn.getAttribute("data-tech");
      try {
        await api("/api/atomic/run", {
          method: "POST",
          body: JSON.stringify({ case_id: caseId, technique_id: techId, test_numbers: [1], approved }),
        });
        toast(`Đã kích hoạt Atomic ${techId}`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
  });
}
