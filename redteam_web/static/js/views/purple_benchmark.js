import { api } from "../api.js";
import { renderConfusionMatrixSvg, renderTacticBarSvg } from "../charts.js";
import { t } from "../i18n.js";
import { esc } from "../utils.js";

export async function renderPurpleBenchmark(root, ctx) {
  const { lang, toast, openDrawer } = ctx;
  const summary = ctx.evalSummary || await api("/api/evaluation/summary");
  ctx.evalSummary = summary;

  const rep = summary.report;
  const m = rep?.metrics || {};
  const cm = rep?.confusion_matrix || { TP: 0, FP: 0, FN: 0, TN: 0 };
  const comp = summary.comparison || {};
  const sm = comp.sigma_metrics || {};
  const um = comp.ueba_metrics || {};
  const comb = comp.combined_metrics || {};
  const rows = comp.comparison_table || [];
  const aiExps = comp.ai_explanations || [];

  // Build technique/tactic bars from unified report OR comparison rows
  const techRecall = rep?.mitre_signal_recall_by_technique || {};
  const barRows = Object.keys(techRecall).length
    ? Object.entries(techRecall).map(([tid, val]) => ({ label: tid, pct: Number(val) * 100 }))
    : rows.map((r) => ({
        label: r.technique_id || r.case_id,
        pct: r.combined_result === "DETECTED" ? 100 : 0,
      }));

  const fmtPct = (v) => (v != null ? `${(Number(v) * 100).toFixed(2)}%` : "—");

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t(lang, "bench_title"))}</h1>
        <p class="page-subtitle">${esc(t(lang, "bench_sub"))}</p>
      </div>
      <div class="page-actions">
        <button id="ben-run-eval" class="btn btn-crimson" type="button">${esc(t(lang, "run_eval"))}</button>
        <button id="ben-run-bridge" class="btn btn-cyan" type="button">${esc(t(lang, "run_bridge"))}</button>
        <button id="ben-export-md" class="btn" type="button">${esc(t(lang, "export_md"))}</button>
      </div>
    </div>

    ${comp.evtx_file_status === "pending_aligned_evtx" ? `
      <div class="banner banner-amber">
        <div>
          <strong>Real EVTX Pipeline Status:</strong> <code>pending_aligned_evtx</code> — ${esc(comp.evtx_file_reason || "")}
          Bên dưới hiển thị đồng thời kết quả <strong>Live SigmaBenchmark Engine</strong> và <strong>Unified Simulation Benchmark</strong>.
        </div>
      </div>
    ` : ""}

    <div class="kpi-grid-6">
      <div class="kpi-card">
        <span class="kpi-label">Precision</span>
        <div class="kpi-val text-emerald mono">${fmtPct(m.precision)}</div>
        <div class="kpi-sub">Combined: ${fmtPct(comb.precision)}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Recall</span>
        <div class="kpi-val text-emerald mono">${fmtPct(m.recall)}</div>
        <div class="kpi-sub">Combined: ${fmtPct(comb.recall)}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">F1-Score</span>
        <div class="kpi-val text-cyan mono">${fmtPct(m.f1_score)}</div>
        <div class="kpi-sub">Sigma ${fmtPct(sm.f1)} vs UEBA ${fmtPct(um.f1)}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">FPR</span>
        <div class="kpi-val text-amber mono">${fmtPct(m.false_positive_rate)}</div>
        <div class="kpi-sub">FP=${esc(cm.FP ?? 0)} / TN=${esc(cm.TN ?? 0)}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Rule Accuracy</span>
        <div class="kpi-val text-cyan mono">${fmtPct(m.rule_match_accuracy)}</div>
        <div class="kpi-sub">${esc(rep?.engine_mode || "Standalone Engine")}</div>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Total Events</span>
        <div class="kpi-val mono">${esc((rep?.total_events ?? 0).toLocaleString())}</div>
        <div class="kpi-sub">Mal: ${esc(rep?.malicious_events ?? 0)} · Ben: ${esc(rep?.benign_events ?? 0)}</div>
      </div>
    </div>

    <div class="grid-3">
      <div class="card">
        <div class="card-header"><h2 class="card-title">Static Sigma (14 Rules)</h2><span class="badge badge-missing">SIGNATURE</span></div>
        <div class="mono" style="font-size:20px;font-weight:700;color:var(--amber);">F1: ${fmtPct(sm.f1)}</div>
        <div class="text-muted" style="font-size:12px;margin-top:6px;">TP=${esc(sm.tp ?? 0)} · FP=${esc(sm.fp ?? 0)} · FN=${esc(sm.fn ?? 0)} · Avg ${esc(sm.mean_detection_time_ms ?? 0)} ms</div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title">UEBA Behavioral Scorer</h2><span class="badge badge-benign">BEHAVIOR</span></div>
        <div class="mono" style="font-size:20px;font-weight:700;color:var(--cyan);">F1: ${fmtPct(um.f1)}</div>
        <div class="text-muted" style="font-size:12px;margin-top:6px;">TP=${esc(um.tp ?? 0)} · FP=${esc(um.fp ?? 0)} · FN=${esc(um.fn ?? 0)} · Avg ${esc(um.mean_detection_time_ms ?? 0)} ms</div>
      </div>
      <div class="card" style="border-color:var(--emerald-border);">
        <div class="card-header"><h2 class="card-title">Combined (Sigma OR UEBA)</h2><span class="badge badge-done">ENTERPRISE</span></div>
        <div class="mono" style="font-size:20px;font-weight:700;color:var(--emerald);">F1: ${fmtPct(comb.f1)}</div>
        <div class="text-muted" style="font-size:12px;margin-top:6px;">TP=${esc(comb.tp ?? 0)} · FP=${esc(comb.fp ?? 0)} · FN=${esc(comb.fn ?? 0)} · Avg ${esc(comb.mean_detection_time_ms ?? 0)} ms</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Confusion Matrix (Unified Evaluation)</h2>
          <span class="mono text-muted" style="font-size:11px;">TP / FP / FN / TN</span>
        </div>
        ${renderConfusionMatrixSvg(cm)}
      </div>

      <div class="card">
        <div class="card-header">
          <h2 class="card-title">MITRE ATT&amp;CK Recall Coverage</h2>
          <span class="mono text-muted" style="font-size:11px;">Per Technique</span>
        </div>
        ${renderTacticBarSvg(barRows)}
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2 class="card-title">So sánh từng Case (Bấm dòng để xem giải thích AI Agent &amp; UEBA)</h2>
        <span class="mono text-muted" style="font-size:11px;">${esc(comp.source || "")}</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th>MITRE</th>
              <th>Tactic</th>
              <th>Expected</th>
              <th>Sigma</th>
              <th>UEBA Score</th>
              <th>Combined</th>
              <th>Phân tích lệch chuẩn</th>
            </tr>
          </thead>
          <tbody>
            ${rows.map((r, idx) => `
              <tr class="clickable" data-row-idx="${idx}">
                <td class="mono text-cyan">${esc(r.case_id)}</td>
                <td class="mono">${esc(r.technique_id)}</td>
                <td>${esc(r.tactic || "—")}</td>
                <td><span class="badge ${r.expected === "MALICIOUS" ? "badge-malicious" : "badge-benign"}">${esc(r.expected)}</span></td>
                <td><span class="badge ${r.sigma_result === "ALERT" ? "badge-done" : "badge-waiting"}">${esc(r.sigma_result)}</span></td>
                <td class="mono"><strong>${esc(r.ueba_score)}</strong>/100</td>
                <td><span class="badge ${r.combined_result === "DETECTED" ? "badge-done" : "badge-waiting"}">${esc(r.combined_result)}</span></td>
                <td class="text-muted">${esc((r.ueba_details || "").slice(0, 72))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  root.querySelector("#ben-run-eval")?.addEventListener("click", async () => {
    try {
      toast("Đang sinh log XML và chấm điểm Unified Evaluation...", "warn");
      ctx.evalSummary = await api("/api/evaluation/run", { method: "POST", body: JSON.stringify({}) });
      toast("Hoàn tất chấm điểm Benchmark!", "success");
      await ctx.refreshOverview();
      renderPurpleBenchmark(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#ben-run-bridge")?.addEventListener("click", async () => {
    try {
      toast("Đang chạy bridge_evaluate.py...", "warn");
      ctx.evalSummary = await api("/api/evaluation/bridge", { method: "POST" });
      toast("Đã chạy xong bridge_evaluate.py", "success");
      renderPurpleBenchmark(root, ctx);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  root.querySelector("#ben-export-md")?.addEventListener("click", () => {
    const md = `# GLOBALBAN PURPLE BENCHMARK REPORT\n\n\`\`\`text\n${summary.report_text || "Chưa có báo cáo unified."}\n\`\`\`\n`;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "PURPLE_BENCHMARK_REPORT.md";
    a.click();
  });

  root.querySelectorAll("tr[data-row-idx]").forEach((tr) => {
    tr.addEventListener("click", () => {
      const idx = Number(tr.getAttribute("data-row-idx"));
      const row = rows[idx];
      if (!row) return;
      const expl = aiExps.find((e) => e.case_id === row.case_id);
      const sigmaMissed = row.expected === "MALICIOUS" && row.sigma_result === "PASS" && row.ueba_result === "ANOMALY";
      openDrawer(
        `CASE ANALYSIS · ${row.technique_id}`,
        row.case_id,
        `
          ${sigmaMissed ? `<div class="banner banner-emerald"><strong>Vì sao Sigma bỏ sót nhưng UEBA bắt được?</strong> Quy tắc tĩnh không có chữ ký cho lệnh quản trị hợp lệ, nhưng UEBA phát hiện lệch giờ làm việc, tiến trình cha lạ hoặc hành vi ngoài baseline.</div>` : ""}
          <div class="grid-2" style="margin-bottom:4px;">
            <div class="card" style="padding:10px;">
              <div class="kpi-label">Static Sigma</div>
              <div class="mono" style="font-size:15px;font-weight:700;margin-top:4px;">${esc(row.sigma_result)} (${esc(row.sigma_status)})</div>
              <div class="text-muted" style="font-size:11px;margin-top:4px;">Rules: ${esc((row.sigma_rules || []).join(", ") || "Không khớp")}</div>
            </div>
            <div class="card" style="padding:10px;">
              <div class="kpi-label">UEBA Scorer</div>
              <div class="mono text-cyan" style="font-size:15px;font-weight:700;margin-top:4px;">${esc(row.ueba_score)}/100 (${esc(row.ueba_result)})</div>
              <div class="text-muted" style="font-size:11px;margin-top:4px;">Status: ${esc(row.ueba_status)}</div>
            </div>
          </div>
          <div class="field">
            <label>Chi tiết lệch chuẩn UEBA</label>
            <pre class="code-block">${esc(row.ueba_details || "Không có độ lệch đáng kể.")}</pre>
          </div>
          ${expl ? `
            <div class="field">
              <label>AI SOC Agent Explanation</label>
              <pre class="code-block text-emerald">${esc(expl.explanation_markdown)}</pre>
            </div>
          ` : ""}
        `,
      );
    });
  });
}
