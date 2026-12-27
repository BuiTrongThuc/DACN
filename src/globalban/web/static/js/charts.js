export function renderSparkline(values, color = "var(--gb-cyan)") {
  const pts = Array.isArray(values) && values.length ? values : [0, 0, 0, 0, 0, 0];
  const w = 76;
  const h = 26;
  const max = Math.max(...pts, 1);
  const min = Math.min(...pts, 0);
  const span = Math.max(max - min, 1);
  const step = pts.length > 1 ? w / (pts.length - 1) : w;

  const coords = pts.map((v, i) => {
    const x = +(i * step).toFixed(1);
    const y = +(h - 3 - ((v - min) / span) * (h - 6)).toFixed(1);
    return `${x},${y}`;
  });
  const areaCoords = `0,${h} ${coords.join(" ")} ${w},${h}`;

  return `
    <svg class="gb-sparkline" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <polygon points="${areaCoords}" fill="${color}" fill-opacity="0.14"></polygon>
      <polyline points="${coords.join(" ")}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"></polyline>
    </svg>
  `;
}

export function renderHorizontalBars(items, emptyText = "No data") {
  if (!Array.isArray(items) || !items.length) {
    return `<div class="gb-empty-state" style="padding:18px 8px;">${emptyText}</div>`;
  }
  const max = Math.max(...items.map((x) => Number(x.count) || 0), 1);
  return `
    <div style="display:flex;flex-direction:column;gap:8px;">
      ${items
        .slice(0, 8)
        .map((item) => {
          const pct = Math.max(4, Math.round(((Number(item.count) || 0) / max) * 100));
          const label = String(item.ip || item.name || "-");
          return `
            <div style="display:grid;grid-template-columns:130px 1fr 44px;align-items:center;gap:10px;font-size:12px;">
              <span class="mono" style="color:var(--gb-text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(label)}</span>
              <div style="height:8px;background:var(--gb-bg-input);border-radius:999px;overflow:hidden;border:1px solid var(--gb-border-subtle);">
                <div style="width:${pct}%;height:100%;background:linear-gradient(90deg,var(--gb-cyan),var(--gb-live));"></div>
              </div>
              <span class="mono tabular" style="text-align:right;color:var(--gb-text-secondary);">${Number(item.count) || 0}</span>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

export function renderConfusionMatrixSvg(cm) {
  const tp = Number(cm?.tp ?? cm?.TP ?? 0);
  const fp = Number(cm?.fp ?? cm?.FP ?? 0);
  const fn = Number(cm?.fn ?? cm?.FN ?? 0);
  const tn = Number(cm?.tn ?? cm?.TN ?? 0);
  const cells = [
    { label: "TP (True Positive)", val: tp, fill: "var(--gb-live-bg)", stroke: "var(--gb-live)", text: "var(--gb-live)", x: 10, y: 10 },
    { label: "FP (False Positive)", val: fp, fill: fp > 0 ? "var(--gb-warn-bg)" : "var(--gb-chart-empty-fill)", stroke: fp > 0 ? "var(--gb-warn)" : "var(--gb-chart-empty-stroke)", text: fp > 0 ? "var(--gb-warn)" : "var(--gb-text-secondary)", x: 175, y: 10 },
    { label: "FN (False Negative)", val: fn, fill: fn > 0 ? "var(--gb-critical-bg)" : "var(--gb-chart-empty-fill)", stroke: fn > 0 ? "var(--gb-critical)" : "var(--gb-chart-empty-stroke)", text: fn > 0 ? "var(--gb-critical)" : "var(--gb-text-secondary)", x: 10, y: 108 },
    { label: "TN (True Negative)", val: tn, fill: "var(--gb-cyan-bg)", stroke: "var(--gb-cyan)", text: "var(--gb-cyan)", x: 175, y: 108 },
  ];
  return `
    <svg viewBox="0 0 340 206" style="width:100%;max-height:215px;display:block">
      ${cells.map((c) => `
        <rect x="${c.x}" y="${c.y}" width="155" height="88" rx="8" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.2"></rect>
        <text x="${c.x + 12}" y="${c.y + 24}" fill="var(--gb-text-secondary)" font-size="10.5" font-weight="600">${c.label}</text>
        <text x="${c.x + 12}" y="${c.y + 62}" fill="${c.text}" font-size="26" font-weight="700" font-family="Cascadia Mono, Consolas, monospace">${c.val.toLocaleString()}</text>
      `).join("")}
    </svg>
  `;
}

export function renderBenchmarkBarSvg(rows) {
  if (!Array.isArray(rows) || !rows.length) {
    return `<div class="gb-empty-state" style="padding:18px 8px;">Chưa có dữ liệu biểu đồ.</div>`;
  }
  const barH = 24;
  const h = rows.length * (barH + 8) + 10;
  return `
    <svg viewBox="0 0 460 ${h}" style="width:100%;display:block">
      ${rows.map((r, i) => {
        const y = 6 + i * (barH + 8);
        const pct = Math.max(0, Math.min(100, Number(r.pct || 0)));
        const w = Math.max(2, (pct / 100) * 230);
        const color = r.color || (pct >= 90 ? "var(--gb-live)" : pct >= 60 ? "var(--gb-warn)" : "var(--gb-critical)");
        return `
          <text x="4" y="${y + 16}" fill="var(--gb-text-primary)" font-size="11" font-family="Cascadia Mono, Consolas, monospace">${escapeHtml(r.label)}</text>
          <rect x="165" y="${y + 4}" width="230" height="16" rx="4" fill="var(--gb-bg-input)" stroke="var(--gb-border-subtle)"></rect>
          <rect x="165" y="${y + 4}" width="${w.toFixed(1)}" height="16" rx="4" fill="${color}"></rect>
          <text x="404" y="${y + 16}" fill="${color}" font-size="11" font-weight="700" font-family="Cascadia Mono, Consolas, monospace">${pct.toFixed(1)}%</text>
        `;
      }).join("")}
    </svg>
  `;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
