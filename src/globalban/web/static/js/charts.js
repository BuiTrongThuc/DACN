export function renderSparkline(values, color = "#38BDF8") {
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
                <div style="width:${pct}%;height:100%;background:linear-gradient(90deg,#38BDF8,#10B981);"></div>
              </div>
              <span class="mono tabular" style="text-align:right;color:var(--gb-text-secondary);">${Number(item.count) || 0}</span>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
