export function renderSparkline(values, color = "#38BDF8") {
  const pts = (values && values.length >= 2) ? values : [0, 0, 1, 1];
  const w = 180;
  const h = 28;
  const pad = 2;
  const min = Math.min(...pts);
  const max = Math.max(...pts);
  const span = max - min || 1;
  const coords = pts.map((v, idx) => {
    const x = pad + (idx / (pts.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - min) / span) * (h - pad * 2);
    return [x.toFixed(1), y.toFixed(1)];
  });
  const line = coords.map((p) => p.join(",")).join(" ");
  const area = `${pad},${h - pad} ${line} ${w - pad},${h - pad}`;
  return `
    <svg class="kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <polygon points="${area}" fill="${color}" fill-opacity="0.14"></polygon>
      <polyline points="${line}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"></polyline>
    </svg>
  `;
}

export function renderConfusionMatrixSvg(cm) {
  const tp = Number(cm?.TP ?? 0);
  const fp = Number(cm?.FP ?? 0);
  const fn = Number(cm?.FN ?? 0);
  const tn = Number(cm?.TN ?? 0);
  const cells = [
    { label: "TP (True Positive)", val: tp, fill: "rgba(16,185,129,0.18)", stroke: "#10B981", text: "#10B981", x: 10, y: 10 },
    { label: "FP (False Positive)", val: fp, fill: fp > 0 ? "rgba(245,158,11,0.18)" : "rgba(30,41,59,0.35)", stroke: fp > 0 ? "#F59E0B" : "#334155", text: fp > 0 ? "#F59E0B" : "#94A3B8", x: 175, y: 10 },
    { label: "FN (False Negative)", val: fn, fill: fn > 0 ? "rgba(244,63,94,0.18)" : "rgba(30,41,59,0.35)", stroke: fn > 0 ? "#F43F5E" : "#334155", text: fn > 0 ? "#F43F5E" : "#94A3B8", x: 10, y: 108 },
    { label: "TN (True Negative)", val: tn, fill: "rgba(56,189,248,0.16)", stroke: "#38BDF8", text: "#38BDF8", x: 175, y: 108 },
  ];
  return `
    <svg viewBox="0 0 340 206" style="width:100%;max-height:215px;display:block">
      ${cells.map((c) => `
        <rect x="${c.x}" y="${c.y}" width="155" height="88" rx="8" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.2"></rect>
        <text x="${c.x + 12}" y="${c.y + 24}" fill="#94A3B8" font-size="10.5" font-weight="600">${c.label}</text>
        <text x="${c.x + 12}" y="${c.y + 62}" fill="${c.text}" font-size="26" font-weight="700" font-family="Cascadia Mono, Consolas, monospace">${c.val.toLocaleString()}</text>
      `).join("")}
    </svg>
  `;
}

export function renderTacticBarSvg(rows) {
  if (!rows || !rows.length) {
    return `<div class="text-muted" style="padding:20px 0;">Chưa có dữ liệu biểu đồ.</div>`;
  }
  const barH = 26;
  const h = rows.length * (barH + 8) + 12;
  return `
    <svg viewBox="0 0 460 ${h}" style="width:100%;display:block">
      ${rows.map((r, i) => {
        const y = 6 + i * (barH + 8);
        const pct = Math.max(0, Math.min(100, Number(r.pct || 0)));
        const w = Math.max(2, (pct / 100) * 230);
        const color = r.color || (pct >= 90 ? "#10B981" : pct >= 60 ? "#F59E0B" : "#F43F5E");
        return `
          <text x="4" y="${y + 16}" fill="#CBD5E1" font-size="11" font-family="Cascadia Mono, Consolas, monospace">${escapeSvg(r.label)}</text>
          <rect x="165" y="${y + 4}" width="230" height="16" rx="4" fill="#0B1018" stroke="#1E293B"></rect>
          <rect x="165" y="${y + 4}" width="${w.toFixed(1)}" height="16" rx="4" fill="${color}"></rect>
          <text x="404" y="${y + 16}" fill="${color}" font-size="11" font-weight="700" font-family="Cascadia Mono, Consolas, monospace">${pct.toFixed(1)}%</text>
        `;
      }).join("")}
    </svg>
  `;
}

function escapeSvg(str) {
  return String(str).replace(/[<>&"']/g, (m) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" }[m]));
}
