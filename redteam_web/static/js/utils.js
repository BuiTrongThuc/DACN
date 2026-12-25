export function esc(str) {
  return String(str ?? "").replace(/[<>&"']/g, (m) => ({
    "<": "&lt;",
    ">": "&gt;",
    "&": "&amp;",
    '"': "&quot;",
    "'": "&#39;",
  }[m]));
}

export function highlightXml(xml) {
  const escaped = esc(xml);
  return escaped.replace(
    /(&lt;\/?)([\w:.-]+)([^&]*?)(\/?&gt;)/g,
    (_m, open, tag, attrs, close) => {
      const coloredAttrs = attrs.replace(
        /([\w:.-]+)=(&quot;.*?&quot;)/g,
        '<span class="xml-attr">$1</span>=<span class="xml-val">$2</span>',
      );
      return `<span class="xml-tag">${open}${tag}</span>${coloredAttrs}<span class="xml-tag">${close}</span>`;
    },
  );
}

export function badgeForStatus(status) {
  const s = String(status || "waiting").toLowerCase();
  return `<span class="badge badge-${esc(s)}">${esc(s)}</span>`;
}
