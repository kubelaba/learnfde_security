// HTML helpers for local (in-browser) analysis results.
import { esc } from '../markdown.js';
import { IOC_LABELS, lookupLinks, defang } from '../lib/ioc.js';

export const card = (title, body, extra = '') => `<section class="r-card ${extra}"><h3>${esc(title)}</h3>${body}</section>`;

export const kv = (rows) =>
  `<dl class="kv">${rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join('')}</dl>`;

export const sevBadge = (s) => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;

export const flagList = (flags) =>
  flags.length
    ? `<ul class="flags">${flags.map((f) => `<li>${sevBadge(f.severity)}<div><strong>${esc(f.title)}</strong>${f.detail ? `<span>${esc(f.detail)}</span>` : ''}</div></li>`).join('')}</ul>`
    : '<p class="muted">No heuristic flags.</p>';

export function iocTable(iocs, { links = true } = {}) {
  const entries = Object.entries(iocs);
  if (!entries.length) return '<p class="muted">No indicators found.</p>';
  return `<div class="ioc-groups">${entries
    .map(
      ([type, vals]) => `<details ${vals.length <= 12 ? 'open' : ''}><summary>${esc(IOC_LABELS[type] || type)} <span class="count">${vals.length}</span></summary>
      <ul class="ioc-list">${vals
        .slice(0, 100)
        .map(
          (v) => `<li><code title="${esc(v)}">${esc(['url', 'domain', 'ipv4'].includes(type) ? defang(v) : v)}</code>${
            links ? `<span class="links">${lookupLinks(type, v).map(([n, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join('')}</span>` : ''
          }</li>`,
        )
        .join('')}</ul></details>`,
    )
    .join('')}</div>`;
}

export function table(headers, rows, cls = '') {
  return `<div class="table-wrap ${cls}"><table><thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${c?.html ?? esc(c)}</td>`).join('')}</tr>`)
    .join('')}</tbody></table></div>`;
}

export function entropyChart(profile) {
  if (!profile.length) return '';
  const w = 560, h = 128, pad = 22, top = 8;
  const bw = (w - pad) / profile.length;
  const bars = profile
    .map((v, i) => {
      const bh = (v / 8) * (h - pad - top);
      const hot = v > 7.2 ? 'hot' : v > 6 ? 'warm' : '';
      return `<rect class="${hot}" x="${pad + i * bw + 0.5}" y="${h - pad - bh}" width="${Math.max(1, bw - 1)}" height="${bh}"><title>Block ${i + 1}: ${v}</title></rect>`;
    })
    .join('');
  const grid = [0, 2, 4, 6, 8].map((v) => {
    const y = h - pad - (v / 8) * (h - pad - top);
    return `<line x1="${pad}" x2="${w}" y1="${y}" y2="${y}"/><text x="2" y="${y + 3}">${v}</text>`;
  }).join('');
  return `<svg class="entropy-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Entropy across the file">${grid}${bars}<text x="${pad}" y="${h - 6}">start</text><text x="${w - 30}" y="${h - 6}">end</text></svg>`;
}

export function gauge(score, verdict) {
  const r = 46, c = 2 * Math.PI * r;
  const off = c * (1 - Math.max(0, Math.min(100, score)) / 100);
  return `<div class="gauge v-${esc(verdict)}">
    <svg viewBox="0 0 110 110"><circle cx="55" cy="55" r="${r}" class="g-track"/><circle cx="55" cy="55" r="${r}" class="g-val" stroke-dasharray="${c}" stroke-dashoffset="${off}"/></svg>
    <div class="g-label"><strong>${score}</strong><span>/100</span></div>
  </div>`;
}

export const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
