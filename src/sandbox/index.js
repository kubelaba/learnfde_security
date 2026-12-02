import { MODULES, ROI_FIELDS, moduleById } from './modules.js';
import { gauge, sevBadge, card } from './ui.js';
import { expertById } from '../experts.js';
import { generateJson, friendlyError, REPORT_SCHEMA, MODEL } from '../gemini.js';
import { renderMarkdown, enableCopyButtons, esc } from '../markdown.js';
import { store, uid } from '../store.js';

let ctx; // { getKey, requireKey, discuss }
let reports = store.reports();
const values = {}; // per-module draft input values
let running = null;

const root = () => document.getElementById('view-sandbox');
const VERDICT_LABEL = { malicious: 'Malicious', suspicious: 'Suspicious', benign: 'Clean / benign', informational: 'Informational' };

export function initSandbox(context) {
  ctx = context;
  enableCopyButtons(root());
}

export function showSandbox(route = []) {
  if (route[0] === 'report') return showReport(route[1]);
  if (route[0] && moduleById(route[0])) return showModule(moduleById(route[0]));
  showLanding();
}

function showLanding() {
  root().innerHTML = `
    <div class="page">
      <header class="page-head">
        <h1 class="serif">Sandbox</h1>
        <p class="muted">An open-source analysis lab that runs in your browser. Each module first runs local, deterministic analysis — parsing, hashing, IOC extraction, header and log analysis — and nothing is uploaded or executed. Then a specialist builds a sandbox-style report on top of those findings.</p>
      </header>
      <div class="module-grid">
        ${MODULES.map((m) => {
          const ex = expertById(m.expert);
          return `<a class="module-card" href="#/sandbox/${m.id}" style="--h:${ex.hue}">
            <span class="module-icon">${m.icon}</span>
            <strong>${esc(m.title)}</strong>
            <span class="muted">${esc(m.blurb)}</span>
            <span class="module-expert">${ex.icon}${esc(ex.name)}</span>
          </a>`;
        }).join('')}
      </div>
      ${reports.length ? `
        <h2 class="section-title">Recent analyses</h2>
        <ul class="report-list">
          ${reports.map((r) => `<li><a href="#/sandbox/report/${r.id}">
            <span class="verdict-dot v-${esc(r.ai?.verdict || 'none')}"></span>
            <span class="rl-title">${esc(r.ai?.title || r.label)}</span>
            <span class="muted">${esc(moduleById(r.module)?.title || r.module)} · ${new Date(r.created).toLocaleString()}</span>
            <span class="rl-score">${r.ai ? r.ai.score : '—'}</span>
          </a></li>`).join('')}
        </ul>
        <button class="ghost-btn small" id="clear-reports">Clear history</button>` : ''}
    </div>`;
  document.getElementById('clear-reports')?.addEventListener('click', () => {
    if (!confirm('Delete all saved sandbox reports?')) return;
    reports = [];
    store.saveReports(reports);
    showLanding();
  });
}

function fieldHtml(m, f, v) {
  const val = esc(v[f.id] ?? '');
  if (f.type === 'input') return `<label class="field"><span>${esc(f.label)}</span><input data-f="${f.id}" value="${val}" placeholder="${esc(f.placeholder || '')}" /></label>`;
  return `<label class="field"><span>${esc(f.label)}</span><textarea data-f="${f.id}" class="${f.small ? 'small' : ''}" spellcheck="false" placeholder="${esc(f.placeholder || '')}">${val}</textarea></label>`;
}

function showModule(m) {
  const v = (values[m.id] ??= {});
  const ex = expertById(m.expert);
  root().innerHTML = `
    <div class="page wide">
      <a class="back" href="#/sandbox">← Sandbox</a>
      <header class="page-head row">
        <span class="module-icon big" style="--h:${ex.hue}">${m.icon}</span>
        <div>
          <h1 class="serif">${esc(m.title)}</h1>
          <p class="muted">${esc(m.blurb)}</p>
        </div>
      </header>
      <div class="lab">
        <form class="lab-input" id="lab-form">
          ${m.roi ? `<div class="roi-grid">${ROI_FIELDS.map(([id, label]) => `<label class="field"><span>${esc(label)}</span><input type="number" min="0" step="any" data-f="${id}" value="${esc(v[id] ?? '')}" /></label>`).join('')}</div>` : ''}
          ${m.fields.map((f) => fieldHtml(m, f, v)).join('')}
          ${m.file ? `
            <div class="dropzone" id="dropzone">
              <input type="file" id="lab-file" hidden ${m.file.accept && m.file.accept !== '*' ? `accept="${esc(m.file.accept)}"` : ''} />
              <button type="button" class="ghost-btn" id="lab-file-btn">${esc(m.file.label)}</button>
              <span class="muted" id="file-name">${v.file ? esc(v.file.name) : 'or drop a file here'}</span>
              ${v.file ? '<button type="button" class="chip-x" id="file-clear" aria-label="Remove file">×</button>' : ''}
              ${m.file.note ? `<p class="tiny muted">${esc(m.file.note)}</p>` : ''}
            </div>` : ''}
          <div class="lab-actions">
            <button type="button" class="ghost-btn" id="sample-btn">Load sample</button>
            <label class="check" title="Let the expert use Google Search for current threat intel"><input type="checkbox" id="lab-search" ${(v.search ?? m.search) ? 'checked' : ''} /> Web search</label>
            <span class="spacer"></span>
            <button type="submit" class="primary-btn" id="run-btn">Analyze</button>
          </div>
          <p class="tiny muted">Report by <strong>${esc(ex.name)}</strong> using <code>${MODEL}</code>.</p>
        </form>
        <div class="lab-output" id="lab-output">
          <div class="empty-state">
            <div class="empty-icon">${m.icon}</div>
            <p>Results appear here. Try <strong>Load sample</strong> to see a demo.</p>
          </div>
        </div>
      </div>
    </div>`;

  const form = document.getElementById('lab-form');
  form.addEventListener('input', (e) => {
    const f = e.target.dataset?.f;
    if (f) v[f] = e.target.value;
    if (e.target.id === 'lab-search') v.search = e.target.checked;
  });
  document.getElementById('sample-btn').onclick = () => {
    Object.assign(v, m.sample());
    v.file = null;
    showModule(m);
  };
  if (m.file) {
    const input = document.getElementById('lab-file');
    const take = async (file) => {
      if (!file) return;
      if (m.file.target === 'binary') v.file = file;
      else {
        if (file.size > 10 * 1024 * 1024) return alert('File too large for text analysis (10 MB max).');
        v[m.file.target] = await file.text();
      }
      showModule(m);
    };
    document.getElementById('lab-file-btn').onclick = () => input.click();
    input.onchange = () => take(input.files[0]);
    const dz = document.getElementById('dropzone');
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragging'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragging'));
    dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('dragging'); take(e.dataTransfer.files[0]); });
    document.getElementById('file-clear')?.addEventListener('click', () => { v.file = null; showModule(m); });
  }
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    run(m, v);
  });
}

async function run(m, v) {
  if (running) return;
  const out = document.getElementById('lab-output');
  const btn = document.getElementById('run-btn');
  let local;
  try {
    local = await m.local(v);
  } catch (err) {
    out.innerHTML = `<div class="alert-box">${esc(err.message || err)}</div>`;
    return;
  }
  const report = {
    id: uid(),
    module: m.id,
    label: v.file?.name || (v.text || v.hypothesis || m.title).toString().trim().split('\n')[0].slice(0, 80),
    created: Date.now(),
    localHtml: local.html.length > 400_000 ? local.html.slice(0, 400_000) : local.html,
    localScore: local.score,
    ai: null,
    sources: [],
  };
  out.innerHTML = reportHtml(report, { pending: true });
  out.scrollIntoView({ behavior: 'smooth', block: 'start' });

  const key = ctx.getKey() || (await ctx.requireKey());
  if (!key) {
    out.querySelector('.ai-slot').innerHTML = `<div class="alert-box">Add a Gemini API key to get the AI report. The local analysis above is complete.</div>`;
    return;
  }

  running = new AbortController();
  btn.disabled = true;
  btn.textContent = 'Analyzing…';
  const ex = expertById(m.expert);
  try {
    const { data, sources } = await generateJson({
      apiKey: key,
      systemInstruction: `${ex.prompt}\n\nYou are writing a sandbox analysis report for the "${m.title}" module.\n${m.instructions}\nThe report must be grounded in the supplied local analysis; do not claim to have executed or detonated anything. Today's date is ${new Date().toDateString()}.`,
      prompt: `Module: ${m.title}\nLocal heuristic score: ${local.score}/100 (simple rules; use your judgement)\n\n${local.context}`,
      schema: REPORT_SCHEMA,
      useSearch: v.search ?? m.search,
      signal: running.signal,
    });
    report.ai = data;
    report.sources = sources;
    reports.unshift(report);
    store.saveReports(reports);
    ctx.onChange?.();
  } catch (err) {
    report.error = friendlyError(err);
  } finally {
    running = null;
    btn.disabled = false;
    btn.textContent = 'Analyze';
  }
  if (location.hash === `#/sandbox/${m.id}`) {
    out.innerHTML = reportHtml(report);
    wireReport(report);
  }
}

function showReport(id) {
  const r = reports.find((x) => x.id === id);
  if (!r) return showLanding();
  const m = moduleById(r.module);
  root().innerHTML = `
    <div class="page wide">
      <a class="back" href="#/sandbox${m ? `/${m.id}` : ''}">← ${esc(m?.title || 'Sandbox')}</a>
      <div class="lab-output solo" id="lab-output">${reportHtml(r)}</div>
    </div>`;
  wireReport(r);
}

function reportHtml(r, { pending = false } = {}) {
  const m = moduleById(r.module);
  const ex = expertById(m?.expert);
  const a = r.ai;
  const aiPart = pending
    ? `<div class="ai-slot"><div class="ai-loading"><div class="thinking"><span></span><span></span><span></span></div><span><strong>${esc(ex.name)}</strong> is writing the report…</span></div></div>`
    : r.error
    ? `<div class="ai-slot"><div class="alert-box">${esc(r.error)}</div></div>`
    : a
    ? `<div class="ai-slot">
        <section class="verdict-card v-${esc(a.verdict)}">
          ${gauge(a.score, a.verdict)}
          <div class="verdict-body">
            <span class="verdict-label">${esc(VERDICT_LABEL[a.verdict] || a.verdict)} · ${esc(a.confidence)} confidence</span>
            <h2 class="serif">${esc(a.title)}</h2>
            <p>${esc(a.summary)}</p>
            <p class="tiny muted">${esc(m?.title || '')} · ${new Date(r.created).toLocaleString()} · local heuristic score ${r.localScore}</p>
          </div>
        </section>
        <div class="report-actions">
          <button class="primary-btn" data-r="discuss">Discuss with ${esc(ex.name)}</button>
          <button class="ghost-btn" data-r="md">Export Markdown</button>
          <button class="ghost-btn" data-r="json">Export JSON</button>
          <button class="ghost-btn" data-r="print">Print</button>
        </div>
        ${a.findings?.length ? card('Signatures & findings', `<ul class="flags">${a.findings.map((f) => `<li>${sevBadge(f.severity)}<div><strong>${esc(f.title)}</strong><span>${esc(f.detail)}</span></div></li>`).join('')}</ul>`) : ''}
        ${a.mitre?.length ? card('MITRE ATT&CK', `<div class="mitre">${a.mitre.map((t) => `<a class="ttp" href="https://attack.mitre.org/techniques/${esc(t.id.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer"><span class="ttp-tactic">${esc(t.tactic)}</span><strong>${esc(t.id)}</strong><span>${esc(t.name)}</span></a>`).join('')}</div>`) : ''}
        ${a.iocs?.length ? card('Indicators of compromise', `<div class="table-wrap mono"><table><thead><tr><th>Type</th><th>Value</th><th>Context</th></tr></thead><tbody>${a.iocs.map((i) => `<tr><td>${esc(i.type)}</td><td><code>${esc(i.value)}</code></td><td>${esc(i.context || '')}</td></tr>`).join('')}</tbody></table></div>`) : ''}
        ${a.recommendations?.length ? card('Recommendations', `<ol class="recs">${a.recommendations.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>`) : ''}
        ${card('Expert analysis', `<div class="prose">${renderMarkdown(a.analysis || '')}</div>`)}
        ${r.sources?.length ? card('Web sources', `<div class="sources">${r.sources.map((s, i) => `<a href="${esc(s.uri)}" target="_blank" rel="noopener noreferrer">${i + 1}. ${esc(s.title)}</a>`).join('')}</div>`) : ''}
      </div>`
    : '<div class="ai-slot"></div>';
  return `${aiPart}
    <details class="local-results" ${a ? '' : 'open'}>
      <summary><span>Local analysis</span><span class="muted tiny">deterministic · in-browser · nothing uploaded</span></summary>
      <div class="local-body">${r.localHtml}</div>
    </details>`;
}

function reportMarkdown(r) {
  const a = r.ai;
  const m = moduleById(r.module);
  return `# ${a.title}

**Module:** ${m?.title} · **Verdict:** ${a.verdict} (${a.score}/100, ${a.confidence} confidence) · **Date:** ${new Date(r.created).toISOString()}

${a.summary}

## Findings
${a.findings.map((f) => `- **[${f.severity}] ${f.title}** — ${f.detail}`).join('\n')}

## MITRE ATT&CK
${a.mitre.map((t) => `- ${t.id} ${t.name} (${t.tactic})`).join('\n')}

## Indicators
| Type | Value | Context |
|---|---|---|
${a.iocs.map((i) => `| ${i.type} | \`${i.value}\` | ${i.context || ''} |`).join('\n')}

## Recommendations
${a.recommendations.map((x, i) => `${i + 1}. ${x}`).join('\n')}

## Analysis
${a.analysis}
`;
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const el = Object.assign(document.createElement('a'), { href: url, download: name });
  el.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function wireReport(r) {
  const out = document.getElementById('lab-output');
  out.querySelectorAll('[data-r]').forEach((b) => {
    b.onclick = () => {
      const slug = (r.ai?.title || 'report').toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 50);
      if (b.dataset.r === 'md') download(`${slug}.md`, reportMarkdown(r), 'text/markdown');
      if (b.dataset.r === 'json') download(`${slug}.json`, JSON.stringify({ module: r.module, created: r.created, localScore: r.localScore, ...r.ai, sources: r.sources }, null, 2), 'application/json');
      if (b.dataset.r === 'print') window.print();
      if (b.dataset.r === 'discuss') {
        const m = moduleById(r.module);
        ctx.discuss({
          expert: m.expert,
          text: `I ran a ${m.title} analysis in the sandbox. Walk me through the report, challenge anything that looks wrong, and tell me what to do next.`,
          attachments: [{ kind: 'report', name: r.ai.title, content: reportMarkdown(r).slice(0, 60000) }],
        });
      }
    };
  });
}
