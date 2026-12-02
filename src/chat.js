import { EXPERTS, expertById } from './experts.js';
import { streamChat, friendlyError } from './gemini.js';
import { renderMarkdown, enableCopyButtons, esc } from './markdown.js';
import { store, uid } from './store.js';
import { parseLogs, quickDetections, stack, LOG_SOURCES, sampleForPrompt, buildTimeline } from './lib/logs.js';
import { extractIocs, iocsToText } from './lib/ioc.js';

const MAX_ATTACH_CHARS = 400_000; // read limit per file
const STORE_ATTACH_CHARS = 60_000; // what is kept in history / sent per attachment

let ctx; // { getKey, requireKey, onChange }
let convs = store.conversations();
let current = null; // conversation object
let pendingAttachments = [];
let streaming = null; // AbortController
let useSearch = store.search();

const root = () => document.getElementById('view-chat');
const greeting = () => {
  const h = new Date().getHours();
  return h < 5 ? 'Burning the midnight oil' : h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
};

export function conversations() {
  return convs;
}

function persist() {
  convs.sort((a, b) => b.updated - a.updated);
  store.saveConversations(convs);
  ctx.onChange?.();
}

function newConversation(expertId = current?.expert || 'guru') {
  return { id: uid(), title: 'New chat', expert: expertId, messages: [], updated: Date.now() };
}

export function newChat(expertId) {
  current = newConversation(expertId);
  pendingAttachments = [];
  render();
  focusComposer();
}

export function openConversation(id) {
  const c = convs.find((x) => x.id === id);
  if (!c) return newChat();
  if (current?.id !== id) pendingAttachments = [];
  current = c;
  render();
}

export function currentId() {
  return current?.id;
}

export function deleteConversation(id) {
  convs = convs.filter((c) => c.id !== id);
  persist();
  if (current?.id === id) {
    location.hash = '#/chat';
    newChat();
  }
}

/** Starts a fresh conversation pre-filled from elsewhere (e.g. a sandbox report) and sends it. */
export function startChatWith({ expert, text, attachments = [] }) {
  current = newConversation(expert);
  pendingAttachments = attachments;
  location.hash = '#/chat';
  render();
  send(text);
}

// ---------- rendering ----------

function render() {
  const el = root();
  const c = current;
  const ex = expertById(c.expert);
  const empty = c.messages.length === 0;
  el.innerHTML = `
    <div class="chat ${empty ? 'is-empty' : ''}">
      <div class="thread-scroll" id="thread-scroll">
        ${empty ? `
          <div class="hero">
            <div class="hero-mark">${ex.icon}</div>
            <h1 class="hero-title">${greeting()}, defender</h1>
            <p class="hero-sub">Review security logs from any source, investigate incidents, or pick an expert below and pivot whenever you need a different lens.</p>
          </div>` : `
          <div class="chat-title-row">
            <h2 class="chat-title" title="${esc(c.title)}">${esc(c.title)}</h2>
          </div>
          <div class="thread" id="thread"></div>`}
      </div>
      <div class="dock">
        <div class="experts" id="experts" role="toolbar" aria-label="Choose an expert">
          ${EXPERTS.map((e) => `
            <button class="expert-btn ${e.id === c.expert ? 'active' : ''}" data-expert="${e.id}" style="--h:${e.hue}" title="${esc(e.tagline)}" aria-pressed="${e.id === c.expert}">
              ${e.icon}<span>${esc(e.name)}</span>
            </button>`).join('')}
        </div>
        <form class="composer" id="composer">
          <div class="attachments" id="attachments"></div>
          <textarea id="prompt" rows="1" placeholder="Message ${esc(ex.name)}, or drop logs here…" aria-label="Message"></textarea>
          <div class="composer-bar">
            <button type="button" class="tool-btn" id="attach-btn" title="Attach log files (txt, log, json, csv, xml…)">
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21.4 11.1l-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5"/></svg>
              <span class="hide-sm">Logs</span>
            </button>
            <button type="button" class="tool-btn ${useSearch ? 'on' : ''}" id="search-btn" aria-pressed="${useSearch}" title="Ground answers with Google Search (live threat intel)">
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>
              <span class="hide-sm">Web search</span>
            </button>
            <span class="expert-pill" style="--h:${ex.hue}">${ex.icon}${esc(ex.name)}</span>
            <span class="spacer"></span>
            <button type="submit" class="send-btn" id="send-btn" aria-label="Send">
              <svg class="i-send" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg>
              <svg class="i-stop" viewBox="0 0 24 24" width="16" height="16"><rect x="5" y="5" width="14" height="14" rx="2.5" fill="currentColor"/></svg>
            </button>
          </div>
          <input type="file" id="file-input" multiple hidden accept=".log,.txt,.json,.jsonl,.ndjson,.csv,.tsv,.xml,.evtx.xml,.cef,.syslog,.conf,.yaml,.yml,.md,.eml,text/*,application/json" />
          <div class="drop-hint">Drop log files to attach</div>
        </form>
        ${empty ? `<div class="starters" id="starters">${ex.starters.map((s) => `<button class="starter" type="button">${esc(s)}</button>`).join('')}</div>` : ''}
        <p class="disclaimer">AI can make mistakes. Verify findings before acting on production systems.</p>
      </div>
    </div>`;

  if (!empty) renderThread();
  else document.getElementById('prompt').placeholder = `Ask ${ex.name} anything, or drop logs here…`;
  const bar = document.getElementById('experts');
  const active = bar.querySelector('.active');
  if (active && !empty) bar.scrollLeft = active.offsetLeft - bar.clientWidth / 2 + active.offsetWidth / 2;
  renderAttachments();
  wire();
  setStreamingUi(!!streaming);
}

function renderThread() {
  const thread = document.getElementById('thread');
  thread.innerHTML = current.messages.map(messageHtml).join('');
  scrollToBottom(true);
}

function messageHtml(m) {
  if (m.role === 'pivot') {
    const ex = expertById(m.expert);
    return `<div class="pivot" style="--h:${ex.hue}"><span>${ex.icon} Pivoted to <strong>${esc(ex.name)}</strong></span></div>`;
  }
  if (m.role === 'user') {
    return `<div class="msg user" data-id="${m.id}">
      ${m.attachments?.length ? `<div class="msg-attachments">${m.attachments.map(chipHtml).join('')}</div>` : ''}
      ${m.text ? `<div class="bubble">${esc(m.text).replace(/\n/g, '<br>')}</div>` : ''}
    </div>`;
  }
  const ex = expertById(m.expert);
  return `<div class="msg model ${m.error ? 'error' : ''}" data-id="${m.id}">
    <div class="msg-head" style="--h:${ex.hue}"><span class="avatar">${ex.icon}</span>${esc(ex.name)}</div>
    <div class="prose">${m.error ? `<p>${esc(m.error)}</p>` : m.text ? renderMarkdown(m.text) : '<div class="thinking"><span></span><span></span><span></span></div>'}</div>
    ${m.sources?.length ? `<div class="sources">${m.sources.slice(0, 8).map((s, i) => `<a href="${esc(s.uri)}" target="_blank" rel="noopener noreferrer">${i + 1}. ${esc(s.title)}</a>`).join('')}</div>` : ''}
    ${!m.pending ? `<div class="msg-actions">
      <button class="mini-btn" data-act="copy" data-id="${m.id}">Copy</button>
      <button class="mini-btn" data-act="retry" data-id="${m.id}">Retry</button>
    </div>` : ''}
  </div>`;
}

function chipHtml(a, i) {
  const removable = typeof i === 'number';
  return `<div class="chip" ${removable ? `data-i="${i}"` : ''}>
    <span class="chip-icon">${a.kind === 'report' ? 'RPT' : 'LOG'}</span>
    <span class="chip-body">
      <span class="chip-name">${esc(a.name)}</span>
      <span class="chip-meta">${a.kind === 'report' ? 'Sandbox report' : `${esc(a.format)} · ${a.records.toLocaleString()} records${a.detections ? ` · ${a.detections} flags` : ''}`}</span>
    </span>
    ${removable && a.kind !== 'report' ? `<select class="chip-source" data-i="${i}" title="Log source">${LOG_SOURCES.map((s) => `<option ${s === a.source ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select>` : a.source && a.source !== 'Auto-detect' ? `<span class="chip-meta">${esc(a.source)}</span>` : ''}
    ${removable ? `<button type="button" class="chip-x" data-x="${i}" aria-label="Remove">×</button>` : ''}
  </div>`;
}

function renderAttachments() {
  const el = document.getElementById('attachments');
  if (!el) return;
  el.innerHTML = pendingAttachments.map((a, i) => chipHtml(a, i)).join('');
  el.hidden = !pendingAttachments.length;
}

function scrollToBottom(force) {
  const sc = document.getElementById('thread-scroll');
  if (!sc) return;
  const near = sc.scrollHeight - sc.scrollTop - sc.clientHeight < 160;
  if (force || near) sc.scrollTop = sc.scrollHeight;
}

function focusComposer() {
  document.getElementById('prompt')?.focus();
}

function setStreamingUi(on) {
  const btn = document.getElementById('send-btn');
  if (!btn) return;
  btn.classList.toggle('stop', on);
  btn.setAttribute('aria-label', on ? 'Stop' : 'Send');
}

// ---------- interactions ----------

function wire() {
  const form = document.getElementById('composer');
  const ta = document.getElementById('prompt');
  const fileInput = document.getElementById('file-input');
  const autosize = () => {
    ta.style.height = 'auto';
    ta.style.height = Math.min(ta.scrollHeight, 260) + 'px';
  };
  ta.addEventListener('input', autosize);
  ta.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      form.requestSubmit();
    }
  });
  ta.addEventListener('paste', (e) => {
    const text = e.clipboardData?.getData('text') || '';
    // Large multi-line pastes become a log attachment, like pasting a file.
    if (text.length > 3000 && text.split('\n').length > 15) {
      e.preventDefault();
      addAttachment(`Pasted logs ${pendingAttachments.length + 1}`, text);
    }
  });
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (streaming) return streaming.abort();
    send(ta.value);
  });

  document.getElementById('attach-btn').onclick = () => fileInput.click();
  fileInput.onchange = () => {
    readFiles([...fileInput.files]);
    fileInput.value = '';
  };
  form.addEventListener('dragover', (e) => {
    e.preventDefault();
    form.classList.add('dragging');
  });
  form.addEventListener('dragleave', () => form.classList.remove('dragging'));
  form.addEventListener('drop', (e) => {
    e.preventDefault();
    form.classList.remove('dragging');
    readFiles([...e.dataTransfer.files]);
  });

  document.getElementById('attachments').addEventListener('click', (e) => {
    const x = e.target.closest('[data-x]');
    if (x) {
      pendingAttachments.splice(+x.dataset.x, 1);
      renderAttachments();
    }
  });
  document.getElementById('attachments').addEventListener('change', (e) => {
    const s = e.target.closest('.chip-source');
    if (s) pendingAttachments[+s.dataset.i].source = s.value;
  });

  document.getElementById('search-btn').onclick = (e) => {
    useSearch = !useSearch;
    store.setSearch(useSearch);
    e.currentTarget.classList.toggle('on', useSearch);
    e.currentTarget.setAttribute('aria-pressed', useSearch);
  };

  document.getElementById('experts').addEventListener('click', (e) => {
    const b = e.target.closest('[data-expert]');
    if (b) pivot(b.dataset.expert);
  });

  document.getElementById('starters')?.addEventListener('click', (e) => {
    const b = e.target.closest('.starter');
    if (b) send(b.textContent);
  });

  const thread = document.getElementById('thread');
  if (thread) {
    enableCopyButtons(thread);
    thread.addEventListener('click', (e) => {
      const b = e.target.closest('[data-act]');
      if (!b) return;
      const m = current.messages.find((x) => x.id === b.dataset.id);
      if (b.dataset.act === 'copy') {
        navigator.clipboard.writeText(m.text || '');
        b.textContent = 'Copied';
        setTimeout(() => (b.textContent = 'Copy'), 1200);
      } else if (b.dataset.act === 'retry') retry(m);
    });
  }
}

function pivot(expertId) {
  if (expertId === current.expert) return;
  current.expert = expertId;
  const last = current.messages[current.messages.length - 1];
  if (current.messages.length) {
    if (last?.role === 'pivot') last.expert = expertId;
    else current.messages.push({ id: uid(), role: 'pivot', expert: expertId });
    current.updated = Date.now();
    persist();
  }
  const draft = document.getElementById('prompt')?.value || '';
  render();
  const ta = document.getElementById('prompt');
  ta.value = draft;
  if (current.messages.length && !draft) {
    const ex = expertById(expertId);
    const starters = document.createElement('div');
    starters.className = 'starters';
    starters.innerHTML = `<button class="starter" type="button">Review this conversation from a ${esc(ex.name)} perspective</button>`;
    starters.onclick = (e) => e.target.closest('.starter') && send(e.target.textContent);
    document.querySelector('.dock .disclaimer').before(starters);
  }
  ta.focus();
}

async function readFiles(files) {
  for (const f of files) {
    if (f.size > 25 * 1024 * 1024) {
      toast(`${f.name} is larger than 25 MB. Trim it or filter it first.`);
      continue;
    }
    const blob = f.size > MAX_ATTACH_CHARS * 2 ? f.slice(0, MAX_ATTACH_CHARS * 2) : f;
    const text = await blob.text();
    if (/\u0000/.test(text.slice(0, 2000))) {
      toast(`${f.name} looks binary. Use Sandbox → Malware analysis for files.`);
      continue;
    }
    addAttachment(f.name, text.slice(0, MAX_ATTACH_CHARS), f.size > MAX_ATTACH_CHARS * 2);
  }
}

function addAttachment(name, text, truncated = false) {
  const { format, records } = parseLogs(text);
  const dets = quickDetections(records);
  const fields = stack(records, 8);
  const timeline = buildTimeline(records);
  const iocs = extractIocs(text.slice(0, 200_000), { maxPerType: 40 });
  const range = timeline.length ? `${timeline[0].t.toISOString()} → ${timeline[timeline.length - 1].t.toISOString()}` : 'unknown';

  const pre = [
    `Detected format: ${format}; ${records.length} records; time range: ${range}${truncated ? '; file was truncated' : ''}`,
    dets.length ? `Local quick detections:\n${dets.map((d) => `- [${d.severity}] ${d.title} ×${d.count}`).join('\n')}` : 'Local quick detections: none',
    fields.length ? `Field stacking (top values):\n${fields.map((f) => `- ${f.field} (${f.distinct} distinct): ${f.top.map(([v, n]) => `${v}×${n}`).join(', ')}`).join('\n')}` : '',
    Object.keys(iocs).length ? `Extracted indicators:\n${iocsToText(iocs)}` : '',
  ].filter(Boolean).join('\n');

  pendingAttachments.push({
    kind: 'log',
    name,
    source: 'Auto-detect',
    format,
    records: records.length,
    detections: dets.length,
    preanalysis: pre,
    content: sampleForPrompt(records, STORE_ATTACH_CHARS),
  });
  renderAttachments();
}

function attachmentPrompt(a) {
  if (a.kind === 'report') return `\n\n<sandbox_report name="${a.name}">\n${a.content}\n</sandbox_report>`;
  return `\n\n<log_file name="${a.name}" source="${a.source}">\n<local_preanalysis>\n${a.preanalysis}\n</local_preanalysis>\n<records>\n${a.content}\n</records>\n</log_file>`;
}

function buildHistory(messages) {
  const out = [];
  for (const m of messages) {
    if (m.role === 'pivot' || m.error || m.pending) continue;
    let text = m.text || '';
    if (m.role === 'user' && m.attachments?.length) {
      text = (text || 'Review the attached data.') + m.attachments.map(attachmentPrompt).join('');
    }
    if (!text) continue;
    const prev = out[out.length - 1];
    if (prev && prev.role === m.role) prev.text += '\n\n' + text;
    else out.push({ role: m.role, text });
  }
  while (out.length && out[0].role !== 'user') out.shift();
  return out;
}

async function send(raw) {
  const text = (raw || '').trim();
  if (!text && !pendingAttachments.length) return;
  if (streaming) return;
  const key = await ctx.requireKey();
  if (!key) return;

  const isNew = !convs.includes(current);
  const user = { id: uid(), role: 'user', text, attachments: pendingAttachments, expert: current.expert };
  pendingAttachments = [];
  current.messages.push(user);
  if (isNew) {
    current.title = (text || user.attachments[0]?.name || 'Log review').replace(/\s+/g, ' ').slice(0, 60);
    convs.unshift(current);
    location.hash = `#/chat/${current.id}`;
  }
  await generate(key);
}

async function retry(m) {
  if (streaming) return;
  const i = current.messages.indexOf(m);
  if (i === -1) return;
  current.messages.splice(i, 1);
  const key = await ctx.requireKey();
  if (key) generate(key);
  else render();
}

async function generate(key) {
  const ex = expertById(current.expert);
  const reply = { id: uid(), role: 'model', text: '', expert: ex.id, pending: true, sources: [] };
  const history = buildHistory(current.messages);
  current.messages.push(reply);
  current.updated = Date.now();
  persist();
  render();

  streaming = new AbortController();
  setStreamingUi(true);
  const node = () => document.querySelector(`.msg[data-id="${reply.id}"] .prose`);
  let frame = 0;
  try {
    const res = await streamChat(
      {
        apiKey: key,
        systemInstruction: `${ex.prompt}\n\nYou are currently answering as: ${ex.name}. Today's date is ${new Date().toDateString()}.`,
        history,
        useSearch,
        signal: streaming.signal,
      },
      (t) => {
        reply.text = t;
        cancelAnimationFrame(frame);
        frame = requestAnimationFrame(() => {
          const n = node();
          if (n) n.innerHTML = renderMarkdown(t);
          scrollToBottom();
        });
      },
    );
    reply.text = res.text;
    reply.sources = res.sources;
    if (!res.text) reply.error = 'The model returned an empty response. Try again or rephrase.';
  } catch (err) {
    if (streaming?.signal.aborted && reply.text) reply.text += '\n\n*— stopped —*';
    else reply.error = friendlyError(err);
  } finally {
    cancelAnimationFrame(frame);
    delete reply.pending;
    streaming = null;
    current.updated = Date.now();
    persist();
    if (convs.includes(current)) {
      const sc = document.getElementById('thread-scroll');
      const top = sc?.scrollTop;
      const draft = document.getElementById('prompt')?.value;
      render();
      const ta = document.getElementById('prompt');
      if (ta && draft) ta.value = draft;
      if (sc && top != null) scrollToBottom();
    }
  }
}

function toast(msg) {
  const t = document.createElement('div');
  t.className = 'toast';
  t.textContent = msg;
  document.body.append(t);
  setTimeout(() => t.remove(), 4000);
}

export function initChat(context) {
  ctx = context;
  current = newConversation();
}
