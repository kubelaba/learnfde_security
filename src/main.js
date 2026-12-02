import './style.css';
import { MODEL, verifyKey, friendlyError } from './gemini.js';
import { store } from './store.js';
import { esc } from './markdown.js';
import { initChat, newChat, openConversation, conversations, deleteConversation, currentId, startChatWith } from './chat.js';
import { initSandbox, showSandbox } from './sandbox/index.js';

const $ = (s) => document.querySelector(s);

// ---------- API key ----------
const dialog = $('#key-dialog');
let keyWaiters = [];

function refreshKeyUi() {
  const has = !!store.getKey();
  $('#key-dot').classList.toggle('on', has);
  $('#key-label').textContent = has ? 'Gemini key connected' : 'Add Gemini API key';
}

function openKeyDialog() {
  $('#key-input').value = store.getKey();
  $('#key-input').type = 'password';
  $('#key-show').textContent = 'Show';
  $('#key-remember').checked = store.getKey() ? store.keyRemembered() : true;
  $('#key-msg').textContent = '';
  $('#key-msg').className = 'form-msg';
  dialog.showModal();
  setTimeout(() => $('#key-input').focus(), 30);
}

function resolveWaiters(key) {
  keyWaiters.forEach((r) => r(key));
  keyWaiters = [];
}

/** Returns the key, prompting for one first if needed. Resolves '' if the user cancels. */
function requireKey() {
  const k = store.getKey();
  if (k) return Promise.resolve(k);
  openKeyDialog();
  return new Promise((r) => keyWaiters.push(r));
}

$('#model-name').textContent = MODEL;
$('#settings-btn').onclick = openKeyDialog;
$('#key-show').onclick = () => {
  const i = $('#key-input');
  i.type = i.type === 'password' ? 'text' : 'password';
  $('#key-show').textContent = i.type === 'password' ? 'Show' : 'Hide';
};
$('#key-cancel').onclick = () => dialog.close();
dialog.addEventListener('close', () => resolveWaiters(store.getKey()));
$('#key-clear').onclick = () => {
  store.setKey('');
  $('#key-input').value = '';
  refreshKeyUi();
  $('#key-msg').textContent = 'Key removed from this browser.';
  $('#key-msg').className = 'form-msg';
};
$('#key-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const key = $('#key-input').value.trim();
  const msg = $('#key-msg');
  if (!key) {
    msg.textContent = 'Paste your API key first.';
    msg.className = 'form-msg bad';
    return;
  }
  const btn = $('#key-save');
  btn.disabled = true;
  btn.textContent = 'Verifying…';
  msg.className = 'form-msg';
  msg.textContent = '';
  try {
    await verifyKey(key);
    store.setKey(key, $('#key-remember').checked);
    refreshKeyUi();
    dialog.close();
  } catch (err) {
    const text = friendlyError(err);
    // A key that works but can't see model metadata is still worth saving.
    if (/not available|not found/i.test(text)) {
      store.setKey(key, $('#key-remember').checked);
      refreshKeyUi();
      msg.textContent = `Saved, but: ${text}`;
      msg.className = 'form-msg warn';
    } else {
      msg.textContent = text;
      msg.className = 'form-msg bad';
    }
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save & verify';
  }
});

// ---------- theme ----------
$('#theme-btn').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  store.setTheme(next);
};

// ---------- sidebar ----------
const app = $('#app');
const closeSidebar = () => app.classList.remove('sidebar-open');
$('#open-sidebar').onclick = () => app.classList.add('sidebar-open');
$('#close-sidebar').onclick = closeSidebar;
$('#scrim').onclick = closeSidebar;
$('#new-chat').onclick = () => {
  closeSidebar();
  if (location.hash !== '#/chat') location.hash = '#/chat';
  newChat();
};

function renderRecents() {
  const list = conversations();
  const cur = currentId();
  $('#recents').innerHTML = list.length
    ? list.map((c) => `<li class="${c.id === cur && location.hash.startsWith('#/chat') ? 'active' : ''}">
        <a href="#/chat/${c.id}" title="${esc(c.title)}">${esc(c.title)}</a>
        <button class="del" data-del="${c.id}" aria-label="Delete conversation" title="Delete">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>
        </button>
      </li>`).join('')
    : '<li class="empty muted">No conversations yet</li>';
}
$('#recents').addEventListener('click', (e) => {
  const d = e.target.closest('[data-del]');
  if (d) {
    e.preventDefault();
    if (confirm('Delete this conversation?')) deleteConversation(d.dataset.del);
    return;
  }
  if (e.target.closest('a')) closeSidebar();
});

// ---------- router ----------
function route() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const view = parts[0] === 'sandbox' ? 'sandbox' : 'chat';
  $('#view-chat').hidden = view !== 'chat';
  $('#view-sandbox').hidden = view !== 'sandbox';
  document.querySelectorAll('[data-nav]').forEach((a) => a.classList.toggle('active', a.dataset.nav === view));
  if (view === 'sandbox') showSandbox(parts.slice(1));
  else if (parts[1]) openConversation(parts[1]);
  else if (!document.querySelector('#view-chat .chat') || conversations().some((c) => c.id === currentId())) newChat();
  renderRecents();
  closeSidebar();
}

initChat({ getKey: store.getKey, requireKey, onChange: renderRecents });
initSandbox({
  getKey: store.getKey,
  requireKey,
  onChange: renderRecents,
  discuss: (opts) => startChatWith(opts),
});
refreshKeyUi();
window.addEventListener('hashchange', route);
route();
if (!store.getKey()) openKeyDialog();
