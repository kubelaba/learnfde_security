// Browser-only persistence. The API key lives in localStorage (or only in
// sessionStorage if the user unticks "remember"), never in source or a server.
const K = { key: 'sg.apiKey', convs: 'sg.conversations', reports: 'sg.reports', theme: 'sg.theme', search: 'sg.search' };

const read = (k, fallback) => {
  try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : fallback; } catch { return fallback; }
};
const write = (k, v) => {
  try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { console.warn('Storage full', e); }
};

export const store = {
  getKey: () => sessionStorage.getItem(K.key) || localStorage.getItem(K.key) || '',
  setKey(key, remember) {
    localStorage.removeItem(K.key);
    sessionStorage.removeItem(K.key);
    if (key) (remember ? localStorage : sessionStorage).setItem(K.key, key);
  },
  keyRemembered: () => !!localStorage.getItem(K.key),

  conversations: () => read(K.convs, []),
  saveConversations(list) {
    // Keep the 40 most recent and cap attachment text so storage doesn't overflow.
    write(K.convs, list.slice(0, 40));
  },

  reports: () => read(K.reports, []),
  saveReports: (list) => write(K.reports, list.slice(0, 30)),

  theme: () => localStorage.getItem(K.theme),
  setTheme: (t) => localStorage.setItem(K.theme, t),
  search: () => localStorage.getItem(K.search) === '1',
  setSearch: (on) => localStorage.setItem(K.search, on ? '1' : '0'),
};

export const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
