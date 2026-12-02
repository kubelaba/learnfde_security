// Raw email (.eml / RFC 5322) parsing for phishing analysis. Runs locally.
import { extractIocs } from './ioc.js';

function unfoldHeaders(raw) {
  const split = raw.replace(/\r\n/g, '\n').search(/\n\n/);
  const head = split === -1 ? raw : raw.slice(0, split);
  const body = split === -1 ? '' : raw.slice(split + 2);
  const headers = [];
  for (const line of head.replace(/\r\n/g, '\n').split('\n')) {
    if (/^\s/.test(line) && headers.length) headers[headers.length - 1].value += ' ' + line.trim();
    else {
      const i = line.indexOf(':');
      if (i > 0) headers.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() });
    }
  }
  return { headers, body };
}

function decodeWords(s) {
  // RFC 2047 encoded-words, e.g. =?UTF-8?B?...?=
  return s.replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_, cs, enc, data) => {
    try {
      let bytes;
      if (enc.toUpperCase() === 'B') bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
      else {
        const t = data.replace(/_/g, ' ').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
        bytes = Uint8Array.from(t, (c) => c.charCodeAt(0));
      }
      return new TextDecoder(cs).decode(bytes);
    } catch {
      return data;
    }
  });
}

function decodeQP(s) {
  return s.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

function decodeBodies(body) {
  // Best-effort: decode base64 / quoted-printable MIME parts so links inside are visible.
  let out = body;
  const parts = body.split(/\n--[^\n]+\n/);
  const decoded = [];
  const attachments = [];
  for (const p of parts) {
    const { headers, body: pb } = unfoldHeaders(p);
    const get = (n) => headers.find((h) => h.name.toLowerCase() === n)?.value || '';
    const cte = get('content-transfer-encoding').toLowerCase();
    const ctype = get('content-type');
    const disp = get('content-disposition');
    const fname = (disp.match(/filename\*?="?([^";]+)"?/i) || ctype.match(/name="?([^";]+)"?/i) || [])[1];
    if (fname) attachments.push({ name: decodeWords(fname), type: ctype.split(';')[0], encoding: cte || '7bit' });
    if (fname && !/^text\//i.test(ctype)) continue;
    if (cte === 'base64') {
      try { decoded.push(new TextDecoder().decode(Uint8Array.from(atob(pb.replace(/\s+/g, '')), (c) => c.charCodeAt(0)))); } catch {}
    } else if (cte === 'quoted-printable') decoded.push(decodeQP(pb));
  }
  if (decoded.length) out += '\n' + decoded.join('\n');
  return { text: out, attachments };
}

const addr = (v) => ([...v.matchAll(/<([^<>]+)>/g)].pop() || [null, v])[1].trim().toLowerCase();
const domainOf = (a) => (a.split('@')[1] || '').replace(/[>\s]/g, '');

const URGENCY = /\b(urgent|immediately|suspend(ed)?|verify your|confirm your|password|unusual (sign-?in|activity)|invoice|payment|wire transfer|gift card|account (locked|disabled)|action required|within 24 hours|click here|log ?in to|reset)\b/gi;
const RISKY_EXT = /\.(exe|scr|js|jse|vbs|vbe|wsf|hta|lnk|iso|img|vhdx?|one|html?|svg|xll|xlsm|docm|pptm|msi|bat|cmd|ps1|zip|rar|7z|cab)$/i;

/** Brand names commonly spoofed, for lookalike detection against sender/link domains. */
const BRANDS = ['microsoft', 'office365', 'outlook', 'paypal', 'apple', 'amazon', 'google', 'docusign', 'dropbox', 'netflix', 'linkedin', 'adobe', 'wellsfargo', 'chase', 'dhl', 'fedex', 'ups', 'okta', 'sharepoint'];

function lookalike(domain) {
  const d = domain.toLowerCase();
  const fold = (x) => x.replace(/0/g, 'o').replace(/[1l|]/g, 'i').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/5/g, 's');
  const norm = fold(d);
  for (const b of BRANDS) {
    if (norm.includes(fold(b)) && !d.endsWith(`${b}.com`) && !d.endsWith(`${b}.net`)) return b;
  }
  if (/xn--/.test(d)) return 'punycode/IDN';
  return null;
}

export function analyzeEmail(raw) {
  const { headers, body } = unfoldHeaders(raw);
  const get = (n) => decodeWords(headers.find((h) => h.name.toLowerCase() === n)?.value || '');
  const all = (n) => headers.filter((h) => h.name.toLowerCase() === n).map((h) => h.value);

  const from = get('from');
  const replyTo = get('reply-to');
  const returnPath = get('return-path');
  const subject = get('subject');
  const authRes = all('authentication-results').join(' ; ') + ' ' + all('arc-authentication-results').join(' ; ');
  const result = (mech) => (authRes.match(new RegExp(`${mech}=(\\w+)`, 'i')) || [])[1]?.toLowerCase() || 'none';
  const auth = { spf: result('spf'), dkim: result('dkim'), dmarc: result('dmarc') };

  const received = all('received').map((r) => {
    const fromHost = (r.match(/from\s+([^\s(]+)/i) || [])[1] || '';
    const ip = (r.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/) || r.match(/\((?:[^)]*?)(\d{1,3}(?:\.\d{1,3}){3})/) || [])[1] || '';
    const by = (r.match(/by\s+([^\s(;]+)/i) || [])[1] || '';
    const date = (r.split(';').pop() || '').trim();
    return { fromHost, ip, by, date };
  }).reverse();

  const { text: bodyText, attachments } = decodeBodies(body);
  const iocs = extractIocs(bodyText);
  const urls = iocs.url || [];
  const hrefMismatch = [];
  for (const m of bodyText.matchAll(/<a[^>]+href=["']?([^"' >]+)["']?[^>]*>([\s\S]*?)<\/a>/gi)) {
    const text = m[2].replace(/<[^>]+>/g, '').trim();
    const shown = text.match(/https?:\/\/[^\s]+|(?:[a-z0-9-]+\.)+[a-z]{2,}/i);
    try {
      const real = new URL(m[1]).hostname;
      if (shown && !shown[0].toLowerCase().includes(real.toLowerCase())) hrefMismatch.push({ shown: shown[0], real: m[1] });
    } catch {}
  }

  const fromAddr = addr(from);
  const fromDomain = domainOf(fromAddr);
  const flags = [];
  const flag = (severity, title, detail) => flags.push({ severity, title, detail });

  if (auth.spf !== 'pass') flag(auth.spf === 'fail' || auth.spf === 'softfail' ? 'high' : 'medium', `SPF ${auth.spf}`, 'Sending server is not authorized (or not checked) for the envelope domain.');
  if (auth.dkim !== 'pass') flag(auth.dkim === 'fail' ? 'high' : 'medium', `DKIM ${auth.dkim}`, 'Message signature missing or invalid.');
  if (auth.dmarc !== 'pass') flag(auth.dmarc === 'fail' ? 'high' : 'medium', `DMARC ${auth.dmarc}`, 'From domain alignment not verified.');
  if (replyTo && domainOf(addr(replyTo)) !== fromDomain) flag('high', 'Reply-To differs from From', `Replies go to ${addr(replyTo)}, not ${fromAddr}.`);
  if (returnPath && fromDomain && domainOf(addr(returnPath)) && domainOf(addr(returnPath)) !== fromDomain) flag('medium', 'Return-Path domain mismatch', `Envelope sender ${addr(returnPath)} vs From ${fromAddr}.`);
  const displayName = from.replace(/<[^>]+>/, '').replace(/"/g, '').trim();
  if (/@/.test(displayName) && displayName.toLowerCase() !== fromAddr) flag('high', 'Display name contains an address', `"${displayName}" hides the real sender ${fromAddr}.`);
  const la = lookalike(fromDomain);
  if (la) flag('high', 'Lookalike sender domain', `${fromDomain} resembles ${la}.`);
  for (const u of urls) {
    try {
      const h = new URL(u).hostname;
      const l = lookalike(h);
      if (l) flag('high', 'Lookalike link domain', `${h} resembles ${l}.`);
      if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) flag('high', 'Link to raw IP address', u);
      if (/(bit\.ly|tinyurl|t\.co|is\.gd|rb\.gy|cutt\.ly|ow\.ly|rebrand\.ly)$/i.test(h)) flag('medium', 'URL shortener', u);
      if (/(ipfs|workers\.dev|pages\.dev|web\.app|firebaseapp|glitch\.me|ngrok|r2\.dev|blob\.core\.windows\.net|herokuapp)/i.test(h)) flag('medium', 'Free hosting / dev platform link', u);
    } catch {}
  }
  for (const m of hrefMismatch.slice(0, 5)) flag('high', 'Link text does not match destination', `Shows ${m.shown}, goes to ${m.real}`);
  for (const a of attachments) if (RISKY_EXT.test(a.name)) flag('high', 'Risky attachment type', a.name);
  const urgency = [...new Set((subject + ' ' + bodyText).match(URGENCY)?.map((s) => s.toLowerCase()) || [])];
  if (urgency.length >= 2) flag('medium', 'Urgency / credential-lure language', urgency.slice(0, 8).join(', '));

  const sevScore = { high: 22, medium: 10, low: 4 };
  const score = Math.min(100, flags.reduce((s, f) => s + sevScore[f.severity], 0));

  return {
    summary: { from, fromAddr, fromDomain, replyTo, returnPath, to: get('to'), subject, date: get('date'), messageId: get('message-id'), xMailer: get('x-mailer') },
    auth,
    received,
    attachments,
    urls,
    iocs,
    flags,
    heuristicScore: score,
    bodyPreview: bodyText.replace(/<style[\s\S]*?<\/style>/gi, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 2500),
  };
}
