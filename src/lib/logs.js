// Multi-source log parsing: format detection, field flattening, timeline,
// frequency "stacking" and a handful of quick detections. Runs locally.

export const LOG_SOURCES = [
  'Auto-detect', 'Windows Security / Sysmon', 'Linux syslog / auth.log', 'Firewall / NGFW', 'Web proxy / WAF',
  'Web server (Apache/Nginx)', 'AWS CloudTrail', 'Azure / Entra ID', 'GCP audit', 'Okta / IdP', 'EDR / XDR',
  'Zeek / Suricata', 'DNS', 'Email gateway', 'Kubernetes audit', 'Other',
];

function flatten(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj ?? {})) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
    else out[key] = Array.isArray(v) ? JSON.stringify(v) : v;
  }
  return out;
}

function parseCsvLine(line) {
  const out = [];
  let cur = '', q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

function parseKv(line) {
  const out = {};
  for (const m of line.matchAll(/([\w.\-]+)=("([^"]*)"|'([^']*)'|[^\s,;]+)/g)) out[m[1]] = m[3] ?? m[4] ?? m[2];
  return out;
}

const SYSLOG = /^(?:<\d+>)?(?:\d+\s)?([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([\w\-./]+)(?:\[(\d+)\])?:\s*(.*)$/;
const APACHE = /^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) ([^"]*?) (HTTP\/[\d.]+)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/;
const CEF = /^(?:.*?)CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$/;

export function detectFormat(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim()).slice(0, 20);
  if (!lines.length) return 'empty';
  const t = text.trim();
  if (t.startsWith('[') || (t.startsWith('{') && /"Records"\s*:/.test(t.slice(0, 200)))) return 'json-array';
  if (lines.every((l) => l.trim().startsWith('{'))) return 'jsonl';
  if (lines.some((l) => CEF.test(l))) return 'cef';
  if (lines.filter((l) => APACHE.test(l)).length >= lines.length / 2) return 'access-log';
  if (lines.filter((l) => SYSLOG.test(l)).length >= lines.length / 2) return 'syslog';
  if (/<Event[\s>]/.test(t)) return 'evtx-xml';
  if (lines[0].split(',').length >= 3 && lines.slice(1, 5).every((l) => parseCsvLine(l).length === parseCsvLine(lines[0]).length)) return 'csv';
  if (lines.filter((l) => /\w+=\S/.test(l)).length >= lines.length / 2) return 'kv';
  return 'text';
}

/** Parses log text into an array of flat records. Each record keeps its raw line. */
export function parseLogs(text, limit = 20000) {
  const format = detectFormat(text);
  let records = [];
  const lines = () => text.split(/\r?\n/).filter((l) => l.trim()).slice(0, limit);
  try {
    if (format === 'json-array') {
      let data = JSON.parse(text);
      if (!Array.isArray(data)) data = data.Records || data.records || data.value || data.events || [data];
      records = data.slice(0, limit).map((o) => ({ ...flatten(o), _raw: JSON.stringify(o) }));
    } else if (format === 'jsonl') {
      records = lines().map((l) => { try { return { ...flatten(JSON.parse(l)), _raw: l }; } catch { return { message: l, _raw: l }; } });
    } else if (format === 'csv') {
      const ls = lines();
      const head = parseCsvLine(ls[0]).map((h) => h.trim());
      records = ls.slice(1).map((l) => { const v = parseCsvLine(l); const o = { _raw: l }; head.forEach((h, i) => (o[h] = v[i])); return o; });
    } else if (format === 'syslog') {
      records = lines().map((l) => {
        const m = l.match(SYSLOG);
        if (!m) return { message: l, _raw: l };
        return { timestamp: m[1], host: m[2], program: m[3], pid: m[4], message: m[5], ...parseKv(m[5]), _raw: l };
      });
    } else if (format === 'access-log') {
      records = lines().map((l) => {
        const m = l.match(APACHE);
        if (!m) return { message: l, _raw: l };
        return { src_ip: m[1], user: m[2], timestamp: m[3], method: m[4], path: m[5], status: m[7], bytes: m[8], referrer: m[9], user_agent: m[10], _raw: l };
      });
    } else if (format === 'cef') {
      records = lines().map((l) => {
        const m = l.match(CEF);
        if (!m) return { message: l, _raw: l };
        return { vendor: m[2], product: m[3], signature_id: m[5], name: m[6], severity: m[7], ...parseKv(m[8]), _raw: l };
      });
    } else if (format === 'evtx-xml') {
      records = [...text.matchAll(/<Event[\s\S]*?<\/Event>/g)].slice(0, limit).map((m) => {
        const x = m[0];
        const o = { _raw: x.replace(/\s+/g, ' ') };
        o.EventID = (x.match(/<EventID[^>]*>(\d+)</) || [])[1];
        o.TimeCreated = (x.match(/SystemTime=['"]([^'"]+)/) || [])[1];
        o.Computer = (x.match(/<Computer>([^<]+)/) || [])[1];
        o.Channel = (x.match(/<Channel>([^<]+)/) || [])[1];
        for (const d of x.matchAll(/<Data Name=['"]([^'"]+)['"]>([^<]*)</g)) o[d[1]] = d[2];
        return o;
      });
    } else {
      records = lines().map((l) => ({ message: l, ...parseKv(l), _raw: l }));
    }
  } catch (e) {
    records = lines().map((l) => ({ message: l, _raw: l }));
  }
  return { format, records };
}

const TS_KEYS = ['@timestamp', 'timestamp', 'eventTime', 'EventTime', 'TimeCreated', 'TimeGenerated', 'time', 'ts', 'date', 'published', 'createdDateTime', 'event.created', 'UtcTime', '_time', 'datetime'];

export function recordTime(r) {
  for (const k of TS_KEYS) {
    if (r[k] != null && r[k] !== '') {
      const v = r[k];
      const n = typeof v === 'number' || /^\d{10}(\.\d+)?$|^\d{13}$/.test(v) ? Number(v) : NaN;
      const d = !isNaN(n) ? new Date(n < 1e12 ? n * 1000 : n) : new Date(String(v).replace(/^(\d{2})\/(\w{3})\/(\d{4}):/, '$2 $1 $3 '));
      if (!isNaN(d)) return d;
    }
  }
  const m = (r._raw || '').match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/);
  if (m) { const d = new Date(m[0]); if (!isNaN(d)) return d; }
  return null;
}

/** Field frequency counts. Returns the most useful fields with their top and rarest values. */
export function stack(records, maxFields = 14) {
  const counts = {};
  for (const r of records) for (const [k, v] of Object.entries(r)) {
    if (k === '_raw' || v == null || v === '') continue;
    const s = String(v);
    if (s.length > 160) continue;
    (counts[k] ??= new Map()).set(s, (counts[k].get(s) || 0) + 1);
  }
  const fields = Object.entries(counts)
    .map(([field, m]) => ({ field, distinct: m.size, total: [...m.values()].reduce((a, b) => a + b, 0), values: [...m].sort((a, b) => b[1] - a[1]) }))
    // Prefer fields that are neither constant nor unique per record.
    .filter((f) => f.distinct > 1 && f.distinct < Math.max(3, f.total * 0.9))
    .sort((a, b) => b.total - a.total || a.distinct - b.distinct)
    .slice(0, maxFields)
    .map((f) => ({ field: f.field, distinct: f.distinct, top: f.values.slice(0, 5), rare: f.values.length > 5 ? f.values.slice(-3).reverse() : [] }));
  return fields;
}

const QUICK = [
  { id: 'failed-logon', title: 'Failed authentication', sev: 'medium', re: /EventID"?[:=]?\s*"?4625\b|failed password|authentication failure|invalid user|FAILED_LOGIN|"?outcome"?[:=]\s*"?(failure|FAILURE)|errorCode"?:\s*"?(50126|50053)|login failed/i },
  { id: 'success-after', title: 'Privileged / explicit logon', sev: 'medium', re: /EventID"?[:=]?\s*"?(4672|4648)\b|sudo:.*COMMAND=|ConsoleLogin/i },
  { id: 'encoded-ps', title: 'Encoded / obfuscated PowerShell', sev: 'high', re: /powershell[^\n]{0,120}\s-(e|en|enc|encodedcommand)\s|FromBase64String|IEX\s*\(|DownloadString/i },
  { id: 'lolbin', title: 'LOLBin execution', sev: 'medium', re: /\b(certutil|mshta|regsvr32|rundll32|bitsadmin|wmic|msbuild|installutil)(\.exe)?\b/i },
  { id: 'cred-dump', title: 'Credential dumping indicators', sev: 'high', re: /lsass(\.exe)?.*(dump|minidump|procdump)|sekurlsa|comsvcs\.dll.*MiniDump|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|system)/i },
  { id: 'log-clear', title: 'Log clearing / defense evasion', sev: 'high', re: /EventID"?[:=]?\s*"?(1102|104)\b|wevtutil\s+cl|Clear-EventLog|StopLogging|DeleteTrail|Set-MpPreference.*Disable/i },
  { id: 'persistence', title: 'Persistence mechanism', sev: 'medium', re: /EventID"?[:=]?\s*"?(4698|7045|4720|4732)\b|schtasks.*\/create|CurrentVersion\\{1,2}Run|crontab|systemctl enable|CreateUser|AttachUserPolicy|AddUserToGroup/i },
  { id: 'recon', title: 'Discovery / recon commands', sev: 'low', re: /\b(whoami|net\s+(user|group|localgroup)|nltest|systeminfo|ipconfig\s+\/all|adfind|bloodhound|sharphound|nmap|masscan)\b/i },
  { id: 'cloud-risk', title: 'Risky cloud API activity', sev: 'medium', re: /(PutBucketPolicy|PutBucketAcl|CreateAccessKey|DisableKey|AuthorizeSecurityGroupIngress|0\.0\.0\.0\/0|GetSecretValue|AssumeRole.*external|DeactivateMFADevice)/ },
  { id: 'web-attack', title: 'Web attack patterns', sev: 'medium', re: /(union(\s|%20)+select|<script|%3Cscript|\.\.\/\.\.\/|etc\/passwd|\$\{jndi:|\/wp-login\.php|sqlmap|nikto)/i },
  { id: 'deny', title: 'Blocked / denied traffic', sev: 'low', re: /\b(deny|denied|drop(ped)?|block(ed)?|reject(ed)?)\b/i },
];

export function quickDetections(records) {
  const out = [];
  for (const q of QUICK) {
    const hits = records.filter((r) => q.re.test(r._raw || ''));
    if (hits.length) out.push({ id: q.id, title: q.title, severity: q.sev, count: hits.length, samples: hits.slice(0, 3).map((h) => h._raw.slice(0, 300)) });
  }
  // Brute force: many failures from one source.
  const fails = records.filter((r) => QUICK[0].re.test(r._raw || ''));
  const bySrc = new Map();
  for (const r of fails) {
    const src = r.IpAddress || r.src_ip || r.sourceIPAddress || r['client.ipAddress'] || r.src || r.ipAddress || ((r._raw || '').match(/from (\d{1,3}(?:\.\d{1,3}){3})/) || [])[1];
    if (src) bySrc.set(src, (bySrc.get(src) || 0) + 1);
  }
  for (const [src, n] of bySrc) if (n >= 5) out.unshift({ id: 'bruteforce', title: `Possible brute force from ${src}`, severity: 'high', count: n, samples: [] });
  return out;
}

export function buildTimeline(records, limit = 400) {
  return records
    .map((r) => ({ t: recordTime(r), r }))
    .filter((x) => x.t)
    .sort((a, b) => a.t - b.t)
    .slice(0, limit);
}

/** Compact sample of records for an LLM prompt, within a character budget. */
export function sampleForPrompt(records, budget = 60000) {
  let out = '';
  const step = records.length * 400 > budget ? Math.ceil((records.length * 400) / budget) : 1;
  for (let i = 0; i < records.length && out.length < budget; i += step) out += (records[i]._raw || JSON.stringify(records[i])).slice(0, 600) + '\n';
  return out;
}
