// Indicator-of-compromise extraction, refanging and classification.

const TLDS_FALSE_POSITIVE = /\.(exe|dll|sys|bat|ps1|vbs|js|json|log|txt|csv|xml|yml|yaml|png|jpg|gif|zip|tmp|dat|ini|cfg|conf|php|aspx?|html?|py|sh|md)$/i;

export function refang(text) {
  return text
    .replace(/hxxp(s?):\/\//gi, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]|\[at\]/gi, '@')
    .replace(/\[\/\]/g, '/');
}

export function defang(value) {
  return value.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

// Common gTLDs; any 2-letter ccTLD is also accepted. Filters out "j.doe", "obj.method" etc.
const GTLDS = new Set('com net org edu gov mil int info biz io co app dev xyz online site top club shop live cloud tech store pro name mobi asia tel travel jobs museum aero coop cat onion local lan corp internal arpa page link click download zip mov icu cyou buzz monster rest support help email services network systems solutions digital world today center agency company group global website space fun host press life news blog security microsoft google amazon apple'.split(' '));

const RE = {
  url: /\bhttps?:\/\/[^\s"'<>\]\)}]+/gi,
  email: /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  ipv6: /\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}\b/gi,
  sha256: /\b[a-f0-9]{64}\b/gi,
  sha1: /\b[a-f0-9]{40}\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
  mitre: /\bT\d{4}(?:\.\d{3})?\b/g,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi,
  btc: /\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
  registry: /\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKCR|HKU)\\[^\s"']+/gi,
  winpath: /\b[a-z]:\\(?:[^\\\s"'<>|]+\\)*[^\\\s"'<>|]+/gi,
};

export function isPrivateIp(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

const uniq = (arr) => [...new Set(arr)];

/** Extracts IOCs from free text. Returns { type: [values] } with empties removed. */
export function extractIocs(input, { maxPerType = 200 } = {}) {
  const text = refang(input);
  const out = {};
  const take = (k, re, map = (x) => x) => {
    const v = uniq((text.match(re) || []).map(map)).slice(0, maxPerType);
    if (v.length) out[k] = v;
  };
  take('url', RE.url, (u) => u.replace(/[.,;:]+$/, ''));
  take('email', RE.email, (e) => e.toLowerCase());
  take('ipv4', RE.ipv4);
  take('ipv6', RE.ipv6, (x) => x.toLowerCase());
  take('sha256', RE.sha256, (x) => x.toLowerCase());
  const sha256 = new Set(out.sha256 || []);
  take('sha1', RE.sha1, (x) => x.toLowerCase());
  if (out.sha1) out.sha1 = out.sha1.filter((h) => ![...sha256].some((s) => s.includes(h)));
  take('md5', RE.md5, (x) => x.toLowerCase());
  if (out.md5) {
    const longer = [...sha256, ...(out.sha1 || [])];
    out.md5 = out.md5.filter((h) => !longer.some((s) => s.includes(h)));
  }
  take('cve', RE.cve, (x) => x.toUpperCase());
  take('mitre', RE.mitre);
  take('registry', RE.registry);
  take('filepath', RE.winpath);
  take('btc', RE.btc);

  const emailDomains = new Set((out.email || []).map((e) => e.split('@')[1]));
  const urlHosts = new Set();
  for (const u of out.url || []) try { urlHosts.add(new URL(u).hostname.toLowerCase()); } catch {}
  const domains = uniq((text.match(RE.domain) || []).map((d) => d.toLowerCase()))
    .filter((d) => {
      const tld = d.split('.').pop();
      return !TLDS_FALSE_POSITIVE.test(d) && !/^\d+(\.\d+)+$/.test(d) && (tld.length === 2 || GTLDS.has(tld));
    });
  const allDomains = uniq([...domains, ...urlHosts, ...emailDomains]).filter((d) => !/^\d{1,3}(\.\d{1,3}){3}$/.test(d));
  if (allDomains.length) out.domain = allDomains.slice(0, maxPerType);

  for (const k of Object.keys(out)) if (!out[k].length) delete out[k];
  return out;
}

export const IOC_LABELS = {
  url: 'URLs', domain: 'Domains', ipv4: 'IPv4', ipv6: 'IPv6', email: 'Emails', md5: 'MD5', sha1: 'SHA-1',
  sha256: 'SHA-256', cve: 'CVEs', mitre: 'ATT&CK IDs', registry: 'Registry keys', filepath: 'File paths', btc: 'BTC wallets',
};

/** Links to free/open lookup services. The user opens them; nothing is sent automatically. */
export function lookupLinks(type, value) {
  const e = encodeURIComponent(value);
  switch (type) {
    case 'ipv4':
    case 'ipv6':
      return [
        ['VirusTotal', `https://www.virustotal.com/gui/ip-address/${e}`],
        ['AbuseIPDB', `https://www.abuseipdb.com/check/${e}`],
        ['Shodan', `https://www.shodan.io/host/${e}`],
        ['GreyNoise', `https://viz.greynoise.io/ip/${e}`],
        ['OTX', `https://otx.alienvault.com/indicator/ip/${e}`],
      ];
    case 'domain':
      return [
        ['VirusTotal', `https://www.virustotal.com/gui/domain/${e}`],
        ['URLscan', `https://urlscan.io/search/#domain:${e}`],
        ['OTX', `https://otx.alienvault.com/indicator/domain/${e}`],
        ['crt.sh', `https://crt.sh/?q=${e}`],
      ];
    case 'url':
      return [
        ['VirusTotal', `https://www.virustotal.com/gui/search/${encodeURIComponent(e)}`],
        ['URLhaus', `https://urlhaus.abuse.ch/browse.php?search=${e}`],
        ['URLscan', `https://urlscan.io/search/#${e}`],
      ];
    case 'md5':
    case 'sha1':
    case 'sha256':
      return [
        ['VirusTotal', `https://www.virustotal.com/gui/file/${e}`],
        ['MalwareBazaar', `https://bazaar.abuse.ch/browse.php?search=${type === 'sha256' ? 'sha256' : type}%3A${e}`],
        ['Hybrid Analysis', `https://www.hybrid-analysis.com/search?query=${e}`],
      ];
    case 'cve':
      return [
        ['NVD', `https://nvd.nist.gov/vuln/detail/${e}`],
        ['CISA KEV', `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${e}`],
      ];
    case 'mitre':
      return [['ATT&CK', `https://attack.mitre.org/techniques/${value.replace('.', '/')}/`]];
    default:
      return [];
  }
}

export function iocCount(iocs) {
  return Object.values(iocs).reduce((n, v) => n + v.length, 0);
}

export function iocsToText(iocs) {
  return Object.entries(iocs)
    .map(([k, v]) => `${IOC_LABELS[k] || k}: ${v.slice(0, 60).join(', ')}`)
    .join('\n');
}
