// Static file analysis: type detection, strings, entropy, PE/ELF headers and
// built-in signature rules. Nothing is executed; the file never leaves the browser.
import { hashAll, entropy } from './hash.js';
import { extractIocs } from './ioc.js';

const MAGIC = [
  [[0x4d, 0x5a], 'PE / MS-DOS executable (MZ)'],
  [[0x7f, 0x45, 0x4c, 0x46], 'ELF executable'],
  [[0xcf, 0xfa, 0xed, 0xfe], 'Mach-O 64-bit'],
  [[0xca, 0xfe, 0xba, 0xbe], 'Mach-O universal / Java class'],
  [[0x25, 0x50, 0x44, 0x46], 'PDF document'],
  [[0x50, 0x4b, 0x03, 0x04], 'ZIP archive (or OOXML / JAR / APK)'],
  [[0xd0, 0xcf, 0x11, 0xe0], 'OLE2 compound file (legacy Office / MSI)'],
  [[0x52, 0x61, 0x72, 0x21], 'RAR archive'],
  [[0x37, 0x7a, 0xbc, 0xaf], '7-Zip archive'],
  [[0x1f, 0x8b], 'GZIP archive'],
  [[0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], 'Windows shortcut (LNK)'],
  [[0x7b, 0x5c, 0x72, 0x74, 0x66], 'RTF document'],
  [[0x89, 0x50, 0x4e, 0x47], 'PNG image'],
  [[0xff, 0xd8, 0xff], 'JPEG image'],
  [[0x43, 0x44, 0x30, 0x30, 0x31], 'ISO 9660 image'],
];

export function detectType(bytes, name = '') {
  for (const [sig, label] of MAGIC) if (sig.every((b, i) => bytes[i] === b)) return label;
  if (bytes.length > 0x8006 && [0x43, 0x44, 0x30, 0x30, 0x31].every((b, i) => bytes[0x8001 + i] === b)) return 'ISO 9660 image';
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, 512)).toLowerCase();
  if (/^#!/.test(head)) return 'Script (shebang)';
  if (/<html|<script|<!doctype html/.test(head)) return 'HTML document';
  if (/<svg/.test(head)) return 'SVG image (can carry script)';
  if (/wscript|createobject\(|dim\s/.test(head) || /\.(vbs|vbe)$/i.test(name)) return 'VBScript';
  if (/powershell|invoke-|iex\s*\(|\$env:/.test(head) || /\.ps1$/i.test(name)) return 'PowerShell script';
  if (/@echo off|%comspec%/.test(head) || /\.(bat|cmd)$/i.test(name)) return 'Batch script';
  if (/\.(js|jse)$/i.test(name) || /function\s*\(|var\s+\w+\s*=|eval\(/.test(head)) return 'JavaScript';
  const printable = bytes.slice(0, 2048).filter((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)).length;
  if (printable / Math.min(bytes.length || 1, 2048) > 0.95) return 'Text';
  return 'Unknown binary data';
}

export function extractStrings(bytes, min = 5, limit = 4000) {
  const out = [];
  let cur = '';
  for (let i = 0; i < bytes.length && out.length < limit; i++) {
    const b = bytes[i];
    if (b >= 32 && b < 127) cur += String.fromCharCode(b);
    else { if (cur.length >= min) out.push(cur); cur = ''; }
  }
  if (cur.length >= min) out.push(cur);
  // UTF-16LE strings (common in Windows binaries)
  cur = '';
  for (let i = 0; i + 1 < bytes.length && out.length < limit * 1.5; i += 2) {
    const b = bytes[i];
    if (b >= 32 && b < 127 && bytes[i + 1] === 0) cur += String.fromCharCode(b);
    else { if (cur.length >= min) out.push(cur); cur = ''; }
  }
  return [...new Set(out)];
}

const SUSPICIOUS_APIS = {
  'Process injection': ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtUnmapViewOfSection', 'QueueUserAPC', 'SetThreadContext', 'NtCreateThreadEx', 'RtlCreateUserThread'],
  'Dynamic API resolution': ['GetProcAddress', 'LoadLibraryA', 'LoadLibraryW', 'LdrLoadDll'],
  'Anti-analysis': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess', 'GetTickCount', 'OutputDebugString', 'vmware', 'vbox', 'sandboxie', 'wine_get_unix_file_name'],
  'Keylogging / input capture': ['SetWindowsHookEx', 'GetAsyncKeyState', 'GetKeyboardState', 'GetForegroundWindow'],
  'Credential access': ['CredEnumerate', 'LsaRetrievePrivateData', 'CryptUnprotectData', 'lsass', 'SAM', 'mimikatz', 'sekurlsa', 'Login Data', 'logins.json'],
  'Persistence': ['CurrentVersion\\Run', 'RegSetValueEx', 'CreateService', 'schtasks', 'StartupFolder', 'Winlogon', 'WMI', '__EventFilter'],
  'Networking': ['InternetOpen', 'InternetConnect', 'HttpSendRequest', 'URLDownloadToFile', 'WinHttpOpen', 'WSAStartup', 'connect', 'socket', 'User-Agent'],
  'Crypto / ransomware': ['CryptEncrypt', 'CryptGenKey', 'BCryptEncrypt', 'vssadmin', 'delete shadows', 'wbadmin', 'bcdedit', 'recoveryenabled', '.onion', 'README', 'bitcoin', 'Your files'],
  'Execution / LOLBins': ['cmd.exe', 'powershell', 'rundll32', 'regsvr32', 'mshta', 'certutil', 'bitsadmin', 'wscript', 'cscript', 'WinExec', 'ShellExecute', 'CreateProcess', '-enc', 'FromBase64String', 'IEX', 'DownloadString'],
  'Privilege escalation': ['AdjustTokenPrivileges', 'SeDebugPrivilege', 'ImpersonateLoggedOnUser', 'DuplicateTokenEx'],
};

function scanIndicators(strings) {
  const hits = {};
  const lower = strings.map((s) => s.toLowerCase());
  for (const [cat, needles] of Object.entries(SUSPICIOUS_APIS)) {
    const found = needles.filter((n) => lower.some((s) => s.includes(n.toLowerCase())));
    if (found.length) hits[cat] = found;
  }
  return hits;
}

const MACHINES = { 0x14c: 'x86 (i386)', 0x8664: 'x64 (AMD64)', 0x1c0: 'ARM', 0xaa64: 'ARM64', 0x200: 'IA-64' };
const SUBSYS = { 1: 'Native', 2: 'Windows GUI', 3: 'Windows console', 9: 'Windows CE', 10: 'EFI application' };

export function parsePE(bytes) {
  try {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (dv.getUint16(0, true) !== 0x5a4d) return null;
    const peOff = dv.getUint32(0x3c, true);
    if (peOff + 24 > bytes.length || dv.getUint32(peOff, true) !== 0x4550) return null;
    const machine = dv.getUint16(peOff + 4, true);
    const nSections = dv.getUint16(peOff + 6, true);
    const timestamp = dv.getUint32(peOff + 8, true);
    const optSize = dv.getUint16(peOff + 20, true);
    const characteristics = dv.getUint16(peOff + 22, true);
    const opt = peOff + 24;
    const magic = dv.getUint16(opt, true);
    const is64 = magic === 0x20b;
    const entryPoint = dv.getUint32(opt + 16, true);
    const subsystem = dv.getUint16(opt + 68, true);
    const dllChars = dv.getUint16(opt + 70, true);
    const ddOff = opt + (is64 ? 112 : 96);
    const dataDir = (i) => ({ rva: dv.getUint32(ddOff + i * 8, true), size: dv.getUint32(ddOff + i * 8 + 4, true) });

    const secOff = opt + optSize;
    const sections = [];
    for (let i = 0; i < Math.min(nSections, 96); i++) {
      const o = secOff + i * 40;
      if (o + 40 > bytes.length) break;
      const name = new TextDecoder().decode(bytes.slice(o, o + 8)).replace(/\0+$/, '');
      const vsize = dv.getUint32(o + 8, true);
      const vaddr = dv.getUint32(o + 12, true);
      const rawSize = dv.getUint32(o + 16, true);
      const rawPtr = dv.getUint32(o + 20, true);
      const chars = dv.getUint32(o + 36, true);
      const end = Math.min(rawPtr + rawSize, bytes.length);
      sections.push({
        name, vaddr, vsize, rawSize, rawPtr,
        entropy: +entropy(bytes, Math.min(rawPtr, bytes.length), end).toFixed(2),
        perms: `${chars & 0x40000000 ? 'R' : '-'}${chars & 0x80000000 ? 'W' : '-'}${chars & 0x20000000 ? 'X' : '-'}`,
      });
    }
    const rvaToOff = (rva) => {
      for (const s of sections) if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) return rva - s.vaddr + s.rawPtr;
      return -1;
    };
    const cstr = (off) => {
      let s = '';
      for (let i = off; i < bytes.length && bytes[i] && s.length < 256; i++) s += String.fromCharCode(bytes[i]);
      return s;
    };

    const imports = [];
    const imp = dataDir(1);
    let impOff = imp.rva ? rvaToOff(imp.rva) : -1;
    for (let n = 0; impOff >= 0 && impOff + 20 <= bytes.length && n < 128; n++, impOff += 20) {
      const thunkRva = dv.getUint32(impOff, true) || dv.getUint32(impOff + 16, true);
      const nameRva = dv.getUint32(impOff + 12, true);
      if (!nameRva) break;
      const dll = cstr(rvaToOff(nameRva));
      const fns = [];
      let t = rvaToOff(thunkRva);
      for (let k = 0; t >= 0 && k < 400; k++) {
        if (is64) {
          if (t + 8 > bytes.length) break;
          const lo = dv.getUint32(t, true), hi = dv.getUint32(t + 4, true);
          if (!lo && !hi) break;
          if (hi & 0x80000000) fns.push(`#${lo & 0xffff}`);
          else fns.push(cstr(rvaToOff(lo) + 2));
          t += 8;
        } else {
          if (t + 4 > bytes.length) break;
          const v = dv.getUint32(t, true);
          if (!v) break;
          if (v & 0x80000000) fns.push(`#${v & 0xffff}`);
          else fns.push(cstr(rvaToOff(v) + 2));
          t += 4;
        }
      }
      imports.push({ dll, functions: fns });
    }

    const notes = [];
    const ts = new Date(timestamp * 1000);
    if (timestamp === 0 || ts.getFullYear() < 2000 || ts > new Date()) notes.push(`Suspicious compile timestamp (${timestamp ? ts.toISOString() : 'zeroed'})`);
    for (const s of sections) {
      if (s.entropy > 7.2) notes.push(`Section ${s.name || '(unnamed)'} has high entropy ${s.entropy} — likely packed or encrypted`);
      if (s.perms.includes('W') && s.perms.includes('X')) notes.push(`Section ${s.name} is writable and executable`);
      if (/^(UPX\d|\.aspack|\.adata|\.packed|\.themida|\.vmp\d|\.MPRESS\d|\.nsp\d)$/i.test(s.name)) notes.push(`Packer section name: ${s.name}`);
      if (s.rawSize === 0 && s.vsize > 0x10000) notes.push(`Section ${s.name} is empty on disk but large in memory (unpacking stub pattern)`);
    }
    const ep = sections.find((s) => entryPoint >= s.vaddr && entryPoint < s.vaddr + Math.max(s.vsize, s.rawSize));
    if (ep && !/^\.(text|code)$/i.test(ep.name)) notes.push(`Entry point is in section ${ep.name}, not .text`);
    if (imports.length && imports.reduce((n, i) => n + i.functions.length, 0) < 10) notes.push('Very few imports — typical of packed or shellcode loaders');
    if (!(dllChars & 0x40)) notes.push('ASLR (DYNAMIC_BASE) disabled');
    if (!(dllChars & 0x100)) notes.push('DEP (NX_COMPAT) disabled');
    if (dataDir(4).size) notes.push('Has an Authenticode signature block (verify it separately)');

    return {
      format: is64 ? 'PE32+' : 'PE32',
      machine: MACHINES[machine] || `0x${machine.toString(16)}`,
      isDll: !!(characteristics & 0x2000),
      subsystem: SUBSYS[subsystem] || subsystem,
      compiled: timestamp ? ts.toISOString() : 'n/a',
      entryPoint: `0x${entryPoint.toString(16)}`,
      entrySection: ep?.name || '?',
      sections,
      imports,
      signed: !!dataDir(4).size,
      notes,
    };
  } catch {
    return null;
  }
}

/** Built-in, YARA-style string rules. Small on purpose — they are hints, not verdicts. */
const RULES = [
  { name: 'UPX_packed', sev: 'medium', test: (s) => s.includes('UPX0') && s.includes('UPX1') },
  { name: 'PowerShell_encoded_command', sev: 'high', test: (s) => /powershell[^\n]{0,80}-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i.test(s) },
  { name: 'PowerShell_download_cradle', sev: 'high', test: (s) => /(downloadstring|downloadfile|invoke-webrequest|iwr|net\.webclient)[\s\S]{0,200}(iex|invoke-expression)|iex\s*\(\s*new-object/i.test(s) },
  { name: 'Shadow_copy_deletion', sev: 'high', test: (s) => /vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete/i.test(s) },
  { name: 'Mimikatz_strings', sev: 'high', test: (s) => /sekurlsa::|lsadump::|mimikatz|gentilkiwi/i.test(s) },
  { name: 'Cobalt_Strike_artifacts', sev: 'high', test: (s) => /beacon\.(dll|x64)|%c%c%c%c%c%c%c%c%cMSSE|ReflectiveLoader|\\\\\.\\pipe\\msagent_/i.test(s) },
  { name: 'Ransom_note_language', sev: 'high', test: (s) => /(your (important )?files (have been|are) encrypted|decrypt(ion)? (key|tool)|\.onion|pay(ment)? in bitcoin)/i.test(s) },
  { name: 'Office_macro_autoexec', sev: 'high', test: (s) => /(AutoOpen|Document_Open|Workbook_Open|Auto_Open)[\s\S]{0,4000}(Shell|CreateObject|WScript)/i.test(s) },
  { name: 'Script_obfuscation', sev: 'medium', test: (s) => /(String\.fromCharCode\(|chr\(\d+\)\s*&\s*chr\(|\[char\]\d+\s*\+|-join\s*\(|-bxor|unescape\(|eval\(atob)/i.test(s) },
  { name: 'LOLBin_proxy_execution', sev: 'medium', test: (s) => /(mshta|regsvr32\s+\/s\s+\/n\s+\/u\s+\/i:|rundll32[^\n]{0,60}javascript:|certutil[^\n]{0,40}-(urlcache|decode))/i.test(s) },
  { name: 'Embedded_PE', sev: 'medium', test: (s, b) => { let n = 0; for (let i = 1; i < b.length - 1; i++) if (b[i] === 0x4d && b[i + 1] === 0x5a && i + 0x40 < b.length) { const o = b[i + 0x3c] | (b[i + 0x3d] << 8); if (b[i + o] === 0x50 && b[i + o + 1] === 0x45) n++; if (n) return true; } return false; } },
  { name: 'PDF_active_content', sev: 'medium', test: (s) => /\/(JavaScript|JS|OpenAction|Launch|EmbeddedFile|AA)\b/.test(s) && s.startsWith('%PDF') },
  { name: 'Crypto_wallet_or_stealer_paths', sev: 'medium', test: (s) => /(wallet\.dat|Local State|Login Data|logins\.json|Exodus|Electrum|MetaMask|Telegram Desktop\\tdata)/i.test(s) },
  { name: 'Discord_Telegram_exfil', sev: 'medium', test: (s) => /(discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i.test(s) },
];

export async function analyzeFile(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const hashes = await hashAll(buf);
  const type = detectType(buf, file.name);
  const strings = extractStrings(buf);
  const joined = strings.join('\n');
  const iocs = extractIocs(joined, { maxPerType: 80 });
  const indicators = scanIndicators(strings);
  const asText = type.match(/script|text|html|svg|javascript|rtf|pdf/i) ? new TextDecoder().decode(buf.slice(0, 2_000_000)) : joined;
  const rules = RULES.filter((r) => { try { return r.test(asText, buf); } catch { return false; } }).map((r) => ({ name: r.name, severity: r.sev }));
  const pe = type.startsWith('PE') ? parsePE(buf) : null;

  // Entropy profile across 64 blocks, for the chart.
  const blocks = 64;
  const step = Math.max(256, Math.ceil(buf.length / blocks));
  const profile = [];
  for (let i = 0; i < buf.length; i += step) profile.push(+entropy(buf, i, Math.min(i + step, buf.length)).toFixed(2));

  let score = 0;
  score += rules.reduce((n, r) => n + (r.severity === 'high' ? 25 : 10), 0);
  score += Object.keys(indicators).length * 5;
  if (pe) score += pe.notes.filter((n) => /entropy|packer|writable and executable|unpacking|few imports/i.test(n)).length * 8;
  if (/script|LNK|HTML|SVG/i.test(type)) score += 10;

  return {
    name: file.name,
    size: buf.length,
    type,
    hashes,
    entropy: +entropy(buf).toFixed(3),
    profile,
    strings,
    interestingStrings: strings.filter((s) => /https?:|\\|\.(exe|dll|ps1|bat|vbs)|HKEY|HKLM|cmd|powershell|password|user-agent|\.onion|mozilla\/|\b\d{1,3}(\.\d{1,3}){3}\b/i.test(s)).slice(0, 150),
    iocs,
    indicators,
    rules,
    pe,
    heuristicScore: Math.min(100, score),
  };
}
