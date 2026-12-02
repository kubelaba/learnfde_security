// Sandbox modules. Each one runs a local, deterministic analysis first (in the
// browser, open source, nothing uploaded), then asks Gemini for an expert report
// built on those findings.
import { esc } from '../markdown.js';
import { analyzeEmail } from '../lib/email.js';
import { analyzeFile } from '../lib/binary.js';
import { extractIocs, iocsToText, iocCount, isPrivateIp } from '../lib/ioc.js';
import { parseLogs, quickDetections, stack, buildTimeline, sampleForPrompt } from '../lib/logs.js';
import { card, kv, flagList, iocTable, table, entropyChart, sevBadge, fmtBytes } from './ui.js';
import * as S from './samples.js';

const ico = (d) => `<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;

const jsonBlock = (o) => JSON.stringify(o, null, 1).slice(0, 30000);

function logsSection(text) {
  const { format, records } = parseLogs(text);
  const dets = quickDetections(records);
  const fields = stack(records, 10);
  const tl = buildTimeline(records, 60);
  let html = card('Parsed data', kv([['Detected format', format], ['Records', records.length.toLocaleString()], ['Timestamped', tl.length ? `${tl[0].t.toISOString()} → ${tl[tl.length - 1].t.toISOString()}` : 'none found']]));
  html += card('Quick detections', dets.length ? `<ul class="flags">${dets.map((d) => `<li>${sevBadge(d.severity)}<div><strong>${esc(d.title)}</strong><span>${d.count} matching record(s)</span>${d.samples.map((s) => `<code class="sample">${esc(s)}</code>`).join('')}</div></li>`).join('')}</ul>` : '<p class="muted">No built-in detections fired.</p>');
  if (fields.length) {
    html += card('Field stacking (frequency analysis)', table(['Field', 'Distinct', 'Most common', 'Rarest'], fields.map((f) => [f.field, f.distinct, f.top.slice(0, 3).map(([v, n]) => `${v} (${n})`).join(', '), f.rare.map(([v, n]) => `${v} (${n})`).join(', ')])));
  }
  if (tl.length) {
    html += card('Timeline (first 60 events)', table(['Time (UTC)', 'Event'], tl.map(({ t, r }) => [t.toISOString().replace('T', ' ').replace('.000Z', ''), (r._raw || '').slice(0, 220)]), 'mono'));
  }
  const context = `Detected format: ${format}; ${records.length} records.
Quick detections: ${dets.map((d) => `[${d.severity}] ${d.title} x${d.count}`).join('; ') || 'none'}
Field stacking: ${fields.map((f) => `${f.field}: ${f.top.map(([v, n]) => `${v}(${n})`).join(', ')}${f.rare.length ? ` | rare: ${f.rare.map(([v, n]) => `${v}(${n})`).join(', ')}` : ''}`).join('\n')}
Records (sampled):
${sampleForPrompt(records, 40000)}`;
  return { html, context, records, dets };
}

export const MODULES = [
  {
    id: 'phishing',
    title: 'Phishing',
    blurb: 'Parse raw emails: SPF/DKIM/DMARC, Received chain, spoofing, lookalike domains, link and attachment risks.',
    icon: ico('<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/><path d="M16 15l5 5"/>'),
    expert: 'cti',
    fields: [{ id: 'text', label: 'Raw email source (.eml, with full headers)', type: 'textarea', placeholder: 'Paste the full message source (Outlook: File → Properties → Internet headers, Gmail: Show original)…' }],
    file: { target: 'text', accept: '.eml,.txt,.msg', label: 'Upload .eml' },
    sample: () => ({ text: S.SAMPLE_EMAIL }),
    async local({ text }) {
      if (!text?.trim()) throw new Error('Paste an email source or upload an .eml file.');
      const r = analyzeEmail(text);
      const s = r.summary;
      let html = card('Message', kv([['Subject', s.subject], ['From', s.from], ['Reply-To', s.replyTo], ['Return-Path', s.returnPath], ['To', s.to], ['Date', s.date], ['Message-ID', s.messageId], ['X-Mailer', s.xMailer]]));
      html += card('Authentication', `<div class="auth-row">${Object.entries(r.auth).map(([k, v]) => `<span class="auth auth-${v === 'pass' ? 'ok' : v === 'none' ? 'none' : 'bad'}">${k.toUpperCase()} <strong>${esc(v)}</strong></span>`).join('')}</div>`);
      html += card('Heuristic flags', flagList(r.flags));
      if (r.received.length) html += card('Delivery path (oldest first)', table(['#', 'From host', 'IP', 'By', 'Time'], r.received.map((h, i) => [i + 1, h.fromHost, h.ip, h.by, h.date])));
      if (r.attachments.length) html += card('Attachments', table(['Name', 'Type', 'Encoding'], r.attachments.map((a) => [a.name, a.type, a.encoding])));
      html += card('Indicators', iocTable(r.iocs));
      const context = `Parsed email:
${jsonBlock({ summary: r.summary, auth: r.auth, received: r.received, attachments: r.attachments, flags: r.flags, urls: r.urls.slice(0, 40) })}
Body text preview:
${r.bodyPreview}`;
      return { html, context, score: r.heuristicScore };
    },
    instructions: `Analyse this email for phishing / BEC. Decide whether it is phishing, spam, a simulation, or legitimate. Explain the evidence (authentication, sender infrastructure, lure, links, attachments), identify the targeted brand and the attacker's goal (credential harvest, malware delivery, BEC payment fraud). In the analysis include: a user-facing explanation, SOC response steps (search & purge query for Microsoft 365 / Google Workspace, block indicators, check who clicked), and detection ideas.`,
  },
  {
    id: 'enrich',
    title: 'Alert & IOC enrichment',
    blurb: 'Extract and refang IPs, domains, URLs, hashes, CVEs from any text; classify and link to open intel sources.',
    icon: ico('<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M11 8v6M8 11h6"/>'),
    expert: 'cti',
    search: true,
    fields: [{ id: 'text', label: 'Alert, ticket, report or list of indicators', type: 'textarea', placeholder: 'Paste anything: an EDR alert, a threat report, defanged IOCs (hxxp://evil[.]com), hashes…' }],
    file: { target: 'text', accept: '.txt,.csv,.json,.log,.md', label: 'Upload text' },
    sample: () => ({ text: S.SAMPLE_IOCS }),
    async local({ text }) {
      if (!text?.trim()) throw new Error('Paste some text with indicators.');
      const iocs = extractIocs(text);
      const priv = (iocs.ipv4 || []).filter(isPrivateIp);
      const pub = (iocs.ipv4 || []).filter((ip) => !isPrivateIp(ip));
      let html = card('Summary', kv([['Indicators found', iocCount(iocs)], ['Public IPs', pub.length], ['Internal / reserved IPs', priv.join(', ') || 'none']]));
      html += card('Indicators', iocTable(iocs));
      const context = `Original text:\n${text.slice(0, 20000)}\n\nExtracted indicators:\n${iocsToText(iocs)}\nInternal/reserved IPs (not external IOCs): ${priv.join(', ') || 'none'}`;
      return { html, context, score: 0 };
    },
    instructions: `Enrich every indicator: what it likely is (C2, phishing infra, payload hash, internal asset, legitimate service), any known association with malware families, actors or campaigns (only if you are confident or the web search shows it — cite sources; otherwise say unknown), risk rating, and the recommended action (block, monitor, ignore). Put a Markdown table of indicator | type | assessment | action in the analysis. Point out which indicators are internal or likely false positives. Suggest SIEM queries to find these indicators in the environment.`,
  },
  {
    id: 'ir',
    title: 'Incident response',
    blurb: 'Turn notes and evidence into a scoped incident, timeline, containment plan and NIST 800-61 playbook.',
    icon: ico('<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>'),
    expert: 'ir',
    fields: [
      { id: 'text', label: 'What happened? (notes, alerts, observations, environment)', type: 'textarea', placeholder: 'Describe the incident: what was seen, when, which hosts/users, what tools you have…' },
      { id: 'logs', label: 'Supporting logs (optional)', type: 'textarea', small: true, placeholder: 'Paste related log lines, or upload a file…' },
    ],
    file: { target: 'logs', accept: '.log,.txt,.json,.jsonl,.csv,.xml', label: 'Upload logs' },
    sample: () => ({ text: S.SAMPLE_IR, logs: S.SAMPLE_HUNT_LOGS }),
    async local({ text, logs }) {
      if (!text?.trim() && !logs?.trim()) throw new Error('Describe the incident or paste evidence.');
      const all = `${text}\n${logs || ''}`;
      const iocs = extractIocs(all);
      let html = '';
      let context = `Incident notes:\n${text}\n`;
      if (logs?.trim()) {
        const l = logsSection(logs);
        html += l.html;
        context += `\nLog evidence analysis:\n${l.context}`;
      }
      html += card('Indicators in evidence', iocTable(iocs));
      context += `\nIndicators:\n${iocsToText(iocs)}`;
      return { html, context, score: 0 };
    },
    instructions: `Act as incident commander. In the analysis provide: incident classification and severity (with justification), a reconstructed timeline table, the likely attack chain mapped to ATT&CK, scope (affected identities, hosts, data) and what is still unknown, IMMEDIATE containment actions for the next 15 minutes / 1 hour / 24 hours (specific commands or console actions where possible), evidence to preserve and how, eradication and recovery steps, communications (who to notify, regulatory clocks such as GDPR 72h if relevant), and a lessons-learned checklist.`,
  },
  {
    id: 'hunt',
    title: 'Threat hunting',
    blurb: 'Hypothesis-driven hunts: stack and timeline your logs locally, get hunt queries in KQL, SPL, Sigma and EQL.',
    icon: ico('<circle cx="12" cy="12" r="8"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/><circle cx="12" cy="12" r="2"/>'),
    expert: 'blue',
    fields: [
      { id: 'hypothesis', label: 'Hunt hypothesis', type: 'input', placeholder: 'e.g. An attacker is using Office macros to launch encoded PowerShell and persist via Run keys' },
      { id: 'logs', label: 'Logs to hunt through (JSON, CSV, syslog, Windows XML, CEF…)', type: 'textarea', placeholder: 'Paste or upload logs from any source…' },
    ],
    file: { target: 'logs', accept: '.log,.txt,.json,.jsonl,.ndjson,.csv,.xml', label: 'Upload logs' },
    sample: () => ({ hypothesis: 'A phished Finance user is being used for hands-on-keyboard activity: encoded PowerShell from Office, Run-key persistence, C2 beaconing, AD discovery and LSASS dumping.', logs: S.SAMPLE_HUNT_LOGS }),
    async local({ hypothesis, logs }) {
      if (!hypothesis?.trim() && !logs?.trim()) throw new Error('Enter a hypothesis and/or logs.');
      let html = '';
      let context = `Hypothesis: ${hypothesis || '(none given — propose hypotheses from the data)'}\n`;
      if (logs?.trim()) {
        const l = logsSection(logs);
        html += l.html;
        context += `\n${l.context}`;
      } else html += card('No logs', '<p class="muted">No logs supplied — the report will focus on hunt design and queries.</p>');
      return { html, context, score: 0 };
    },
    instructions: `Run a structured threat hunt (PEAK / TaHiTI style). In the analysis: restate the hypothesis and the ATT&CK techniques it covers, evaluate the supplied data against it (what supports, what refutes, what is missing — cite records), list anomalies found by stacking/rarity and timing (e.g. beaconing intervals), and give ready-to-run hunt queries in KQL (Sentinel/Defender), SPL (Splunk), Sigma and Elastic EQL. Finish with required data sources and how to turn the hunt into a detection.`,
  },
  {
    id: 'malware',
    title: 'Malware analysis',
    blurb: 'Static analysis in the browser: hashes, file type, PE headers, imports, sections, entropy, strings, YARA-style rules.',
    icon: ico('<rect x="8" y="6" width="8" height="12" rx="4"/><path d="M12 6V3M8 10H4M8 14H4M16 10h4M16 14h4M9 4l1.5 2M15 4l-1.5 2"/>'),
    expert: 'malware',
    fields: [{ id: 'text', label: 'Or paste a script / macro / command line', type: 'textarea', small: true, placeholder: 'PowerShell, VBA, JavaScript, batch… (optional if you upload a file)' }],
    file: { target: 'binary', accept: '*', label: 'Upload sample', note: 'Files are read locally and never uploaded or executed. Only extracted features are sent to Gemini.' },
    sample: () => ({ text: S.SAMPLE_SCRIPT }),
    async local({ text, file }) {
      if (!file && !text?.trim()) throw new Error('Upload a file or paste a script.');
      const f = file || new File([text], 'pasted-script.txt', { type: 'text/plain' });
      if (f.size > 64 * 1024 * 1024) throw new Error('File is larger than 64 MB.');
      const r = await analyzeFile(f);
      let html = card('File', kv([['Name', r.name], ['Size', fmtBytes(r.size)], ['Type', r.type], ['MD5', `<code>${r.hashes.md5}</code>`, true], ['SHA-1', `<code>${r.hashes.sha1}</code>`, true], ['SHA-256', `<code>${r.hashes.sha256}</code>`, true], ['Entropy', `${r.entropy} / 8${r.entropy > 7.2 ? ' — likely packed, compressed or encrypted' : ''}`]]));
      html += card('Entropy profile', entropyChart(r.profile));
      html += card('Signature rules', r.rules.length ? `<ul class="flags">${r.rules.map((x) => `<li>${sevBadge(x.severity)}<div><strong>${esc(x.name)}</strong></div></li>`).join('')}</ul>` : '<p class="muted">No built-in rules matched.</p>');
      const cats = Object.entries(r.indicators);
      html += card('Capability indicators', cats.length ? table(['Capability', 'Evidence'], cats.map(([c, v]) => [c, v.join(', ')])) : '<p class="muted">None.</p>');
      if (r.pe) {
        html += card('PE header', kv([['Format', r.pe.format], ['Machine', r.pe.machine], ['Type', r.pe.isDll ? 'DLL' : 'Executable'], ['Subsystem', r.pe.subsystem], ['Compiled', r.pe.compiled], ['Entry point', `${r.pe.entryPoint} (${r.pe.entrySection})`], ['Authenticode block', r.pe.signed ? 'present' : 'absent']]) + (r.pe.notes.length ? `<ul class="notes">${r.pe.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''));
        html += card('Sections', table(['Name', 'Virtual size', 'Raw size', 'Entropy', 'Perms'], r.pe.sections.map((s) => [s.name, s.vsize, s.rawSize, { html: `<span class="${s.entropy > 7.2 ? 'hot' : ''}">${s.entropy}</span>` }, s.perms])));
        if (r.pe.imports.length) html += card('Imports', `<div class="imports">${r.pe.imports.map((i) => `<details><summary>${esc(i.dll)} <span class="count">${i.functions.length}</span></summary><p class="mono small">${esc(i.functions.join(', '))}</p></details>`).join('')}</div>`);
      }
      html += card('Indicators in strings', iocTable(r.iocs));
      html += card(`Interesting strings (${r.interestingStrings.length} of ${r.strings.length})`, `<pre class="strings">${esc(r.interestingStrings.join('\n')) || '—'}</pre>`);
      const context = `Static analysis results (sample was NOT executed):
${jsonBlock({ name: r.name, size: r.size, type: r.type, hashes: r.hashes, entropy: r.entropy, rules: r.rules, capabilities: r.indicators, pe: r.pe && { ...r.pe, imports: r.pe.imports.map((i) => `${i.dll}: ${i.functions.slice(0, 60).join(', ')}`) } })}
Indicators: ${iocsToText(r.iocs)}
Interesting strings:
${r.interestingStrings.join('\n').slice(0, 12000)}
${file ? '' : `Full pasted script:\n${text.slice(0, 30000)}`}`;
      return { html, context, score: r.heuristicScore, iocsFromLocal: r.hashes };
    },
    instructions: `Write a malware analysis report like a sandbox would. Infer the likely malware type/family (say if uncertain), capabilities, execution flow, persistence, C2/network behaviour and anti-analysis features from the static evidence. If it is a script, deobfuscate what you can and explain it step by step. Include in the analysis: a YARA rule (in a \`\`\`yara block) based on the observed strings/structure, what dynamic analysis in an isolated open-source sandbox (CAPEv2, Cuckoo, or a FLARE-VM/REMnux lab with INetSim) should look for, and detection opportunities. Do not provide any improvements to the malware.`,
  },
  {
    id: 'triage',
    title: 'Alert triage',
    blurb: 'Paste a SIEM/EDR alert: flatten fields, extract entities and get a TP/FP verdict with next investigative steps.',
    icon: ico('<path d="M3 4h18l-7 9v6l-4 2v-8L3 4z"/>'),
    expert: 'logs',
    fields: [
      { id: 'text', label: 'Alert (JSON or text)', type: 'textarea', placeholder: 'Paste the alert payload from your SIEM, EDR, CSPM, IdP…' },
      { id: 'context', label: 'Environment context (optional)', type: 'input', placeholder: 'e.g. Finance user, travels often, VPN egress 198.51.100.0/24' },
    ],
    file: { target: 'text', accept: '.json,.txt,.log', label: 'Upload alert' },
    sample: () => ({ text: S.SAMPLE_ALERT, context: 'User is a Finance AP clerk based in the US; no travel booked; company VPN egresses from US only.' }),
    async local({ text, context: envCtx }) {
      if (!text?.trim()) throw new Error('Paste an alert.');
      let flat = null;
      try {
        const o = JSON.parse(text);
        flat = {};
        (function f(obj, p) { for (const [k, v] of Object.entries(obj)) { const key = p ? `${p}.${k}` : k; if (v && typeof v === 'object' && !Array.isArray(v)) f(v, key); else flat[key] = Array.isArray(v) ? v.join(', ') : v; } })(o, '');
      } catch {}
      const iocs = extractIocs(text);
      let html = flat ? card('Alert fields', table(['Field', 'Value'], Object.entries(flat).map(([k, v]) => [k, String(v)]), 'mono')) : card('Alert', `<pre class="strings">${esc(text.slice(0, 5000))}</pre>`);
      html += card('Entities', iocTable(iocs));
      return { html, context: `Alert:\n${text.slice(0, 30000)}\n\nAnalyst-supplied context: ${envCtx || 'none'}\n\nIndicators:\n${iocsToText(iocs)}`, score: 0 };
    },
    instructions: `Triage this alert like a senior L2 analyst. Verdict meaning: malicious = true positive, suspicious = needs investigation, benign = false positive or benign true positive. In the analysis: what the alert means, evidence for and against a true positive, a triage checklist with the exact queries to run next (KQL and SPL), the decision (escalate / close / tune) with priority, and tuning advice if it looks like a false positive.`,
  },
  {
    id: 'detect',
    title: 'Detection engineering',
    blurb: 'Describe a behaviour or paste a Sigma rule: get production-ready detections, conversions, tests and tuning notes.',
    icon: ico('<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'),
    expert: 'blue',
    fields: [
      { id: 'text', label: 'Behaviour to detect, ATT&CK technique, threat report, or an existing Sigma rule to review', type: 'textarea', placeholder: 'e.g. Detect LSASS memory dumping via comsvcs.dll… or paste Sigma YAML' },
      { id: 'stack', label: 'Your stack (SIEM, EDR, log sources)', type: 'input', placeholder: 'e.g. Splunk + Sysmon, Microsoft Sentinel + MDE, Elastic' },
    ],
    file: { target: 'text', accept: '.yml,.yaml,.txt,.md', label: 'Upload rule' },
    sample: () => ({ text: S.SAMPLE_DETECTION, stack: 'Splunk (Sysmon via UF), Microsoft Sentinel with Defender for Endpoint' }),
    async local({ text, stack: st }) {
      if (!text?.trim()) throw new Error('Describe the behaviour or paste a rule.');
      let html = '';
      const isSigma = /^\s*title:/m.test(text) && /^\s*detection:/m.test(text);
      if (isSigma) {
        const checks = [
          ['title', /^title:/m], ['id (UUID)', /^id:\s*[0-9a-f-]{36}/m], ['status', /^status:/m], ['description', /^description:/m],
          ['logsource', /^logsource:/m], ['detection', /^detection:/m], ['condition', /^\s+condition:/m], ['falsepositives', /^falsepositives:/m],
          ['level', /^level:\s*(informational|low|medium|high|critical)/m], ['ATT&CK tags', /attack\.t\d{4}/i],
        ];
        html += card('Sigma lint', `<ul class="flags">${checks.map(([n, re]) => `<li>${sevBadge(re.test(text) ? 'pass' : 'medium')}<div><strong>${esc(n)}</strong><span>${re.test(text) ? 'present' : 'missing or invalid'}</span></div></li>`).join('')}</ul>`);
      }
      const ids = extractIocs(text).mitre || [];
      html += card('Input', kv([['Type', isSigma ? 'Sigma rule (review mode)' : 'Detection request'], ['ATT&CK IDs referenced', ids.join(', ') || 'none'], ['Target stack', st || 'not specified']]));
      return { html, context: `${isSigma ? 'Existing Sigma rule to review and improve' : 'Detection request'}:\n${text.slice(0, 30000)}\n\nTarget stack: ${st || 'not specified — give Sigma plus KQL and SPL'}`, score: 0 };
    },
    instructions: `Act as a detection engineer. Verdict/score here describe how severe the targeted behaviour is, not a file. In the analysis deliver: the detection logic in plain words; a complete Sigma rule (\`\`\`yaml, with a fresh UUID, ATT&CK tags, falsepositives, level); conversions for the user's stack (KQL, SPL, and/or EQL); required telemetry and audit-policy settings; known false positives and tuning/allow-listing strategy; how to test it safely (e.g. the matching Atomic Red Team test id); and severity/response guidance for the SOC. If a rule was supplied, review it, list its gaps or bypasses, and return an improved version.`,
  },
  {
    id: 'roi',
    title: 'Security ROI optimization',
    blurb: 'Model alert-fatigue cost, analyst capacity, tool spend and ROSI, then get a prioritised optimisation plan.',
    icon: ico('<path d="M3 3v18h18"/><path d="M7 15l4-4 3 3 6-7"/><path d="M16 7h4v4"/>'),
    expert: 'seceng',
    roi: true,
    fields: [{ id: 'tools', label: 'Security tools & annual cost (one per line)', type: 'textarea', small: true, placeholder: 'SIEM — $300k\nEDR — $150k…' }],
    sample: () => ({ ...S.SAMPLE_ROI }),
    async local(v) {
      const n = (k) => Math.max(0, Number(v[k]) || 0);
      const analystHoursYear = n('analysts') * 1800;
      const alertsYear = n('alertsPerDay') * 365;
      const triageHours = (alertsYear * n('minutesPerAlert')) / 60;
      const fpHours = triageHours * (n('fpRate') / 100);
      const fpCost = fpHours * n('hourlyCost');
      const capacity = analystHoursYear ? triageHours / analystHoursYear : 0;
      const ale = n('incidentsPerYear') * n('costPerIncident');
      const costPerAlert = alertsYear ? (n('toolSpend') + n('analysts') * n('hourlyCost') * 1800) / alertsYear : 0;
      // Scenario: cut FP rate by half via tuning + automation; assume 30% fewer/cheaper incidents via faster MTTR.
      const fpSaved = fpCost * 0.5;
      const aleReduction = ale * 0.3;
      const rosi = n('toolSpend') ? ((aleReduction + fpSaved - n('toolSpend') * 0.1) / (n('toolSpend') * 0.1 || 1)) : 0;
      const $ = (x) => '$' + Math.round(x).toLocaleString();
      const metrics = [
        ['Alerts per year', Math.round(alertsYear).toLocaleString()],
        ['Analyst hours needed for triage', `${Math.round(triageHours).toLocaleString()} h (${Math.round(capacity * 100)}% of team capacity)`],
        ['Hours spent on false positives', `${Math.round(fpHours).toLocaleString()} h ≈ ${$(fpCost)} / year`],
        ['Fully-loaded cost per alert', $(costPerAlert)],
        ['Annualised loss expectancy (ALE)', $(ale)],
        ['Tool spend', $(n('toolSpend'))],
        ['Scenario: halve FPs + 30% lower ALE, investing 10% of tool spend', `saves ${$(fpSaved + aleReduction)} / yr, ROSI ≈ ${rosi.toFixed(1)}×`],
      ];
      const html = card('Model', `<div class="metric-grid">${[
        ['Team capacity used by triage', `${Math.round(capacity * 100)}%`, capacity > 0.7 ? 'bad' : capacity > 0.5 ? 'warn' : 'ok'],
        ['False-positive cost', $(fpCost), fpCost > 200000 ? 'bad' : 'warn'],
        ['Cost per alert', $(costPerAlert), ''],
        ['Annual loss expectancy', $(ale), ''],
      ].map(([l, val, c]) => `<div class="metric ${c}"><span>${esc(l)}</span><strong>${esc(val)}</strong></div>`).join('')}</div>` + kv(metrics));
      const context = `Inputs: ${JSON.stringify({ ...v, tools: undefined })}
Tools and costs:
${v.tools || 'not given'}
Computed metrics:
${metrics.map(([a, b]) => `- ${a}: ${b}`).join('\n')}
MTTR: ${n('mttrHours')} hours`;
      return { html, context, score: Math.min(100, Math.round(capacity * 60 + (n('fpRate') > 70 ? 30 : n('fpRate') > 40 ? 15 : 0))) };
    },
    instructions: `Act as a security economist and SOC efficiency consultant. Verdict/score describe operational risk and waste (malicious = severe waste or risk, benign = efficient). In the analysis: interpret the metrics, show the cost model in a table, identify waste (overlapping tools, unused SOAR, noisy detections, SIEM ingest of low-value logs), and give a prioritised plan with estimated savings and effort: detection tuning, automation/SOAR playbooks, log tiering, tool consolidation, open-source alternatives (Wazuh, Security Onion, OpenSearch, TheHive, Shuffle, Velociraptor), and KPIs to track (MTTD, MTTR, FP rate, cost per alert, ATT&CK coverage). Include a short ROSI explanation with formulas.`,
  },
];

export const ROI_FIELDS = [
  ['analysts', 'SOC analysts (FTE)'],
  ['hourlyCost', 'Loaded hourly cost ($)'],
  ['alertsPerDay', 'Alerts per day'],
  ['fpRate', 'False-positive rate (%)'],
  ['minutesPerAlert', 'Minutes to triage an alert'],
  ['toolSpend', 'Annual tool spend ($)'],
  ['incidentsPerYear', 'Material incidents / year'],
  ['costPerIncident', 'Avg cost per incident ($)'],
  ['mttrHours', 'Mean time to respond (h)'],
];

export const moduleById = (id) => MODULES.find((m) => m.id === id);
