# Sentinel Guru: AI security workbench

An AI security subject-matter expert that runs in the browser. Use it to review security logs from many sources, investigate incidents, and switch between expert personas mid-conversation. It also includes an open-source sandbox with eight analysis modules.

Built with **Vite** (vanilla JS) and the **Gemini SDK** (`@google/genai`). Every chatbot and report uses `gemini-3.8-flash`.

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # static site in dist/
```

## Bring your own API key

On first load the app asks for a Gemini API key. You can create one at https://aistudio.google.com/apikey.
- The key is checked by fetching the model's metadata, which costs no tokens.
- It is stored only in your browser: in `localStorage`, or in `sessionStorage` if you untick **Remember**.
- Gemini is called directly from the browser. There is no backend.
- To change or remove the key, use the key button at the bottom of the sidebar.

## Chat with experts you can switch between

Twelve experts are available as buttons above the composer:

Security Guru · Log Analyst · Security Engineer · Incident Responder · Network Engineer · Pen Tester · Red Team · Blue Team · Threat Intel · Malware Analyst · Cloud Security · AppSec

Pressing a button switches the expert. The **whole conversation carries over**, and only the persona (the system instruction) changes. For example, the Log Analyst can find something and the Red Team can then explain how an attacker would continue. Each switch leaves a "Pivoted to …" marker in the thread.

- **Multi-source log review:** attach several log files with **Logs**, drag and drop them, or paste a large block. The app detects each file's format locally: JSON/NDJSON, CloudTrail `Records`, CSV, syslog, Apache/Nginx, CEF, Windows Event XML or key=value. You can tag each file with its source (Windows/Sysmon, firewall, Okta, CloudTrail, EDR, Zeek…).
- Before anything is sent to the model, the app runs a **local pre-analysis** on each file: quick detections (brute force, encoded PowerShell, LOLBins, credential dumping, log clearing, persistence, risky cloud API calls…), field frequency stacking, a time range and extracted IOCs. This pre-analysis goes to the model together with the records, so it can correlate across sources.
- **Web search** turns on Google Search grounding for current threat intel, and cited sources appear under each answer.
- Conversations are saved in the browser and listed under Recents.

## Sandbox (open source, in the browser)

Each module works in two steps:
1. **Local, deterministic analysis.** It runs in your browser and nothing is uploaded or executed.
2. **Expert report from Gemini**, built on those local findings, in a Joe Sandbox-style layout: verdict, a 0–100 score, signatures, MITRE ATT&CK, IOCs, recommendations and a detailed write-up. You can export it to Markdown or JSON, print it, or **Discuss** it in chat with the matching expert.

| Module | What runs locally |
|---|---|
| Phishing | .eml parsing: SPF/DKIM/DMARC, Received chain, Reply-To/Return-Path mismatch, display-name spoofing, lookalike and punycode domains, link-text vs href mismatch, URL shorteners and free hosting, risky attachments, lure language |
| Alert & IOC enrichment | Refang + extraction of IPs, domains, URLs, hashes, CVEs, ATT&CK IDs, registry keys, file paths; private-IP classification; one-click links to VirusTotal, AbuseIPDB, Shodan, GreyNoise, OTX, URLhaus, MalwareBazaar, NVD, CISA KEV |
| Incident response | Log parsing, timeline, quick detections, IOC extraction → NIST 800-61 playbook |
| Threat hunting | Field stacking (top and rarest values), timeline, detections → KQL / SPL / Sigma / EQL hunts |
| Malware analysis | MD5/SHA-1/SHA-256, magic-byte type detection, entropy and an entropy chart, ASCII + UTF-16 strings, PE header / sections / imports parsing, packer and anomaly notes, capability indicators, YARA-style rules |
| Alert triage | JSON flattening, entity extraction → TP/FP verdict and next queries |
| Detection engineering | Sigma linting, ATT&CK ID extraction → Sigma rule plus KQL/SPL/EQL, tests and tuning |
| Security ROI optimization | Alert-fatigue cost, analyst capacity, cost per alert, ALE and ROSI model → optimisation plan |

Every module has a **Load sample** button with synthetic demo data (documentation IP ranges, fictional domains).

> **About "sandbox":** this is a static analysis lab. It never executes samples. Only extracted features (hashes, strings, headers, findings) are sent to Gemini, never the file itself. For dynamic detonation, run an open-source sandbox such as [CAPEv2](https://github.com/kevoreilly/CAPEv2) in an isolated network and paste its report into chat or the triage module.

## Project layout

```
src/
  main.js            app shell, router, API-key dialog, theme, sidebar
  gemini.js          Gemini SDK wrapper (model constant, streaming chat, JSON reports)
  experts.js         the 12 expert personas and their system prompts
  chat.js            chat UI, expert pivot, log attachments
  markdown.js        safe Markdown renderer (tables, code blocks with copy)
  store.js           localStorage persistence
  lib/               local analysis engines: ioc, email, logs, binary (PE), hash
  sandbox/           module definitions, samples, report UI
```
