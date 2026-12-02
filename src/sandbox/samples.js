// Synthetic demo data for each sandbox module. All indicators are fictional or
// use documentation ranges (RFC 5737 IPs, example domains).

export const SAMPLE_EMAIL = `Return-Path: <billing@m1crosoft-support.co>
Received: from mail.m1crosoft-support.co (unknown [203.0.113.45])
	by mx.example.com (Postfix) with ESMTP id 4F2A1C0123
	for <jane.doe@example.com>; Mon, 30 Nov 2026 08:14:02 +0000 (UTC)
Received: from localhost (localhost [127.0.0.1])
	by mail.m1crosoft-support.co with SMTP; Mon, 30 Nov 2026 08:13:58 +0000
Authentication-Results: mx.example.com;
	spf=softfail smtp.mailfrom=m1crosoft-support.co;
	dkim=none;
	dmarc=fail header.from=microsoft.com
From: "Microsoft 365 <security@microsoft.com>" <billing@m1crosoft-support.co>
Reply-To: account-verify@protonmail.example
To: jane.doe@example.com
Subject: =?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgd2lsbCBiZSBzdXNwZW5kZWQ=?=
Date: Mon, 30 Nov 2026 08:13:55 +0000
Message-ID: <20261130081355.12345@m1crosoft-support.co>
X-Mailer: PHPMailer 6.1.4
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 7bit

<html><body>
<p>Dear user,</p>
<p>We detected unusual sign-in activity on your account. Your password expires today and your account will be suspended within 24 hours.</p>
<p>Please <a href="https://login-microsoftonline.secure-verify.workers.dev/auth?u=jane.doe">https://login.microsoftonline.com/verify</a> immediately to confirm your identity.</p>
<p>Invoice for your subscription is attached.</p>
<p>Microsoft 365 Security Team</p>
</body></html>

--b1
Content-Type: application/octet-stream; name="Invoice_Nov2026.html"
Content-Disposition: attachment; filename="Invoice_Nov2026.html"
Content-Transfer-Encoding: base64

PGh0bWw+PHNjcmlwdD5sb2NhdGlvbj0naHR0cHM6Ly8xOTguNTEuMTAwLjIzL2NvbGxlY3QucGhwJzwvc2NyaXB0PjwvaHRtbD4=
--b1--
`;

export const SAMPLE_IOCS = `EDR alert 4471 on host FIN-LT-0231 (user: j.doe)
Process: C:\\Users\\j.doe\\AppData\\Roaming\\svch0st.exe
SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
MD5: 5d41402abc4b2a76b9719d911017c592
Outbound connections: 198.51.100.23:443, 203.0.113.77:8080
DNS: update-cdn-sync[.]com, hxxps://cdn.update-cdn-sync[.]com/gate.php
Persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater
Related: CVE-2023-23397 exploitation suspected, technique T1566.001
Internal peers: 10.20.4.15, 10.20.4.33`;

export const SAMPLE_IR = `Incident: Possible ransomware precursor activity — Finance segment
Reported: 2026-11-30 09:40 UTC by SOC L1 (EDR alert + user report)

Observations so far:
- 08:14 user j.doe (Finance) clicked link in phishing email (Microsoft 365 lure), entered credentials.
- 08:31 Entra ID sign-in for j.doe from 203.0.113.45 (new country), MFA push approved.
- 08:52 New inbox rule created on j.doe mailbox: move messages containing "invoice" to RSS Feeds.
- 09:05 On FIN-LT-0231: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...
- 09:07 svch0st.exe written to %APPDATA%, Run key persistence added.
- 09:12 Beaconing every 60s to 198.51.100.23:443.
- 09:25 AdFind.exe executed; nltest /dclist:corp.example.com
- 09:33 SMB connections from FIN-LT-0231 to 14 hosts in Finance VLAN, failed logons on 9 of them.
- 09:38 EDR blocked rundll32 comsvcs.dll MiniDump against lsass on FIN-LT-0231.

Environment: ~1,200 endpoints, hybrid AD + Entra ID, M365 E5, CrowdStrike-like EDR, Palo Alto firewalls, Splunk SIEM. Backups: Veeam, last good backup 2026-11-29 22:00.`;

export const SAMPLE_HUNT_LOGS = `{"@timestamp":"2026-11-30T09:05:11Z","host":"FIN-LT-0231","user":"j.doe","event.code":"1","process.name":"powershell.exe","process.parent.name":"outlook.exe","process.command_line":"powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"}
{"@timestamp":"2026-11-30T09:07:40Z","host":"FIN-LT-0231","user":"j.doe","event.code":"13","registry.path":"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Updater","registry.value":"C:\\\\Users\\\\j.doe\\\\AppData\\\\Roaming\\\\svch0st.exe"}
{"@timestamp":"2026-11-30T09:12:00Z","host":"FIN-LT-0231","event.code":"3","process.name":"svch0st.exe","destination.ip":"198.51.100.23","destination.port":443}
{"@timestamp":"2026-11-30T09:13:00Z","host":"FIN-LT-0231","event.code":"3","process.name":"svch0st.exe","destination.ip":"198.51.100.23","destination.port":443}
{"@timestamp":"2026-11-30T09:14:00Z","host":"FIN-LT-0231","event.code":"3","process.name":"svch0st.exe","destination.ip":"198.51.100.23","destination.port":443}
{"@timestamp":"2026-11-30T09:15:01Z","host":"FIN-LT-0231","event.code":"3","process.name":"svch0st.exe","destination.ip":"198.51.100.23","destination.port":443}
{"@timestamp":"2026-11-30T09:10:22Z","host":"FIN-LT-0187","user":"a.smith","event.code":"1","process.name":"chrome.exe","process.parent.name":"explorer.exe","process.command_line":"chrome.exe"}
{"@timestamp":"2026-11-30T09:11:02Z","host":"FIN-LT-0190","user":"b.khan","event.code":"1","process.name":"excel.exe","process.parent.name":"explorer.exe","process.command_line":"excel.exe Q4.xlsx"}
{"@timestamp":"2026-11-30T09:25:13Z","host":"FIN-LT-0231","user":"j.doe","event.code":"1","process.name":"AdFind.exe","process.parent.name":"cmd.exe","process.command_line":"AdFind.exe -f (objectcategory=computer)"}
{"@timestamp":"2026-11-30T09:25:50Z","host":"FIN-LT-0231","user":"j.doe","event.code":"1","process.name":"nltest.exe","process.parent.name":"cmd.exe","process.command_line":"nltest /dclist:corp.example.com"}
{"@timestamp":"2026-11-30T09:38:02Z","host":"FIN-LT-0231","user":"j.doe","event.code":"1","process.name":"rundll32.exe","process.parent.name":"powershell.exe","process.command_line":"rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 712 C:\\\\Users\\\\Public\\\\l.dmp full"}
{"@timestamp":"2026-11-30T09:40:10Z","host":"FIN-LT-0187","user":"a.smith","event.code":"1","process.name":"teams.exe","process.parent.name":"explorer.exe","process.command_line":"teams.exe"}`;

export const SAMPLE_ALERT = `{
  "alert_id": "a-77120",
  "rule_name": "Suspicious Sign-in followed by Inbox Rule Creation",
  "severity": "medium",
  "source": "Microsoft Defender for Cloud Apps",
  "created": "2026-11-30T08:53:10Z",
  "user": "jane.doe@example.com",
  "signin": { "ip": "203.0.113.45", "country": "NL", "asn": "AS64500 ExampleHost B.V.", "user_agent": "python-requests/2.31", "mfa": "push approved", "previous_countries_30d": ["US"] },
  "inbox_rule": { "name": "..", "conditions": "subject or body contains 'invoice','payment'", "action": "MoveToFolder: RSS Feeds", "markAsRead": true },
  "related_alerts_24h": 2,
  "asset_criticality": "high (Finance AP)"
}`;

export const SAMPLE_DETECTION = `Detect credential dumping of LSASS via comsvcs.dll MiniDump (rundll32) and via procdump. Log sources: Sysmon (Event ID 1 and 10) and Microsoft Defender for Endpoint DeviceProcessEvents. We use Splunk and Microsoft Sentinel.`;

export const SAMPLE_ROI = {
  analysts: 8,
  hourlyCost: 75,
  alertsPerDay: 420,
  fpRate: 82,
  minutesPerAlert: 6,
  toolSpend: 640000,
  incidentsPerYear: 6,
  costPerIncident: 380000,
  mttrHours: 72,
  tools: `SIEM (Splunk, 400 GB/day) — $310k
EDR (CrowdStrike-like) — $180k
Email security gateway — $60k
Vulnerability scanner — $45k
SOAR (barely used) — $45k`,
};

export const SAMPLE_SCRIPT = `' Synthetic training sample (inert)
Sub AutoOpen()
  Dim s
  s = "powershell -nop -w hidden -enc " & "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
  Set o = CreateObject("WScript.Shell")
  ' o.Run s, 0  (disabled)
  u = "hxxp://198.51.100.23/payload.bin"
  k = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
End Sub`;
