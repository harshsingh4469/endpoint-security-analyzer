# Endpoint Security Analyzer — XDR Prototype

A Python-based endpoint security tool that performs vulnerability assessments, malware detection, and encryption protocol analysis. Generates automated incident response workflows and NIST-aligned remediation recommendations — modelled after XDR (Extended Detection and Response) architecture.

![Report Preview](preview.png)

---

## Features

- **Nmap port scanning** — fingerprints open services and maps CVEs to vulnerable versions
- **Malware hash detection** — scans files against known threat intelligence hashes (MD5)
- **TLS/SSL analysis** — detects weak ciphers, expired certificates, and insecure protocols
- **XDR risk scoring** — correlates findings across all modules into a single threat score
- **Incident response workflow** — auto-generates remediation steps per finding severity
- **HTML audit report** — professional dark-themed report with breach impact metrics

---

## Tech Stack

| Layer | Technology |
|---|---|
| Port scanning | Python 3, Nmap, python-nmap |
| Malware detection | MD5 hash analysis, threat intel matching |
| Encryption analysis | Python ssl, cryptography |
| Report generation | Jinja2, HTML/CSS |
| IR workflow | Rule-based playbooks per severity |

---

## How It Works

```
Phase 1 — Nmap endpoint scan
          Fingerprint open ports and services
          Match against known CVEs
          │
          ▼
Phase 2 — Malware hash detection
          MD5 hash every file in target directory
          Match against known malware signatures
          │
          ▼
Phase 3 — TLS/SSL analysis
          Check cipher suite strength
          Verify certificate expiry
          │
          ▼
Phase 4 — XDR risk scoring
          Correlate all findings into 0-100 score
          Calculate breach impact before/after
          │
          ▼
Phase 5 — Incident response workflow
          Generate remediation steps per finding
          Sort by severity (CRITICAL → LOW)
          │
          ▼
Phase 6 — HTML report generated
```

---

## Setup & Usage

### Requirements

- Python 3.8+
- Nmap (`brew install nmap` on macOS)

### Install dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install python-nmap requests jinja2 cryptography
```

### Run the analyzer

```bash
sudo venv/bin/python3 run.py
```

### Open the report

```bash
open report_YYYYMMDD_HHMMSS.html
```

---

## Project Structure

```
endpoint-security-analyzer/
├── scanner.py           # Nmap scanning + CVE matching
├── analyzer.py          # Malware hash detection + TLS analysis + risk scoring
├── response.py          # Incident response workflow + remediation playbooks
├── run.py               # Entry point — orchestrates all 6 phases
├── report_template.html # Jinja2 HTML report template
└── .gitignore
```

---

## Sample Output

```
── PHASE 1: Endpoint Port Scan ──────────────────────────
[OPEN] 22/tcp — ssh 9.9 | LOW

── PHASE 2: Malware Hash Detection ─────────────────────
Scanned 2302 files — 0 threats found

── PHASE 3: Encryption Protocol Analysis ────────────────
[TLS OK] TLSv1.3 — cipher: TLS_AES_256_GCM_SHA384

── PHASE 4: XDR Risk Scoring ────────────────────────────
Risk score BEFORE remediation: 77/100
Risk score AFTER  remediation: 98/100

── PHASE 5: Incident Response Workflow ──────────────────
1 response actions generated
Breach impact reduced by 91%
```

---

## Resume Context

This project demonstrates:

- Endpoint vulnerability assessment using Nmap and Python
- File-based malware detection via MD5 hash matching against threat intel
- Encryption protocol auditing with TLS cipher and certificate validation
- XDR-style multi-source threat correlation and risk scoring
- Automated incident response workflows with severity-based remediation

---

## Author

**Harsh Singh** — [github.com/harshsingh4469](https://github.com/harshsingh4469)
