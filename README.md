# End-to-End Security Monitoring & Hardening for Production Web Servers (Wazuh SIEM)

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-0078D4?style=flat-square&logo=wazuh&logoColor=white)
![Ubuntu](https://img.shields.io/badge/OS-Ubuntu_Server-E95420?style=flat-square&logo=ubuntu&logoColor=white)
![ClamAV](https://img.shields.io/badge/AV-ClamAV-2E7D32?style=flat-square)
![Python](https://img.shields.io/badge/Enrichment-Flask_+_VirusTotal_API-3776AB?style=flat-square&logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Version-v1.2_Threat_Intel_Enrichment-success?style=flat-square)

## Executive Summary & Problem Statement

**Problem Statement:**
Public-facing web servers are prime targets for multi-layered attacks, ranging from OS/service misconfigurations and unpatched package vulnerabilities to HTTP injection attacks (SQLi, Path Traversal), SSH brute-force attempts, unauthorized file modifications (web defacement), and malicious file uploads (web shells). Without centralized visibility, kernel-level file auditing, automated threat intelligence enrichment, and containment mechanisms, security teams face high alert blind spots, slow incident response, and fragmented forensic telemetry.

**Solution:**
This project implements a modular, end-to-end **Security Operations (SecOps) monitoring and hardening architecture** for a production-style Linux Web Server (`Ubuntu-Server-01` running Ubuntu 26.04.1 LTS and Nginx) using **Wazuh v5.0.0 SIEM**. Built for iterative releases, the deployment combines automated compliance auditing (CIS Benchmark SCA), continuous CVE vulnerability correlation, kernel-audited File Integrity Monitoring (`whodata`) paired with automated ClamAV quarantine (`inotifywait` + `clamdscan`), Nginx attack log triage indexed under the **Wazuh Common Schema (WCS)**, automated Active Response for SSH brute-force mitigation, and real-time **VirusTotal API v3 hash enrichment** via OpenSearch Alerting webhooks and a Python Flask service.

---

## System Architecture

![Architecture Topology](architecture/topology.png)

### Data Flow & Defense Layers

1. **Preventive Hardening & Vulnerability Management:**
   - **Security Configuration Assessment (SCA):** Audits `Ubuntu-Server-01` against the CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 to remediate insecure SSH, UFW firewall, `sysctl` network parameters, and `cron` permissions (`49.618%` → `54.962%`).
   - **Vulnerability Detector:** Continuously correlates installed system packages and kernel images (`syscollector`) against Wazuh CTI CVE feeds.
2. **Real-Time Threat & Malware Detection:**
   - **File Integrity Monitoring (FIM `whodata`):** Monitors `/var/www/html` in real time using Linux `auditd`, capturing full process lineage, user attribution, and cryptographic hashes (`MD5`/`SHA1`/`SHA256`).
   - **ClamAV Auto-Quarantine Daemon:** Automatically scans newly created or modified files via `inotifywait` and isolates detected threats using `clamdscan --move=/var/quarantine`.
3. **Automated Response & Threat Intelligence Enrichment:**
   - **Active Response (`firewall-drop`):** Automatically blocks offending source IPs during SSH brute-force attacks.
   - **VirusTotal API v3 Enrichment:** OpenSearch Alerting Monitor (`monitor-fim-virustotal`) extracts newly detected SHA-256 hashes from `wazuh-states-fim-files*` and triggers a custom Flask webhook (`app.py`) with local JSON caching (`vt_cache.json`). Enriched verdicts (`malicious` / `clean_or_unknown`) and permalinks are re-indexed into `wazuh-virustotal-enrichment` for direct dashboard visibility.
4. **Centralized Telemetry & Forensic Retention:**
   - **Nginx Log Monitoring:** Ingests `/var/log/nginx/access.log` and `error.log` to detect HTTP attack vectors (SQL Injection and Path Traversal).
   - **Wazuh Common Schema (WCS) Indices:** Replaces legacy v4.x flat files (`archives.json`) with structured OpenSearch data streams (`wazuh-events-v5*`, `wazuh-states-*`, and custom `wazuh-virustotal-enrichment`) for rapid SOC triage and forensic investigation.

---

## Tech Stack & Lab Environment

| Component | Role | Specification / Version |
| :--- | :--- | :--- |
| **Wazuh SIEM Server** | Manager, Indexer & Dashboard | Ubuntu Server (All-in-One Deployment, Wazuh v5.0.0) |
| **Target Web Server** | Monitored Production Asset | Ubuntu 26.04.1 LTS + Nginx + Wazuh Agent |
| **Antivirus Engine** | Automated Malware & Web Shell Scan | ClamAV (`clamd` / `clamdscan` + `inotifywait`) |
| **Threat Intel Pipeline** | Automated Hash Enrichment | Python Flask (`app.py`), OpenSearch Alerting Webhook, VirusTotal API v3 |
| **Telemetry & Parsing** | Endpoint Monitoring & Log Format | `auditd` (`whodata` FIM), CIS Policies (SCA), WCS JSON Logging |

---

## Project Modules & Documentation

Detailed step-by-step configurations, tuning notes, and verification evidence are organized into modular guides:

- **[Module 01: System Hardening (SCA) & Vulnerability Detection](docs/01-hardening-sca-vuln.md)**
  - *Focus:* CIS Benchmark remediation, baseline score improvement (`49.618%` to `54.962%`), and CVE prioritization.
- **[Module 02: Real-Time FIM (`whodata`) & ClamAV Auto-Quarantine](docs/02-fim-clamav-defense.md)**
  - *Focus:* Kernel-audited file lifecycle monitoring on `/var/www/html`, automated malware isolation to `/var/quarantine`, and process-tree forensics.
- **[Module 03: Web Attack Detection & WCS Log Triage](docs/03-log-retention-archives.md)**
  - *Focus:* Nginx log ingestion, SQL Injection & Path Traversal attack simulation, and SOC L1 triage using Wazuh v5.0.0 WCS indices.
- **[Module 04: Automated Active Response (SSH Brute-Force Mitigation)](docs/04-active-response-ssh-bruteforce.md)**
  - *Focus:* Automated IP blocking (`iptables` / `firewall-drop`) against simulated SSH brute-force attacks.
- **[Module 05: Automated FIM Threat Intelligence Enrichment (VirusTotal Integration)](docs/05-fim-virustotal-enrichment.md)**
  - *Focus:* End-to-end automated hash lookup using OpenSearch Alerting (`Extraction Query`), custom Flask webhook (`app.py`) with local caching (`vt_cache.json`), VirusTotal API v3 integration, and re-indexing to `wazuh-virustotal-enrichment` for single-pane-of-glass dashboard triage.

---

## Repository Structure

```text
wazuh-siem-webserver-monitoring/
├── README.md                                  # Project overview, architecture & module index
├── CHANGELOG.md                               # Version history & feature upgrades
├── architecture/
│   ├── topology.drawio                        # Editable Draw.io architecture source
│   └── topology.png                           # Exported system architecture diagram
├── configs/
│   ├── agent-ossec.conf                       # Sanitised Wazuh Agent config (FIM & logcollector)
│   └── manager-ossec.conf                     # Sanitised Wazuh Manager config (Archives, Vuln, SCA)
├── docs/
│   ├── 01-hardening-sca-vuln.md
│   ├── 02-fim-clamav-defense.md
│   ├── 03-log-retention-archives.md
│   ├── 04-active-response-ssh-bruteforce.md
│   └── 05-fim-virustotal-enrichment.md
├── scripts/
│   └── app.py                                 # Flask webhook & VirusTotal enrichment service
└── evidence/                                  # Dashboard screenshots & raw JSON log samples
```
