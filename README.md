# 🛡️ Wazuh v5.0.0 Endpoint Security & SOC Detection Lab

![Wazuh Version](https://img.shields.io/badge/Wazuh-v5.0.0-005571?style=flat-square&logo=wazuh)
![Target OS](https://img.shields.io/badge/Ubuntu_Server-26.04_LTS-E95420?style=flat-square&logo=ubuntu)
![Schema](https://img.shields.io/badge/Data_Schema-ECS-005571?style=flat-square)
![Focus](https://img.shields.io/badge/Role-SOC_Analyst_%7C_Blue_Team-blue?style=flat-square)

## 📌 Overview

Repositori ini mendokumentasikan pembangunan dan pengujian lab **Security Operations Center (SOC)** dan **Endpoint Detection & Response (EDR)** menggunakan **Wazuh v5.0.0** pada lingkungan **Ubuntu Server 26.04 LTS (`Resolute Raccoon`)**. 

Berbeda dengan seri Wazuh v4.x, versi **5.0.0** mengadopsi **Elastic Common Schema (ECS)** secara penuh dan memindahkan penyimpanan telemetri ke indeks terstruktur OpenSearch (`wazuh-events-v5*`). Lab ini berfokus pada alur kerja *triage* SOC L1–L2 yang realistis: mulai dari *system hardening*, deteksi anomali integritas file berbasis `auditd` (`whodata`), respons karantina malware otomatis, hingga investigasi serangan aplikasi web.

---

## 🏗️ Lab Architecture

| Komponen | Spesifikasi / Peran | Detail Teknis |
| :--- | :--- | :--- |
| **SIEM & XDR Server** | Wazuh Manager, Indexer & Dashboard (`v5.0.0`) | Mengelola *stateful inventory*, korelasi deteksi, dan pencarian forensik ECS. |
| **Monitored Endpoint** | `Ubuntu-Server-01` (Ubuntu 26.04.1 LTS) | Menjalankan `wazuh-agent v5.0.0`, Nginx Web Server, `auditd`, UFW, dan ClamAV daemon. |
| **Log & Event Pipeline** | `wazuh-events-v5*` & `wazuh-states-*` | Pemisahan *data stream* antara telemetri aktivitas sistem dan temuan kerentanan/SCA. |

---

## 📂 Lab Modules & Documentation

| Modul | Fokus Keamanan | Hasil Utama & Artefak |
| :--- | :--- | :--- |
| **[01. System Hardening & Vulnerability Management](./docs/01-hardening-sca-vuln.md)** | Security Configuration Assessment (CIS Benchmark) & CVE Inventory | Skor kepatuhan **CIS Ubuntu 26.04 LTS Benchmark** meningkat dari **49.618%** (`130 Passed`) menjadi **54.962%** (`144 Passed`) melalui remediasi SSH, UFW, `sysctl`, dan hak akses *cron*. |
| **[02. Real-Time FIM & ClamAV Auto-Quarantine](./docs/02-fim-clamav-defense.md)** | File Integrity Monitoring (`whodata`) & Automated Malware Containment | Pelacakan siklus hidup *webshell* hingga tingkat proses (`auditd`) serta isolasi otomatis sampel EICAR ke `/var/quarantine/` menggunakan `inotifywait` + `clamdscan`. |
| **[03. Web Attack Detection & ECS Log Triage](./docs/03-web-attack-detection.md)** | Nginx Log Monitoring,
