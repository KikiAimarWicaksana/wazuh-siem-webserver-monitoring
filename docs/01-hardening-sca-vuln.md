# 🛡️ Module 01: System Hardening (SCA) & Vulnerability Management

## 🎯 Tujuan
1. Mengevaluasi postur keamanan awal `Ubuntu-Server-01` terhadap standar **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** menggunakan modul **Configuration Assessment (SCA)**.
2. Mengidentifikasi paparan kerentanan paket perangkat lunak dan kernel melalui modul **Vulnerability Detection**.
3. Menerapkan remediasi *hardening* sistem dan memverifikasi peningkatan skor kepatuhan secara terukur.

---

## 📊 1. Baseline Assessment (Sebelum Hardening)

Pemindaian awal terhadap 279 aturan pemeriksaan (*checks*) pada kebijakan **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** menghasilkan postur awal sebagai berikut:

* **Passed:** `130` checks
* **Failed:** `132` checks
* **Not Applicable:** `17` checks
* **Compliance Score:** **`49.618%`**

![SCA Baseline Before](../evidence/01-sca-baseline-before.png)

### Inventaris Kerentanan (Vulnerability Detection)
Modul **Vulnerability Detection** memetakan paket terinstal pada `Ubuntu-Server-01` terhadap basis data CVE dan menemukan total **9,890** temuan kerentanan (`190 Critical`, `2,783 High`, `2,790 Medium`, `512 Low`), dengan paket kernel `linux-image-unsigned-7.0.0-30-generic` dan `linux-image-7.0.0-48-generic` sebagai penyumbang kerentanan terbesar yang memerlukan jadwal *kernel patching*.

![Vulnerability Inventory](../evidence/01-vulnerability-inventory.png)

---

## 🔧 2. Langkah Remediasi & System Hardening

Berdasarkan temuan gagal (*Failed checks*) pada laporan SCA, dilakukan beberapa langkah *hardening* aman pada sisi host tanpa mengganggu ketersediaan layanan SSH dan Nginx:

### A. Aktivasi Host Firewall (UFW)
Mengaktifkan `ufw` sebagai utilitas firewall terpusat dengan kebijakan membatasi akses masuk hanya pada layanan yang diizinkan (`OpenSSH` dan `Nginx Full`):
```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw --force enable
