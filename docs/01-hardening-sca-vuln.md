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
```

### B. Menonaktifkan Layanan Automatic Error Reporting (`apport`)

Mencegah kebocoran informasi sistem melalui *crash dump* otomatis ke pihak eksternal:

```bash
sudo sed -i 's/enabled=1/enabled=0/g' /etc/default/apport
sudo systemctl stop apport.service && sudo systemctl disable apport.service
```

### C. Hardening Konfigurasi SSH (`/etc/ssh/sshd_config`)

Menonaktifkan login langsung sebagai root, membatasi percobaan autentikasi, serta mengatur *session timeout* dan pencatatan log mendetail:

```bash
sudo tee -a /etc/ssh/sshd_config > /dev/null << 'EOF'

# CIS Hardening Parameters
PermitRootLogin no
MaxAuthTries 4
X11Forwarding no
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE
EOF
sudo sshd -t && sudo systemctl reload ssh
```

### D. Hardening Parameter Kernel Jaringan (`sysctl`) & Hak Akses Cron

Menonaktifkan penerimaan *ICMP redirects* untuk mencegah manipulasi tabel routing, mengaktifkan *TCP SYN cookies*, serta memperketat izin akses direktori penjadwalan tugas (`cron`):

```bash
sudo tee /etc/sysctl.d/99-cis-network.conf > /dev/null << 'EOF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
EOF
sudo sysctl --system

sudo chmod 600 /etc/crontab /etc/ssh/sshd_config
sudo chmod 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
```

---

## 📈 Hasil Verifikasi (Setelah Hardening)

Setelah layanan `wazuh-agent` menjalankan pemindaian ulang SCA, skor kepatuhan CIS Benchmark meningkat:

| Metrik Evaluasi | Sebelum Hardening | Sesudah Hardening | Selisih |
|---|---:|---:|---:|
| Passed Checks | 130 | 144 | +14 |
| Failed Checks | 132 | 118 | -14 |
| Not Applicable | 17 | 17 | 0 |
| **Skor Kepatuhan** | **49.618%** | **54.962%** | **+5.344%** |

### Kontrol CIS yang Berhasil Dipulihkan (Failed → Passed)

| ID | Kontrol |
|---|---|
| 41545 | Ensure Automatic Error Reporting is not enabled |
| 41612 | Ensure icmp redirects are not accepted |
| 41622 | Ensure ufw service is enabled |
| 41640 | Ensure permissions on `/etc/ssh/sshd_config` are configured |
| 41646 | Ensure sshd `ClientAliveInterval` and `ClientAliveCountMax` are configured |
| 41653 | Ensure sshd `LogLevel` is configured |
| 41655 | Ensure sshd `MaxAuthTries` is configured |
| 41659 | Ensure sshd `PermitRootLogin` is disabled |
| 41594 – 41599 | Ensure permissions on `/etc/crontab`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly`, and `/etc/cron.d` are configured |
