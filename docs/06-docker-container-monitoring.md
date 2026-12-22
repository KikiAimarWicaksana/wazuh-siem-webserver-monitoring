# Modul 06: Monitoring Keamanan Docker & Container

Modul ini mendemonstrasikan cara memantau **web server (`nginx:alpine`) yang berjalan di dalam container Docker** pada `Ubuntu-Server-01` menggunakan **Wazuh v5.0.0** tanpa perlu menginstal Wazuh Agent di dalam container.

Dengan menggabungkan modul **`docker-listener`** di sisi host dan **Docker volume bind mount** untuk log container, satu Wazuh Agent di host Docker sudah dapat memantau baik aktivitas Docker Engine maupun trafik aplikasi web secara langsung.

## Arsitektur Sistem

```text
[ Kali Linux (VM Penyerang) ]
  IP: 192.168.53.131
        │
        │  HTTP Request / Payload SQLi (Port 8080)
        ▼
[ Ubuntu-Server-01 (Docker Host / Wazuh Agent v5.0.0) ]
  IP: 192.168.53.138
  ├── Container Docker: web-docker (nginx:alpine)
  │     └── /var/log/nginx/access.log  ──(bind mount)──┐
  │     └── /var/log/nginx/error.log   ──(bind mount)──┤
  │                                                    ▼
  ├── Path Log Host: /var/log/nginx-container/{access,error}.log
  ├── Docker Socket: /var/run/docker.sock
  └── Wazuh Agent (`ossec.conf`)
        ├── <wodle name="docker-listener">  (Event Docker Engine)
        └── <localfile> (format apache)     (Log Web Container)
        │
        │  Wazuh Protocol (TLS)
        ▼
[ Wazuh Manager v5.0.0 ]
  └── Wazuh Engine (Normalisasi WCS: `decoder/apache-access/0`)
        │
        │  Indexer Connector (Direct HTTPS/REST API, Port 9200)
        ▼
[ Wazuh Indexer ]
  ├── .ds-wazuh-events-v5-applications-000001
  └── .ds-wazuh-findings-v5-applications-000001
        │
        ▼
[ Wazuh Dashboard (Explore → Discover) ]
```

> **Mengapa Wazuh Agent tetap dipasang di Host?**
>
> * **Container Bersifat Sementara (*Ephemeral*):** Container dapat dibuat ulang atau dihapus kapan saja; agent di dalamnya akan kehilangan *state* dan kunci registrasi.
> * **Permukaan Serangan Minimal (*Minimal Attack Surface*):** Container aplikasi tetap ringan dan hanya menjalankan layanan utamanya.
> * **Visibilitas Terpusat:** Satu agent di host dapat memantau seluruh container dan log yang di-*mount* secara bersamaan.

## 1. Prasyarat di `Ubuntu-Server-01`

Instal Docker Engine dan Python Docker SDK yang dibutuhkan oleh modul `docker-listener`:

```bash
sudo apt update && sudo apt install -y docker.io python3-docker
sudo systemctl enable --now docker
```

Verifikasi bahwa Docker sudah berjalan:

```bash
sudo docker --version
sudo systemctl is-active docker
```

## 2. Konfigurasi `docker-listener` pada Wazuh Agent

Edit `/var/ossec/etc/ossec.conf` di `Ubuntu-Server-01` dan tambahkan blok `docker-listener` di dalam `<ossec_config>` (tepat setelah tag penutup `</wodle>` milik `syscollector`):

```xml
  <!-- Docker Listener -->
  <wodle name="docker-listener">
    <disabled>no</disabled>
    <interval>10m</interval>
    <attempts>5</attempts>
    <run_on_start>yes</run_on_start>
  </wodle>
```

Restart agent untuk menerapkan konfigurasi:

```bash
sudo systemctl restart wazuh-agent
sudo grep -i docker /var/ossec/logs/ossec.log
```

### Bukti: Konfigurasi `docker-listener`
![Konfigurasi docker-listener](/evidence/06-docker-listener-ossec-config.png)

## 3. Menjalankan Container Nginx dengan Bind Mount Log

Agar log web dari dalam container bisa dibaca oleh Wazuh Agent di host, buat direktori dan file log di host terlebih dahulu, lalu jalankan container `web-docker` menggunakan opsi bind mount `-v`:

```bash
# 1. Buat direktori dan file log di host
sudo mkdir -p /var/log/nginx-container
sudo touch /var/log/nginx-container/access.log /var/log/nginx-container/error.log
sudo chmod 644 /var/log/nginx-container/*.log

# 2. Jalankan container Nginx pada port 8080 dengan bind-mount log
sudo docker run -d --name web-docker \
  -p 8080:80 \
  -v /var/log/nginx-container/access.log:/var/log/nginx/access.log \
  -v /var/log/nginx-container/error.log:/var/log/nginx/error.log \
  nginx:alpine
```

Izinkan port `8080/tcp` jika UFW aktif di `Ubuntu-Server-01`:

```bash
sudo ufw allow 8080/tcp
```

Verifikasi container berjalan dan log tertulis ke host:

```bash
sudo docker ps
tail -n 5 /var/log/nginx-container/access.log
```

### Bukti: Status Container & Access Log di Host
![Status docker ps dan access log host](/evidence/06-docker-ps-and-access-log-host.png)

## 4. Monitoring Log Container di `ossec.conf`

Tambahkan dua blok `<localfile>` pada `/var/ossec/etc/ossec.conf` di `Ubuntu-Server-01` di bawah konfigurasi Nginx bawaan host. Menggunakan `<log_format>apache</log_format>` akan mengaktifkan decoder `apache-access` Wazuh agar seluruh field WCS terurai dengan rapi:

```xml
  <!-- Nginx bawaan Host VM (sudah ada) -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/nginx/access.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/nginx/error.log</location>
  </localfile>

  <!-- Log Nginx di dalam Docker via Bind Mount (baru) -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/nginx-container/access.log</location>
  </localfile>

  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/nginx-container/error.log</location>
  </localfile>
```

Restart Wazuh Agent dan pastikan file log baru sudah mulai dibaca:

```bash
sudo systemctl restart wazuh-agent
sudo grep "nginx-container" /var/ossec/logs/ossec.log
```

## 5. Simulasi Serangan dari Kali Linux

Dari VM eksternal **Kali Linux** (`192.168.53.131`), kirim simulasi serangan *SQL Injection* ke web server Nginx di dalam container pada `Ubuntu-Server-01` (`192.168.53.138:8080`):

```bash
# Simulasi SQL Injection
curl "http://192.168.53.138:8080/?id=1'%20OR%20'1'='1"

# Opsional: Simulasi Path Traversal
curl "http://192.168.53.138:8080/../../../../etc/passwd"
```

### Bukti: Simulasi SQLi dari Kali Linux
![Simulasi SQLi Kali Linux](/evidence/06-kali-sqli-curl-simulation.png)

## 6. Deteksi & Analisis di Wazuh v5.0.0 Dashboard

Buka **Wazuh Dashboard → Explore → Discover**, lalu pilih index pattern **`wazuh-findings-v5-applications-*`** (cari dengan kata kunci `192.168.53.131` atau `nginx-container`).

### Ringkasan Finding

| Field | Nilai |
| :--- | :--- |
| **Index** | `.ds-wazuh-findings-v5-applications-000001` |
| **Index Event Mentah** | `.ds-wazuh-events-v5-applications-000001` |
| **Lokasi Log** | `/var/log/nginx-container/access.log` |
| **Integrasi / Decoder** | `apache-http` (`decoder/apache-access/0`) |
| **Judul Rule** | `SQL injection strings in URI - 192.168.53.131` |
| **Tingkat Keparahan (Severity)** | `high` |
| **ID Sigma Rule** | `5513deaf-f49a-46c2-a6c8-3f111b5cb453` |
| **MITRE ATT&CK** | `TA0001` (*Initial Access*) — `T1190` (*Exploit Public-Facing Application*) |
| **Kepatuhan (Compliance)** | PCI DSS `6.4.1`, `6.4.2` |
| **IP Sumber** | `192.168.53.131` (Kali Linux) |
| **Request HTTP** | `GET /?id=1'%20OR%20'1'='1 HTTP/1.1` → `200 OK` |

### Bukti: Tabel Event di Wazuh Discover
![Tabel Event di Wazuh Discover](/evidence/06-wazuh-discover-sqli-event-table.png)

### Bukti: Detail Sigma Rule & Pemetaan MITRE ATT&CK
![Detail Sigma Rule dan MITRE](/evidence/06-wazuh-discover-sqli-rule-details.png)

## Poin Penting

* **Pipeline Wazuh v5.0.0:** Log dari agent dinormalisasi ke format WCS oleh Wazuh Engine dan dikirim langsung ke Wazuh Indexer melalui **Indexer Connector** (tanpa Filebeat).
* **Severity Berbasis Sigma:** Deteksi menggunakan label *severity* berbasis teks (`high`) yang langsung dipetakan ke taktik/teknik MITRE ATT&CK (`T1190`) dan standar kepatuhan (`PCI DSS`).
* **Monitoring Container yang Skalabel:** Container web tambahan dapat dipantau dengan cukup melakukan *bind mount* path log-nya ke host dan menambahkan blok `<localfile>` pada agent host yang sama.
