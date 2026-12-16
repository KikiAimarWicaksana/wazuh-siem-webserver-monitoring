# 🌐 Module 03: Web Attack Detection & ECS Log Triage (Wazuh v5.0.0)

## 🎯 Tujuan

1. Mengintegrasikan log akses dan error web server **Nginx** (`/var/log/nginx/access.log` dan `/var/log/nginx/error.log`) ke dalam pipeline pengumpulan log Wazuh Agent.
2. Melakukan simulasi serangan aplikasi web (**SQL Injection** dan **Path Traversal / Local File Inclusion**) terhadap `Ubuntu-Server-01`.
3. Memetakan alur kerja *triage* SOC L1 pada arsitektur indeks dan skema **Elastic Common Schema (ECS)** di Wazuh v5.0.0.

---

## ⚙️ 1. Konfigurasi Pengumpulan Log Nginx (`ossec.conf`)

Pada `Ubuntu-Server-01`, modul `<localfile>` di `/var/ossec/etc/ossec.conf` dikonfigurasi untuk memantau log akses dan error Nginx secara berkelanjutan:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/access.log</location>
</localfile>

<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/error.log</location>
</localfile>
```

---

## 🔄 2. Adaptasi Arsitektur Log & Triage di Wazuh v5.0.0

Berbeda dengan seri Wazuh v4.x yang menyimpan alert dan arsip mentah dalam file flat lokal (`alerts.json` / `archives.json`), **Wazuh v5.0.0** mengalirkan telemetri langsung ke indeks OpenSearch terstruktur berbasis **Elastic Common Schema (ECS)**:

| Aspek Operasional | Wazuh v4.x (Legacy) | Wazuh v5.0.0 (Current Lab) |
|---|---|---|
| **Penyimpanan Event** | File lokal `/var/ossec/logs/alerts/alerts.json` | Data stream OpenSearch (`wazuh-events-v5*`) |
| **Judul Deteksi Alert** | `rule.description` | `wazuh.rule.title` (pada tab **Threat Hunting > Events**) |
| **Atribut Forensik HTTP** | Terkumpul di `full_log` / decoder XML | Terpetakan langsung ke field terstruktur (`source.ip`, `url.original`, `http.response.status_code`) |

---

## 🚨 3. Simulasi Serangan & Hasil Deteksi SIEM

Dilakukan pengujian eksploitasi HTTP dari host penyerang terhadap layanan Nginx pada `Ubuntu-Server-01` menggunakan payload **SQL Injection** pada parameter URI serta percobaan **Path Traversal (`../../etc/passwd`)**:

```bash
# Simulasi SQL Injection pada parameter URI
curl -s "http://<TARGET-IP>/?id=1'%20OR%20'1'='1" > /dev/null

# Simulasi Path Traversal / Local File Inclusion (LFI)
curl -s "http://<TARGET-IP>/../../../../etc/passwd" > /dev/null
```

### Hasil Triage pada Dashboard Wazuh

Wazuh berhasil mendekode format log akses Nginx dan memicu peringatan keamanan sesuai tingkat keparahannya (*severity*):

- **`SQL injection strings in URI`** — Tingkat keparahan **`high`** (upaya manipulasi kueri basis data melalui parameter URL).
- **`Path traversal exploitation attempts`** — Tingkat keparahan **`medium`** (upaya penelusuran direktori untuk mengakses file konfigurasi sensitif sistem).

![Nginx Web Attack Alerts](../evidence/04-nginx-web-attacks-alerts.png)

---

## 🛡️ 4. Rekomendasi Mitigasi & Respon SOC

1. **Web Application Firewall (WAF) & Rate Limiting:** Mengaktifkan modul WAF (seperti ModSecurity dengan OWASP Core Rule Set) atau aturan `limit_req_zone` pada Nginx untuk memblokir pola payload SQLi dan traversal sebelum mencapai aplikasi backend.
2. **Automated Active Response:** Mengonfigurasi kebijakan *Active Response* (`firewall-drop`) pada Wazuh untuk memblokir sementara alamat IP sumber yang memicu peringatan serangan web dengan tingkat keparahan `high` secara berulang.
3. **Log Enrichment & Correlation:** Mengorelasikan peringatan serangan web (`wazuh-nginx`) dengan log autentikasi sistem (`sshd` / `sudo`) dan FIM (`whodata`) untuk memastikan tidak ada serangan yang berhasil menembus hingga tahap *post-exploitation* atau penanaman *webshell*.
