# 🦠 Module 02: Real-Time FIM (`whodata`) & ClamAV Auto-Quarantine

## 🎯 Tujuan

1. Mengonfigurasi **File Integrity Monitoring (FIM)** berbasis kernel `auditd` (`whodata="yes"`) pada direktori *web root* `/var/www/html` untuk memperoleh visibilitas penuh terhadap aktor, proses induk, dan perintah yang memodifikasi file.
2. Membangun mekanisme **Automated Malware Containment** menggunakan daemon **ClamAV (`clamdscan`)** dan **`inotifywait`** untuk memindai serta mengisolasi file berbahaya secara instan sebelum sempat dieksekusi oleh *web server*.
3. Mengintegrasikan log karantina ClamAV ke dalam **Wazuh v5.0.0** menggunakan **Custom WCS Decoder** (`decoder/clamav-quarantine/0`) dengan sinkronisasi stempel waktu **WIB (`+0700`)** yang akurat.

---

## ⚙️ 1. Konfigurasi Endpoint (`Ubuntu-Server-01`)

### A. Konfigurasi Wazuh FIM (`whodata` Mode)

Pada `/var/ossec/etc/ossec.conf` di `Ubuntu-Server-01`, direktori `/var/www/html` dipantau secara *real-time* menggunakan integrasi Linux Audit (`whodata="yes"`):

```xml
<syscheck>
  <disabled>no</disabled>
  <directories check_all="yes" whodata="yes" report_changes="yes">/var/www/html</directories>
</syscheck>
```

### B. Skrip Daemon ClamAV Auto-Quarantine (`/usr/local/bin/wazuh-clamav-watch.sh`)

Skrip *background* berbasis `inotifywait` memantau peristiwa `close_write` dan `moved_to` secara rekursif pada `/var/www/html`, lalu menjalankan `clamdscan --move=/var/quarantine` secara otomatis:

```bash
#!/bin/bash
WATCH_DIR="/var/www/html"
QUARANTINE_DIR="/var/quarantine"
LOG_FILE="/var/log/clamav/quarantine.log"

inotifywait -m -r -e close_write,moved_to --format '%w%f' "$WATCH_DIR" | while read FILE
do
    if [ -f "$FILE" ]; then
        SCAN_RESULT=$(clamdscan --fdpass --move="$QUARANTINE_DIR" --no-summary "$FILE" 2>&1)
        if echo "$SCAN_RESULT" | grep -q "FOUND"; then
            THREAT=$(echo "$SCAN_RESULT" | grep "FOUND" | head -n 1 | awk '{print $2}' | tr -d '\r\n')
            FILENAME=$(basename "$FILE")
            echo "$(date '+%Y-%m-%d %H:%M:%S%z') CLAMAV_QUARANTINE action=moved src=$FILE dst=$QUARANTINE_DIR/$FILENAME threat=$THREAT" >> "$LOG_FILE"
        fi
    fi
done
```

> **Catatan Teknis (Timestamp & Parsing):**
> - Format `date '+%Y-%m-%d %H:%M:%S%z'` menyertakan *offset* zona waktu lokal (`+0700`) agar stempel waktu di file log lokal dan Wazuh Dashboard sama-sama menampilkan waktu WIB (GMT+7) tanpa selisih 7 jam.
> - Penggunaan `head -n 1 | tr -d '\r\n'` memastikan variabel `$THREAT` tidak membawa baris baru (*newline*) dari output `moved` milik `clamdscan` yang dapat menggagalkan *parsing* satu baris di Wazuh Engine.

### C. Pengumpulan Log di Wazuh Agent (`ossec.conf`)

File log karantina didaftarkan pada blok `<localfile>` di `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/clamav/quarantine.log</location>
</localfile>
```

---

## 🧩 2. Custom Decoder Wazuh v5.0.0 (`decoder/clamav-quarantine/0`)

Log dari `/var/log/clamav/quarantine.log` diproses oleh *custom decoder* pada ruang *custom* di **Ruleset Management → Normalization → Decoders** (`configs/clamav-quarantine-decoder.yml`):

```yaml
---
id: "30087d30-f374-479a-8cd9-6d520ecd94c1"
name: "decoder/clamav-quarantine/0"
enabled: true
metadata:
  title: "Custom ClamAV Auto-Quarantine Decoder"
  author: "Aimar"
  description: "Decodes custom ClamAV quarantine logs and maps them to WCS fields."
  supports: []
  date: "2026-12-17T04:25:04Z"
  modified: "2026-12-17T04:25:04Z"
check:
- event.original: "contains(CLAMAV_QUARANTINE)"
parse|event.original:
- "<@timestamp/%Y-%m-%d %H:%M:%S%z> CLAMAV_QUARANTINE action=<event.action> src=<file.path>\
  \ dst=<file.target_path> threat=<threat.indicator.name>"
normalize:
- map:
  - event.category:
    - "malware"
    - "file"
  - event.type:
    - "indicator"
    - "change"
  - observer.product: "ClamAV"
  - observer.type: "antivirus"
  - _file_parsed: "parse_file($file.target_path)"
  - file.directory: "$_file_parsed.path"
```

Pola `<@timestamp/%Y-%m-%d %H:%M:%S%z>` memungkinkan OpenSearch mengonversi waktu lokal `+0700` ke UTC (`Z`) secara internal, sementara antarmuka *browser* di Wazuh Dashboard otomatis merendernya kembali ke waktu lokal WIB.

---

## 🧪 3. Skenario Pengujian & Analisis Forensik

### Skenario A: Pelacakan Siklus Hidup Webshell (`whodata` Audit)

Dilakukan simulasi pembuatan file, injeksi konten *webshell* PHP, hingga penghapusan file di dalam `/var/www/html` untuk menguji akurasi pelacakan FIM.

Pada dashboard **Wazuh Threat Hunting**, seluruh siklus hidup file (`File created` → `File modified` → `File deleted`) tercatat berurutan lengkap dengan metadata pelaku dan prosesnya:

<!-- Tempatkan tangkapan layar Threat Hunting di sini -->

### Skenario B: Deteksi, Karantina Otomatis & Sinkronisasi Timestamp WIB (EICAR Test)

File uji standar antivirus **EICAR** dijatuhkan ke direktori `/var/www/html/` untuk menguji kecepatan respons daemon ClamAV sekaligus memverifikasi alur *end-to-end* hingga ke **Discover**:

```bash
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee /var/www/html/eicar_final.com
```

Dalam hitungan milidetik, `clamdscan` mendeteksi tanda tangan `Eicar-Signature FOUND`, memindahkan file ke `/var/quarantine/eicar_final.com`, dan menulis satu baris log bersih ke `/var/log/clamav/quarantine.log`.

#### Bukti Verifikasi pada Discover (`wazuh-events-v5-applications*`)

| Field WCS / ECS | Nilai Terverifikasi |
|---|---|
| `_index` | `.ds-wazuh-events-v5-applications-000001` |
| `@timestamp` (UI WIB) | `Dec 17, 2026 @ 14:02:47.000000000` |
| `event.original` (Log Lokal) | `2026-12-17 14:02:47+0700 CLAMAV_QUARANTINE action=moved src=/var/www/html/eicar_final.com dst=/var/quarantine/eicar_final.com threat=Eicar-Signature` |
| `event.action` | `moved` |
| `event.category` | `malware`, `file` |
| `event.type` | `indicator`, `change` |
| `file.path` | `/var/www/html/eicar_final.com` |
| `file.target_path` | `/var/quarantine/eicar_final.com` |
| `file.directory` | `/var/quarantine` |
| `observer.product` / `type` | `ClamAV` / `antivirus` |
| `threat.indicator.name` | `Eicar-Signature` |
