# 🦠 Module 02: Real-Time FIM (`whodata`) & ClamAV Auto-Quarantine

## 🎯 Tujuan

1. Mengonfigurasi **File Integrity Monitoring (FIM)** berbasis kernel `auditd` (`whodata="yes"`) pada direktori web root `/var/www/html` untuk memperoleh visibilitas penuh terhadap aktor, proses induk, dan perintah yang memodifikasi file.
2. Membangun mekanisme **Automated Malware Containment** menggunakan daemon **ClamAV (`clamdscan`)** dan **`inotifywait`** untuk memindai serta mengisolasi file berbahaya secara instan sebelum sempat dieksekusi oleh web server.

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

### B. Skrip Daemon ClamAV Auto-Quarantine

Skrip *background* berbasis `inotifywait` memantau peristiwa `create`, `modify`, dan `moved_to` pada `/var/www/html`, lalu menjalankan `clamdscan --move=/var/quarantine` secara otomatis:

```bash
#!/bin/bash
WATCH_DIR="/var/www/html"
QUARANTINE_DIR="/var/quarantine"
LOG_FILE="/var/log/clamav/clamav-realtime.log"

mkdir -p "$QUARANTINE_DIR"

inotifywait -m -r -e create -e modify -e moved_to --format '%w%f' "$WATCH_DIR" | while read FILE
do
  if [ -f "$FILE" ]; then
    SCAN_RESULT=$(clamdscan --fdpass --move="$QUARANTINE_DIR" "$FILE" 2>&1)
    if echo "$SCAN_RESULT" | grep -q "FOUND"; then
      echo "$(date '+%Y-%m-%d %H:%M:%S') - QUARANTINED: $SCAN_RESULT" >> "$LOG_FILE"
    fi
  fi
done
```

---

## 🧪 2. Skenario Pengujian & Analisis Forensik

### Skenario A: Pelacakan Siklus Hidup Webshell (`whodata` Audit)

Dilakukan simulasi pembuatan file, injeksi konten *webshell* PHP, hingga penghapusan file di dalam `/var/www/html` untuk menguji akurasi pelacakan FIM.

![Webshell Simulation CLI](../evidence/02-fim-webshell-simulation-cli.png)

Pada dashboard Wazuh **Threat Hunting**, seluruh siklus hidup file (`File created` → `File modified` → `File deleted`) tercatat berurutan lengkap dengan metadata pelaku dan prosesnya:

![FIM Whodata Lifecycle](../evidence/02-fim-whodata-lifecycle.png)

---

### Skenario B: Deteksi & Karantina Otomatis Malware (EICAR Test Signature)

File uji standar antivirus **EICAR** dijatuhkan ke direktori `/var/www/html/` untuk menguji kecepatan respons daemon ClamAV:

```bash
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee /var/www/html/eicar-demo.txt
```

Dalam hitungan milidetik, `clamdscan` mendeteksi tanda tangan `Eicar-Signature FOUND` dan langsung memindahkan file berbahaya tersebut keluar dari web root menuju `/var/quarantine/`:

<!-- TODO: screenshot hasil karantina -->

Di sisi SIEM, Wazuh FIM otomatis merekam pasangan kejadian berurutan pada stempel waktu yang sama: pembuatan file (`File created`) diikuti penghapusan paksa dari `/var/www/html` (`File deleted`):

<!-- TODO: screenshot event File created dan File deleted -->

### Analisis Forensik ECS (Wazuh v5.0.0)

Saat dilakukan inspeksi detail dokumen pada **Discover** (`wazuh-events-v5-system-activity-*`), skema **Elastic Common Schema (ECS)** memberikan bukti forensik lengkap tanpa perlu *parsing* manual:

- **Identitas & Hash File:** `file.path: /var/www/html/eicar-demo.txt` dengan `file.hash.md5: 69630e4574ec6798239b091cda43dca0` (string uji EICAR beserta baris baru dari `echo`).
- **Pelaku Pembuatan (`whodata`):** `user.name: ubuntu` menjalankan `process.parent.name: sudo` → `process.name: tee`.
- **Bukti Containment Otomatis:** Event `event.action: deleted` berikutnya mencatat proses `clamdscan` sebagai pelaku penghapusan dari web root, mengonfirmasi bahwa ancaman telah dikarantina secara otomatis.

<!-- TODO: screenshot detail event ECS di Discover -->

---

## 💡 SOC Analyst Notes & Future Roadmap

**Observasi Triage:** Secara bawaan, event FIM `File created` diklasifikasikan pada tingkat keparahan **low**, sementara `File deleted` berada pada tingkat **medium**. Pada lingkungan produksi dengan trafik tinggi, alert *low* berisiko tenggelam (*alert fatigue*).

**Rencana Pengembangan (Roadmap):**

- Menambahkan direktori `/var/quarantine` ke dalam cakupan pemantauan `<directories realtime="yes">` pada FIM sebagai *high-confidence indicator* (setiap kemunculan file baru di direktori karantina menandakan deteksi malware yang terkonfirmasi).
- Mengaktifkan integrasi **VirusTotal API** pada Wazuh Manager untuk memperkaya nilai `file.hash.sha256` dari modul FIM secara otomatis.
