# 04: Active Response, Auto-Block SSH Brute-Force (Wazuh v5.0.0)

Modul ini mendokumentasikan implementasi **Active Response** otomatis di **Wazuh v5.0.0** menggunakan **Alerting Monitor** untuk mendeteksi dan memblokir serangan *SSH brute-force* (`authentication-failure`) dari Kali Linux ke agen target (`Ubuntu-Server-01`) menggunakan `iptables`.

## Topologi & Lingkungan

| Komponen | Detail |
| :--- | :--- |
| **SIEM / Manager** | Wazuh v5.0.0 (`node01`) |
| **Target Agent** | `Ubuntu-Server-01` (ID: `001`, IP: `192.168.53.138`, Ubuntu 26.04.1 LTS) |
| **Attacker** | Kali Linux (IP: `192.168.53.131`) |
| **Firewall Agen** | `iptables` (*fallback* otomatis karena `firewalld` tidak terpasang) |
| **Executable** | `/var/ossec/active-response/bin/block-ip` |

## Alur Deteksi & Eksekusi

1. Percobaan login SSH yang gagal dari `192.168.53.131` tercatat di `/var/log/auth.log` dan `journald` pada `Ubuntu-Server-01`.
2. Log dinormalisasi oleh *decoder* `system-auth` dan dipromosikan ke indeks **`wazuh-findings-v5-system-activity`** dengan atribut utama:
   - `event.action`: `authentication-failure`
   - `wazuh.rule.id`: `1e487526-76e8-52c4-8741-0119d86dfda1`
   - `wazuh.rule.title`: `Failed authentication attempt - root`
   - **MITRE ATT&CK**: `TA0006` (Credential Access) / `T1110` (Brute Force)
3. **Alerting Monitor** (`monitor-ssh-bruteforce`) mengevaluasi indeks `wazuh-findings-v5-system-activity` setiap **1 menit**.
4. Saat kondisi *trigger* terpenuhi, perintah Active Response dimasukkan ke antrean indeks **`wazuh-active-responses*`**.
5. `wazuh-execd` pada agen Ubuntu menjalankan binary `block-ip` untuk menambahkan aturan `DROP` pada *chain* `INPUT` paling atas di `iptables`.

## Konfigurasi Monitor & Active Response

### 1. Monitor (`monitor-ssh-bruteforce`)

- **Index**: `wazuh-findings-v5-system-activity`
- **Schedule**: `Every 1 minute`
- **Query (`ssh-failed-login`)**: `event.action` `is` `authentication-failure`

![Konfigurasi Query Monitor](/evidence/04-01-monitor-query-config.png)

### 2. Trigger (`ssh-bruteforce-detected`) & Action (`auto-ban-ssh-bruteforce`)

- **Severity**: `1 (Highest)`
- **Condition**: `query[name=ssh-failed-login]`
- **Action name**: `block-ssh-attacker`
- **Active response**: `auto-ban-ssh-bruteforce`
- **Executable**: `block-ip`
- **Location**: `local`
- **Type**: **`stateless`** (blokir permanen, tidak otomatis dilepas)

> *Catatan:* Pengujian awal menggunakan mode `stateful` dengan `stateful_timeout: 180` detik (3 menit), kemudian diubah ke `stateless` agar blokir IP penyerang bertahan permanen.

![Konfigurasi Trigger dan Active Response Stateless](/evidence/04-02-trigger-active-response-stateless.png)

## Verifikasi

### 1. Alert Triggered di Dashboard Wazuh

Pada halaman **Alerting → Monitors → `monitor-ssh-bruteforce`**, grafik **History** berubah menjadi merah (**Triggered**) dan daftar **Alerts** menampilkan status **Active**.

![History dan Daftar Alert Triggered](/evidence/04-03-wazuh-alerts-triggered.png)

### 2. Antrean di `wazuh-active-responses*`

Buka **Explore → Discover** dengan *index pattern* **`wazuh-active-responses*`** untuk memastikan perintah sudah masuk antrean dengan `wazuh.active_response.executable: block-ip`, `location: local`, dan `type: stateless`.

### 3. Log Eksekusi di Agen Ubuntu

```bash
sudo tail -n 20 /var/ossec/logs/active-responses.log
```

### 4. Aturan iptables di Agen Ubuntu

```bash
sudo iptables -L INPUT -n -v --line-numbers
```

Baris `DROP` untuk IP penyerang (`192.168.53.131`) terpasang di urutan paling atas, sebelum aturan `ufw`:

![Aturan DROP iptables untuk IP penyerang](/evidence/04-04-iptables-drop-rule.png)

### 5. Uji Koneksi dari Attacker (Kali)

Jalankan kembali `ssh root@192.168.53.138` dari Kali. Koneksi akan langsung *hang* atau *timeout* karena seluruh paket dari `192.168.53.131` dibuang oleh `iptables`.

## Unblock Manual (Mode Stateless)

Karena mode *stateless* tidak melepas blokir secara otomatis, hapus aturan secara manual di `Ubuntu-Server-01` jika akses perlu dibuka kembali:

```bash
# 1. Cek nomor baris aturan DROP
sudo iptables -L INPUT -n -v --line-numbers

# 2. Hapus satu aturan berdasarkan nomor baris (misal baris 1)
sudo iptables -D INPUT 1

# 3. Atau hapus semua aturan DROP duplikat untuk 192.168.53.131 sekaligus
sudo iptables -S INPUT | grep 192.168.53.131 | sed 's/^-A /-D /' | xargs -r -L1 sudo iptables
```

## Troubleshooting & Catatan Teknis

- **Indeks *events* vs *findings***: Pastikan Alerting Monitor mengarah ke `wazuh-findings-v5-system-activity`, bukan indeks *events* mentah.
- **Monitor tidak memicu (*No alerts*)**: Jika setelah beberapa kali perubahan monitor tetap hijau meski dokumen baru sudah masuk ke indeks *findings*, membuat ulang monitor akan me-reset *checkpoint* pembacaan indeks.
- **Delay pemblokiran**: Jeda sekitar 1 sampai 2 menit antara gagal login SSH pertama dan aktifnya blokir adalah hal normal karena monitor bekerja dengan mekanisme *polling* (`Every 1 minute`).
- **Duplikasi aturan `DROP` pada mode *stateless***: Berbeda dengan mode *stateful* yang melakukan `check_keys` dan me-*abort* eksekusi duplikat, mode *stateless* menambahkan satu baris `DROP` baru untuk setiap alert yang diproses.
- **`firewall-cmd not found`**: Normal pada Ubuntu tanpa `firewalld`; binary `block-ip` otomatis beralih menggunakan `iptables`.
