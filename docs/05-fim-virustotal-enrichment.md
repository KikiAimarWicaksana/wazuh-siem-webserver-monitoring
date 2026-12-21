# Module 05: Automated FIM Threat Intelligence Enrichment (VirusTotal Integration)

## Overview

This module documents an automated malware detection and threat intelligence enrichment pipeline built on top of **Wazuh v5.0.0** and **OpenSearch Alerting**. Whenever Wazuh File Integrity Monitoring (FIM) with `whodata` detects a new or modified file on the monitored web server (`Ubuntu-Server-01`), its SHA-256 hash is automatically sent via webhook to a custom Python Flask service, queried against the **VirusTotal API v3**, cached locally to preserve API quota, and re-indexed into a dedicated Wazuh Indexer index (`wazuh-virustotal-enrichment`) for direct visualization in the Wazuh Dashboard.

## Architecture & Workflow

```text
Ubuntu-Server-01 (Wazuh Agent FIM - whodata)
        │
        ▼ (File creation/modification + SHA-256 hash)
Wazuh Indexer (`wazuh-states-fim-files*`)
        │
        ▼ (Alerting Monitor - Extraction Query, every 1 min)
Notification Channel (`virustotal-webhook` -> HTTP POST)
        │
        ▼
Python Flask Webhook (`app.py` on port 5000)
   ├── Local Cache Check (`vt_cache.json`)
   ├── VirusTotal API v3 Lookup (`/api/v3/files/{sha256}`)
   └── Local Audit Log (`vt_enrichment.log`)
        │
        ▼ (Re-index enrichment JSON)
Wazuh Indexer (`wazuh-virustotal-enrichment`)
        │
        ▼
Wazuh Dashboard (Discover / Visualization)
```

## Components

### 1. Notification Channel (`virustotal-webhook`)

Configured in **Alerting → Notifications → Channels** to forward triggered FIM events to the local Flask webhook receiver.

- **Channel Type:** Custom webhook
- **Method:** `POST`
- **URL:** `http://127.0.0.1:5000/webhook/virustotal`
- **Headers:** `Content-Type: application/json`

![virustotal-webhook notification channel configuration](/evidence/05-virustotal-webhook-channel.png)

*Figure 1. Notification channel `virustotal-webhook` (Custom webhook, POST to `127.0.0.1:5000/webhook/virustotal`).*

### 2. Alerting Monitor (`monitor-fim-virustotal`)

Configured as a **Per query monitor** using the **Extraction query editor** (instead of the Visual editor, which defaults to `"size": 0` and omits `_source` fields).

- **Index:** `wazuh-states-fim-files*`
- **Schedule:** Every 1 minute

![monitor-fim-virustotal alerting monitor overview](/evidence/05-alerting-monitor-fim-virustotal.png)

*Figure 2. Monitor `monitor-fim-virustotal` (Per query monitor, Extraction Query, enabled).*

**Extraction Query:**

```json
{
  "size": 1,
  "query": {
    "bool": {
      "filter": [
        {
          "exists": {
            "field": "file.hash.sha256"
          }
        },
        {
          "range": {
            "state.modified_at": {
              "gte": "now-2m"
            }
          }
        }
      ]
    }
  },
  "sort": [
    {
      "state.modified_at": {
        "order": "desc"
      }
    }
  ]
}
```

**Trigger Condition:**

```text
ctx.results[0].hits.total.value > 0
```

**Action Message Payload (Mustache):**

```json
{
  "file_path": "{{ctx.results.0.hits.hits.0._source.file.path}}",
  "sha256": "{{ctx.results.0.hits.hits.0._source.file.hash.sha256}}"
}
```

> **Note:** Enable action throttling (e.g., 10 minutes) on the trigger action to prevent duplicate webhook executions for the same event.

### 3. Flask Webhook & Enrichment Service (`app.py`)

The Python service receives the file metadata, checks a local JSON cache (`vt_cache.json`) to avoid wasting VirusTotal API quota, queries the VirusTotal API v3, logs the output to `vt_enrichment.log` (NDJSON), and pushes new results back to the Wazuh Indexer.

**Key environment variables** (do not hardcode secrets in public repositories):

| Variable | Description |
|---|---|
| `VT_API_KEY` | VirusTotal API v3 key |
| `WAZUH_INDEXER_URL` | `https://127.0.0.1:9200` |
| `WAZUH_INDEXER_USER` | `admin` |
| `WAZUH_INDEXER_PASS` | `<YOUR_INDEXER_PASSWORD>` |

(See `app.py` in this repository for the full implementation.)

## Validation & Results

### 1. Malicious File Test (EICAR)

A standard EICAR test file (`/var/www/html/eicar-test-2.txt`) was created on `Ubuntu-Server-01` to trigger the pipeline.

```bash
echo -n 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee /var/www/html/eicar-test-2.txt
```

After the monitor triggered and `app.py` pushed the enriched document to `wazuh-virustotal-enrichment`, the following details appeared directly in **Explore → Discover**:

- `file.path`: `/var/www/html/eicar-test-2.txt`
- `file.hash.sha256`: `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`
- `status`: `malicious`
- `virustotal.found`: `true`
- `virustotal.malicious`: `65`
- `virustotal.permalink`: `https://www.virustotal.com/gui/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`

![Discover view of the malicious EICAR enrichment document](/evidence/05-discover-virustotal-enrichment-malicious.png)

*Figure 3. Enriched EICAR document in `wazuh-virustotal-enrichment` as seen in Explore → Discover.*

### 2. Clean / Unknown File Test

A benign text file (`/var/www/html/file-aman.txt`) was created with a unique timestamp:

```bash
echo "Halo ini adalah file tes aman $(date)" | sudo tee /var/www/html/file-aman.txt
```

Expected enrichment result in `wazuh-virustotal-enrichment`:

- `status`: `clean_or_unknown`
- `virustotal.found`: `false`
- `virustotal.malicious`: `0`

## Dashboard Integration

1. Navigate to **Dashboards Management → Index patterns → Create index pattern**.
2. Enter `wazuh-virustotal-enrichment` and select `@timestamp` as the time field.
3. Open **Explore → Discover** and select the `wazuh-virustotal-enrichment` index pattern to inspect enriched file verdicts alongside their VirusTotal permalinks.

## Post-Testing Cleanup

Re-enable the ClamAV auto-quarantine daemon (if temporarily stopped during testing) and remove test files on `Ubuntu-Server-01`:

```bash
sudo systemctl start wazuh-clamav-watch.service
sudo rm -f /var/www/html/eicar-test.txt /var/www/html/eicar-test-2.txt /var/www/html/file-aman.txt
```
