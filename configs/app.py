import os
import json
from datetime import datetime, timezone
import requests
import urllib3
from flask import Flask, request, jsonify

# Matikan warning self-signed SSL dari Wazuh Indexer lokal
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# Konfigurasi VirusTotal & Wazuh Indexer
VT_API_KEY = os.getenv("VT_API_KEY", "YOUR_API_KEY_VT")
INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200")
INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "YOUR_USERNAME_INDEXER")
INDEXER_PASS = os.getenv("WAZUH_INDEXER_PASS", "YOUR_PASSWD_INDEXER")
INDEX_NAME = "wazuh-virustotal-enrichment"

LOG_FILE = "vt_enrichment.log"
CACHE_FILE = "vt_cache.json"


def load_cache():
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r") as f:
            return json.load(f)
    return {}


def save_cache(cache):
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f, indent=2)


def query_virustotal(sha256_hash):
    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=15)

    if resp.status_code == 200:
        data = resp.json()["data"]["attributes"]
        stats = data["last_analysis_stats"]
        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "permalink": f"https://www.virustotal.com/gui/file/{sha256_hash}",
        }
    elif resp.status_code == 404:
        return {"found": False, "malicious": 0, "message": "Hash not found in VT"}
    else:
        return {"found": False, "error": f"VT API HTTP {resp.status_code}"}


def push_to_indexer(doc):
    try:
        url = f"{INDEXER_URL}/{INDEX_NAME}/_doc"
        resp = requests.post(
            url,
            auth=(INDEXER_USER, INDEXER_PASS),
            json=doc,
            verify=False,
            timeout=10,
        )
        return resp.status_code in (200, 201), resp.status_code
    except Exception as e:
        return False, str(e)


@app.route("/webhook/virustotal", methods=["POST"])
def webhook_vt():
    payload = request.get_json(silent=True) or {}
    file_path = payload.get("file_path")
    sha256_hash = payload.get("sha256")

    if not sha256_hash:
        return jsonify({"status": "ignored", "reason": "missing sha256"}), 400

    # 1. Cek cache dulu supaya tidak spam API VirusTotal
    cache = load_cache()
    if sha256_hash in cache:
        vt_result = cache[sha256_hash]
        source = "cache"
    else:
        vt_result = query_virustotal(sha256_hash)
        cache[sha256_hash] = vt_result
        save_cache(cache)
        source = "virustotal_api"

    result_doc = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "file": {
            "path": file_path,
            "hash": {"sha256": sha256_hash},
        },
        "virustotal": vt_result,
        "enrichment_source": source,
        "status": "malicious" if vt_result.get("malicious", 0) > 0 else "clean_or_unknown",
    }

    # 2. Simpan ke log lokal (NDJSON)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(result_doc) + "\n")

    # 3. Kirim balik ke Wazuh Indexer (hanya saat baru dicek dari API agar Indexer tidak penuh duplikat)
    indexed_status = "skipped_cached"
    if source == "virustotal_api":
        ok, code = push_to_indexer(result_doc)
        indexed_status = f"ok ({code})" if ok else f"failed ({code})"

    print(json.dumps({**result_doc, "indexer_push": indexed_status}, indent=2))
    return jsonify({**result_doc, "indexer_push": indexed_status}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
