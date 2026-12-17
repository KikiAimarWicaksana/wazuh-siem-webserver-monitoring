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
