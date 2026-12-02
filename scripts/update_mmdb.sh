#!/usr/bin/env bash
# Monthly read-safe updater for offline DB-IP City & ASN Lite MMDB databases.
# Validates each downloaded MMDB with python3-maxminddb BEFORE atomic swap;
# if download or validation fails, existing databases remain untouched.
set -euo pipefail

DATA_DIR="${NTP_DATA_DIR:-/opt/nginx-traffic-pulse/data}"
SVC_GROUP="${NTP_SVC_GROUP:-ntp-analytics}"
SVC_NAME="${NTP_SVC_NAME:-nginx-traffic-pulse.service}"
YM="$(date -u +%Y-%m)"
TMP_DIR="$(mktemp -d /tmp/ntp-mmdb-update.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$DATA_DIR"

update_one() {
  local name="$1"
  local dest="$2"
  local url="https://download.db-ip.com/free/${name}-${YM}.mmdb.gz"
  local gz="${TMP_DIR}/${name}.mmdb.gz"
  local raw="${TMP_DIR}/${name}.mmdb"

  if ! curl -fsSL --max-time 90 -o "$gz" "$url"; then
    echo "[WARN] Failed to download ${url}; keeping existing ${dest}" >&2
    return 1
  fi
  if ! gzip -dc "$gz" > "$raw"; then
    echo "[WARN] Failed to decompress ${gz}; keeping existing ${dest}" >&2
    return 1
  fi
  if ! python3 -c "import maxminddb, sys; r=maxminddb.open_database(sys.argv[1]); r.get('8.8.8.8'); r.close()" "$raw"; then
    echo "[WARN] Validation failed for ${raw}; keeping existing ${dest}" >&2
    return 1
  fi

  chmod 640 "$raw"
  chown "root:${SVC_GROUP}" "$raw" 2>/dev/null || true
  mv -f "$raw" "$dest"
  echo "[OK] Updated ${dest} from ${url}"
  return 0
}

CHANGED=0
if update_one "dbip-city-lite" "${DATA_DIR}/dbip-city-lite.mmdb"; then
  CHANGED=1
fi
if update_one "dbip-asn-lite" "${DATA_DIR}/dbip-asn-lite.mmdb"; then
  CHANGED=1
fi

if [ "$CHANGED" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SVC_NAME"; then
  systemctl restart "$SVC_NAME"
  echo "[OK] Restarted ${SVC_NAME} to load refreshed MMDBs"
fi
