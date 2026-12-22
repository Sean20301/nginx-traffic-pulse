#!/usr/bin/env bash
# Multi-source read-safe updater for offline MMDB IP databases:
#   1. Optional IPinfo Lite (daily commercial-grade Country + ASN; set IPINFO_TOKEN)
#   2. Optional MaxMind GeoLite2 City & ASN (twice-weekly; set MAXMIND_ACCOUNT_ID + MAXMIND_LICENSE_KEY)
#   3. Built-in zero-registration DB-IP City & ASN Lite (monthly, with automatic previous-month rollover fallback)
#
# Validates each downloaded MMDB with python3-maxminddb (non-null lookups + min size) BEFORE atomic swap;
# reloads live_monitor via SIGHUP (zero-downtime) with restart fallback.
set -euo pipefail

DATA_DIR="${NTP_DATA_DIR:-/opt/nginx-traffic-pulse/data}"
SVC_GROUP="${NTP_SVC_GROUP:-ntp-analytics}"
SVC_NAME="${NTP_SVC_NAME:-nginx-traffic-pulse.service}"
ENV_FILE="${NTP_IPDB_ENV:-/etc/nginx-traffic-pulse/ipdb.env}"
YM_CUR="$(date -u +%Y-%m)"
YM_PREV="$(date -u -d 'last month' +%Y-%m 2>/dev/null || python3 -c "import datetime as d; t=d.datetime.now(d.timezone.utc).replace(day=1)-d.timedelta(days=1); print(t.strftime('%Y-%m'))")"
TMP_DIR="$(mktemp -d /tmp/ntp-mmdb-update.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  set -a; source "$ENV_FILE"; set +a
fi

mkdir -p "$DATA_DIR"

validate_mmdb() {
  local raw="$1"
  local min_bytes="${2:-102400}"
  python3 - "$raw" "$min_bytes" <<'PY'
import datetime, os, sys, maxminddb

path = sys.argv[1]
min_bytes = int(sys.argv[2])
size = os.path.getsize(path)
if size < min_bytes:
    raise SystemExit(f"MMDB too small: {size} < {min_bytes}")
with maxminddb.open_database(path) as reader:
    meta = reader.metadata()
    r1 = reader.get("8.8.8.8")
    r2 = reader.get("1.1.1.1")
    if not r1 or not r2:
        raise SystemExit("MMDB lookup returned empty record for benchmark IPs")
    ts = datetime.datetime.fromtimestamp(int(getattr(meta, "build_epoch", 0)), tz=datetime.timezone.utc)
    print(f"type={getattr(meta, 'database_type', 'unknown')} built={ts.strftime('%Y-%m-%d')} size={size}")
PY
}

install_validated_mmdb() {
  local raw="$1"
  local dest="$2"
  local label="$3"
  local min_bytes="${4:-102400}"
  local meta_out
  if ! meta_out="$(validate_mmdb "$raw" "$min_bytes")"; then
    echo "[WARN] Validation failed for ${label}; keeping existing ${dest}" >&2
    return 1
  fi
  chmod 640 "$raw"
  chown "root:${SVC_GROUP}" "$raw" 2>/dev/null || true
  mv -f "$raw" "$dest"
  echo "[OK] Updated ${dest} (${label}: ${meta_out})"
  return 0
}

update_dbip_one() {
  local name="$1"
  local dest="$2"
  local gz="${TMP_DIR}/${name}.mmdb.gz"
  local raw="${TMP_DIR}/${name}.mmdb"
  local ym url downloaded=0

  for ym in "$YM_CUR" "$YM_PREV"; do
    url="https://download.db-ip.com/free/${name}-${ym}.mmdb.gz"
    if curl -fsSL --retry 2 --retry-delay 2 --max-time 90 -o "$gz" "$url"; then
      downloaded=1
      break
    fi
    echo "[INFO] ${url} unavailable, trying fallback..." >&2
  done

  if [ "$downloaded" -ne 1 ]; then
    echo "[WARN] Failed to download ${name} (${YM_CUR}/${YM_PREV}); keeping existing ${dest}" >&2
    return 1
  fi
  if ! gzip -dc "$gz" > "$raw"; then
    echo "[WARN] Failed to decompress ${gz}; keeping existing ${dest}" >&2
    return 1
  fi
  install_validated_mmdb "$raw" "$dest" "${name}-${ym}" 102400
}

update_ipinfo_lite() {
  local token="${IPINFO_TOKEN:-}"
  [ -n "$token" ] || return 1
  local dest="${DATA_DIR}/ipinfo-lite.mmdb"
  local raw="${TMP_DIR}/ipinfo-lite.mmdb"
  local url="https://ipinfo.io/data/ipinfo_lite.mmdb?token=${token}"
  if ! curl -fsSL --retry 2 --retry-delay 2 --max-time 120 -o "$raw" "$url"; then
    echo "[WARN] Failed to download IPinfo Lite MMDB; keeping existing ${dest}" >&2
    return 1
  fi
  install_validated_mmdb "$raw" "$dest" "ipinfo-lite" 512000
}

update_maxmind_one() {
  local edition="$1"
  local dest="$2"
  local acct="${MAXMIND_ACCOUNT_ID:-}"
  local key="${MAXMIND_LICENSE_KEY:-}"
  [ -n "$acct" ] && [ -n "$key" ] || return 1
  local tgz="${TMP_DIR}/${edition}.tar.gz"
  local exdir="${TMP_DIR}/${edition}-ex"
  mkdir -p "$exdir"
  local url="https://download.maxmind.com/geoip/databases/${edition}/download?suffix=tar.gz"
  if ! curl -fsSL --retry 2 --retry-delay 2 --max-time 120 -u "${acct}:${key}" -o "$tgz" "$url"; then
    echo "[WARN] Failed to download MaxMind ${edition}; keeping existing ${dest}" >&2
    return 1
  fi
  if ! tar -xzf "$tgz" -C "$exdir"; then
    echo "[WARN] Failed to extract ${tgz}; keeping existing ${dest}" >&2
    return 1
  fi
  local found
  found="$(find "$exdir" -name '*.mmdb' -type f | head -n 1 || true)"
  if [ -z "$found" ]; then
    echo "[WARN] No .mmdb found in ${tgz}; keeping existing ${dest}" >&2
    return 1
  fi
  install_validated_mmdb "$found" "$dest" "$edition" 512000
}

CHANGED=0

# 1. Daily IPinfo Lite (Country + ASN, commercial-grade accuracy) if IPINFO_TOKEN is configured
if [ -n "${IPINFO_TOKEN:-}" ]; then
  if update_ipinfo_lite; then
    CHANGED=1
  fi
fi

# 2. Twice-weekly MaxMind GeoLite2 if credentials are configured, else zero-key DB-IP Lite
if [ -n "${MAXMIND_ACCOUNT_ID:-}" ] && [ -n "${MAXMIND_LICENSE_KEY:-}" ]; then
  if update_maxmind_one "GeoLite2-City" "${DATA_DIR}/dbip-city-lite.mmdb"; then
    CHANGED=1
  fi
  if update_maxmind_one "GeoLite2-ASN" "${DATA_DIR}/dbip-asn-lite.mmdb"; then
    CHANGED=1
  fi
else
  if update_dbip_one "dbip-city-lite" "${DATA_DIR}/dbip-city-lite.mmdb"; then
    CHANGED=1
  fi
  if update_dbip_one "dbip-asn-lite" "${DATA_DIR}/dbip-asn-lite.mmdb"; then
    CHANGED=1
  fi
fi

if [ "$CHANGED" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SVC_NAME"; then
  if systemctl reload "$SVC_NAME" 2>/dev/null; then
    echo "[OK] Hot-reloaded ${SVC_NAME} via SIGHUP (zero downtime)"
  else
    systemctl restart "$SVC_NAME"
    echo "[OK] Restarted ${SVC_NAME} to load refreshed MMDBs"
  fi
fi
